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
4. **Strict primitive types, exact integer encoding, and Cross-Language JSON Numeric
   Profile:** No implicit type coercion is permitted.
   Booleans MUST NOT satisfy integer fields; strings MUST NOT satisfy numeric or boolean
   fields.
   - **Cross-Language JSON Numeric Profile (ALL `f2.0` JSON files and `inbox/` `payload`
     values):** Every JSON number MUST represent a finite IEEE-754 binary64 value
     (implementations MUST reject `NaN`, `Infinity`, `-Infinity`, and numbers whose
     exponents overflow finite binary64, such as `1e309` or `-1e309`). Every integral
     JSON number MUST fall within the exact IEEE-754 binary64 safe integer range
     `[-9007199254740991, 9007199254740991]` (`-(2^53 - 1)` through `+(2^53 - 1)`),
     checked BOTH on raw integral tokens AND after IEEE-754 binary64 rounding:
     non-schema payload numbers MUST reject any finite fractional or exponent-form input
     whose IEEE-754 binary64 value equals an integer outside
     `[-9007199254740991, 9007199254740991]` (for example, `9007199254740991.5` rounding
     to `9007199254740992`, or `-9007199254740991.5` rounding to `-9007199254740992`).
     For non-schema payload numbers, implementations MUST normalize negative zero (`-0`
     and `-0.0`) to `0` and `0.0` respectively.
     Implementations MUST reject out-of-range integers (for example, `9007199254740992`,
     `9007199254740993`, or `-9007199254740992`), fractional inputs rounding to
     out-of-range integers (such as `9007199254740991.5`), and overflowing exponents
     BEFORE decoding completes or invoking caller callbacks so Python,
     TypeScript/Node.js, and Rust never diverge between exact, rounded, or signed-zero
     numeric values. Callers MUST encode larger 64-bit integer IDs or arbitrary-precision
     numbers as JSON strings.
   - **Exact schema integer tokens:** Every integer-typed `f2.0` schema field (`app_id`,
     `version`, `schema_version`, `bytes`, `pid`, `pid_start`, `ttl_ms`) MUST
     additionally be encoded in the raw JSON text as an exact JSON integer token
     matching `^(0|-?[1-9][0-9]*)$` within `[-9007199254740991, 9007199254740991]` (no
     `-0`, no fractional `.0`, no `e`/`E` exponent, no string quotes).
     In particular, `app_id` MUST appear as the exact JSON integer `1179865420`
     (rejecting `"1179865420"`, `1179865420.0`, and `1.17986542e9`).
5. **Unknown field rejection in `f2.0`:** For every `f2.0` root object (`fsqlite.json`
   when `format == "f2.0"`, `init.intent.json`, commit manifests, lock owner files, and
   top-level inbox envelopes), any unrecognized key MUST be rejected so cross-language
   parsers never diverge on unexpected fields.
   (The `payload` value inside an inbox envelope is caller-defined JSON and is exempt
   from schema key restrictions, but MUST still obey UTF-8/no-BOM/no-NUL rules,
   duplicate object key rejection, and the Cross-Language JSON Numeric Profile above.)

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
| `durability` | `string` | MUST be `"authoritative"` or `"cache"`. MUST NOT be `"cache"` when `blobs_mode == "cas"`. |
| `blobs_mode` | `string` | MUST be `"none"`, `"cache"`, `"cas"`, or `"projection"`. `"cas"` REQUIRES `durability == "authoritative"`. |
| `app_id` | `integer` | MUST be the exact JSON integer `1179865420` (`0x4653514C`). |
| `created_at` | `string` | MUST be a valid RFC 3339 UTC timestamp ending in `Z`. |

**Forbidden `durability` / `blobs_mode` combination in `f2.0`:** Pairing
`durability == "cache"` with `blobs_mode == "cas"` is explicitly forbidden in `f2.0` on
both `wal` and `snapshot` engines.
Disposable cache stores (`durability == "cache"`) MAY use ONLY `blobs_mode` in
`{"none", "cache", "projection"}`, whereas authoritative stores
(`durability == "authoritative"`) MAY use `blobs_mode == "cas"`. Calling `init()` or
`open_or_create()` with `durability="cache"` and `blobs_mode="cas"` MUST fail closed
immediately with **`InvalidArgumentError`** (`INVALID_ARGUMENT`, `exit 1`). Any on-disk
`fsqlite.json` combining `durability == "cache"` with `blobs_mode == "cas"` MUST
classify as **`invalid`** (`exit 4`) in `recognize()`, `open()`, `validate()`, `info`,
and `doctor`.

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
     numeric token encoding, violates its value or cross-field constraint (including the
     forbidden combination `durability == "cache"` with `blobs_mode == "cas"`), OR any
     unknown top-level key is present -> `invalid`.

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
`<store_dir>/init.intent.json` **independent of `locks/init.lock/`** (strictly via a
synced temporary file and create-only `link()`, followed by `sync_dir(<store_dir>)`)
BEFORE creating or modifying any shared payload path (`data.sqlite`, `commits/`,
`snapshots/`, `inbox/`, `blobs/`, `fsqlite.json`). Separating durable intent
(`init.intent.json`) from transient lock ownership (`locks/init.lock/`) guarantees that
even if a first initializer crashes and a second initializer reclaims `locks/init.lock/`
and crashes before completing, the original `store_id`, `engine`, `durability`,
`blobs_mode`, `schema_version`, and `attempt_id` remain intact on disk until
`fsqlite.json` is durably synced.

#### `init.intent.json` Schema

`<store_dir>/init.intent.json` MUST be a UTF-8 JSON object (`<= 16384` bytes, mode
`0600`, `O_NOFOLLOW`, Strict JSON Acceptance Rules, no unknown keys):

| Field | JSON Type | Normative Constraint |
| --- | --- | --- |
| `format` | `string` | MUST equal `"f2.0"`. |
| `store_id` | `string` | Canonical lowercase UUIDv4 string immutable for the store lifetime. |
| `engine` | `string` | MUST be `"wal"` or `"snapshot"`. |
| `durability` | `string` | MUST be `"authoritative"` or `"cache"`. MUST NOT be `"cache"` when `blobs_mode == "cas"`. |
| `blobs_mode` | `string` | MUST be `"none"`, `"cache"`, `"cas"`, or `"projection"`. `"cas"` REQUIRES `durability == "authoritative"`. |
| `app_id` | `integer` | MUST be the exact JSON integer `1179865420` (`0x4653514C`). |
| `schema_version` | `integer \| null` | Exact JSON 32-bit signed integer requested by the initializer, or `null` if unspecified. |
| `attempt_id` | `string` | Canonical lowercase UUIDv4 identifying the originating initialization attempt. |
| `created_at` | `string` | Valid RFC 3339 UTC timestamp ending in `Z`. |

`init.intent.json` MUST be published strictly via the Canonical Create-Only Publication
Sequence defined under Durability Barriers Contract below: `O_CREAT | O_EXCL` is
permitted ONLY for `<store_dir>/init.intent.json.tmp.<uuid>`
(`O_CREAT | O_EXCL | O_WRONLY`, mode `0600`) in the same `<store_dir>` directory and
MUST **NEVER** be used directly on `<store_dir>/init.intent.json` (which would leave an
unrecoverable zero-byte or partial `init.intent.json` if the process exited before
writing). Implementations MUST write the complete intent JSON into
`init.intent.json.tmp.<uuid>`, execute `sync_file(fd)`, `close(fd)` (verifying close
succeeds), execute create-only
`link("init.intent.json.tmp.<uuid>", "init.intent.json")`, execute
**`sync_dir(<store_dir>)`** FIRST, and unlink `init.intent.json.tmp.<uuid>` **ONLY
AFTER** `sync_dir(<store_dir>)` succeeds.
If `sync_dir(<store_dir>)` fails (or `link()` fails with an ambiguous error),
implementations MUST preserve `init.intent.json.tmp.<uuid>` (and any linked target) as
crash evidence and propagate the error.
Whenever recovery adopts a pre-existing `init.intent.json`, it MUST immediately execute
**`sync_dir(<store_dir>)`** BEFORE creating or modifying any shared payload path (in
case the original creator crashed after `link()` and before `sync_dir(<store_dir>)`).
`init.intent.json` MUST NEVER be overwritten or deleted during lock reclaims or crash
recovery, and MUST be unlinked (`unlink("<store_dir>/init.intent.json")` followed by
`sync_dir(<store_dir>)`) **ONLY AFTER** `<store_dir>/fsqlite.json` has been linked and
durably synced via `sync_dir(<store_dir>)`.

#### Initialization and Recovery Sequence

**Pre-step caller option validation:** Before inspecting files, creating directories, or
acquiring `locks/init.lock/`, validate all requested options.
In particular, pairing `durability="cache"` with `blobs_mode="cas"` MUST fail closed
immediately with **`InvalidArgumentError`** (`INVALID_ARGUMENT`, `exit 1`).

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
       for `snapshot`, resolve current HEAD `H` and verify **HEAD `H`’s snapshot**
       `snapshots/<manifest_H.snapshot>` byte length and full SHA-256 against
       `commits/<12-digit-H>.json`; missing or damaged HEAD `H` is ALWAYS
       `CorruptStoreError`, `exit 3`, whereas absent historical snapshots `< H` such as
       a legally reclaimed `snapshots/000000000001-*.sqlite` when `H > 1` MUST NOT be
       required to exist as long as gap-free receipts remain intact), AND
       unconditionally execute `sync_dir(snapshots/)` and `sync_dir(commits/)` (for
       `snapshot`) and `sync_dir(<store_dir>)` (for both `wal` and `snapshot`, covering
       `data.sqlite` and `fsqlite.json`) BEFORE returning success.
       (This prevents a concurrent `open_or_create()` from returning success after
       another initializer linked `fsqlite.json` but before directory durability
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
       Strict JSON Acceptance Rules including cross-field constraints; fail closed with
       `CorruptStoreError` or `IoError` if malformed, invalid, or unreadable).
       - For strict `init()`: release `locks/init.lock/` cleanly and fail closed with
         `StoreAlreadyExistsError` (`exit 1`) without modifying or removing
         `init.intent.json`.
       - For idempotent `open_or_create()`: verify ALL caller options (`engine`,
         `durability`, `blobs_mode`, `schema_version`, `app_id`) against
         `init.intent.json`. On ANY mismatch, release `locks/init.lock/` cleanly and
         fail closed with **`StoreConfigConflictError`** (`STORE_CONFIG_CONFLICT`,
         `exit 1`) without mutating or deleting `init.intent.json` or any baseline
         files. On full match, adopt `init.intent.json.store_id`, immediately execute
         **`sync_dir(<store_dir>)`** (ensuring the linked intent is durable before any
         shared payload write even if its creator crashed before syncing `<store_dir>`),
         and proceed to Step 4 while keeping `init.intent.json` intact.
     - **If `init.intent.json` is absent:** Check `<store_dir>` for pre-existing
       orphaned baseline artifacts (`data.sqlite`, `commits/`, `snapshots/`,
       `commits/000000000001.json`). If ANY exist without `fsqlite.json` or
       `init.intent.json`, release `locks/init.lock/` cleanly and fail closed
       (`StoreAlreadyExistsError` for strict `init()`; `CorruptStoreError` for
       `open_or_create()` because original `durability`/`schema_version` intent cannot
       be proven). Otherwise, generate a fresh `store_id` (UUIDv4) and `attempt_id`
       (UUIDv4), and publish `<store_dir>/init.intent.json` via the Canonical
       Create-Only Publication Sequence (`<store_dir>/init.intent.json.tmp.<uuid>` via
       `O_CREAT | O_EXCL | O_WRONLY` (`0600`), NEVER directly on `init.intent.json` ->
       write complete intent JSON -> `sync_file` -> `close` -> create-only
       `link("init.intent.json.tmp.<uuid>", "init.intent.json")` ->
       **`sync_dir(<store_dir>)`** -> unlink `init.intent.json.tmp.<uuid>` ONLY AFTER
       `sync_dir(<store_dir>)` succeeds), strictly BEFORE creating any engine directory,
       blob directory, or payload file.
       (If `sync_dir(<store_dir>)` fails or `link()` fails ambiguously, preserve
       `init.intent.json.tmp.<uuid>`, release `locks/init.lock/` cleanly if held, and
       propagate `IoError`. If `link()` returns `EEXIST`, unlink ONLY
       `init.intent.json.tmp.<uuid>` and re-run the existing-`init.intent.json` branch
       above, including its mandatory `sync_dir(<store_dir>)` upon adoption.)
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
     - **If `data.sqlite` is absent:** Publish `<store_dir>/data.sqlite` strictly via
       the Canonical Create-Only Publication Sequence (Durability Barriers Contract):
       initialize same-directory staging file `<store_dir>/data.sqlite.tmp.<uuid>`
       (`0600`) with `PRAGMA application_id = 1179865420;`, `PRAGMA user_version` (when
       `intent.schema_version` is non-null), `fsqlite_meta` (carrying
       `intent.store_id`), `fsqlite_revision` (`id = 1, epoch = <uuidv4>, revision = 0,
       vacuum_state = 0`), and `fsqlite_blob_refs` (when `blobs_mode == "cas"`). Close
       SQLite cleanly (no orphan sidecars), execute `sync_file` and `close` on
       `<store_dir>/data.sqlite.tmp.<uuid>`, and execute **create-only
       `link("<store_dir>/data.sqlite.tmp.<uuid>", "<store_dir>/data.sqlite")`**
       (implementations MUST NOT use `rename()` to publish `data.sqlite`):
       - **On `link()` success:** Execute **`sync_dir(<store_dir>)`** FIRST, and unlink
         `<store_dir>/data.sqlite.tmp.<uuid>` **ONLY AFTER** `sync_dir(<store_dir>)`
         succeeds. If `sync_dir(<store_dir>)` fails, **preserve
         `<store_dir>/data.sqlite.tmp.<uuid>`** (and `data.sqlite`) as recovery
         evidence, release `locks/init.lock/` cleanly if held, and propagate `IoError`.
       - **On `EEXIST`:** Unlink ONLY `<store_dir>/data.sqlite.tmp.<uuid>` without
         touching the existing `data.sqlite`. Re-check `fsqlite.json` (if present,
         release `locks/init.lock/` cleanly and apply Step 1). Otherwise adopt existing
         `data.sqlite` using the verification + `sync_file` + `sync_dir(<store_dir>)`
         path above (failing closed with `StoreAlreadyExistsError` for strict `init()`
         or `CorruptStoreError` on mismatch/invalid baseline).
       - **On any other (including ambiguous) `link()` error:** Preserve
         `<store_dir>/data.sqlite.tmp.<uuid>` as evidence (except deterministic
         `EOPNOTSUPP`/`ENOSYS`/`EXDEV` where no destination link could be created, which
         MAY clean up only `<store_dir>/data.sqlite.tmp.<uuid>`), release
         `locks/init.lock/` cleanly if held, and propagate `IoError`.
   - **For `snapshot` stores (explicit branches on BOTH sides of the generation-1
     link):** Create `commits/` and `snapshots/` (`0700`) with `sync_dir(<store_dir>)`.
     - **Branch A (`commits/000000000001.json` already exists, adoption path):**
       Strictly parse `commits/000000000001.json` (`O_NOFOLLOW`, `<= 16 KiB`), verify
       `version == 1`, `parent_snapshot == null`, `store_id == intent.store_id`, exact
       derived filename binding
       `manifest.snapshot == f"000000000001-{manifest.attempt_id}.sqlite"`, regular
       non-symlink `snapshots/<snapshot>` matching exact `bytes` and full SHA-256
       `manifest.sha256`, `PRAGMA application_id == 1179865420`,
       `PRAGMA quick_check == "ok"`, `fsqlite_meta` matching `intent` (`format`,
       `store_id`, `engine == "snapshot"`, `blobs_mode`), and
       `manifest.schema_version == PRAGMA user_version` (matching
       `intent.schema_version` if non-null).
       Unconditionally execute `sync_file` on `snapshots/<snapshot>`,
       **`sync_dir(snapshots/)`**, and **`sync_dir(commits/)`** BEFORE proceeding to
       Step 5. On any mismatch or corruption (including any mismatch between
       `manifest.attempt_id` and the UUID in `manifest.snapshot`), release
       `locks/init.lock/` cleanly and fail closed (`CorruptStoreError`, `exit 3`, or
       `IoError`, `exit 1`).
     - **Branch B (`commits/000000000001.json` is absent, fresh or pre-link crash
       path):** Implementations MUST **NOT** delete, unlink, or clean up any
       pre-existing `snapshots/000000000001-*.sqlite`, `snapshots/.tmp-*.sqlite`, or
       `commits/.tmp-*.json` files from other or earlier attempts.
       Because advisory `locks/init.lock/` TTL takeover cannot distinguish a crashed
       initializer from a paused remote initializer about to `link()` slot 1, unlinking
       another attempt’s pre-existing snapshot can destroy the winning generation-1
       payload; all unknown or abandoned files MUST be left strictly to quiescent GC
       (`gc --apply --quiescent`). Always generate a fresh attempt UUIDv4
       `<my_attempt_id>` (never reusing another attempt’s UUID or snapshot filename),
       build the generation-1 database locally (with
       `PRAGMA application_id = 1179865420;`, `PRAGMA user_version` when
       `intent.schema_version` is non-null, `fsqlite_meta` carrying `intent.store_id`,
       and `fsqlite_blob_refs` when `blobs_mode == "cas"`), transfer and `sync_file` to
       `snapshots/<my_snapshot>` (`000000000001-<my_attempt_id>.sqlite`) plus
       `sync_dir(snapshots/)`, write and `sync_file` `commits/.tmp-<my_attempt_id>.json`
       (`version: 1`, `attempt_id: my_attempt_id`, `snapshot: my_snapshot`,
       `parent_snapshot: null`, `store_id: intent.store_id`), and publish via
       create-only
       `link("commits/.tmp-<my_attempt_id>.json", "commits/000000000001.json")`:
       - **On `link()` success:** Execute `sync_dir(commits/)` FIRST (on failure,
         preserve ALL files and raise
         `CommitOutcomeUnknownError(attempt_id=my_attempt_id, version=1)`), and ONLY
         AFTER `sync_dir(commits/)` succeeds unlink `commits/.tmp-<my_attempt_id>.json`.
       - **On `EEXIST` or ambiguous error / lost RPC reply (`ETIMEDOUT`, `EIO`,
         `ESTALE`) linking `commits/000000000001.json`:** **Parse and strictly validate
         `commits/000000000001.json` FIRST** (including exact derived filename binding
         `manifest.snapshot == f"000000000001-{manifest.attempt_id}.sqlite"`,
         `manifest.version == 1`, and `manifest.store_id == intent.store_id`) BEFORE
         unlinking ANY snapshot file, and compare `manifest.attempt_id` and
         `manifest.snapshot`:
         - **Own attempt won (schema-valid receipt with
           `manifest.snapshot == f"000000000001-{manifest.attempt_id}.sqlite"`,
           `manifest.attempt_id == my_attempt_id`, `manifest.snapshot == my_snapshot`,
           AND `manifest.store_id == intent.store_id`):** DO NOT unlink `my_snapshot`.
           Verify `snapshots/<my_snapshot>` SHA-256 and `sync_dir(snapshots/)`, execute
           `sync_dir(commits/)` (raising `CommitOutcomeUnknownError` and preserving all
           files on failure), unlink `commits/.tmp-<my_attempt_id>.json` ONLY AFTER
           `sync_dir(commits/)` succeeds, and proceed to Step 5.
         - **Proven other attempt won (`commits/000000000001.json` is schema-valid
           INCLUDING `manifest.version == 1`, `manifest.store_id == intent.store_id`,
           AND exact binding
           `manifest.snapshot == f"000000000001-{manifest.attempt_id}.sqlite"`, AND
           `manifest.attempt_id != my_attempt_id` AND
           `manifest.snapshot != my_snapshot`):** ONLY when BOTH `attempt_id` and the
           derived `snapshot` filename are distinct from this attempt is a foreign win
           proven. Unlink ONLY this attempt’s own `commits/.tmp-<my_attempt_id>.json` and
           this attempt’s own `snapshots/<my_snapshot>` (NEVER touching
           `commits/000000000001.json`, `snapshots/<manifest.snapshot>`, or any other
           attempt’s files; unknown or abandoned files remain strictly for quiescent
           GC). Re-check `fsqlite.json` (if present, release `locks/init.lock/` cleanly
           and apply Step 1). Otherwise validate and adopt the winning generation-1
           baseline via Branch A above (including full SHA-256 verification,
           `sync_dir(snapshots/)`, and `sync_dir(commits/)`) before proceeding to Step 5
           (failing closed with `StoreAlreadyExistsError` for strict `init()`,
           `StoreConfigConflictError` on option conflict, or `CorruptStoreError` on
           invalid baseline).
         - **Unreadable, missing after ambiguous error, malformed, or inconsistent
           receipt (including ANY mismatch between `manifest.attempt_id` and the UUID in
           `manifest.snapshot` in either direction, or missing/malformed fields):**
           **Preserve ALL files** (do NOT unlink `commits/.tmp-<my_attempt_id>.json` or
           `snapshots/<my_snapshot>`), prohibit replay, release `locks/init.lock/`
           cleanly if still held, and raise
           **`CommitOutcomeUnknownError(attempt_id=my_attempt_id, version=1)`**.
5. **Publish `fsqlite.json` strictly LAST, then clean up `init.intent.json`:** Publish
   `<store_dir>/fsqlite.json` strictly via the Canonical Create-Only Publication
   Sequence (Durability Barriers Contract): write serialized `fsqlite.json` (matching
   `intent.store_id`, `intent.engine`, `intent.durability`, `intent.blobs_mode`,
   `intent.app_id`) to same-directory staging file `<store_dir>/fsqlite.json.tmp.<uuid>`
   (`0600`), execute `sync_file` and `close`, and call create-only
   `link("<store_dir>/fsqlite.json.tmp.<uuid>", "<store_dir>/fsqlite.json")` (NEVER
   `rename()`):
   - **On `link()` success:** Execute **`sync_dir(<store_dir>)`** FIRST (making
     `fsqlite.json` durable).
     If `sync_dir(<store_dir>)` fails, **preserve `<store_dir>/fsqlite.json.tmp.<uuid>`,
     `fsqlite.json`, and `init.intent.json`** as crash/recovery evidence, release
     `locks/init.lock/` cleanly if still held, and propagate `IoError`. **ONLY AFTER**
     `sync_dir(<store_dir>)` succeeds: unlink `<store_dir>/fsqlite.json.tmp.<uuid>`,
     unlink `<store_dir>/init.intent.json` (ignoring `ENOENT`), execute a second
     `sync_dir(<store_dir>)`, and release `locks/init.lock/` cleanly.
   - **On `EEXIST`:** Unlink ONLY `<store_dir>/fsqlite.json.tmp.<uuid>`, execute
     `sync_dir(<store_dir>)` (ensuring the winning `fsqlite.json` is durable), remove
     `<store_dir>/init.intent.json` + `sync_dir(<store_dir>)` ONLY after verifying the
     existing `fsqlite.json` is valid and durably synced, release `locks/init.lock/`
     cleanly without modifying `fsqlite.json`, and apply Step 1
     (`StoreAlreadyExistsError` for strict `init()`; open existing store with baseline
     verification and sync barriers on matching options or raise
     `StoreConfigConflictError` on conflicting options for `open_or_create()`).
   - **On any other (including ambiguous) `link()` error:** **Preserve
     `<store_dir>/fsqlite.json.tmp.<uuid>`**, `init.intent.json`, and all baseline files
     (except deterministic `EOPNOTSUPP`/`ENOSYS`/`EXDEV` where no destination link could
     be created, which MAY clean up only `<store_dir>/fsqlite.json.tmp.<uuid>`), release
     `locks/init.lock/` cleanly (if still held by this token), and propagate the error.

## Store Recognition, Deep Verification, and Error Taxonomy

### Structural Recognition vs. Deep Verification

Implementations MUST separate fast structural recognition (`depth: "structural"`) from
deep cryptographic and B-tree verification (`depth: "deep"`), and MUST report `depth`
and explicit verification flags in all structured results so unchecked data is NEVER
presented as verified.

#### Fast Structural Recognition (`recognize()`, `open()`, `info`, `doctor`; `depth: "structural"`)

Structural recognition performs metadata checks that are `O(1)` in database and snapshot
byte size: bytes read do NOT scale linearly with database or snapshot file size.
On `snapshot` stores, cold head discovery lists `commits/` receipts, which is `O(H)` in
the permanent commit receipt count `H` while remaining `O(1)` in database byte size
(reading only the head manifest, 100-byte SQLite header, and `fsqlite_meta`).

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
       `version == H`, `store_id == descriptor.store_id`, exact derived filename binding
       `manifest.snapshot == <12-digit-H>-<manifest.attempt_id>.sqlite`, `lstat` regular
       non-symlink `snapshots/<snapshot>` with exact `st_size == manifest.bytes`, read
       the 100-byte SQLite header (magic `"SQLite format 3\0"`,
       `application_id == 1179865420`, big-endian `user_version` at bytes `60..64` equal
       to `manifest.schema_version`), and verify `fsqlite_meta` matches `fsqlite.json`.
       Do NOT read the entire snapshot file to hash SHA-256 or run full B-tree
       `quick_check`. (Mutating or destructive operations, including `snapshot` write
       base staging, `inbox/` fast-path unlink, and quiescent `gc()`, MUST NOT rely on
       structural recognition alone and MUST verify full snapshot byte length and
       SHA-256 against the commit receipt.)
     - **Missing cached head candidate revalidation vs.
       true missing HEAD `H`:** If head discovery selects a cached head candidate `K`
       whose `snapshots/<manifest_K.snapshot>` open returns `ENOENT` (for example, a
       reader cached generation `42` and a negative lookup for `43` across an offline
       `gc --apply --quiescent --retain 1` after generation `43` committed),
       implementations MUST perform bounded discovery revalidation (strictly read-only,
       RECOMMENDED `max_head_revalidations = 3`) using `read_latest` freshness
       re-probing BEFORE reporting `corrupt` (`exit 3`):
       - If revalidation discovers a fresh head `H' > K`, retry structural verification
         against `H'`.
       - If freshness cannot be established on an unqualified or broken mount (or
         revalidation fails with an OS/I/O error), report **`IoError`** (`IO_ERROR`,
         `exit 1`) distinctly from `corrupt`.
       - Because `f2.0` prohibits concurrent online deletion of committed snapshots and
         offline GC never deletes HEAD `H`, ONLY when freshness is established and the
         true current HEAD `H`’s snapshot `snapshots/<manifest_H.snapshot>` is missing
         MUST `recognize()` classify the store as **`corrupt` (`exit 3`)**.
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
| `(false, false)` | *(default)* | Fast Structural Recognition (`O(1)` in DB byte size; `O(H)` in permanent receipt count on `snapshot` stores) | `"structural"` | `false` | `false` | `null` | `null` |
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
     its `version`, `store_id`, and exact derived filename binding
     `manifest.snapshot == <12-digit-version>-<manifest.attempt_id>.sqlite`; any gap,
     mismatched `attempt_id` vs.
     `snapshot` UUID, or malformed receipt -> `corrupt`, `exit 3`).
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
     `gc(dry_run=False, quiescent=True)` and NEVER classify them as `corrupt` (matching
     the retained-set rule used by quiescent GC when `retain` grows across runs).
     Report `"present_snapshots": <count>` (counting HEAD plus all present historical
     snapshots) and `"reclaimed_snapshots": <count>` (counting absent historical
     snapshots in `1 .. H-1`) inside `"checks"` (and `null` for `wal` stores or
     structural checks).
3. **Mandatory CAS registry validation (`blobs_mode == "cas"`, with OR without
   `--blobs`):** Whenever `blobs_mode == "cas"`, `validate(deep=True)` MUST **ALWAYS**
   verify that `fsqlite_blob_refs` exists, matches the normative schema
   (`registry_version == 1`), and that every registered `(table_name, column_name)`
   actually exists in every validated database (`data.sqlite` on `wal`; HEAD and every
   still-present historical snapshot on `snapshot`). Missing `fsqlite_blob_refs`,
   unsupported `registry_version`, or a registered `(table_name, column_name)`
   referencing a missing table or column MUST classify as **`corrupt` (`exit 3`)** even
   when `--blobs` is NOT enabled.
4. **Optional referenced CAS blob hashing (`deep=True, blobs=True`):** Requires
   `blobs_mode == "cas"` (otherwise fail closed with `InvalidArgumentError`, `exit 1`).
   For every non-null SHA-256 hash referenced via `fsqlite_blob_refs` in `data.sqlite`
   (`wal`) or across HEAD and all still-present historical snapshots (`snapshot`),
   verify `blobs/cas/<h[0:2]>/<sha256>` exists (`O_NOFOLLOW`, regular file) and hashes
   to `<sha256>`. Any missing blob, non-regular file, or digest mismatch -> **`corrupt`
   (`exit 3`)** (OS permission/hardware error -> `IoError`, `exit 1`). (Unified
   quiescent GC durably retires excluded historical snapshots before sweeping
   `blobs/cas/`, so an interrupted GC never leaves a present snapshot referencing a
   swept blob.)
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
| `WriteConflictError` | `WRITE_CONFLICT` | `1` | Post-callback busy/lock conflict (`SQLITE_BUSY`, `SQLITE_BUSY_SNAPSHOT`) in single-invocation `write()`, exhausted retries in `write_retryable()`, or proven CAS race loss (schema-valid receipt naming BOTH distinct `attempt_id` and distinct derived `snapshot`); distinct from SQLite constraint errors at `COMMIT` and from `TransactionAbortedError` |
| `CommitOutcomeUnknownError` | `COMMIT_OUTCOME_UNKNOWN` | `1` | Indeterminate snapshot CAS commit outcome (post-link `sync_dir` failure, unreadable/missing `EEXIST`/ambiguous target, or receipt with inconsistent `attempt_id` vs. `snapshot` filename binding); MUST include `attempt_id` and `version` in `details` |
| `TransactionAbortedError` | `TRANSACTION_ABORTED` | `1` | Guarded write `Tx` or guarded read `ReadTx` observed that SQLite terminated the owned transaction (`sqlite3_get_autocommit(db) != 0` / `!conn.in_transaction`), such as after a caught `OR ROLLBACK` clause, `RAISE(ROLLBACK)` trigger, or read-path OOM / heap-limit automatic rollback; handle is permanently invalidated and subsequent SQL, callback return, revision bumps, and publication are refused (distinct from a failed `fsqlite_revision` bump or failed `COMMIT` where SQLite leaves the transaction active, such as deferred `SQLITE_CONSTRAINT_FOREIGNKEY`, which rolls back cleanly and re-raises the underlying constraint error) |
| `ReadOnlyTransactionError` | `READ_ONLY_TRANSACTION` | `1` | Mutating DML or DDL attempted inside `read(fn)` / `read_latest(fn)` `ReadTx` (enforced via `PRAGMA query_only = ON` or `mode=ro`) |
| `QuiescenceRequiredError` | `QUIESCENCE_REQUIRED` | `1` | Destructive garbage collection (`gc(dry_run=False, quiescent=False)` / `fsqlite gc <path> --apply` without `--quiescent`) invoked without explicit `quiescent=True` (`--quiescent`) |
| `GuestReadRequiresExportError` | `GUEST_READ_REQUIRES_EXPORT` | `1` | `read_only_guest()` on a live `wal` store in a strictly read-only directory where coordinated SQLite reads are unavailable |
| `LockTimeoutError` | `LOCK_TIMEOUT` | `1` | Advisory `DirLock` acquisition or SQLite `BEGIN IMMEDIATE` acquisition exceeded caller deadline |
| `HandleOwnershipError` | `HANDLE_OWNERSHIP_VIOLATION` | `1` | Post-`fork()` inherited handle invocation OR path-based entry point (`open`, `open_or_create`, `recognize_store`, `validate_store`, `read_only_guest`, `compact`, `gc`, `seal`) observing `creator_pid != os.getpid()` on the connection registry; or cross-thread/concurrent access to a connection owned by an active callback |
| `InvalidArgumentError` | `INVALID_ARGUMENT` | `1` | Invalid API or CLI option combination (for example, `durability="cache"` paired with `blobs_mode="cas"` in `init()`/`open_or_create()`, `gc --dry-run --apply`, `validate --blobs` without `--deep`, `validate --deep --blobs` on a store with `blobs_mode != "cas"`, invalid `retain < 1`, non-object/positional `gc()` arguments in dynamic bindings, or forbidden statements `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE` or multi-statement SQL passed to `Tx`/`ReadTx`) |
| `IoError` | `IO_ERROR` | `1` | OS permission, hardware, or filesystem I/O error (`SQLITE_IOERR`, `EACCES`, `EPERM`, `EIO`, `ENOSPC`, `EMFILE`, `ENFILE`, `EOPNOTSUPP` on required `link(2)`), or inability to establish `read_latest` freshness during stale-head `ENOENT` revalidation on an unqualified/broken mount |
| `CorruptStoreError` | `CORRUPT_STORE` | `3` | Store corruption detected during recognition, deep validation, snapshot write base-copy verification, or quiescent GC pre-check (confirmed missing baseline/HEAD, `fsqlite_meta` mismatch, receipt gap or `attempt_id` vs. `snapshot` filename mismatch, `fsqlite_blob_refs` invalidity, SHA-256 mismatch, or `PRAGMA quick_check` failure) |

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

`fsqlite fsinspect <path> --json` is **strictly mount-only**: it inspects mount
locality, persistence, and cache relocation resolution for ANY target path (an empty
directory, a non-existent child path under an existing ancestor, OR an existing store
directory), MUST perform **zero filesystem writes**, MUST return **`exit 0`** on any
accessible path, and MUST **ALWAYS** set **`"store": null`** (callers seeking store
structural inspection MUST use `fsqlite info <path> --json`):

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

`"store"` MUST ALWAYS be explicitly `null` in `fsinspect` output regardless of whether
`<path>` is an empty directory, a non-existent child path, or an existing `fsqlite`
store. `mount.resolution_method` MUST be one of the allowed normative enum values:
`"statfs"` or `"sbin_mount"` on macOS; `"statx_mountinfo"`, `"statx_statmount"`, or
`"mountinfo_tree"` on Linux; or `"unknown"` when mount resolution failed closed.
On OS/I/O errors inspecting ancestors (for example, `EACCES`), `fsinspect` MUST exit `1`
with `"ok": false`, `"mount": null`, `"relocation": null`, `"store": null`, and
`"error": {"code": "IO_ERROR", "name": "IoError", ...}`.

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
- **Mount resolution method (`mount.resolution_method`):** validate against the allowed
  normative enum set (`"statfs"`, `"sbin_mount"`, `"statx_mountinfo"`,
  `"statx_statmount"`, `"mountinfo_tree"`, `"unknown"`), then normalize to
  `<RESOLUTION_METHOD>` so runtimes using different compliant OS APIs (for example,
  macOS native `statfs` in Python/Rust vs.
  cached `/sbin/mount` in Node.js) compare deterministically.
- **Host/process metadata** (`host`, `pid`, `boot_id`, `pid_namespace`, `pid_start`,
  `writer_id`): validate schema type and bounds, then normalize to `<HOST>`, `<PID>`,
  `<BOOT_ID>`, `<PID_NS>`, `<PID_START>`, `<WRITER_ID>`.
- **Error messages:** Assert exact equality on CLI exit code, `state`, `error.code`,
  `error.name`, and structured `error.details` keys/values; assert `error.message` is a
  non-empty string without requiring identical English wording.

## Durability Barriers Contract

Every durable file publication in `fsqlite` MUST follow this **Canonical Create-Only
Publication Sequence** (or atomic replacement where explicitly permitted):

1. **Stage in the same directory:** Create a temporary staging file with
   `O_CREAT | O_EXCL | O_WRONLY` (mode `0600`) in the **SAME directory** as the final
   destination (guaranteeing same mount/device), and write the complete payload.
   Implementations MUST NEVER use `O_CREAT | O_EXCL` directly on final create-only
   metadata targets such as `init.intent.json`, `fsqlite.json`, or commit manifests (a
   crash before write completion would leave a zero-byte or partial file at the final
   name).
   - **Single normative same-filesystem staging exception (`blobs/.tmp-<uuid>`):** For
     `CasBlobs` (and `CacheBlobs`), staging files are created at
     `<store_dir>/blobs/.tmp-<uuid>` on the same store filesystem rather than inside
     `blobs/cas/<xx>/` (or `blobs/cache/<shard>/`). For `CasBlobs`, this exception is
     paired with `sync_file`, `close`,
     `link("blobs/.tmp-<uuid>", "blobs/cas/<H[0:2]>/<H>")`, BOTH
     `sync_dir("blobs/cas/<H[0:2]>")` AND `sync_dir("blobs/cas/")`, and retention of
     `blobs/.tmp-<uuid>` through Step 3 SQLite commit.
2. **Sync file data:** Execute `sync_file(fd)` on the open staging file descriptor.
3. **Close cleanly:** Close the staging file descriptor and verify close succeeded
   (propagating `EIO` or `ENOSPC`).
4. **Publish atomically into the target name:**
   - **Create-only / CAS publication (`init.intent.json`, `data.sqlite`,
     `commits/<N>.json`, `fsqlite.json`, `blobs/cas/<xx>/<sha256>`):** Execute
     create-only `link(tmp_path, dest_path)` (NEVER `rename()`):
     - **On `link() == 0`:** Execute Step 5 (`sync_dir(parent_dir)`, plus
       `sync_dir("blobs/cas/")` for `CasBlobs`) **STRICTLY FIRST**, and unlink
       `tmp_path` **ONLY AFTER** `sync_dir(parent_dir)` succeeds (and for `CasBlobs`,
       ONLY AFTER Step 3 SQLite commit completes or fails terminally).
       If ANY durability barrier (`sync_file`, `sync_dir(parent_dir)`, or
       `sync_dir("blobs/cas/")`) fails, **MUST preserve `tmp_path`** (and any linked
       destination) as crash/recovery evidence and propagate the error.
     - **On `EEXIST`:** Unlink ONLY this attempt’s `tmp_path` once foreign ownership is
       established (for commit manifests, ONLY after strict receipt-first reconciliation
       proves a foreign win), verify the existing target, and execute the adoption
       `sync_dir(parent_dir)` barrier before proceeding or returning.
     - **On any ambiguous or non-`EEXIST` `link()` error** (such as `ETIMEDOUT`, `EIO`,
       `ESTALE`): **preserve `tmp_path`** as evidence (do NOT unlink blindly) and
       propagate the error (or execute receipt-first reconciliation for commit
       manifests). Only deterministic pre-publication rejections (`EOPNOTSUPP`, `ENOSYS`,
       `EXDEV`) where no destination link could be created MAY clean up own `tmp_path`
       before failing closed with `IoError`.
   - **Atomic replacement (`inbox/` envelopes, `CacheBlobs`, `DirLock`):** Execute
     `rename(tmp_path, dest_path)`, followed by Step 5 (`sync_dir(parent_dir)`).
5. **Sync parent directory and enforce adoption barriers:** Open the parent directory
   with `O_RDONLY | O_DIRECTORY`, execute `sync_dir(dir_fd)`, and close `dir_fd`.
   Whenever a new subdirectory is created (such as `blobs/cas/<xx>` or
   `locks/<name>.lock`), execute `sync_dir` on its parent directory as well.
   **Mandatory adoption barrier (including ordinary `snapshot` predecessor adoption):**
   Whenever recovery, adoption, OR any `snapshot` publisher (ordinary `write()` /
   `write_retryable()`, `inbox/` coalescing, or `CasBlobs` snapshot commits) observes a
   pre-existing linked create-only artifact (`init.intent.json`, `data.sqlite`,
   `commits/000000000001.json`, **any selected parent head commit receipt
   `commits/<12-digit-N>.json`**, `fsqlite.json`, or an `EEXIST` CAS blob), it MUST
   count that selection as **adoption** and execute `sync_dir` on the containing
   directory (specifically `sync_dir(commits/)` after validating parent `N` and strictly
   BEFORE linking `commits/<12-digit-(N+1)>.json`) BEFORE linking child state, writing
   dependent state, or returning success.
   A failed predecessor `sync_dir(commits/)` barrier MUST abort BEFORE calling `link()`,
   leaving zero child receipt `N + 1`.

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
     to field 1 of `/proc/self/mountinfo` (`resolution_method: "statx_mountinfo"`), OR
  2. `statx(AT_FDCWD, resolved_path, 0, STATX_MNT_ID_UNIQUE, ...)` using
     **`STATX_MNT_ID_UNIQUE` (`0x00004000`, 64-bit unique mount ID)** ONLY when querying
     `statmount(2)` directly (Linux 6.8+, `resolution_method: "statx_statmount"`).
     Implementations MUST **NEVER** join `STATX_MNT_ID_UNIQUE` against field 1 of
     `/proc/self/mountinfo` (they belong to different mount-ID namespaces and joining
     them falsely rejects valid mounts), OR
  3. Reconstructing the visible mount tree from `(mount_id, parent_id, mount_point)` in
     `/proc/self/mountinfo` (unescaping octal mount-point escapes,
     `resolution_method: "mountinfo_tree"`) and walking path components downward from
     the root mount through visible child mounts only.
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
  - Python and Rust MUST call native `statfs(2)` on the resolved ancestor
    (`resolution_method: "statfs"`, zero subprocess forks, zero writes, zero `flock`
    probes). Classify `local_locks=true` ONLY when `(f_flags & MNT_LOCAL) != 0` AND
    `f_fstypename` is not on the network/FUSE/virtual denylist (`nfs`, `smbfs`, `afpfs`,
    `webdav`, `fuse`, `macfuse`, `osxfuse`, `fusefs`, `virtiofs`, `9p`, `sshfs`, `cifs`,
    `autofs`).
  - Runtimes without native `statfs(2)` flags and fstype fields (specifically Node.js)
    are explicitly permitted to query `/sbin/mount` read-only
    (`resolution_method: "sbin_mount"`) with process-wide caching keyed by `stat().dev`
    (`st_dev`), performing zero writes and zero `flock` probes, and failing closed
    (`unknown`) if `/sbin/mount` cannot be executed or parsed.
  - Cross-language golden comparison harnesses MUST validate `mount.resolution_method`
    against the allowed enum set and normalize it to `<RESOLUTION_METHOD>` so Python,
    Rust (`"statfs"`), and Node.js (`"sbin_mount"`) produce identical normalized
    `fsinspect` envelopes.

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
Because `f2.0` forbids pairing `durability == "cache"` with `blobs_mode == "cas"`, every
`wal` store with `blobs_mode == "cas"` runs strictly with
`durability == "authoritative"` (`PRAGMA synchronous = FULL` and, on Apple/Darwin,
`PRAGMA fullfsync = ON`), eliminating the risk that a power-loss rollback of an unsynced
`synchronous = NORMAL` WAL transaction leaves a dangling reference to a swept CAS blob.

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
- `fsqlite` owns all transaction boundaries (`BEGIN DEFERRED` for reads,
  `BEGIN IMMEDIATE` for writes, `COMMIT`, `ROLLBACK`). Callbacks MUST NOT issue raw
  transaction-control or database-attachment SQL statements (`ATTACH`, `DETACH`,
  `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, or `RELEASE`) on either `Tx` or
  `ReadTx`. Neither `Tx` nor `ReadTx` MAY expose the raw underlying SQLite connection or
  database handle, and neither MAY expose multi-statement auto-committing APIs such as
  Python’s `sqlite3.Cursor.executescript()` or `sqlite3.Connection.executescript()`
  (which implicitly commit active transactions before running subsequent statements).
  Every statement executed inside a callback MUST pass **single-statement guarded
  inspection BEFORE execution** through the `Tx` or `ReadTx` wrapper (implemented in the
  wrapper itself without depending on SQLite’s `setAuthorizer`, which is unavailable on
  the Node 22 runtime floor; bindings with authorizer support MAY layer it as
  defense-in-depth):
  - Reject any multi-statement SQL string (more than one executable statement, such as
    `"SELECT 1; ATTACH DATABASE ':memory:' AS extra"` or `"SELECT 1; SELECT 2"`) BEFORE
    execution with **`InvalidArgumentError`** (`INVALID_ARGUMENT`, `exit 1`).
  - Reject any single statement whose leading SQL keyword (after stripping leading
    whitespace and SQL `--` / `/* ... */` comments, case-insensitive) is `ATTACH`,
    `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, or `RELEASE` BEFORE
    execution with **`InvalidArgumentError`** (`INVALID_ARGUMENT`, `exit 1`), leaving
    `PRAGMA database_list` unchanged across rollback and handle reuse and preventing any
    side effects on a second attached database even when a `snapshot` CAS later loses.
- **ORM and query-builder compatibility scope (`f2.0`):** Because `fsqlite` owns all
  transaction boundaries, ORM and query-builder integration in `f2.0` operates strictly
  through the guarded `Tx` and `ReadTx` callback wrapper (generating and executing
  single guarded SQL statements inside `write(fn)` / `write_retryable(fn)` / `read(fn)`
  while leaving `BEGIN`/`COMMIT`/`ROLLBACK` to `fsqlite`). Nested ORM transaction units
  or helpers that issue `SAVEPOINT`, `RELEASE`, or `ROLLBACK TO` inside a callback MUST
  be rejected BEFORE execution with **`InvalidArgumentError`** (`INVALID_ARGUMENT`,
  `exit 1`); a guarded nested-savepoint API is explicitly deferred beyond `f2.0`.
- Every cursor or prepared statement created inside a callback MUST be finalized before
  the callback returns and MUST NOT escape the transaction scope.
- **`read(fn)` (enforced read-only, guarded `ReadTx`):** Passes a read-only, guarded
  **`ReadTx`** handle to `fn(read_tx)` (on BOTH `wal` `read()` and `snapshot` `read()` /
  `read_latest()`):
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
  - **Mandatory `ReadTx` transaction ownership guard (preventing mixed snapshots):**
    `ReadTx` MUST verify that SQLite is still inside the read transaction owned by
    `fsqlite` (`!sqlite3_get_autocommit(db)` in C/Rust/Node SQLite bindings, or
    `conn.in_transaction` in Python `sqlite3`) at ALL three points:
    1. BEFORE executing EVERY SQL statement (and before stepping/fetching rows on an
       active iterator),
    2. IMMEDIATELY upon ANY SQL statement execution error OR row/cursor iteration error
       (for example, SQLite OOM / heap-limit allocation failure that causes SQLite to
       automatically roll back the read transaction), AND
    3. RIGHT BEFORE returning from `fn(read_tx)` (post-callback check, before `fsqlite`
       ends the read transaction).
       If SQLite automatically rolled back the read transaction at any point
       (`sqlite3_get_autocommit(db) != 0` / `!conn.in_transaction`), `ReadTx` MUST
       immediately and **permanently invalidate** itself, refuse any subsequent SQL
       statement or cursor fetch BEFORE execution with **`TransactionAbortedError`**
       (`TRANSACTION_ABORTED`, `exit 1`), and fail the `read()` / `read_latest()` call
       with **`TransactionAbortedError`** right before returning even if caller code
       caught the SQL or iteration error and attempted to return normally.
- **Guarded write transaction handle (`Tx`):** Both `write(fn)` and
  `write_retryable(fn)` (on `wal` AND during `snapshot` local staging) MUST pass a
  guarded **`Tx`** handle rather than a raw SQLite connection (exposing no raw DB handle
  and no multi-statement auto-committing API such as `executescript()`):
  - **Pre-statement, on-error, and final pre-commit ownership check:** `Tx` MUST verify
    that SQLite is still inside the transaction owned by `fsqlite`
    (`!sqlite3_get_autocommit(db)` in C/Rust/Node SQLite bindings, or
    `conn.in_transaction` in Python `sqlite3`) BEFORE executing EVERY SQL statement,
    IMMEDIATELY upon any SQL statement or iteration error, AND in a final pre-commit
    check after `fn(tx)` returns (strictly BEFORE bumping `fsqlite_revision` on `wal`
    and BEFORE executing `COMMIT`).
  - **Immediate invalidation on SQLite rollback:** If a statement inside `fn(tx)`
    terminated SQLite’s transaction (for example, via an `INSERT OR ROLLBACK` /
    `UPDATE OR ROLLBACK` conflict clause, a `RAISE(ROLLBACK, ...)` trigger, or OOM
    automatic rollback, even when user code caught the resulting SQL error), `Tx` MUST
    immediately and permanently mark itself **invalidated**, refuse any subsequent SQL
    statement on `Tx` BEFORE execution with **`TransactionAbortedError`**
    (`TRANSACTION_ABORTED`, `exit 1`), skip any `fsqlite_revision` bump, skip `COMMIT`
    and snapshot publication, and leave zero committed changes.
    If user code caught the SQL error and returned from `fn(tx)` without issuing further
    SQL, the final pre-commit ownership check MUST still detect that the transaction
    ended and raise **`TransactionAbortedError`** with zero committed changes.
  - **Record commit success before closing:** Because `sqlite3_get_autocommit(db)`
    returns `1` (`conn.in_transaction == False`) once `COMMIT` succeeds, the wrapper
    MUST record commit success (`committed = true`) immediately upon `COMMIT` succeeding
    and BEFORE closing the SQLite connection, and MUST gate post-commit actions
    (including `snapshot` transfer and CAS publication) on that recorded commit success
    rather than re-checking `sqlite3_get_autocommit(db)` after `COMMIT`.
- **`write(fn)` (default, single-invocation):**
  1. Acquires `BEGIN IMMEDIATE` (NEVER `BEGIN` or `BEGIN DEFERRED`), freely retrying
     acquisition with full-jitter exponential backoff (RECOMMENDED defaults: base
     `10 ms`, cap `250 ms`, deadline `10_000 ms`) on `SQLITE_BUSY` (`5`) or
     `SQLITE_BUSY_SNAPSHOT` (`517`) BEFORE invoking `fn`.
  2. Inside the acquired transaction, verifies
     `PRAGMA user_version <= handle.schema_version` BEFORE invoking `fn` (raising
     `NewerSchemaError` after `ROLLBACK` on mismatch).
  3. Invokes `fn(tx)` at most ONCE with the guarded `Tx` handle.
  4. Executes the final pre-commit check verifying `Tx` is still valid and
     `!sqlite3_get_autocommit(db)` / `conn.in_transaction` BEFORE bumping
     `fsqlite_revision` and executing `COMMIT`. If `Tx` was already invalidated or
     SQLite already terminated the transaction (`sqlite3_get_autocommit(db) != 0` /
     `!conn.in_transaction`), aborts without bumping `fsqlite_revision` or executing
     `COMMIT` and raises **`TransactionAbortedError`** (`TRANSACTION_ABORTED`, `exit 1`)
     with zero committed changes.
     Otherwise bumps `fsqlite_revision` (unless `bump_revision=False`), executes
     `COMMIT`, and records commit success (`committed = true`) immediately upon `COMMIT`
     completion before releasing ownership.
  5. **Mandatory cleanup rollback on ANY failed revision bump, failed `COMMIT`,
     conflict, or caller exception:** Whenever caller code raises an exception, OR
     bumping `fsqlite_revision` fails, OR `COMMIT` fails while SQLite still owns the
     active transaction (for example, a deferred foreign-key violation
     `SQLITE_CONSTRAINT_FOREIGNKEY` under `PRAGMA foreign_keys = ON` and
     `DEFERRABLE INITIALLY DEFERRED`, where SQLite rejects `COMMIT` while leaving
     `!sqlite3_get_autocommit(db)` / `conn.in_transaction == True`):
     - Immediately execute `ROLLBACK` if `!sqlite3_get_autocommit(db)`
       (`conn.in_transaction`) strictly **BEFORE** releasing handle/thread ownership,
       and confirm `sqlite3_get_autocommit(db) != 0` (`!conn.in_transaction`).
     - **Connection retirement on unconfirmed cleanup:** If cleanup `ROLLBACK` fails or
       autocommit state cannot be confirmed, immediately **retire, evict from the
       connection registry, and close** the SQLite connection so no dirty in-transaction
       connection is ever returned to subsequent callers.
     - **Distinct error mapping:**
       - On post-callback busy/lock conflict (`SQLITE_BUSY`, `SQLITE_BUSY_SNAPSHOT`)
         during callback execution, revision bump, or `COMMIT`: raise
         **`WriteConflictError`** without re-invoking `fn`.
       - On SQLite constraint failures during revision bump or `COMMIT` (such as
         deferred `SQLITE_CONSTRAINT_FOREIGNKEY` or other `SQLITE_CONSTRAINT*` errors):
         **preserve and re-raise the underlying SQLite/caller constraint error**
         (keeping constraint errors, `WriteConflictError`, and `TransactionAbortedError`
         strictly distinct), leaving database rows and `fsqlite_revision` unchanged and
         allowing immediate reuse by subsequent writers.
       - On any other caller exception or OS/SQLite I/O error: propagate the caller
         exception (or mapped `IoError`).
  6. **NEVER retry `SQLITE_LOCKED` (`6`):** `SQLITE_LOCKED` indicates an
     intra-connection or shared-cache conflict (such as an unfinalized statement on the
     same connection) requiring caller action.
     Issue `ROLLBACK` if active (retiring and closing the connection if cleanup rollback
     cannot be confirmed) and fail immediately without backoff retry.
- **`write_retryable(fn, max_retries=...)` (opt-in):** Explicitly documented as
  requiring pure/idempotent callbacks (no irreversible external side effects and no
  destructive consumption of one-shot iterators).
  On `WriteConflictError`, rolls back, sleeps with full-jitter backoff, re-acquires
  `BEGIN IMMEDIATE`, re-verifies `PRAGMA user_version <= handle.schema_version`, and
  re-invokes `fn` with a fresh guarded `Tx` up to `max_retries` / deadline, returning
  strictly the return value of the sole committing invocation.
  MUST NEVER retry SQLite constraint failures (including deferred
  `SQLITE_CONSTRAINT_FOREIGNKEY` or other `SQLITE_CONSTRAINT*` errors during callback,
  revision bump, or `COMMIT`), `SQLITE_LOCKED`, `NewerSchemaError`, or
  `TransactionAbortedError`.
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
inspections, serialize connection closure against active handles on that inode, enforce
pre-execution rejection of `ATTACH`/`DETACH` on both `Tx` and `ReadTx` so shared
registry connections always preserve an unchanged `PRAGMA database_list` across rollback
and handle reuse (retiring and closing the connection if a failed-commit cleanup
`ROLLBACK` cannot be confirmed), and MUST NOT perform ad-hoc raw `open()`/`close()`
operations on an active `wal` `data.sqlite`.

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
| `snapshot` | `string` | Single-segment filename inside `snapshots/` matching `^[0-9]{12}-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.sqlite$` AND **MUST equal the exact derived string `<12-digit-version>-<attempt_id>.sqlite`** (`f"{version:012d}-{attempt_id}.sqlite"`). Any receipt whose `snapshot` differs from `<12-digit-version>-<attempt_id>.sqlite` (either prefix mismatch or UUID mismatch against `attempt_id`) is schema-invalid and MUST fail recognition, deep validation, and GC preflight as `corrupt` (`exit 3`) and be treated as indeterminate (`CommitOutcomeUnknownError`) during `EEXIST`/ambiguous reconciliation. |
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
To ensure a crash can never preserve child receipt `N + 1` while losing an unsynced
predecessor receipt `N` (creating a permanent gap in `1..H`), **every `snapshot`
publisher** (ordinary `write()`/`write_retryable()`, `inbox/` coalescing, and `CasBlobs`
snapshot commits) counts selecting observed parent head `N` as **adoption** and MUST
execute the predecessor durability barrier **`sync_dir(commits/)`** after validating
parent `N` and strictly BEFORE linking `commits/<12-digit-(N+1)>.json`, in addition to
the post-link `sync_dir(commits/)` barrier.
Retaining gap-free receipts guarantees:

- No paused zombie writer can resurrect an already-occupied slot `K < H` (any late
  `link()` into slot `K` hits `EEXIST` and reconciles cleanly against `attempt_id` and
  derived `snapshot`).
- Forward `H + 1` probing from a stale cached directory listing never stops prematurely
  at a GC-induced `ENOENT` gap.

**Complexity separation (database bytes vs.
receipt count):** Because permanent receipts `commits/1..H` are retained in `f2.0`, cold
head discovery via `readdir(commits/)` is `O(H)` in the permanent receipt count `H`,
while remaining `O(1)` in database and snapshot byte size (structural checks read only
the head manifest, 100-byte SQLite header, and `fsqlite_meta` regardless of snapshot
file size).

**Read freshness guarantees (`read()` vs.
`read_latest()`):**

- **`read(fn)`:** Strictly read-only on `<store_dir>` (zero lease writes, zero clock
  probes). Passes a read-only, guarded `ReadTx` backed by SQLite `mode=ro&immutable=1`
  and `PRAGMA query_only = ON;` (rejecting any DML or DDL with
  `ReadOnlyTransactionError`, `exit 1`; forbidding raw DB handles, multi-statement
  strings / `executescript()`, and raw transaction-control or database-attachment
  statements `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE`,
  enforced BEFORE execution via single-statement guarded inspection raising
  `InvalidArgumentError` identically across Python, TypeScript including Node 22 without
  `setAuthorizer`, and Rust), always enforcing
  `manifest.schema_version == PRAGMA user_version` and
  `PRAGMA user_version <= handle.schema_version` before invoking `fn`, AND enforcing the
  identical `!sqlite3_get_autocommit(db)` / `conn.in_transaction` ownership guard as
  `wal` `ReadTx` (checked before every statement, on any statement or iteration error,
  and right before returning from `fn`, permanently invalidating `ReadTx` and raising
  `TransactionAbortedError` on automatic SQLite rollback).
  MAY observe a recently superseded generation within the underlying mount’s
  directory/attribute caching window.
- **`read_latest(fn)`:** Strictly read-only on `<store_dir>` with identical guarded
  `ReadTx` and `schema_version` guarantees, additionally guaranteeing observation of
  every generation committed before `read_latest()` began.
  `read_latest()` REQUIRES either a local kernel filesystem or a **tested mount
  coherence profile** whose directory and negative-lookup revalidation behavior has been
  verified (for example, NFSv4.1 with verified lookup revalidation such as
  `lookupcache=pos` / close-to-open validation so negative `ENOENT` probes are not
  served stale).
- **Bounded stale-head revalidation on `ENOENT` (resuming after offline GC):** Because
  offline quiescent `gc --apply --quiescent --retain 1` legally retires an older
  snapshot `K` after a newer generation `H' > K` commits without invalidating another
  host’s cached directory listing or negative lookup for `K + 1`, whenever `read()`,
  `read_latest()`, or `recognize()` selects a cached head candidate `K` whose snapshot
  file open returns `ENOENT`, implementations MUST NOT immediately report `corrupt`
  (`exit 3`). Instead, execute bounded discovery revalidation (strictly read-only,
  RECOMMENDED `max_head_revalidations = 3`) using `read_latest` freshness re-probing
  (revalidating `commits/` and forward `K + 1` probes):
  - If revalidation discovers a fresher head `H' > K`, retry opening and verifying `H'`
    (up to the retry bound).
  - If freshness cannot be established on an unqualified or broken mount (or
    revalidation fails with an OS/I/O error), report **`IoError`** (`IO_ERROR`,
    `exit 1`) distinctly from `CorruptStoreError`.
  - Only when freshness is established and the confirmed current HEAD `H`’s snapshot
    file is still missing (`ENOENT`) MUST implementations fail closed with
    **`CorruptStoreError`** (`CORRUPT_STORE`, `exit 3`).
- **Mount qualification boundary (including destructive GC):** A passing two-host
  NFSv4.1 conformance run qualifies ONLY that exact tested mount configuration and
  coherence profile. It does NOT qualify SMB/CIFS, 9p, VirtioFS, sshfs, or arbitrary FUSE
  filesystems. Destructive shared-mount garbage collection (`gc --apply --quiescent`)
  REQUIRES this same qualified coherent mount profile and `read_latest` freshness
  discovery so stale cached receipt listings or negative `ENOENT` lookups can never
  misclassify a committed generation as an orphan or sweep its unique CAS blobs.

### Local Private Staging and Irrevocable CAS Commit Sequence

Implementations MUST **NEVER open a mutable SQLite connection directly on a shared or
network mount** (ordinary SQLite `PRAGMA locking_mode = EXCLUSIVE` still issues POSIX
filesystem lock-manager calls).
A mutating `snapshot` transaction (including ordinary `write()` / `write_retryable()`,
`inbox/` coalescing commits, and `CasBlobs` snapshot commits) MUST execute these steps
in exact order:

1. **Resolve, validate, and adopt observed parent head `N` strictly read-only:** Resolve
   current head `N` and base manifest `commits/<12-digit-N>.json` (`O_NOFOLLOW`,
   `<= 16 KiB`, zero writes to `leases/` or `locks/`). Verify `version == N`,
   `store_id == descriptor.store_id`, exact derived filename binding
   `manifest.snapshot == <12-digit-N>-<manifest.attempt_id>.sqlite`, and regular
   non-symlink `snapshots/<base_snapshot>` with `st_size == manifest.bytes` (if opening
   `snapshots/<base_snapshot>` returns `ENOENT` on a cached candidate after offline GC,
   apply the bounded `read_latest` freshness revalidation protocol above before
   reporting `CorruptStoreError` or `IoError`). **Selecting observed parent head `N`
   counts as adoption** of `commits/<12-digit-N>.json`: after validating parent `N`, the
   publisher MUST execute the **predecessor durability barrier `sync_dir(commits/)`**
   strictly BEFORE calling `link()` on `commits/<12-digit-(N+1)>.json` in Step 6 (and
   MAY execute that predecessor `sync_dir(commits/)` immediately here or in Step 5 prior
   to Step 6 `link()`). If the predecessor `sync_dir(commits/)` fails, the publisher
   MUST abort with **`IoError`** (`exit 1`) BEFORE calling `link()`, leaving zero child
   receipt `commits/<12-digit-(N+1)>.json`.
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
   - Pass a **guarded `Tx` handle** obeying the identical transaction control,
     single-statement inspection, and ownership rules as `wal` (exposing no raw
     underlying SQLite handle and no multi-statement auto-committing APIs such as
     `executescript()`, rejecting multi-statement SQL strings and forbidden statements
     `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE` BEFORE
     execution with `InvalidArgumentError` identically across Python, TypeScript
     including Node 22 without `setAuthorizer`, and Rust so no second attached database
     can be mutated locally before a CAS conflict, and checking
     `!sqlite3_get_autocommit(db)` / `conn.in_transaction` BEFORE every SQL statement,
     immediately on any statement or iteration error, AND in the final pre-commit check
     after `fn(tx)` returns strictly before `COMMIT`). If an `OR ROLLBACK` clause,
     `RAISE(ROLLBACK)` trigger, or OOM automatic rollback ended SQLite’s transaction
     (even if user code caught the error), `Tx` MUST immediately and permanently
     invalidate itself, refuse subsequent SQL BEFORE execution with
     **`TransactionAbortedError`** (`TRANSACTION_ABORTED`, `exit 1`), skip `COMMIT` and
     snapshot transfer/publication, delete the local staging file, and leave zero
     committed changes.
   - Under single-invocation `write(fn)`, `fn` is invoked at most once.
     Under opt-in `write_retryable(fn)`, retries re-run from Step 1 (including
     unmodified base checksum verification and `schema_version` checks) on
     `WriteConflictError` only; MUST NEVER retry SQLite constraint failures (including
     deferred `SQLITE_CONSTRAINT_FOREIGNKEY` or other `SQLITE_CONSTRAINT*` errors),
     `NewerSchemaError`, `CorruptStoreError`, `SQLITE_LOCKED`, or
     `TransactionAbortedError`.
   - Execute `COMMIT` only after the final pre-commit ownership check succeeds (if that
     check fails because SQLite already ended the transaction, raise
     `TransactionAbortedError`, close and delete the local staging file, and publish
     zero snapshots).
   - **Failed local `COMMIT` cleanup (active transaction still owned by SQLite):** If
     `COMMIT` fails while SQLite still owns an active transaction (for example, a
     deferred foreign-key violation `SQLITE_CONSTRAINT_FOREIGNKEY` under
     `PRAGMA foreign_keys = ON` and `DEFERRABLE INITIALLY DEFERRED`): MUST immediately
     execute `ROLLBACK` if `!sqlite3_get_autocommit(db)` (`conn.in_transaction`) before
     releasing handle/thread ownership (retiring and closing the local connection
     immediately if cleanup rollback cannot be confirmed), close and delete the local
     private staging file, **preserve and re-raise the underlying SQLite/caller
     constraint error** (keeping constraint errors, `WriteConflictError`, and
     `TransactionAbortedError` strictly distinct), NEVER retry the callback for
     constraint failures (even in `write_retryable()`), and **publish zero snapshots**
     (skipping Steps 4 through 6 completely because `committed` remains `false`).
   - Upon `COMMIT` succeeding, **record commit success (`committed = true`) immediately
     and BEFORE closing SQLite** (because `sqlite3_get_autocommit(db)` returns `1` once
     `COMMIT` completes).
     Then verify `PRAGMA application_id == 1179865420`, `fsqlite_meta`, and
     `PRAGMA quick_check == "ok"`, read `PRAGMA user_version` as `schema_version`, and
     close SQLite completely (confirming no `-journal` or `-wal` sidecars remain and
     zero file descriptors remain open).
     Gate Step 4 transfer and Step 6 CAS publication strictly on that recorded
     `committed == true` status.
4. **Transfer, verify, and publish snapshot payload on destination mount:** Only when
   Step 3 recorded `committed == true`, transfer the closed local `.sqlite` file to
   `<store_dir>/snapshots/.tmp-<attempt_id>.sqlite` (`0600`) on the destination mount
   (using same-FS reflink/rename when already local, or streaming copy across mounts
   while computing SHA-256 and exact `bytes`). Verify size and SHA-256 on the
   destination file, execute `sync_file` and close cleanly, rename to
   `snapshots/<12-digit-(N+1)>-<attempt_id>.sqlite`, and execute `sync_dir(snapshots/)`.
   Remove the local private temp file.
5. **Stage commit manifest and enforce predecessor durability barrier:** Write
   `commits/.tmp-<attempt_id>.json` (`0600`) with `version = N + 1`, `attempt_id`,
   `snapshot = "<12-digit-(N+1)>-<attempt_id>.sqlite"` (exact derived filename),
   `parent_snapshot = <base_snapshot>`, `store_id`, `schema_version`, `sha256`, `bytes`,
   `created_at`, and `writer_id`; execute `sync_file` and close cleanly.
   **Predecessor durability barrier (mandatory parent `N` adoption, MUST precede Step 6
   `link()`):** Ensure `sync_dir(commits/)` for validated parent receipt `N` has
   completed successfully strictly BEFORE calling `link()` in Step 6 (required in EVERY
   `snapshot` publisher, including ordinary `write()`/`write_retryable()`, `inbox/`
   coalescing, and `CasBlobs` snapshot commits).
   If this predecessor `sync_dir(commits/)` fails, abort immediately with **`IoError`**
   (`exit 1`) BEFORE calling `link()` (leaving zero child receipt
   `commits/<12-digit-(N+1)>.json`, cleaning up only own unlinked
   `commits/.tmp-<attempt_id>.json` and
   `snapshots/<12-digit-(N+1)>-<attempt_id>.sqlite`).
6. **Irrevocable slot publication via `link(2)` and reconciliation:** Only after the
   Step 5 predecessor `sync_dir(commits/)` barrier succeeded, execute
   `link("commits/.tmp-<attempt_id>.json", "commits/<12-digit-(N+1)>.json")`.
   - **Hard-link requirement:** If `link(2)` fails with `EOPNOTSUPP`, `ENOSYS`, or
     `EXDEV`, clean up own temp/snapshot files and fail closed (`IoError`, `exit 1`).
     Implementations MUST NEVER fall back to `rename(2)`.
   - Visibility (`link(2)`) is distinct from durability acknowledgement (post-link
     `sync_dir(commits/)`). Once slot `N + 1` is linked with this attempt’s manifest,
     publication is **IRREVOCABLE**: a writer MUST NEVER delete generation `N + 1` or
     replay its callback merely because head later advanced to `H > N + 1`.
   - **Outcome A (`link()` returns `0`, proven winner):** Execute the **post-link
     `sync_dir(commits/)`** barrier FIRST.
     - If post-link `sync_dir(commits/)` succeeds: unlink
       `commits/.tmp-<attempt_id>.json` and return committed generation `N + 1` (even if
       another writer has already published `N + 2`).
     - If post-link `sync_dir(commits/)` fails: **preserve all files** (do NOT unlink
       `commits/.tmp-<attempt_id>.json`, `commits/<N+1>.json`, or
       `snapshots/<N+1>-<attempt_id>.sqlite`) and raise
       **`CommitOutcomeUnknownError(attempt_id, version=N+1)`**.
   - **Outcome B (`link()` returns `EEXIST` or an ambiguous error / lost RPC reply such
     as `ETIMEDOUT`, `EIO`, `ESTALE`):** Open, strictly parse, and validate ALL schema
     constraints of `commits/<12-digit-(N+1)>.json`, INCLUDING
     `manifest.version == N + 1`, `manifest.store_id == descriptor.store_id`, and exact
     derived filename binding
     `manifest.snapshot == f"{N+1:012d}-{manifest.attempt_id}.sqlite"`:
     - **Own attempt won:** Receipt is schema-valid (including exact derived
       `manifest.snapshot == f"{N+1:012d}-{manifest.attempt_id}.sqlite"`), AND
       `manifest.attempt_id == my_attempt_id`, AND `manifest.snapshot == my_snapshot`,
       AND `manifest.store_id == descriptor.store_id`: execute post-link
       `sync_dir(commits/)` (raising `CommitOutcomeUnknownError` and preserving all
       files if `sync_dir` fails), unlink `commits/.tmp-<attempt_id>.json` ONLY AFTER
       `sync_dir(commits/)` succeeds, and return committed generation `N + 1`.
     - **Proven loser:** Receipt is **schema-valid** (including
       `manifest.version == N + 1`, `manifest.store_id == descriptor.store_id`, AND
       exact derived binding
       `manifest.snapshot == f"{N+1:012d}-{manifest.attempt_id}.sqlite"`), AND
       `manifest.attempt_id != my_attempt_id`, AND `manifest.snapshot != my_snapshot`:
       ONLY when BOTH `attempt_id` and the derived `snapshot` filename are distinct from
       this attempt is a foreign win proven.
       Safely unlink ONLY this attempt’s own `commits/.tmp-<attempt_id>.json` and
       `snapshots/<12-digit-(N+1)>-<attempt_id>.sqlite` (NEVER touching
       `commits/<N+1>.json` or the winner’s snapshot).
       In `write(fn)`, raise `WriteConflictError`. In `write_retryable(fn)`, wait with
       bounded jitter and retry from Step 1 up to `max_retries` / deadline.
     - **Indeterminate outcome:** If `commits/<N+1>.json` is unreadable, fails strict
       JSON or schema validation, is missing after an ambiguous RPC error, or has ANY
       inconsistent identity (including ANY mismatch between `manifest.attempt_id` and
       the UUID in `manifest.snapshot` in either direction, e.g., `manifest.snapshot`
       naming `my_snapshot` with a foreign `attempt_id`, or
       `manifest.attempt_id == my_attempt_id` with a foreign `snapshot`, or
       missing/malformed fields): **preserve ALL files** (do NOT unlink
       `commits/.tmp-<attempt_id>.json` or `snapshots/<my_snapshot>`), **prohibit
       replay**, and raise **`CommitOutcomeUnknownError(attempt_id, version=N+1)`**.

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

#### Mandatory Explicit Quiescence and Unified CLI `gc` Flag Matrix

Every destructive garbage collection operation in `f2.0` (historical `snapshot` payload
removal, `snapshot` final-name orphan cleanup, `CasBlobs` blob deletion, and abandoned
`locks/.tmp-<token>/` or `*.tmp-*` staging cleanup) REQUIRES explicit caller quiescence
(`quiescent=True` / CLI `--quiescent`, guaranteeing zero active writers or readers on
the store) AND explicit destructive application (`dry_run=False` / CLI `--apply`).
Because offline quiescent collection retires historical snapshots `< H` without
invalidating remote hosts’ cached directory or negative-lookup state, resuming readers
and recognizers observing `ENOENT` on a stale cached head candidate MUST perform bounded
`read_latest` freshness revalidation (defined under Read Freshness Guarantees above)
before classifying a store as `corrupt`.

Core API signatures (no positional boolean arguments permitted):

- **Python:** `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`
  (keyword-only parameters enforced via `*`; calling `gc(True, False)` or
  `gc(False, True)` with positional boolean arguments in either order MUST be rejected
  immediately before any filesystem I/O).
- **TypeScript:**
  `gc(options?: { dryRun?: boolean; quiescent?: boolean; retain?: number })` (named
  options object defaulting to `{ dryRun: true, quiescent: false, retain: 2 }`;
  positional boolean arguments MUST be rejected before any filesystem I/O).
- **Rust:** `gc(&self, options: GcOptions)` (named options struct with
  `GcOptions::default()` setting `dry_run: true`, `quiescent: false`, `retain: 2`).

CLI synopsis: `fsqlite gc <path> [--dry-run | --apply] [--quiescent] [--retain <N>]`.

All CLI implementations across Python, TypeScript, and Rust MUST enforce this exact
normative flag matrix with zero divergence:

| CLI Invocation | Effective API Call | Behavior and Exit Code |
| --- | --- | --- |
| `fsqlite gc <path>` | `gc(dry_run=True, quiescent=False, retain=2)` | Preview only (`dry_run=True`, `exit 0`, zero deletions) |
| `fsqlite gc <path> --dry-run` | `gc(dry_run=True, quiescent=False, retain=2)` | Preview only (`dry_run=True`, `exit 0`, zero deletions) |
| `fsqlite gc <path> --quiescent` | `gc(dry_run=True, quiescent=True, retain=2)` | Preview only (`dry_run=True`, `exit 0`, zero deletions) |
| `fsqlite gc <path> --dry-run --quiescent` | `gc(dry_run=True, quiescent=True, retain=2)` | Preview only (`dry_run=True`, `exit 0`, zero deletions) |
| `fsqlite gc <path> --apply` | `gc(dry_run=False, quiescent=False, retain=2)` | Fails closed with `QuiescenceRequiredError` (`QUIESCENCE_REQUIRED`, `exit 1`, zero deletions) |
| `fsqlite gc <path> --apply --quiescent` | `gc(dry_run=False, quiescent=True, retain=2)` | Executes unified 4-phase destructive GC (`exit 0` on success) |
| `fsqlite gc <path> --dry-run --apply` *(with or without `--quiescent`)* | *(rejected)* | Fails closed with `InvalidArgumentError` (`INVALID_ARGUMENT`, `exit 1`, zero deletions) |

Additional argument rules:

- `quiescent` MUST default to **`False`** and `dry_run` MUST default to **`True`**.
- Positional boolean arguments in either order (`gc(True, False)` or `gc(False, True)`)
  MUST be rejected BEFORE performing any filesystem I/O (Python keyword-only `*`
  enforcement raising `TypeError`; TypeScript named options object validation rejecting
  non-object/positional arguments with `InvalidArgumentError` before I/O; Rust typed
  `GcOptions` struct).
- Neither bare `fsqlite gc <path>` nor `fsqlite gc <path> --quiescent` MAY delete any
  live, historical, blob, or staging file; ONLY `fsqlite gc <path> --apply --quiescent`
  (`gc(dry_run=False, quiescent=True)` / named equivalent) deletes files.
- Passing `retain < 1` MUST fail closed with **`InvalidArgumentError`**
  (`INVALID_ARGUMENT`, `exit 1`) and perform zero deletions.

#### Unified Quiescent GC Protocol (`dry_run=False, quiescent=True`)

Snapshot retirement, orphan cleanup, `CasBlobs` sweeping, and abandoned staging cleanup
MUST execute as **ONE ordered sequence under ONE advisory `locks/gc.lock/` (`DirLock`)**
so an invalid retained registry never causes premature snapshot deletion and an
interrupted GC never leaves a still-present snapshot referencing a deleted CAS blob.

**Shared-mount prerequisite:** When `<store_dir>` resides on a non-local/shared mount
(`local_locks == false`), destructive `gc --apply --quiescent` REQUIRES a **qualified
coherent mount profile** (verified directory and negative-lookup revalidation satisfying
`read_latest` freshness); implementations MUST fail closed (`NonLocalMountError`,
`exit 1`) with zero deletions on unqualified shared mounts.

Under ONE `locks/gc.lock/`, `gc --apply --quiescent` MUST execute Phases 1 through 4 in
exact order:

1. **Phase 1 (Preflight: fresh discovery, gap-free receipts, durability barrier,
   integrity, and registry validation; ZERO deletions):**
   - **Fresh discovery and complete `1..H` receipt inventory (`snapshot` stores):**
     Execute head discovery with at least **`read_latest` freshness** (revalidating
     directory listings and forward `H + 1` negative probes; failing closed on any
     uncertain lookup). Verify the **complete, gap-free receipt inventory**
     `commits/000000000001.json .. commits/<12-digit-H>.json` from generation `1`
     through `H` (strict JSON parsing, exact `version`, `store_id`, and exact derived
     filename binding
     `manifest.snapshot == <12-digit-version>-<manifest.attempt_id>.sqlite` on every
     receipt). Any gap, missing receipt, `attempt_id` vs.
     `snapshot` UUID mismatch, malformed receipt, or uncertain lookup MUST abort
     immediately with **`CorruptStoreError`** (`exit 3`) or **`IoError`** (`exit 1`) and
     **zero deletions**.
   - **Mandatory durable-receipt directory barrier (`snapshot` stores):** Execute
     **`sync_dir(commits/)`** AND **`sync_dir(snapshots/)`** FIRST so HEAD generation
     `H`’s manifest receipt and snapshot directory entry are durably persisted on disk
     before any deletion is considered (preventing `retain=1` from deleting the only
     durable snapshot if `H` was only visible and unsynced).
   - **Compute retained database set (`list_protected_snapshots()`):**
     - On `wal` stores: `{ data.sqlite }`.
     - On `snapshot` stores: the retention window is `[max(1, H - retain + 1) .. H]`
       (where `retain >= 1`, default `retain = 2`). **HEAD snapshot `H` MUST exist** (a
       missing or damaged HEAD `H` is **ALWAYS** `CorruptStoreError`, `exit 3`). For
       historical generations `P` in `[max(1, H - retain + 1) .. H - 1]`, include every
       **still-present** snapshot file `snapshots/<manifest_P.snapshot>` in the retained
       set. Treat absent historical snapshot files for `P < H` (whose
       `commits/<12-digit-P>.json` receipt is intact) as **legally reclaimed** rather
       than `corrupt`, explicitly distinguishing legally reclaimed absent `< H` files
       from a missing HEAD `H` or a damaged present file (so growing `retain` across GC
       runs without a new commit, such as `retain 1 -> 2 -> 1`, succeeds cleanly).
   - **Mandatory integrity, checksum, and `fsqlite_blob_refs` verification across ALL
     retained databases BEFORE deleting a single file:**
     - On `snapshot` stores: for HEAD `H` and every still-present historical snapshot
       `P` in the retained set, verify `O_NOFOLLOW` regular file, exact
       `st_size == manifest_P.bytes`, full SHA-256 `== manifest_P.sha256`,
       `fsqlite_meta`, `manifest_P.schema_version == PRAGMA user_version`, and
       `PRAGMA quick_check == "ok"`.
     - On `wal` stores: verify `fsqlite_meta` and `PRAGMA quick_check == "ok"` on
       `data.sqlite`.
     - **Mandatory CAS registry preflight (`blobs_mode == "cas"`):** Whenever
       `blobs_mode == "cas"`, verify that `fsqlite_blob_refs` exists, has
       `registry_version == 1`, and that every registered `(table_name, column_name)`
       exists in **EVERY** database in the retained set (`data.sqlite` on `wal`; HEAD
       `H` plus every still-present snapshot in the retention window on `snapshot`).
     - If ANY retained database fails missing-HEAD, checksum, `fsqlite_meta`,
       `PRAGMA quick_check`, or `fsqlite_blob_refs` verification, abort immediately with
       **`CorruptStoreError`** (`CORRUPT_STORE`, `exit 3`) and perform **ZERO
       deletions** (leaving both snapshots and blobs completely unchanged).
       Propagate OS/I/O errors as `IoError` (`exit 1`) with zero deletions.
2. **Phase 2 (Compute live CAS blob set):**
   - When `blobs_mode == "cas"`, collect the complete union of non-null 64-hex SHA-256
     hashes referenced via `fsqlite_blob_refs` across **ALL retained databases** (the
     exact same retained set verified in Phase 1: HEAD `H` plus all still-present
     historical snapshots in `[max(1, H - retain + 1) .. H - 1]` on `snapshot`, or
     `data.sqlite` on `wal`). If querying references encounters corruption or invalid
     registry state, abort immediately with `CorruptStoreError` (`exit 3`) and **ZERO
     deletions**.
3. **Phase 3 (Durably retire excluded snapshots and final-name orphans on `snapshot`
   stores, strictly BEFORE Phase 4):**
   - Ensure `sync_dir(commits/)` and `sync_dir(snapshots/)` have succeeded.
   - **Excluded historical snapshots (`K < max(1, H - retain + 1)`):** For every
     historical generation `K < max(1, H - retain + 1)` whose
     `snapshots/<manifest_K.snapshot>` still exists, keep `commits/<12-digit-K>.json`
     permanently intact (gap-free `1..H`), move `snapshots/<manifest_K.snapshot>` via
     `rename` into `snapshots/.trash/`, execute `sync_dir(snapshots/)`, unlink from
     `snapshots/.trash/`, and execute `sync_dir(snapshots/.trash/)`.
   - **Final-name orphans:** Using the verified complete `commits/1..H` receipt
     inventory from Phase 1, remove any `snapshots/<N>-<attempt_id>.sqlite` file not
     referenced by any committed `commits/<12-digit>.json` receipt via the identical
     two-phase `snapshots/.trash/` -> `sync_dir(snapshots/)` -> `unlink` ->
     `sync_dir(snapshots/.trash/)` sequence.
   - Phase 3 MUST complete durably (all excluded snapshot and orphan removals synced in
     `snapshots/` and `snapshots/.trash/`) **STRICTLY BEFORE** Phase 4 moves or unlinks
     any file in `blobs/cas/` (so a crash between Phase 3 and Phase 4 leaves only
     retained snapshots whose blobs are all in the live set, and `validate --deep
     --blobs` passes on restart).
     Any reader or recognizer resuming later with a stale cached view of a retired
     generation `K < H` that encounters `ENOENT` MUST run the bounded `read_latest`
     freshness revalidation protocol before reporting `CorruptStoreError`.
4. **Phase 4 (Sweep unreferenced `blobs/cas/` and clean abandoned staging artifacts):**
   - **Unreferenced `blobs/cas/` sweep (ONLY after Phase 3 finishes durably, when
     `blobs_mode == "cas"`):** Walk `blobs/cas/<xx>/<sha256>` across all 256 hex shards.
     Move any blob whose `<sha256>` is NOT in the Phase 2 live set via `rename` to
     `blobs/.trash/<sha256>-<uuid>`, execute `sync_dir("blobs/cas/<xx>")`, unlink from
     `blobs/.trash/`, and execute `sync_dir("blobs/.trash/")`.
   - **Standalone blob-sweep invariant:** Any standalone `CasBlobs` sweep that does NOT
     first durably retire excluded historical snapshots (Phase 3) MUST preflight and
     mark `fsqlite_blob_refs` across **EVERY still-present committed snapshot in
     `1..H`** (not merely the `retain` window), guaranteeing no still-present committed
     snapshot can ever lose a referenced blob.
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
- **Cross-Language JSON Numeric Profile for `payload`:** `payload` MUST conform to the
  Strict JSON Acceptance Rules numeric profile: every number MUST be a finite IEEE-754
  binary64 value, and every integral number MUST fall within the exact safe integer
  range `[-9007199254740991, 9007199254740991]` (`-(2^53 - 1)` through `+(2^53 - 1)`),
  checked BOTH on raw integral tokens AND after IEEE-754 binary64 rounding (rejecting
  any finite fractional or exponent-form input whose IEEE-754 binary64 value equals an
  integer outside `[-9007199254740991, 9007199254740991]`, such as `9007199254740991.5`
  rounding to `9007199254740992`). Negative zero (`-0` and `-0.0`) inside `payload` MUST
  be normalized to `0` and `0.0` respectively upon decode.
  Envelopes containing out-of-range integers (such as `9007199254740993`), fractional
  inputs rounding to out-of-range integers (`9007199254740991.5`), or overflowing
  exponents (such as `1e309`) MUST be rejected as malformed BEFORE invoking drainer
  callbacks so Python, TypeScript, and Rust drainers always observe identical values;
  callers MUST encode larger 64-bit IDs as JSON strings.
- `id` MUST equal the filename stem `<ulid>-<rand>` (without `.json`).
- **Malformed envelopes:** Envelopes exceeding `1 MiB`, failing
  symlink/JSON/numeric/schema checks, or mismatching `id` vs.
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
   the observed head snapshot `H` (tied to parsed receipt `commits/<12-digit-H>.json`,
   `manifest_H`):
   - **Fast-path idempotent unlink (mandatory receipt checksum verification AND durable
     receipt barrier):** If every pending envelope in the batch appears in
     `fsqlite_inbox_applied` (for example, crash recovery after CAS commit succeeded
     before inbox cleanup), implementations MUST NOT trust those applied IDs to unlink
     any `inbox/` file until BOTH verification and durability succeed:
     1. **FIRST verify exact observed snapshot byte length and SHA-256 against
        `manifest_H`:** Verify on the **exact snapshot file queried for
        `fsqlite_inbox_applied`** (`O_NOFOLLOW`, regular file, same `(st_dev, st_ino)`
        or verified local copy) that its exact byte length equals `manifest_H.bytes` AND
        its full SHA-256 digest equals `manifest_H.sha256` from the same
        `commits/<12-digit-H>.json` receipt (preventing a silently tampered snapshot
        whose `fsqlite_inbox_applied` table was altered without changing file length or
        breaking `PRAGMA quick_check` from discarding pending queued envelopes).
        On ANY mismatch, fail closed immediately with **`CorruptStoreError`**
        (`CORRUPT_STORE`, `exit 3`) and leave ALL `inbox/` files completely untouched.
     2. **Execute `sync_dir(commits/)`** for the observed head commit receipt `H`
        (ensuring generation `H` containing those applied IDs is durably persisted on
        disk; a crash MUST NOT preserve the inbox unlink while losing receipt `H`).
     3. On ANY error (including `CorruptStoreError`, `IoError`, or `sync_dir(commits/)`
        failure), **preserve all `inbox/` input files** and propagate the error.
     4. ONLY after BOTH exact snapshot length and SHA-256 verification against
        `manifest_H` AND `sync_dir(commits/)` succeed, unlink those already-applied
        `inbox/*.json` files without publishing an empty new snapshot generation, and
        **execute `sync_dir(inbox/)`** before returning.
3. Otherwise, inside one staged local snapshot transaction (which runs the mandatory
   unmodified private local base copy byte-length and SHA-256 verification against
   `parent_receipt` before invoking callbacks), ensure `fsqlite_inbox_applied` exists,
   skip any already-present envelope IDs, apply new validated envelopes (conforming to
   the Cross-Language JSON Numeric Profile) deterministically, and insert their IDs into
   `fsqlite_inbox_applied`:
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
4. Publish the staged snapshot using the full standard irrevocable `link()` CAS protocol
   (counting selection of observed parent head `N` as adoption and executing BOTH the
   **predecessor durability barrier `sync_dir(commits/)` after validating parent `N` and
   strictly BEFORE linking `commits/<12-digit-(N+1)>.json`** AND the **post-link
   `sync_dir(commits/)`** barrier on receipt `N + 1`). If the predecessor
   `sync_dir(commits/)` barrier fails, abort BEFORE calling `link()` (leaving no child
   receipt `N + 1`) and preserve ALL `inbox/` input files.
   If CAS publication fails, conflicts, or raises `CommitOutcomeUnknownError` (including
   any post-link `sync_dir(commits/)` failure), **preserve ALL `inbox/` input files**
   and propagate the error.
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
takeover alone for strict mutual exclusion over unfenced mutable resources, and MUST
NEVER delete another attempt’s pre-existing payload or staging files (such as
`snapshots/000000000001-*.sqlite`, `snapshots/.tmp-*.sqlite`, or `commits/.tmp-*.json`)
after reclaiming `locks/init.lock/` or any other `DirLock` because a paused prior holder
may still complete `link()` concurrently.
ALL destructive garbage collection in `f2.0` (`snapshot` historical snapshot removal,
`snapshot` final-name orphan cleanup, `CasBlobs` blob deletion, and abandoned
`locks/.tmp-<token>/` / `*.tmp-*` staging cleanup) MUST require **explicit quiescence
(`quiescent=True`) AND `dry_run=False`** (`--apply --quiescent`, failing closed with
`QuiescenceRequiredError`, `exit 1` otherwise).
Offline archival pruning of `commits/` receipts is deferred out of `f2.0`.

### Filesystem Clock (`fs_now` / `fs_now_ms`)

Cross-host `DirLock` TTL expiry checks MUST use the **store filesystem’s own clock
(`fs_now`)** rather than local host wall clocks (eliminating cross-host clock skew).
Implementations obtain `fs_now` (in seconds), `fs_now_ms` (in integer milliseconds:
`st_mtime_ns // 1_000_000`, or `int(st_mtime * 1000)` where sub-second precision is
unavailable), and `fs_now_ns` (in integer nanoseconds) by creating a small unique 0-byte
probe file inside `<store_dir>/locks/.clock-<uuid>` (`0600`), reading its `fstat(fd)`
modification timestamp, closing it, and unlinking it immediately.
Similarly, `mtime_ms(path)` denotes `stat(path).st_mtime` converted to milliseconds
(`st_mtime_ns // 1_000_000`, or `int(st_mtime * 1000)`). Read-only operations
(`recognize()`, `info`, `validate()`, `fsinspect`, `snapshot` `read()` / `read_latest()`
/ `seal()`) MUST NEVER create clock probe files.
Note that `ProjectionManifest` racy-mtime checks MUST NOT assume the store filesystem’s
clock equals the source filesystem’s clock; see the source-clock and granularity rules
under `ProjectionManifest` below.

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
     Because reclaiming an advisory `DirLock` does NOT fence a paused prior holder out
     of payload paths, a reclaimer MUST NEVER delete another attempt’s pre-existing
     `snapshots/` or `.tmp-*` files (leave unknown or abandoned files strictly to
     quiescent GC).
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
  (`blobs_mode == "cas"`). Permitted **ONLY** when `durability == "authoritative"`
  (`durability == "cache"` paired with `blobs_mode == "cas"` is forbidden in `f2.0`:
  `InvalidArgumentError` on `init()`/`open_or_create()`, `invalid` on `recognize()`).
- **`blobs/cache/<shard>/<key>`:** Non-authoritative cache blobs
  (`blobs_mode == "cache"`). Disposable stores (`durability == "cache"`) MAY use ONLY
  `blobs_mode` in `{"none", "cache", "projection"}`.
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
  reading `fsqlite.json.blobs_mode` and consulting `fsqlite_blob_refs` in every retained
  database (or every still-present committed snapshot `1..H` during a standalone blob
  sweep).
- **Fail-closed rule:** If `fsqlite_blob_refs` is missing, malformed, contains an
  unsupported `registry_version != 1`, or references a missing table/column in ANY
  retained database, `gc()` MUST abort during Phase 1 preflight with
  **`CorruptStoreError`** (`exit 3`) and **zero deletions** (neither excluded snapshots
  nor CAS blobs may be deleted).

#### 3-Step Write-Ahead Blob / Pointer-Last Commit Protocol

1. **Stage and hash (explicit same-filesystem staging exception):** As the single
   normative exception to the same-directory staging rule under Durability Barriers
   Contract, stream blob bytes to `<store_dir>/blobs/.tmp-<uuid>` (`0600`) inside
   `<store_dir>/blobs/` (same mount/device as `blobs/cas/<H[0:2]>/`, avoiding shard
   pre-creation before `H` is known) while computing SHA-256 `H` and exact byte length
   `L`. Execute `sync_file` on the open temp descriptor and close cleanly (preserving
   `blobs/.tmp-<uuid>` and propagating `IoError` if `sync_file` or `close` fails).
   `init()` pre-creates and durably syncs `blobs/`, `blobs/.trash/`, and `blobs/cas/`;
   writers MUST ensure `blobs/cas/<H[0:2]>/` (`0700`) exists (and recreate any missing
   directory in the `blobs/` -> `blobs/cas/` -> `blobs/cas/<H[0:2]>/` chain), executing
   `sync_dir` on its parent directory (`<store_dir>`, `blobs/`, and `blobs/cas/`)
   whenever creating a directory.
2. **Publish and establish durability on BOTH link and dedup paths:** Attempt
   `link("blobs/.tmp-<uuid>", "blobs/cas/<H[0:2]>/<H>")`. **RETAIN `blobs/.tmp-<uuid>`
   intact until after Step 3 completes (and preserve it as evidence if ANY Step 2
   durability barrier fails).**
   - **On `link() == 0`:** Execute `sync_dir("blobs/cas/<H[0:2]>")` AND
     `sync_dir("blobs/cas/")` (paired with the same-filesystem staging exception above).
     Proceed to Step 3 ONLY after both barriers succeed.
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
   the database row referencing `H` (on `snapshot` stores, executing the complete
   irrevocable CAS protocol including BOTH the mandatory predecessor parent-adoption
   `sync_dir(commits/)` barrier before linking `N + 1` AND the post-link
   `sync_dir(commits/)` barrier).
   - Retain `blobs/.tmp-<uuid>` intact until AFTER Step 3 commits durably (post-link
     `sync_dir(commits/)` on `snapshot`, or durable SQLite `COMMIT` on `wal`) or fails
     terminally with confirmed non-publication, then unlink `blobs/.tmp-<uuid>`
     (preserving `blobs/.tmp-<uuid>` if Step 2 or Step 3 raises an indeterminate
     durability failure such as `CommitOutcomeUnknownError`).

#### Safe `CasBlobs` Mark-and-Sweep GC Contract (Quiescent-Only in `f2.0`)

Online concurrent `CasBlobs` garbage collection is **explicitly deferred out of `f2.0`**
on BOTH `wal` and `snapshot` stores, and `blobs_mode == "cas"` is permitted ONLY with
`durability == "authoritative"`. Destructive `CasBlobs` GC REQUIRES explicit
`dry_run=False` AND `quiescent=True` via the keyword-only / named-options `gc` API
(Python `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`,
TypeScript named options object, Rust `GcOptions` struct) or CLI
`fsqlite gc <path> --apply --quiescent` (zero active writers or readers); passing
positional boolean arguments MUST be rejected before any I/O, calling
`gc(dry_run=False, quiescent=False)` or `fsqlite gc <path> --apply` without
`--quiescent` MUST fail closed with **`QuiescenceRequiredError`**
(`QUIESCENCE_REQUIRED`, `exit 1`) and perform zero deletions, and
`fsqlite gc <path> --dry-run --apply` MUST fail closed with **`InvalidArgumentError`**
(`INVALID_ARGUMENT`, `exit 1`).

`CasBlobs` mark-and-sweep MUST execute as part of the **ONE unified 4-phase quiescent GC
protocol under ONE `locks/gc.lock/`** defined under Unified Quiescent GC Protocol above
(requiring a qualified coherent mount profile on shared mounts):

1. **Phase 1 (Preflight, ZERO deletions):**
   - **On `snapshot` stores:** Run `read_latest` freshness discovery, verify complete
     gap-free `commits/1..H` receipts (including exact derived filename binding
     `manifest.snapshot == <12-digit-version>-<manifest.attempt_id>.sqlite` on every
     receipt), run `sync_dir(commits/)` and `sync_dir(snapshots/)`, require HEAD `H`
     (missing `H` is ALWAYS `CorruptStoreError`), and verify exact `bytes`, full SHA-256
     against `commits/<P>.json`, `fsqlite_meta`,
     `manifest_P.schema_version == PRAGMA user_version`, `PRAGMA quick_check == "ok"`,
     AND `fsqlite_blob_refs` (`registry_version == 1` with existing `(table_name,
     column_name)` targets) for HEAD `H` and **every still-present historical snapshot**
     in `[max(1, H - retain + 1) .. H - 1]` (treating absent historical snapshots `< H`
     with intact receipts as legally reclaimed so growing `retain` such as `1 -> 2 -> 1`
     works cleanly).
   - **On `wal` stores:** Verify `fsqlite_meta`, `PRAGMA quick_check == "ok"`, AND
     `fsqlite_blob_refs` (`registry_version == 1` and existing targets) on
     `data.sqlite`.
   - Any verification or registry failure aborts immediately with
     **`CorruptStoreError`** (`CORRUPT_STORE`, `exit 3`) and **ZERO deletions** (no
     snapshot or blob deleted).
     Propagate OS/I/O errors as `IoError` (`exit 1`) with zero deletions.
2. **Phase 2 (Compute live hash set):** Collect the complete union of non-null SHA-256
   hashes referenced via `fsqlite_blob_refs` across ALL retained databases verified in
   Phase 1 (`H` plus still-present historical snapshots in the retention window on
   `snapshot`, or `data.sqlite` on `wal`).
3. **Phase 3 (Durably retire excluded snapshots BEFORE sweeping `blobs/cas/`):** On
   `snapshot` stores, durably retire all excluded historical snapshots
   `K < max(1, H - retain + 1)` and final-name orphans via `snapshots/.trash/` +
   `sync_dir(snapshots/)` + `unlink` + `sync_dir(snapshots/.trash/)` **STRICTLY BEFORE**
   Phase 4 deletes any file in `blobs/cas/`.
4. **Phase 4 (Two-phase `blobs/cas/` sweep and staging cleanup):** ONLY AFTER Phase 3
   finishes durably, walk `blobs/cas/<xx>/<sha256>` across all 256 hex shards: move any
   unreferenced blob (not in the Phase 2 live set) via `rename` to
   `blobs/.trash/<sha256>-<uuid>`, execute `sync_dir("blobs/cas/<xx>")`, then unlink
   from `blobs/.trash/` and execute `sync_dir("blobs/.trash/")`. Directly unlink any
   abandoned `blobs/.tmp-*` staging files and execute `sync_dir("blobs/")`. **Standalone
   blob-sweep invariant:** Any standalone blob sweep operation that does NOT first
   durably retire excluded historical snapshots (Phase 3) MUST preflight and mark
   `fsqlite_blob_refs` across **EVERY still-present committed snapshot in `1..H`**,
   never solely the `retain` window.

### `ProjectionManifest` (`fsqlite_source_manifest`)

When caller-owned disk files are authoritative and SQLite stores a derived index
(`blobs_mode == "projection"`), implementations MUST maintain the reserved manifest
table:

```sql
CREATE TABLE IF NOT EXISTS fsqlite_source_manifest (
    rel_path TEXT PRIMARY KEY,
    dev BLOB NOT NULL CHECK (TYPEOF(dev) = 'blob' AND LENGTH(dev) = 8),
    ino BLOB NOT NULL CHECK (TYPEOF(ino) = 'blob' AND LENGTH(ino) = 8),
    ctime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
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
- **Lossless 5-field identity storage and exact integer paths across all runtimes:**
  - Implementations MUST read OS stat metadata and execute SQLite reads/writes on
    `fsqlite_source_manifest` using exact 64-bit integer paths with zero IEEE-754
    floating-point precision loss across Python, TypeScript/Node.js, and Rust:
    - **Python:** exact `int` fields from `os.lstat()` / `os.fstat()` (`st_dev`,
      `st_ino`, `st_size`, `st_mtime_ns`, `st_ctime_ns`), encoding `dev` and `ino` via
      `val.to_bytes(8, "big", signed=False)`.
    - **TypeScript / Node.js:** `fs.lstatSync(path, { bigint: true })` /
      `fs.fstatSync(fd, { bigint: true })` (`BigInt` `dev`, `ino`, `size`, `mtimeNs`,
      `ctimeNs`; NEVER converting nanosecond timestamps to IEEE-754 `number`) AND
      `statement.setReadBigInts(true)` when querying `fsqlite_source_manifest` (so
      adjacent 1 ns timestamps such as `1797781183000000001` round-trip without throwing
      safe-integer read errors or dropping precision).
    - **Rust:** exact `u64` / `i64` stat fields (`u64::to_be_bytes()` for `dev`/`ino`,
      exact `i64` for `size_bytes`/`mtime_ns`/`ctime_ns`).
  - **`dev` and `ino` (`uint64` big-endian `BLOB`):** Store `dev` and `ino` losslessly
    as 8-byte unsigned big-endian `BLOB` values (`LENGTH(dev) = 8`, `LENGTH(ino) = 8`),
    supporting the full unsigned 64-bit range `[0, 2^64 - 1]` including values `>= 2^63`
    with zero SQLite signed-int64 overflow across all three runtimes.
  - **`size_bytes`, `mtime_ns`, and `ctime_ns` (exact signed 64-bit `INTEGER`):** Store
    `size_bytes` (`>= 0`), `mtime_ns`, and `ctime_ns` as exact signed 64-bit SQLite
    `INTEGER` values (`[-2^63, 2^63 - 1]`).
  - **Safe no-skip fallback for unrepresentable values:** If a platform or filesystem
    reports a negative or out-of-range value that cannot be represented losslessly
    (`dev` or `ino` outside `[0, 2^64 - 1]`, negative `size_bytes`, or
    `size_bytes`/`mtime_ns`/`ctime_ns` outside signed 64-bit `[-2^63, 2^63 - 1]`),
    implementations MUST NOT crash with a binding overflow or store a truncated value as
    a clean skip key; instead, fall back safely to no-skip re-hashing on every scan
    (recording `racy = 1` with zero/clamped sentinel fields so the file is NEVER skipped
    by the 5-tuple check).
- **Source-clock racy-mtime guard with persistent `racy` flag and file identity
  checks:**
  - **Verified pre-read source-filesystem clock lower bound (NEVER assume store clock ==
    source clock; NEVER trust arbitrary neighbor `mtime`):**
    - Implementations MUST NOT clear `racy = 0` or skip re-hashing by comparing a source
      file’s `mtime_ns` against `<store_dir>/locks/.clock-*` or local host wall time
      when the source tree resides on a different filesystem clock or mount.
    - Implementations MUST **NEVER** use an arbitrary observed neighbor file’s `mtime` /
      `mtime_ns` as `source_now_ns` (restored archives or `utime(2)` can place future
      modification timestamps on a neighbor file, spoofing `source_now_ns` and clearing
      `racy = 0` prematurely before an equal-length same-tick edit).
    - To clear `racy = 0` or establish a clean row, implementations MUST establish BOTH:
      1. A timestamp granularity bound `G` applicable to the source filesystem (at least
         `1_000_000_000` ns / `1 s`, or larger on coarse filesystems such as `2 s` FAT),
         AND
      2. A **verified lower bound `source_now_ns` sampled from the source filesystem’s
         own clock strictly BEFORE the read that establishes the clean row** (for
         example, creating or updating an ephemeral probe file on the source mount, such
         as `<store_dir>/locks/.clock-*` ONLY when `<store_dir>` shares the same
         `st_dev` as the source file or an explicitly configured writable source probe
         path, OR a verified same-mount monotonic source-clock sample taken before
         reading).
    - Whenever a verified pre-read source-clock lower bound `source_now_ns`, granularity
      bound `G`, or lossless 5-field identity metadata (`dev`, `ino`, `ctime_ns`,
      `size_bytes`, `mtime_ns`) cannot be obtained (for example, on a read-only foreign
      mount without a writable probe path or verified same-mount clock sample),
      implementations MUST **keep `racy = 1` and re-read/re-hash the file**.
  - When indexing a file, record **`racy = 1`** whenever a verified pre-read
    source-clock lower bound `source_now_ns` is unavailable OR
    `source_now_ns - max(mtime_ns, ctime_ns) <= G` OR any identity field required the
    unrepresentable-value fallback; record `racy = 0` ONLY when a verified pre-read
    source-clock lower bound `source_now_ns` and granularity bound `G` establish
    `source_now_ns - max(mtime_ns, ctime_ns) > G` and all five identity fields are
    losslessly represented.
  - On any subsequent scan, rows with **`racy == 1` MUST ALWAYS be re-read and re-hashed
    regardless of elapsed time** (even when `(dev, ino, ctime_ns, size_bytes, mtime_ns)`
    are unchanged, preventing a delayed scan from permanently missing a same-tick
    same-size edit).
  - Clear **`racy = 0`** ONLY after re-reading and re-hashing the file (updating
    `content_sha256`, lossless `(dev, ino, ctime_ns, size_bytes, mtime_ns)`, and derived
    records) once a verified pre-read source-clock lower bound `source_now_ns` and
    granularity bound `G` satisfy `source_now_ns - max(mtime_ns, ctime_ns) > G`.
  - **Strict lossless 5-tuple identity check before skipping:** Walking the source tree
    MAY skip re-reading and re-hashing a file ONLY when ALL of the following hold:
    1. All five fields **`(dev, ino, ctime_ns, size_bytes, mtime_ns)`** from exact
       `lstat()` (with `dev` and `ino` encoded as 8-byte unsigned big-endian `BLOB`s and
       `ctime_ns`, `size_bytes`, `mtime_ns` as exact signed 64-bit integers) match
       `fsqlite_source_manifest` exactly (detecting timestamp-preserving `rename()`
       replacements via `ino`/`ctime_ns`, same-size in-place restores via `ctime_ns`,
       adjacent 1 ns timestamps, and `uint64` `dev`/`ino` values `>= 2^63`),
    2. `racy == 0`, AND
    3. A verified pre-read source-filesystem clock lower bound `source_now_ns` and
       granularity bound `G` are established AND
       `source_now_ns - max(mtime_ns, ctime_ns) > G`.
- **Pre/post `stat` stability loop:** For every new, modified, or racy-mtime file:
  1. Sample the verified pre-read source-clock lower bound `source_now_ns` (when
     available on the source mount) strictly BEFORE reading, open the file with
     `O_RDONLY | O_NOFOLLOW`, and record exact pre-read `fstat(fd)` tuple
     `(st_dev, st_ino, st_ctime_ns, st_size, st_mtime_ns)` (verifying regular file).
  2. Read exact file bytes from `fd`, computing `content_sha256` AND building derived
     domain/FTS5 records strictly from those exact in-memory/streamed bytes (never
     re-opening the path for indexing).
  3. Execute exact post-read `lstat(path)` and `fstat(fd)` and assert that
     `(st_dev, st_ino, st_ctime_ns, st_size, st_mtime_ns)` STILL matches the pre-read
     tuple AND `len(bytes_read) == st_size`.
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
| **1. Strict JSON, recognition, and error taxonomy** | Shared raw-byte fixtures for duplicate object keys (`{"format":"f3.0","format":"f2.0"}`), non-integer `app_id` encodings (`"1179865420"`, `1179865420.0`, `1.17986542e9`), Cross-Language JSON Numeric Profile boundary tests (`9007199254740991` / `-9007199254740991` accepted; `9007199254740992`, `9007199254740993`, `-9007199254740992`, fractional inputs whose binary64 value equals an out-of-range integer such as `9007199254740991.5` / `-9007199254740991.5`, and overflowing exponents like `1e309` rejected before callback entry across all runtimes, `-0` / `-0.0` normalized to `0` / `0.0` in non-schema payloads while schema integer fields enforce exact raw tokens `^(0\|-?[1-9][0-9]*)$`, `E10`), unknown fields in `f2.0`, forbidden `durability="cache"` + `blobs_mode="cas"` (`InvalidArgumentError`, `exit 1` on `init()`/`open_or_create()`, `invalid`, `exit 4` on `recognize()`, `E12`), UTF-8 BOM, symlink/`>64 KiB` `fsqlite.json` (`invalid`, `4`), unknown `format` (`unsupported`, `4`), symlinked `<dir>` resolved via `stat(<dir>)`, `init.intent.json` or orphaned baseline (`data.sqlite`, `commits/000000000001.json`) without `fsqlite.json` (`in-flight`, `2`), leftover `init.intent.json` alongside valid `fsqlite.json` (`healthy`, `0`), present `fsqlite.json` with missing baseline (`corrupt`, `3`), complete normalized JSON envelopes across ALL exits `0` through `4` with explicit `null` for every unavailable field (`C14`), strictly mount-only `fsinspect` (`exit 0`, zero writes, `"store": null` ALWAYS across empty directory, missing child path, AND existing store directory, with `mount.resolution_method` validated against the allowed enum set and normalized to `<RESOLUTION_METHOD>`, `D7`, `E11`), and golden normalization of UUIDs, timestamps, paths, and every error code in the Error Taxonomy. |
| **2. Structural vs. deep verification** | Verify `recognize()` / `open()` / `info` report `depth: "structural"`, `checks.verified_checksums: false`, `checks.verified_sqlite_integrity: false`, explicit `null` for unevaluated checks, reuse the in-process `(st_dev, st_ino)` connection, enforce mount-locality and SQLite `>= 3.51.3` gates on `wal` BEFORE opening SQLite (header-only diagnostic reporting on `info`/`doctor`, fail-closed on `open()`/`validate()`), remain 100% read-only on `snapshot` (zero `leases/` or clock probes), and keep bytes read `O(1)` in database and snapshot byte size (for example, 1 MiB vs. 100 MiB) while benchmarking cold `snapshot` head discovery as `O(H)` in permanent receipt count `H` (`E14`). Verify all four `(deep, blobs)` combinations (`(false, false)`, `(true, false)`, `(true, true)` on CAS vs. non-CAS raising `InvalidArgumentError`, and `(false, true)` rejected with `InvalidArgumentError`, `D6`), OS/I/O errors (`SQLITE_IOERR`, `EACCES`, `EIO`, `ENOSPC`) returning `IoError` (`exit 1`) rather than `corrupt` (`exit 3`) (`C13`), mandatory `fsqlite_blob_refs` schema and target table/column validation on `validate(deep=True)` even without `--blobs` (`C13`), gap-free `commits/1..H` receipt verification permanently from gen 1 (`C17`) including exact derived binding `manifest.snapshot == <12-digit-version>-<attempt_id>.sqlite` (rejecting UUID/prefix mismatch as `corrupt`, `exit 3`, `F4`), stale cached head candidate `K` hitting `ENOENT` after offline `gc --apply --quiescent --retain 1` revalidating via bounded `read_latest` freshness re-probe (`H' > K` succeeds; unestablished freshness -> `IoError`, `exit 1`; confirmed missing current HEAD `H` -> `corrupt`, `exit 3`, `F6`), legally reclaimed absent historical snapshots `< H` reported in `present_snapshots` and `reclaimed_snapshots` (`C11`, `E8`), and caller `PRAGMA foreign_key_check` rows reported distinctly in `checks.foreign_key_violations`. |
| **3. OS error propagation (`EACCES`) and Apple durability** | Mode-`000` `fsqlite.json` and unreadable directory MUST return `IoError` (`exit 1`, gated on non-root permission-bit enforcement). Darwin barrier fault injection verifying Python and Rust propagate `EIO`, `ENOSPC`, `EBADF`, `EACCES`, and `EROFS` immediately while falling back `F_FULLFSYNC -> F_BARRIERFSYNC -> fsync` ONLY on `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` for both files and directories; explicit verification gate for the Node.js libuv `fsyncSync` `EIO` gap prior to Phase 3 freeze. |
| **4. Mount topology, persistence, and cache relocation** | Linux hidden-child mount fixture (local `/mnt/sub` shadowed by NFS over-mount at `/mnt`) resolved via `statx(STATX_MNT_ID)` (`0x00001000`, matching `/proc/self/mountinfo` field 1) or `statx(STATX_MNT_ID_UNIQUE)` (`0x00004000`) ONLY with `statmount(2)` (never joining `STATX_MNT_ID_UNIQUE` against `mountinfo`, `C12`) or visible parent-ID mount topology (including same-mount-point child over-mount traversal); octal-escaped mount paths; unverified `overlay` classified as `unknown` (fail-closed) unless verified local; `tmpfs`/`ramfs` (`local_locks=true, persistent=false`) accepted ONLY for `durability="cache"` and refused with `NonLocalMountError` for `durability="authoritative"` on BOTH `wal` and `snapshot`, while qualified persistent shared mounts allow authoritative `snapshot` (`C12`); macOS APFS/NFS/FUSE admission (including Node.js cached `/sbin/mount` lookup, normalized via `<RESOLUTION_METHOD>`, `E11`); nearest-existing-ancestor `realpath` relocation hash on non-existent symlinked paths; two processes with distinct `XDG_RUNTIME_DIR`/`TMPDIR` sharing via `FSQLITE_LOCAL_CACHE_ROOT`; strict `0700` `fstat` on `O_NOFOLLOW \| O_DIRECTORY` failing closed with `NonLocalMountError` when all shared candidate roots fail unless `allow_private_fallback=True` (reporting `sharing_scope="process-private-disk"`, never `"shared-local"`, `C15`) or `allow_memory_fallback=True` (`sharing_scope="process-memory"`). |
| **5. Initialization ownership, `init.intent.json`, and crash matrix** | Unified Canonical Create-Only Publication Sequence (`F9`) across `init.intent.json`, `data.sqlite` (WAL baseline), and `fsqlite.json` (same-directory staging -> `sync_file` -> `close` -> create-only `link()` -> `sync_dir(<store_dir>)` -> unlink temp ONLY AFTER `sync_dir(<store_dir>)` succeeds, asserting exact syscall order and preserved staged temp evidence at every failed durability barrier and ambiguous link error, NEVER direct `O_CREAT \| O_EXCL` on final targets); mandatory `sync_dir(<store_dir>)` immediately after adopting an existing `init.intent.json` before any shared payload write (testing crash before first byte, mid-write, after `link()` before `sync_dir`, and adopter crash at first payload write, `C4`, `E3`); surviving two sequential initializer crashes across lock reclaim and removed (+ `sync_dir`) ONLY AFTER `fsqlite.json` is durably synced (`C4`); compatible resume vs. conflicting-option refusal (`StoreConfigConflictError` / `StoreAlreadyExistsError`) verifying `engine`, `durability`, `blobs_mode`, `schema_version`, and `app_id` against `init.intent.json` (`C4`); snapshot recovery on BOTH sides of the generation-1 link (`D2`): Branch B MUST NOT delete other attempts’ pre-existing snapshot or staging files, ALWAYS rebuilds generation 1 with a fresh UUIDv4, cleans ONLY own distinct proven loser after receipt-first `EEXIST` reconciliation verifies a schema-valid receipt with exact `manifest.snapshot == 000000000001-<manifest.attempt_id>.sqlite` AND BOTH `attempt_id != my_attempt_id` AND `snapshot != my_snapshot` (testing both mismatch directions on a lost reply, preserving all files, prohibiting replay, and raising `CommitOutcomeUnknownError`, `F4`), and leaves unknown/abandoned files strictly to quiescent GC (testing both orderings of paused A’s `link()` and takeover B’s unlink verifying every occupied slot retains a readable target, `E1`, `D1`); Branch A verifies exact filename binding + payload and runs `sync_dir(snapshots/)` + `sync_dir(commits/)` unconditionally before `fsqlite.json` (`D2`, `F4`); concurrent `open_or_create()` seeing `fsqlite.json` already linked verifies HEAD `H` (NOT requiring legally reclaimed `snapshots/000000000001-*.sqlite` when `H > 1`, `E8`) and executes `sync_dir` barriers before returning success (`C4`, `D2`); `blobs/` + `blobs/.trash/` + `blobs/cas/` (or `blobs/cache/`) pre-creation and `sync_dir` in `init()`; resuming a racing loser after the winner has accepted writes verifying zero corruption of winner data. |
| **6. `wal` version guard, guarded `Tx`/`ReadTx`, threading, and `fork()`** | Verify linked SQLite `< 3.51.3` admission fails closed with `UnsupportedSqliteVersionError` against each binding’s actual linked SQLite; guarded `Tx` checking `!sqlite3_get_autocommit(db)` / `conn.in_transaction` before every statement, on statement/iteration error, and in the final pre-commit check (recording commit success before closing, exposing no raw DB handle, excluding multi-statement auto-committing APIs like Python’s `executescript()`, and rejecting multi-statement SQL strings and forbidden statements `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE` BEFORE execution with `InvalidArgumentError` via single-statement guarded inspection identically across Python, TypeScript including Node 22 without `setAuthorizer`, and Rust, `E13`, `F5`), asserting unchanged `PRAGMA database_list` across rollback and handle reuse (`F5`) and nested ORM `SAVEPOINT`/`ROLLBACK TO` rejected before execution across all three bindings (`F10`); catching `INSERT OR ROLLBACK` and `RAISE(ROLLBACK)` triggers even when caller catches the SQL error, invalidating `Tx`, raising `TransactionAbortedError`, and leaving zero committed changes or revision bumps (`C3`, `E13`); failed `fsqlite_revision` bump or failed `COMMIT` leaving SQLite transaction active (specifically deferred foreign-key `SQLITE_CONSTRAINT_FOREIGNKEY` under `PRAGMA foreign_keys = ON` and `DEFERRABLE INITIALLY DEFERRED`): immediately execute `ROLLBACK` if `!sqlite3_get_autocommit(db)` before releasing ownership (retiring and closing connection if cleanup rollback cannot be confirmed), preserve and re-raise underlying constraint error (distinct from `WriteConflictError` and `TransactionAbortedError`), never retry callback even in `write_retryable()`, and assert unchanged rows, unchanged revision, and immediate reuse by another writer (`F3`); guarded `read(fn)` `ReadTx` (`PRAGMA query_only = ON` / `mode=ro`) rejecting DML and DDL with `ReadOnlyTransactionError` leaving rows and `(epoch, revision)` unchanged (`C9`), rejecting `ATTACH`/`DETACH`/transaction-control/multi-statement SQL BEFORE execution (`InvalidArgumentError`, unchanged `database_list`, `F5`), AND checking `!sqlite3_get_autocommit(db)` / `conn.in_transaction` before every statement, on statement/iteration error, and right before returning from the callback (testing SQLite heap-limit OOM automatic rollback where both subsequent SQL and catching the error to return immediately raise `TransactionAbortedError`, preventing mixed-snapshot observations, `E2`); force post-callback conflict asserting single-invocation `write(fn)` runs `fn` once and raises `WriteConflictError` while opt-in `write_retryable(fn)` retries cleanly with one committed result and never retries constraint errors, `SQLITE_LOCKED`, `NewerSchemaError`, or `TransactionAbortedError`; hold a v1 handle through v2 migration asserting `NewerSchemaError` before callback entry on reads and writes; verify whole-callback thread ownership and immediate post-`fork()` rejection (`creator_pid == os.getpid()` checked BEFORE acquiring any mutex or touching SQLite) on BOTH inherited handles AND every path-based entry point (`open()`, `open_or_create()`, `recognize_store()`, `validate_store()`, `read_only_guest()`, `compact()`, `gc()`, `seal()`) while parent holds an active transaction (`C8`). |
| **7. `wal` guest reads, `VACUUM` state, compaction, and `seal()`** | Live `read_only_guest()` with (a) empty `-wal` + concurrent `(0, 0) -> (1, 1)` + `TRUNCATE` checkpoint and (b) active `-wal` + concurrent checkpoint, permitting ONLY a committed pair or `GuestReadRequiresExportError`; WAL growth past `journal_size_limit` under a pinned reader verifying `compact(vacuum=False)` executes `PRAGMA optimize;` before `PRAGMA wal_checkpoint(TRUNCATE);` and reports partial `(busy, log, checkpointed)`, followed by reader release and `compact(vacuum=True)` verifying `fsqlite_revision.vacuum_state = 1` + pre-`VACUUM` `epoch` rotation before `VACUUM`, crash mid-`VACUUM` leaving `vacuum_state == 1` disabling `cached_projection` fills and reuse until recovery resets `vacuum_state = 0` + post-`VACUUM` `epoch` rotation (`C7`), second `TRUNCATE` checkpoint, bounded `wal_bytes`, and `cached_projection` single-tx read restricted strictly to vacuum-invariant explicit primary keys and columns (never `rowid`/`_rowid_`/`oid`, `C7`); `seal(dest)` failing closed on existing, inside-store, symlink-into-store, and root-ancestor dests, staging `0600` inside `0700`, and reporting `export_scope` + `has_external_blobs`. |
| **8. `snapshot` irrevocable publication, base checksum, and `EEXIST` reconciliation** | Predecessor durability barrier in ordinary `snapshot` writer sequence (`F1`): selecting observed parent head `N` counts as adoption and REQUIRES `sync_dir(commits/)` after validating parent `N` and strictly BEFORE linking `commits/<N+1>.json` (keeping post-link `sync_dir(commits/)`); crash-cut schedule pausing Writer A after linking gen 2 and Writer B after linking gen 3 asserting a complete surviving gap-free prefix on every crash outcome, plus failed parent `sync_dir(commits/)` aborting before calling `link()` and leaving zero child receipt `N+1`. Unmodified private local base copy SHA-256 verification (including reflinks) before callback entry: inject same-size single-byte alteration in closed base snapshot and require immediate `CorruptStoreError` (`exit 3`) with zero callback invocation and zero publication (`C5`); guarded `Tx` rejecting multi-statement SQL and forbidden `ATTACH`/`DETACH`/`BEGIN`/`COMMIT`/`END`/`ROLLBACK`/`SAVEPOINT`/`RELEASE` BEFORE execution (`InvalidArgumentError`, including Node 22 without `setAuthorizer`, asserting zero second-database side effects on CAS conflict, `F5`, `F10`), rejecting caught `OR ROLLBACK` / `RAISE(ROLLBACK)` with `TransactionAbortedError` (`C3`, `E13`), handling deferred foreign-key `SQLITE_CONSTRAINT_FOREIGNKEY` at local `COMMIT` by executing `ROLLBACK` if active (retiring/closing connection if unconfirmed), preserving/re-raising the underlying constraint error, never retrying in `write_retryable()`, and publishing zero snapshots (`F3`), and gating transfer/publication on recorded commit success before close (`E13`); guarded `read(fn)` / `read_latest(fn)` `ReadTx` rejecting DML/DDL with `ReadOnlyTransactionError` (`C9`), rejecting `ATTACH`/forbidden/multi-statement SQL before execution (`InvalidArgumentError`, unchanged `database_list`, `F5`), enforcing `!sqlite3_get_autocommit(db)` / `conn.in_transaction` pre-statement, on statement/iteration error, and pre-return (`E2`), AND revalidating stale cached head `K` hitting `ENOENT` after offline `gc --apply --quiescent --retain 1` via bounded `read_latest` re-probe (testing cached gen 42 + negative lookup for 43 across gen 43 commit and offline `gc --retain 1` retrying against 43, true missing 43 reporting `CorruptStoreError`, and unestablished freshness reporting `IoError`, `F6`). Irrevocable-win schedule: from gen 42 (counter 0), Writer A links gen 43 (val 1) and pauses before post-link check; Writer B reads 43 and commits 44 (val 2); Writer A resumes, finishes `sync_dir`, returns 43 without deleting 43 or replaying; assert counter == 2. Test zombie ABA attempt against permanent gap-free `commits/1..H` receipts separately (`C17`). Inject lost-reply `EEXIST` with exact receipt filename binding `manifest.snapshot == <12-digit-version>-<attempt_id>.sqlite` (`F4`): own schema-valid `attempt_id` + `snapshot` finishes `sync_dir` and returns `N+1`; schema-valid foreign `attempt_id` AND distinct derived `snapshot` cleans own artifacts only; BOTH mismatch directions (`attempt_id` vs. `snapshot` UUID mismatch), unreadable destination, and post-link `sync_dir` failure preserve all files, prohibit replay, and raise `CommitOutcomeUnknownError`. Verify `schema_version` ceiling on every retry and manifest/DB `user_version` agreement. |
| **9. `snapshot` local staging, shared mounts, and unified quiescent-only GC** | Verify zero shared-mount lock calls during mutable `snapshot` writes (local private SQLite staging), 100% read-only `snapshot` reads (zero writes to reserved `leases/` or `locks/`), and fail-closed on `link(2)` `EOPNOTSUPP`. Two-host NFSv4.1 harness covering permanent gap-free `commits/1..H` forward probing (`C17`), stale empty `readdir` probing `commits/000000000001.json`, negative-lookup revalidation for `read_latest()` vs. `read()`, and cached reader resuming after offline `gc --apply --quiescent --retain 1` triggering bounded `read_latest` revalidation on `ENOENT` (`F6`). Keyword-only / named-options `gc` API (`F2`): Python `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)`, TypeScript named options object, Rust `GcOptions` struct, asserting BOTH positional boolean orders (`gc(True, False)` and `gc(False, True)`) are rejected before any I/O and only explicit named apply + quiescence modifies inventory; unified CLI `gc` flag matrix (`E7`, verifying actual file inventory plus JSON and exit codes): bare `gc`, `gc --dry-run`, `gc --quiescent`, and `gc --dry-run --quiescent` ALL preview with zero deletions (`exit 0`); `gc --apply` alone returns `QuiescenceRequiredError` (`exit 1`); `gc --dry-run --apply` returns `InvalidArgumentError` (`exit 1`); ONLY `gc --apply --quiescent` deletes. Unified 4-phase quiescent GC under ONE `locks/gc.lock/` (`C1`, `C2`, `C6`, `D3`, `D4`, `D5`, `E4`, `E6`, `E8`): requires a qualified coherent mount profile on shared mounts, runs `read_latest` freshness discovery, and verifies complete gap-free `commits/1..H` receipts including exact derived `manifest.snapshot == <12-digit-version>-<attempt_id>.sqlite` binding (rejecting mismatched receipt as `CorruptStoreError` with zero deletions, `F4`; testing independently cached directory listings and cached negative lookup for commit `43` + unique blob `B` committed before GC starts, `E6`); executes `sync_dir(commits/)` + `sync_dir(snapshots/)` and verifies HEAD `H` (missing `H` ALWAYS `corrupt`) plus all still-present historical snapshots in `[max(1, H - retain + 1) .. H - 1]` (SHA-256 + `PRAGMA quick_check` + `fsqlite_blob_refs` across ALL retained DBs) BEFORE any deletion (testing `retain 1 -> 2 -> 1` at fixed `H=3` distinguishing legally reclaimed absent `< H` from damaged present files or missing `H`, `E8`; testing invalid retained `fsqlite_blob_refs` leaving inventory unchanged and crash between Phase 3 snapshot retirement and Phase 4 blob sweep passing `validate --deep --blobs`, `E4`); keeps gap-free `commits/1..H` intact (`C17`), collects final-name orphans, abandoned `*.tmp-*` staging files, and abandoned `locks/.tmp-<token>/` staging directories via `unlink(owner)` + `rmdir` + `sync_dir(locks/)` (`D5`, never direct directory `unlink`, no top-level `.trash/`). |
| **10. `inbox/` coalescing** | Concurrent producers appending envelopes; `<= 1 MiB`, `O_NOFOLLOW`, `id == filename stem`, Cross-Language JSON Numeric Profile validation on `payload` rejecting out-of-range integers (`9007199254740993`), fractional inputs rounding to out-of-range binary64 integers (`9007199254740991.5`), and overflowing exponents (`1e309`) identically across Python, TypeScript, and Rust before drainer callbacks and normalizing `-0` / `-0.0` to `0` / `0.0` (`E10`), malformed envelope fail-closed/quarantine, batch limits, and crash-cut schedules (`C1`, `E5`, `F1`): coalescing snapshot commits MUST execute the predecessor parent-adoption `sync_dir(commits/)` barrier after validating parent `N` and strictly BEFORE linking `commits/<N+1>.json` (failed parent barrier aborts before `link()`, leaves zero child receipt, and preserves all `inbox/` files, `F1`); fast-path already-applied unlink MUST verify BOTH exact observed snapshot byte length and SHA-256 against the same `commits/<H>.json` receipt on the queried snapshot (testing a tampered snapshot with applied ID A altered to pending ID B in both table and index, preserving length and passing `quick_check` while breaking receipt SHA-256, asserting `CorruptStoreError`, `exit 3`, with B preserved in `inbox/`, `E5`) AND `sync_dir(commits/)` BEFORE unlinking any `inbox/` file; BOTH post-commit and fast-path unlink preserve `inbox/` inputs on any error and execute `sync_dir(inbox/)` on EVERY cleanup path; prune `fsqlite_inbox_applied` ONLY after durable absence (`sync_dir(inbox/)` completed strictly before a later committed generation) AND past the bounded replay window, asserting zero lost accepted events and zero double-applied replays. |
| **11. `DirLock` safety and cross-language wire identity** | Multi-process mutual exclusion via atomic non-empty `rename`; inject one-shot `sync_dir("locks/")` failure after `rename()` proving token-scoped reconciliation (`unlink(owner-<token>.json)` + `rmdir`) before surfacing `IoError` so another contender acquires while the original process remains alive (`C10`); delayed double-reclaim race proving `unlink(owner-<stale_token>.json)` cannot touch a fresh successor; holder suspended past TTL proving stale release cannot remove successor’s lock and reclaimer never deletes another attempt’s pre-existing `snapshots/` or `.tmp-*` files (`E1`); waiter paused with `locks/.tmp-<token>/` untouched online and swept strictly under `quiescent=True` (`D5`); `owner.boot_id != local_boot_id` with matching `host` instant-reclaiming ONLY on `local_locks == true` while falling back to `fs_now_ms` TTL expiry on `local_locks == false`; shared golden vectors with nonzero-subsecond `darwin_epoch_us`, Linux `linux_jiffies` (with spaces and `)` in `comm`), `boot_id`, `pid_namespace`, `EPERM` alive, `null`/incomparable fallback to `fs_now_ms` TTL, and live cross-runtime contention before testing PID reuse. |
| **12. `CasBlobs` durability, quiescent GC, and `ProjectionManifest`** | Reject `durability="cache"` paired with `blobs_mode="cas"` (`InvalidArgumentError`, `exit 1` on `init()`/`open_or_create()`; `invalid`, `exit 4` on `recognize()`, `E12`). Verify the explicit same-filesystem staging exception for `blobs/.tmp-<uuid>` paired with `sync_file`, `close`, `sync_dir(shard)`, `sync_dir(blobs/cas)`, and pointer-last retention through Step 3 commit (preserving `blobs/.tmp-<uuid>` at every failed durability barrier, `F9`, and executing the predecessor parent-adoption `sync_dir(commits/)` barrier before linking `N+1` on `snapshot` commits, `F1`). Crash model pausing W1 after `link(H)` before `sync_dir(shard)` (and on new shard before `sync_dir(blobs/cas)`) while W2 hits `EEXIST`, verifying W2 syncs target bytes, shard, and `blobs/cas/` before pointer commit (`A6`) and retains `blobs/.tmp-<uuid>` through Step 3 commit. Verify keyword-only / named-options `gc` signature rejecting positional booleans before I/O (`F2`) and online `CasBlobs` GC deferred out of `f2.0` (`gc(dry_run=False, quiescent=False)` / `gc --apply` fails closed with `QuiescenceRequiredError` on BOTH `wal` and `snapshot`, `C2`, `D8`, `E7`); under unified 4-phase `gc --apply --quiescent`, verify `read_latest` freshness + gap-free `1..H` receipts with exact `manifest.snapshot == <12-digit-version>-<attempt_id>.sqlite` binding (`E6`, `F4`), Phase 1 SHA-256 + `PRAGMA quick_check` + `fsqlite_blob_refs` across ALL retained DBs (HEAD `H` + still-present retained historical snapshots, `E8`) before ANY deletion (aborting with `CorruptStoreError` and unchanged inventory on corrupted DB or invalid registry, `C5`, `E4`), Phase 3 durable retirement of excluded snapshots strictly BEFORE Phase 4 `blobs/cas/` sweep (crash between phases passing `validate --deep --blobs`, `E4`), and standalone blob-sweep rule marking EVERY still-present committed snapshot `1..H` (`E4`); cross-language GC with 1 live hash and 1 orphan; `blobs/cas/` vs. `blobs/cache/` separation and unified `blobs/.tmp-<uuid>` / `blobs/.trash/` paths. `ProjectionManifest` mid-read replacement stability retry loop (`(st_dev, st_ino, st_ctime_ns, st_size, st_mtime_ns)`), persistent `racy` flag and strict lossless 5-tuple `(dev, ino, ctime_ns, size_bytes, mtime_ns)` skip check with verified pre-read source-filesystem clock lower bound `source_now_ns` and granularity bound `G` before clearing `racy = 0` (explicitly forbidding arbitrary observed neighbor `mtime`, adding a future-dated neighbor `utime` file to the delayed-rescan fixture asserting both digest and derived rows update, keeping `racy = 1` when verified source clock unavailable, plus 2-second store-vs-source clock offset, timestamp-preserving `rename()` replacement, and same-size in-place restore with restored `mtime`, `C16`, `E9`, `F7`), lossless 8-byte unsigned big-endian `BLOB` storage for `dev`/`ino` (`uint64` `[0, 2^64 - 1]`) and exact signed 64-bit `INTEGER` storage for `size_bytes`/`mtime_ns`/`ctime_ns` with exact stat/SQL integer paths across all runtimes (including Node `BigInt` stat + `statement.setReadBigInts(true)`, safe no-skip fallback on unrepresentable values, round-tripping adjacent 1 ns timestamps such as `1797781183000000001` and values on both sides of `2^63` across Python, TypeScript, and Rust, `F8`), POSIX relative paths, and no-follow symlinks. |
| **13. Cross-language round-trips** | Matrix of `init -> write -> read -> validate -> compact/gc -> seal` across Python, TypeScript, and Rust on shared `wal`, `snapshot`, `DirLock`, `CasBlobs`, and `ProjectionManifest` stores verifying identical SQLite rows, manifests, exit codes, and normalized CLI `--json` outputs. |

## References

- [System Architecture](architecture.md)
- [Core Principles, Goals, and Guidelines](design-principles.md)
- [Polyglot Engineering Guidelines](polyglot-guidelines.md)
- [fsqlite Polyglot Toolkit Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
