//! `f2.0` LocalStore (WAL) engine, process connection registry, guarded `Tx`/`ReadTx`,
//! online `compact()`, read-only guest views, and atomic `seal()`.
//!
//! Implements `docs/format-spec.md#wal-engine-contract` and
//! `docs/format-spec.md#initialization-ownership-immutable-initintentjson-and-create-only-publication`.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OpenFlags, Params};
use serde_json::{Map, Value};

use crate::dirlock::{DirLock, DirLockHooks, DirLockOptions, get_local_identity};
use crate::durability::{
    PublishOptions, canonical_publish_create_only_with_ops, ensure_dir_0700_with_sync,
    is_link_unsupported_errno, sync_dir as default_sync_dir, sync_fd as default_sync_fd,
    sync_file as default_sync_file,
};
use crate::errors::{ErrorKind, FsqliteError, Result};
use crate::json_strict::{
    APP_ID, BoundedReadError, FORMAT_VERSION, INT32_MAX, INT32_MIN, MAX_DESCRIPTOR_BYTES,
    MAX_INTENT_BYTES, StoreDescriptor, StrictJsonOptions, canonical_json_bytes,
    is_valid_rfc3339_utc, is_valid_uuidv4, new_uuidv4, parse_descriptor_bytes,
    parse_json_strict_bytes, read_bounded_regular_file, utc_now_iso,
};
use crate::mount::{
    AdmissionAction, MountInfo, RelocationOptions, SharingScope, admit_mount,
    mount_admission_action, resolve_mount as default_resolve_mount, resolve_relocation_with,
};
use crate::{MIN_SQLITE_VERSION, sqlite_version, sqlite_version_tuple};

// ---------------------------------------------------------------------------
// Normative constants (docs/format-spec.md & docs/polyglot-guidelines.md)
// ---------------------------------------------------------------------------

pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_WAL_AUTOCHECKPOINT: i64 = 1_000;
pub const DEFAULT_JOURNAL_SIZE_LIMIT: i64 = 67_108_864; // 64 MiB soft target

pub const DEFAULT_WRITE_ACQUIRE_BASE_MS: u64 = 10;
pub const DEFAULT_WRITE_ACQUIRE_CAP_MS: u64 = 250;
pub const DEFAULT_WRITE_ACQUIRE_DEADLINE_MS: u64 = 10_000;
pub const DEFAULT_WRITE_RETRY_MAX: u32 = 5;

pub const DEFAULT_INIT_LOCK_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS: u64 = 30_000;

pub const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
pub const SQLITE_HEADER_BYTES: usize = 100;
const VALID_SQLITE_PAGE_SIZES: [u32; 8] = [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

// SQLite primary and extended result codes.
pub const SQLITE_BUSY: i32 = 5;
pub const SQLITE_LOCKED: i32 = 6;
pub const SQLITE_READONLY: i32 = 8;
pub const SQLITE_IOERR: i32 = 10;
pub const SQLITE_CORRUPT: i32 = 11;
pub const SQLITE_FULL: i32 = 13;
pub const SQLITE_CANTOPEN: i32 = 14;
pub const SQLITE_CONSTRAINT: i32 = 19;
pub const SQLITE_NOTADB: i32 = 26;
pub const SQLITE_CONSTRAINT_FOREIGNKEY: i32 = 787;

const SQLITE_IOERR_SHM_CODES: [i32; 4] = [
    4618, // SQLITE_IOERR_SHMOPEN
    4874, // SQLITE_IOERR_SHMSIZE
    5130, // SQLITE_IOERR_SHMLOCK
    5386, // SQLITE_IOERR_SHMMAP
];

/// Forbidden leading SQL keywords inside guarded [`Tx`] and [`ReadTx`] (`F5`, `F10`, `E13`).
pub const FORBIDDEN_TX_KEYWORDS: [&str; 8] = [
    "ATTACH",
    "DETACH",
    "BEGIN",
    "COMMIT",
    "END",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
];

const READTX_MUTATING_KEYWORDS: [&str; 10] = [
    "INSERT", "UPDATE", "DELETE", "REPLACE", "CREATE", "ALTER", "DROP", "VACUUM", "REINDEX",
    "ANALYZE",
];

const READTX_ALLOWED_ARG_PRAGMAS: [&str; 17] = [
    "table_info",
    "table_xinfo",
    "table_list",
    "index_list",
    "index_info",
    "index_xinfo",
    "foreign_key_list",
    "foreign_key_check",
    "quick_check",
    "integrity_check",
    "collation_list",
    "function_list",
    "module_list",
    "pragma_list",
    "database_list",
    "compile_options",
    "stats",
];

const READTX_ALWAYS_FORBIDDEN_PRAGMAS: [&str; 4] = [
    "optimize",
    "wal_checkpoint",
    "incremental_vacuum",
    "shrink_memory",
];

/// Exact required 9-key set for immutable `<store_dir>/init.intent.json`.
pub const INIT_INTENT_REQUIRED_KEYS: [&str; 9] = [
    "format",
    "store_id",
    "engine",
    "durability",
    "blobs_mode",
    "app_id",
    "schema_version",
    "attempt_id",
    "created_at",
];

pub const FSQLITE_META_DDL: &str = "\
CREATE TABLE IF NOT EXISTS fsqlite_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);";

pub const FSQLITE_REVISION_DDL: &str = "\
CREATE TABLE IF NOT EXISTS fsqlite_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    vacuum_state INTEGER NOT NULL DEFAULT 0 CHECK (vacuum_state IN (0, 1))
);";

pub const FSQLITE_BLOB_REFS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
    PRIMARY KEY (table_name, column_name)
);";

static JITTER_COUNTER: AtomicU64 = AtomicU64::new(1);
static CACHED_HOSTNAME: OnceLock<String> = OnceLock::new();

pub(crate) fn cached_local_hostname() -> &'static str {
    CACHED_HOSTNAME
        .get_or_init(|| {
            let host = get_local_identity().host;
            if host.trim().is_empty() {
                "unknown-host".to_owned()
            } else {
                host
            }
        })
        .as_str()
}

pub(crate) fn jitter_sleep_ms(cap_ms: u64) -> u64 {
    if cap_ms == 0 {
        return 0;
    }
    let tick = JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = tick
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407 ^ u64::from(std::process::id()));
    mixed % (cap_ms + 1)
}

// ---------------------------------------------------------------------------
// SQLite version admission (A14) & error classification
// ---------------------------------------------------------------------------

/// Verify linked SQLite version is `>= 3.51.3` (with optional override / attested backport).
pub fn check_sqlite_version_with(
    version_override: Option<(u32, u32, u32)>,
    attested_backport: bool,
) -> Result<(u32, u32, u32)> {
    let resolved = match version_override {
        Some(v) => v,
        None => sqlite_version_tuple().ok_or_else(|| {
            FsqliteError::unsupported_sqlite_version(format!(
                "Unable to parse linked SQLite version string: {:?}.",
                sqlite_version()
            ))
        })?,
    };
    if !attested_backport && resolved < MIN_SQLITE_VERSION {
        let ver_str = format!("{}.{}.{}", resolved.0, resolved.1, resolved.2);
        let min_str = format!(
            "{}.{}.{}",
            MIN_SQLITE_VERSION.0, MIN_SQLITE_VERSION.1, MIN_SQLITE_VERSION.2
        );
        return Err(FsqliteError::unsupported_sqlite_version(format!(
            "Linked SQLite {ver_str} is older than required minimum {min_str} for concurrent WAL."
        ))
        .with_detail("sqlite_version", Value::String(ver_str))
        .with_detail("required_min", Value::String(min_str)));
    }
    Ok(resolved)
}

pub(crate) fn sqlite_ffi_error(err: &rusqlite::Error) -> Option<rusqlite::ffi::Error> {
    match err {
        rusqlite::Error::SqliteFailure(e, _) => Some(*e),
        rusqlite::Error::SqlInputError { error, .. } => Some(*error),
        _ => None,
    }
}

pub(crate) fn sqlite_extended_code(err: &rusqlite::Error) -> Option<i32> {
    sqlite_ffi_error(err).map(|e| e.extended_code.get())
}

pub(crate) fn sqlite_primary_code(err: &rusqlite::Error) -> Option<i32> {
    sqlite_extended_code(err).map(|c| c & 0xFF)
}

pub(crate) fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    if let Some(primary) = sqlite_primary_code(err) {
        return primary == SQLITE_BUSY;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("database is locked") || msg.contains("busy")
}

pub(crate) fn is_sqlite_locked(err: &rusqlite::Error) -> bool {
    if let Some(primary) = sqlite_primary_code(err) {
        return primary == SQLITE_LOCKED;
    }
    err.to_string()
        .to_ascii_lowercase()
        .contains("database table is locked")
}

pub(crate) fn is_sqlite_readonly(err: &rusqlite::Error) -> bool {
    if let Some(primary) = sqlite_primary_code(err) {
        return primary == SQLITE_READONLY;
    }
    err.to_string().to_ascii_lowercase().contains("readonly")
}

pub(crate) fn is_sqlite_ioerr(err: &rusqlite::Error) -> bool {
    if let Some(primary) = sqlite_primary_code(err) {
        return primary == SQLITE_IOERR || primary == SQLITE_FULL;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("disk i/o error") || msg.contains("database or disk is full")
}

pub(crate) fn is_sqlite_corrupt(err: &rusqlite::Error) -> bool {
    if let Some(primary) = sqlite_primary_code(err) {
        return primary == SQLITE_CORRUPT || primary == SQLITE_NOTADB;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("malformed") || msg.contains("not a database")
}

pub(crate) fn is_sqlite_constraint(err: &rusqlite::Error) -> bool {
    if let Some(primary) = sqlite_primary_code(err) {
        return primary == SQLITE_CONSTRAINT;
    }
    err.to_string()
        .to_ascii_lowercase()
        .contains("constraint failed")
}

pub(crate) fn is_guest_coordination_unavailable(err: &rusqlite::Error) -> bool {
    if let Some(ext) = sqlite_extended_code(err)
        && SQLITE_IOERR_SHM_CODES.contains(&ext)
    {
        return true;
    }
    if let Some(primary) = sqlite_primary_code(err)
        && (primary == SQLITE_READONLY || primary == SQLITE_CANTOPEN)
    {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("readonly") || msg.contains("unable to open database file")
}

pub(crate) fn sqlite_error_details(err: &rusqlite::Error) -> Map<String, Value> {
    let mut details = Map::new();
    if let Some(ffi_err) = sqlite_ffi_error(err) {
        let ext = ffi_err.extended_code.get();
        details.insert("sqlite_errorcode".to_owned(), Value::Number(ext.into()));
        details.insert(
            "sqlite_primary_code".to_owned(),
            Value::Number((ext & 0xFF).into()),
        );
        details.insert(
            "sqlite_errorname".to_owned(),
            Value::String(format!("{:?}", ffi_err.code)),
        );
    }
    details
}

pub(crate) fn map_tx_sqlite_error(err: &rusqlite::Error, context: &str) -> FsqliteError {
    let details = sqlite_error_details(err);
    if is_sqlite_locked(err) {
        return FsqliteError::io_error(format!("{context}: {err}")).with_details(details);
    }
    if is_sqlite_busy(err) {
        return FsqliteError::write_conflict(format!("{context}: {err}")).with_details(details);
    }
    if is_sqlite_ioerr(err) {
        return FsqliteError::io_error(format!("{context}: {err}")).with_details(details);
    }
    if is_sqlite_corrupt(err) {
        return FsqliteError::corrupt_store(format!("{context}: {err}")).with_details(details);
    }
    if is_sqlite_constraint(err)
        || matches!(
            err,
            rusqlite::Error::SqlInputError { .. }
                | rusqlite::Error::InvalidParameterCount(_, _)
                | rusqlite::Error::InvalidParameterName(_)
                | rusqlite::Error::MultipleStatement
                | rusqlite::Error::Empty
                | rusqlite::Error::NulError(_)
                | rusqlite::Error::InvalidQuery
        )
    {
        return FsqliteError::invalid_argument(format!("{context}: {err}")).with_details(details);
    }
    // Any other SQLite SQL execution error (e.g. SQLITE_ERROR syntax/missing table) is non-retryable.
    FsqliteError::invalid_argument(format!("{context}: {err}")).with_details(details)
}

pub(crate) fn map_readtx_sqlite_error(err: &rusqlite::Error, context: &str) -> FsqliteError {
    let details = sqlite_error_details(err);
    if is_sqlite_readonly(err) {
        return FsqliteError::read_only_transaction(format!("{context}: {err}"))
            .with_details(details);
    }
    if is_sqlite_ioerr(err) {
        return FsqliteError::io_error(format!("{context}: {err}")).with_details(details);
    }
    if is_sqlite_corrupt(err) {
        return FsqliteError::corrupt_store(format!("{context}: {err}")).with_details(details);
    }
    FsqliteError::invalid_argument(format!("{context}: {err}")).with_details(details)
}

// ---------------------------------------------------------------------------
// 100-byte SQLite header inspection (exported for recognize.rs)
// ---------------------------------------------------------------------------

/// Parsed fields from the 100-byte SQLite database file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteHeaderInfo {
    pub page_size: u32,
    pub user_version: i32,
    pub application_id: i32,
}

/// Validate and parse a 100-byte SQLite database header, returning `CorruptStore` on mismatch.
pub fn parse_sqlite_header_bytes(raw: &[u8]) -> Result<SqliteHeaderInfo> {
    if raw.len() < SQLITE_HEADER_BYTES {
        return Err(FsqliteError::corrupt_store(format!(
            "SQLite database file is truncated (< 100 bytes; got {} bytes).",
            raw.len()
        )));
    }
    if &raw[..16] != SQLITE_HEADER_MAGIC {
        return Err(FsqliteError::corrupt_store(
            "Invalid SQLite database header magic bytes.",
        ));
    }
    let raw_page_size = u16::from_be_bytes([raw[16], raw[17]]);
    let page_size = if raw_page_size == 1 {
        65_536
    } else {
        u32::from(raw_page_size)
    };
    if !VALID_SQLITE_PAGE_SIZES.contains(&page_size) {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid SQLite page size in header: {page_size}."
        )));
    }
    let user_version = i32::from_be_bytes([raw[60], raw[61], raw[62], raw[63]]);
    let application_id = i32::from_be_bytes([raw[68], raw[69], raw[70], raw[71]]);
    Ok(SqliteHeaderInfo {
        page_size,
        user_version,
        application_id,
    })
}

/// Read strictly the first 100 bytes of `path` using `O_RDONLY | O_NOFOLLOW`.
///
/// Callers MUST NOT invoke this on an inode currently open in the process-wide connection
/// registry (closing a raw fd on a live WAL inode drops POSIX `fcntl` byte-range locks).
pub fn read_sqlite_header_readonly(path: &Path) -> Result<SqliteHeaderInfo> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| match err.raw_os_error() {
            Some(libc::ENOENT) => FsqliteError::corrupt_store(format!(
                "Missing SQLite database file: {}",
                path.display()
            )),
            Some(libc::ELOOP | libc::EISDIR) => FsqliteError::corrupt_store(format!(
                "SQLite database path is a symlink or directory, not a regular file: {}",
                path.display()
            )),
            _ => FsqliteError::from_io_error(err, format!("Failed to open {}", path.display())),
        })?;

    let meta = file.metadata().map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to fstat {}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(FsqliteError::corrupt_store(format!(
            "SQLite database path is not a regular file: {}",
            path.display()
        )));
    }

    let mut buf = Vec::with_capacity(SQLITE_HEADER_BYTES);
    let mut chunk = [0_u8; SQLITE_HEADER_BYTES];
    while buf.len() < SQLITE_HEADER_BYTES {
        let need = SQLITE_HEADER_BYTES - buf.len();
        match file.read(&mut chunk[..need]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to read header of {}", path.display()),
                ));
            }
        }
    }
    parse_sqlite_header_bytes(&buf)
}

// ---------------------------------------------------------------------------
// Immutable init.intent.json schema and parser
// ---------------------------------------------------------------------------

/// Validated immutable `<store_dir>/init.intent.json` initialization record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitIntent {
    pub format: String,
    pub store_id: String,
    pub engine: String,
    pub durability: String,
    pub blobs_mode: String,
    pub app_id: i64,
    pub schema_version: Option<i32>,
    pub attempt_id: String,
    pub created_at: String,
}

impl InitIntent {
    /// Serialize to a JSON object containing the exact 9 `init.intent.json` keys.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(9);
        obj.insert("format".to_owned(), Value::String(self.format.clone()));
        obj.insert("store_id".to_owned(), Value::String(self.store_id.clone()));
        obj.insert("engine".to_owned(), Value::String(self.engine.clone()));
        obj.insert(
            "durability".to_owned(),
            Value::String(self.durability.clone()),
        );
        obj.insert(
            "blobs_mode".to_owned(),
            Value::String(self.blobs_mode.clone()),
        );
        obj.insert("app_id".to_owned(), Value::Number(self.app_id.into()));
        obj.insert(
            "schema_version".to_owned(),
            match self.schema_version {
                Some(v) => Value::Number(v.into()),
                None => Value::Null,
            },
        );
        obj.insert(
            "attempt_id".to_owned(),
            Value::String(self.attempt_id.clone()),
        );
        obj.insert(
            "created_at".to_owned(),
            Value::String(self.created_at.clone()),
        );
        Value::Object(obj)
    }
}

/// Parse and strictly validate `init.intent.json` bytes against the `f2.0` contract.
pub fn parse_init_intent_bytes(raw: &[u8]) -> Result<InitIntent> {
    let opts = StrictJsonOptions {
        max_bytes: Some(MAX_INTENT_BYTES),
        schema_int_keys: &["app_id"],
        nullable_schema_int_keys: &["schema_version"],
        validate_payload_numbers: true,
    };
    let parsed = parse_json_strict_bytes(raw, &opts)
        .map_err(|err| FsqliteError::corrupt_store(format!("Malformed init.intent.json: {err}")))?;
    let obj = parsed.as_object().ok_or_else(|| {
        FsqliteError::corrupt_store("init.intent.json root value must be a JSON object.")
    })?;

    for key in obj.keys() {
        if !INIT_INTENT_REQUIRED_KEYS.contains(&key.as_str()) {
            return Err(FsqliteError::corrupt_store(format!(
                "Unknown key in init.intent.json: {key:?}."
            )));
        }
    }
    for req in INIT_INTENT_REQUIRED_KEYS {
        if !obj.contains_key(req) {
            return Err(FsqliteError::corrupt_store(format!(
                "Missing required key in init.intent.json: {req:?}."
            )));
        }
    }

    let fmt = obj["format"]
        .as_str()
        .filter(|&s| s == FORMAT_VERSION)
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid format in init.intent.json."))?;

    let store_id = obj["store_id"]
        .as_str()
        .filter(|s| is_valid_uuidv4(s))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid store_id in init.intent.json."))?;

    let engine = obj["engine"]
        .as_str()
        .filter(|s| matches!(*s, "wal" | "snapshot"))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid engine in init.intent.json."))?;

    let durability = obj["durability"]
        .as_str()
        .filter(|s| matches!(*s, "authoritative" | "cache"))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid durability in init.intent.json."))?;

    let blobs_mode = obj["blobs_mode"]
        .as_str()
        .filter(|s| matches!(*s, "none" | "cache" | "cas" | "projection"))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid blobs_mode in init.intent.json."))?;

    if durability == "cache" && blobs_mode == "cas" {
        return Err(FsqliteError::corrupt_store(
            "Invalid init.intent.json: durability='cache' cannot be paired with blobs_mode='cas'.",
        ));
    }

    let app_id = obj["app_id"]
        .as_i64()
        .filter(|&v| v == APP_ID)
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid app_id in init.intent.json."))?;

    let schema_version = match &obj["schema_version"] {
        Value::Null => None,
        v => {
            let n = v
                .as_i64()
                .filter(|&n| (INT32_MIN..=INT32_MAX).contains(&n))
                .ok_or_else(|| {
                    FsqliteError::corrupt_store(
                        "Invalid schema_version in init.intent.json (expected int32 or null).",
                    )
                })?;
            Some(n as i32)
        }
    };

    let attempt_id = obj["attempt_id"]
        .as_str()
        .filter(|s| is_valid_uuidv4(s))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid attempt_id in init.intent.json."))?;

    let created_at = obj["created_at"]
        .as_str()
        .filter(|s| is_valid_rfc3339_utc(s))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid created_at in init.intent.json."))?;

    Ok(InitIntent {
        format: fmt.to_owned(),
        store_id: store_id.to_owned(),
        engine: engine.to_owned(),
        durability: durability.to_owned(),
        blobs_mode: blobs_mode.to_owned(),
        app_id,
        schema_version,
        attempt_id: attempt_id.to_owned(),
        created_at: created_at.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Process-global connection registry and pre-lock post-fork() guard (C8, A26)
// ---------------------------------------------------------------------------

struct ConnSlot {
    conn: Option<Connection>,
    in_use: bool,
    owner_thread: Option<ThreadId>,
    retired: bool,
}

/// Process-wide WAL SQLite connection entry keyed by `(st_dev, st_ino)`.
pub struct RegistryEntry {
    inode_key: (u64, u64),
    slot: Mutex<ConnSlot>,
    avail: Condvar,
    refcount: Mutex<usize>,
    store_id: String,
    path: PathBuf,
    db_path: PathBuf,
    durability: String,
    creator_pid: u32,
    in_memory: bool,
    write_counter: AtomicU64,
    reconnect_gen: AtomicU64,
}

impl fmt::Debug for RegistryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryEntry")
            .field("inode_key", &self.inode_key)
            .field("store_id", &self.store_id)
            .field("path", &self.path)
            .field("db_path", &self.db_path)
            .field("durability", &self.durability)
            .field("creator_pid", &self.creator_pid)
            .field("in_memory", &self.in_memory)
            .field("write_counter", &self.write_counter.load(Ordering::Relaxed))
            .field("reconnect_gen", &self.reconnect_gen.load(Ordering::Relaxed))
            .finish()
    }
}

impl RegistryEntry {
    fn is_retired(&self) -> bool {
        let guard = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        guard.retired
    }

    fn current_owner_thread(&self) -> Option<ThreadId> {
        let guard = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        guard.owner_thread
    }

    #[must_use]
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    #[must_use]
    pub fn durability(&self) -> &str {
        &self.durability
    }
}

type RegistryMap = HashMap<(u64, u64), Arc<RegistryEntry>>;

// Recorded atomically outside REGISTRY_LOCK so post-fork() callers NEVER acquire
// an inherited Mutex before failing closed with HandleOwnershipViolation (C8).
static REGISTRY_CREATOR_PID: AtomicU32 = AtomicU32::new(0);
static REGISTRY_LOCK: LazyLock<Mutex<RegistryMap>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// Verify current PID matches the process-global registry `creator_pid` **BEFORE** acquiring
/// any `Mutex` (`C8`, `A26`).
pub fn check_process_not_forked() -> Result<()> {
    let creator = REGISTRY_CREATOR_PID.load(Ordering::Acquire);
    let current = std::process::id();
    if creator != 0 && current != creator {
        return Err(FsqliteError::handle_ownership_violation(format!(
            "fsqlite connection registry cannot be used in a forked child process \
             (creator_pid={creator}, current_pid={current})."
        ))
        .with_detail("creator_pid", Value::Number(creator.into()))
        .with_detail("current_pid", Value::Number(current.into())));
    }
    Ok(())
}

fn mark_registry_initialized() -> Result<u32> {
    let current = std::process::id();
    match REGISTRY_CREATOR_PID.compare_exchange(0, current, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(current),
        Err(existing) if existing == current => Ok(current),
        Err(existing) => Err(FsqliteError::handle_ownership_violation(format!(
            "fsqlite connection registry cannot be used in a forked child process \
             (creator_pid={existing}, current_pid={current})."
        ))
        .with_detail("creator_pid", Value::Number(existing.into()))
        .with_detail("current_pid", Value::Number(current.into()))),
    }
}

/// Return number of live inode entries in the process-global connection registry.
pub fn registry_inode_count() -> Result<usize> {
    check_process_not_forked()?;
    let reg = REGISTRY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    Ok(reg.len())
}

/// Return current reference count for `(dev, ino)` in the process-global registry, or `None`.
pub fn registry_refcount_for_inode(dev: u64, ino: u64) -> Result<Option<usize>> {
    check_process_not_forked()?;
    let reg = REGISTRY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let Some(entry) = reg.get(&(dev, ino)) else {
        return Ok(None);
    };
    if entry.is_retired() {
        return Ok(None);
    }
    let rc = *entry.refcount.lock().unwrap_or_else(|p| p.into_inner());
    Ok(Some(rc))
}

/// RAII handle borrowing an already-open WAL [`rusqlite::Connection`] from the process-global
/// registry while pinning its reference count and exclusive callback lock.
///
/// Exported for `recognize.rs` and `gc.rs` so in-process inspection never executes raw
/// `open()`/`close()` cycles on a live WAL inode.
pub struct BorrowedRegistryConnection {
    entry: Arc<RegistryEntry>,
    conn: Option<Connection>,
}

impl fmt::Debug for BorrowedRegistryConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedRegistryConnection")
            .field("entry", &self.entry)
            .field("has_conn", &self.conn.is_some())
            .finish()
    }
}

impl BorrowedRegistryConnection {
    /// Access the borrowed SQLite connection.
    #[must_use]
    pub fn conn(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("BorrowedRegistryConnection always holds connection until drop")
    }

    #[must_use]
    pub fn store_id(&self) -> &str {
        self.entry.store_id()
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.entry.path()
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        self.entry.db_path()
    }

    #[must_use]
    pub fn durability(&self) -> &str {
        self.entry.durability()
    }
}

impl Drop for BorrowedRegistryConnection {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Ensure no stray transaction remains open before returning connection to registry.
            let mut should_retire = false;
            if !conn.is_autocommit()
                && (conn.execute_batch("ROLLBACK;").is_err() || !conn.is_autocommit())
            {
                should_retire = true;
            }
            if should_retire {
                drop(conn);
                retire_entry_after_drop(&self.entry);
            } else {
                let mut slot = self.entry.slot.lock().unwrap_or_else(|p| p.into_inner());
                slot.conn = Some(conn);
                slot.in_use = false;
                slot.owner_thread = None;
                self.entry.avail.notify_all();
            }
        }
        if std::process::id() == self.entry.creator_pid {
            release_registry_entry(&self.entry);
        }
    }
}

/// Safely borrow an open WAL connection for `(dev, ino)` while pinning its refcount and lock.
///
/// Returns `Ok(None)` if no live connection is registered for `(dev, ino)`. Blocks until any
/// active callback on another thread finishes; fails immediately with `HandleOwnershipViolation`
/// if invoked re-entrantly from the thread currently owning an active callback.
pub fn borrow_registry_connection(
    dev: u64,
    ino: u64,
) -> Result<Option<BorrowedRegistryConnection>> {
    borrow_registry_connection_with_mode(dev, ino, true)
}

/// Variant of [`borrow_registry_connection`] allowing non-blocking (`blocking = false`) checks.
pub fn borrow_registry_connection_with_mode(
    dev: u64,
    ino: u64,
    blocking: bool,
) -> Result<Option<BorrowedRegistryConnection>> {
    check_process_not_forked()?;
    let entry_opt = {
        let reg = REGISTRY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = reg.get(&(dev, ino)) {
            if entry.is_retired() {
                None
            } else {
                let mut rc = entry.refcount.lock().unwrap_or_else(|p| p.into_inner());
                *rc += 1;
                Some(Arc::clone(entry))
            }
        } else {
            None
        }
    };

    let Some(entry) = entry_opt else {
        return Ok(None);
    };

    let tid = thread::current().id();
    let mut slot = entry.slot.lock().unwrap_or_else(|p| p.into_inner());
    if slot.in_use {
        if slot.owner_thread == Some(tid) || !blocking {
            drop(slot);
            release_registry_entry(&entry);
            return Err(FsqliteError::handle_ownership_violation(
                "Connection is currently owned by an active callback in another thread or re-entrant call.",
            ));
        }
        slot = entry
            .avail
            .wait_while(slot, |s| s.in_use && !s.retired)
            .unwrap_or_else(|p| p.into_inner());
    }

    if slot.retired || slot.conn.is_none() {
        drop(slot);
        release_registry_entry(&entry);
        return Ok(None);
    }

    slot.in_use = true;
    slot.owner_thread = Some(tid);
    let conn = slot.conn.take();
    drop(slot);

    Ok(Some(BorrowedRegistryConnection { entry, conn }))
}

fn evict_from_registry(entry: &Arc<RegistryEntry>) {
    if entry.in_memory {
        return;
    }
    let mut reg = REGISTRY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(current) = reg.get(&entry.inode_key)
        && Arc::ptr_eq(current, entry)
    {
        reg.remove(&entry.inode_key);
    }
}

fn retire_entry_after_drop(entry: &Arc<RegistryEntry>) {
    {
        let mut slot = entry.slot.lock().unwrap_or_else(|p| p.into_inner());
        slot.retired = true;
        slot.in_use = false;
        slot.owner_thread = None;
        let _ = slot.conn.take();
        entry.avail.notify_all();
    }
    evict_from_registry(entry);
}

fn release_registry_entry(entry: &Arc<RegistryEntry>) {
    if check_process_not_forked().is_err() {
        return;
    }
    let should_close = {
        let mut reg = REGISTRY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut rc = entry.refcount.lock().unwrap_or_else(|p| p.into_inner());
        *rc = rc.saturating_sub(1);
        if *rc == 0 {
            if !entry.in_memory
                && let Some(current) = reg.get(&entry.inode_key)
                && Arc::ptr_eq(current, entry)
            {
                reg.remove(&entry.inode_key);
            }
            true
        } else {
            false
        }
    };

    if should_close {
        // Block teardown until any concurrent callback on another thread finishes (C8).
        let mut slot = entry.slot.lock().unwrap_or_else(|p| p.into_inner());
        slot = entry
            .avail
            .wait_while(slot, |s| s.in_use && !s.retired)
            .unwrap_or_else(|p| p.into_inner());
        if !slot.retired {
            slot.retired = true;
            let conn_opt = slot.conn.take();
            entry.avail.notify_all();
            drop(slot);
            if let Some(conn) = conn_opt {
                if !conn.is_autocommit() {
                    let _ = conn.execute_batch("ROLLBACK;");
                }
                drop(conn);
            }
        }
    }
}

/// Exclusive whole-callback lease on a [`RegistryEntry`]'s SQLite connection.
struct CallbackLease {
    entry: Arc<RegistryEntry>,
    conn: Option<Connection>,
    reset_query_only: bool,
}

impl CallbackLease {
    fn try_acquire(entry: &Arc<RegistryEntry>) -> Result<(Self, ThreadId)> {
        let tid = thread::current().id();
        let mut slot = entry.slot.lock().unwrap_or_else(|p| p.into_inner());
        if slot.in_use {
            return Err(FsqliteError::handle_ownership_violation(
                "Connection is currently owned by an active callback in another thread or a re-entrant call.",
            ));
        }
        if slot.retired || slot.conn.is_none() {
            return Err(FsqliteError::handle_ownership_violation(
                "Store connection was retired before callback started.",
            ));
        }
        slot.in_use = true;
        slot.owner_thread = Some(tid);
        let conn = slot.conn.take();
        Ok((
            Self {
                entry: Arc::clone(entry),
                conn,
                reset_query_only: false,
            },
            tid,
        ))
    }

    fn conn(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("CallbackLease holds Connection unless retired")
    }

    fn retire(&mut self) {
        if let Some(conn) = self.conn.take() {
            drop(conn);
        }
        retire_entry_after_drop(&self.entry);
    }

    /// Execute `ROLLBACK;` if SQLite still owns a transaction; retire/close if unconfirmed (`F3`).
    fn rollback_or_retire(&mut self) {
        let Some(conn) = self.conn.as_ref() else {
            return;
        };
        if conn.is_autocommit() {
            return;
        }
        if conn.execute_batch("ROLLBACK;").is_err() || !conn.is_autocommit() {
            self.retire();
        }
    }
}

impl Drop for CallbackLease {
    fn drop(&mut self) {
        self.rollback_or_retire();
        if self.reset_query_only
            && let Some(conn) = self.conn.as_ref()
            && exec_pragma_ignore_rows(conn, "PRAGMA query_only = OFF;").is_err()
        {
            self.retire();
        }
        if let Some(conn) = self.conn.take() {
            let mut slot = self.entry.slot.lock().unwrap_or_else(|p| p.into_inner());
            slot.conn = Some(conn);
            slot.in_use = false;
            slot.owner_thread = None;
            self.entry.avail.notify_all();
        }
    }
}

// ---------------------------------------------------------------------------
// Single-statement SQL scanner and guard (C3, C9, E2, E13, F5, F10)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlTokenKind {
    Word,
    Ident,
    StringLit,
    Semi,
    Eq,
    LParen,
    RParen,
    Dot,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct SqlToken<'a> {
    kind: SqlTokenKind,
    text: &'a str,
}

fn scan_sql_tokens(sql: &str) -> Result<Vec<SqlToken<'_>>> {
    let mut tokens = Vec::new();
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        let ch = sql[i..].chars().next().expect("i < n");
        let ch_len = ch.len_utf8();

        if ch.is_whitespace() {
            i += ch_len;
            continue;
        }
        // Line comment: -- ... \n
        if bytes[i] == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment: /* ... */
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let Some(rel_end) = sql[i + 2..].find("*/") else {
                return Err(FsqliteError::invalid_argument(
                    "Unterminated SQL block comment.",
                ));
            };
            i = i + 2 + rel_end + 2;
            continue;
        }
        // Single-quoted string literal (handles '' escapes)
        if bytes[i] == b'\'' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(SqlToken {
                kind: SqlTokenKind::StringLit,
                text: &sql[start..i],
            });
            continue;
        }
        // Double-quoted identifier (handles "" escapes)
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(SqlToken {
                kind: SqlTokenKind::Ident,
                text: &sql[start..i],
            });
            continue;
        }
        // Backtick-quoted identifier (handles `` escapes)
        if bytes[i] == b'`' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'`' {
                    if i + 1 < n && bytes[i + 1] == b'`' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(SqlToken {
                kind: SqlTokenKind::Ident,
                text: &sql[start..i],
            });
            continue;
        }
        // Bracket-quoted identifier: [...]
        if bytes[i] == b'[' {
            let start = i;
            i = match sql[i + 1..].find(']') {
                Some(rel_end) => i + 1 + rel_end + 1,
                None => n,
            };
            tokens.push(SqlToken {
                kind: SqlTokenKind::Ident,
                text: &sql[start..i],
            });
            continue;
        }
        // Hex blob literal: X'...' / x'...'
        if matches!(bytes[i], b'X' | b'x') && i + 1 < n && bytes[i + 1] == b'\'' {
            let start = i;
            i += 2;
            while i < n {
                if bytes[i] == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(SqlToken {
                kind: SqlTokenKind::StringLit,
                text: &sql[start..i],
            });
            continue;
        }
        // Statement separator & punctuation
        match bytes[i] {
            b';' => {
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Semi,
                    text: ";",
                });
                i += 1;
                continue;
            }
            b'=' => {
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Eq,
                    text: "=",
                });
                i += 1;
                continue;
            }
            b'(' => {
                tokens.push(SqlToken {
                    kind: SqlTokenKind::LParen,
                    text: "(",
                });
                i += 1;
                continue;
            }
            b')' => {
                tokens.push(SqlToken {
                    kind: SqlTokenKind::RParen,
                    text: ")",
                });
                i += 1;
                continue;
            }
            b'.' => {
                tokens.push(SqlToken {
                    kind: SqlTokenKind::Dot,
                    text: ".",
                });
                i += 1;
                continue;
            }
            _ => {}
        }
        // Unquoted SQL keyword / identifier
        if ch.is_alphabetic() || ch == '_' {
            let start = i;
            i += ch_len;
            while i < n {
                let next = sql[i..].chars().next().expect("i < n");
                if next.is_alphanumeric() || next == '_' || next == '$' {
                    i += next.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(SqlToken {
                kind: SqlTokenKind::Word,
                text: &sql[start..i],
            });
            continue;
        }
        // Other punctuation / numbers / operators
        let start = i;
        i += ch_len;
        tokens.push(SqlToken {
            kind: SqlTokenKind::Other,
            text: &sql[start..i],
        });
    }

    Ok(tokens)
}

fn unquote_ident(tok: SqlToken<'_>) -> String {
    let text = tok.text;
    if tok.kind == SqlTokenKind::Ident && text.len() >= 2 {
        if text.starts_with('"') && text.ends_with('"') {
            return text[1..text.len() - 1].replace("\"\"", "\"");
        }
        if text.starts_with('`') && text.ends_with('`') {
            return text[1..text.len() - 1].replace("``", "`");
        }
        if text.starts_with('[') && text.ends_with(']') {
            return text[1..text.len() - 1].to_owned();
        }
    }
    text.to_owned()
}

fn check_readtx_pragma(tokens: &[SqlToken<'_>]) -> Result<()> {
    let body = if tokens.last().is_some_and(|t| t.kind == SqlTokenKind::Semi) {
        &tokens[1..tokens.len() - 1]
    } else {
        &tokens[1..]
    };
    if body.is_empty() {
        return Err(FsqliteError::read_only_transaction(
            "Incomplete PRAGMA statement inside read-only transaction.",
        ));
    }

    let idx = if body.len() >= 3 && body[1].kind == SqlTokenKind::Dot {
        2
    } else {
        0
    };
    if idx >= body.len() {
        return Err(FsqliteError::read_only_transaction(
            "Malformed PRAGMA statement inside read-only transaction.",
        ));
    }
    let pragma_name = unquote_ident(body[idx]).to_ascii_lowercase();
    let rest = &body[idx + 1..];

    if READTX_ALWAYS_FORBIDDEN_PRAGMAS.contains(&pragma_name.as_str()) {
        return Err(FsqliteError::read_only_transaction(format!(
            "Mutating/maintenance PRAGMA {pragma_name:?} is forbidden inside ReadTx."
        )));
    }
    if rest.iter().any(|t| t.kind == SqlTokenKind::Eq) {
        return Err(FsqliteError::read_only_transaction(format!(
            "Mutating PRAGMA {pragma_name:?} assignment is forbidden inside ReadTx."
        )));
    }
    if rest.iter().any(|t| t.kind == SqlTokenKind::LParen)
        && !READTX_ALLOWED_ARG_PRAGMAS.contains(&pragma_name.as_str())
    {
        return Err(FsqliteError::read_only_transaction(format!(
            "Mutating PRAGMA {pragma_name:?}(...) call is forbidden inside ReadTx."
        )));
    }
    Ok(())
}

fn is_create_trigger(tokens: &[SqlToken<'_>]) -> bool {
    if tokens.len() < 2
        || tokens[0].kind != SqlTokenKind::Word
        || !tokens[0].text.eq_ignore_ascii_case("CREATE")
    {
        return false;
    }
    if tokens[1].kind == SqlTokenKind::Word && tokens[1].text.eq_ignore_ascii_case("TRIGGER") {
        return true;
    }
    tokens.len() >= 3
        && tokens[1].kind == SqlTokenKind::Word
        && (tokens[1].text.eq_ignore_ascii_case("TEMP")
            || tokens[1].text.eq_ignore_ascii_case("TEMPORARY"))
        && tokens[2].kind == SqlTokenKind::Word
        && tokens[2].text.eq_ignore_ascii_case("TRIGGER")
}

fn assert_single_statement(tokens: &[SqlToken<'_>]) -> Result<()> {
    if tokens[0].kind == SqlTokenKind::Semi {
        return Err(FsqliteError::invalid_argument(
            "Empty leading SQL statement before semicolon.",
        ));
    }

    if !is_create_trigger(tokens) {
        for (pos, tok) in tokens.iter().enumerate() {
            if tok.kind == SqlTokenKind::Semi && pos != tokens.len() - 1 {
                return Err(FsqliteError::invalid_argument(
                    "Multi-statement SQL is forbidden inside guarded transactions.",
                ));
            }
        }
        return Ok(());
    }

    // Single CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN <stmt>; ... END [;]
    let mut in_body = false;
    let mut body_ended = false;
    let mut paren_depth: usize = 0;
    let mut case_depth: usize = 0;
    let n = tokens.len();

    for (pos, tok) in tokens.iter().enumerate() {
        if body_ended {
            if tok.kind == SqlTokenKind::Semi && pos == n - 1 {
                return Ok(());
            }
            return Err(FsqliteError::invalid_argument(
                "Multi-statement SQL is forbidden inside guarded transactions.",
            ));
        }

        match tok.kind {
            SqlTokenKind::LParen => {
                paren_depth += 1;
                continue;
            }
            SqlTokenKind::RParen => {
                paren_depth = paren_depth.saturating_sub(1);
                continue;
            }
            _ => {}
        }

        if !in_body {
            if tok.kind == SqlTokenKind::Semi {
                return Err(FsqliteError::invalid_argument(
                    "Multi-statement SQL is forbidden inside guarded transactions.",
                ));
            }
            if paren_depth == 0
                && tok.kind == SqlTokenKind::Word
                && tok.text.eq_ignore_ascii_case("BEGIN")
            {
                in_body = true;
            }
            continue;
        }

        if tok.kind == SqlTokenKind::Word {
            if tok.text.eq_ignore_ascii_case("CASE") {
                case_depth += 1;
            } else if tok.text.eq_ignore_ascii_case("END") {
                if case_depth > 0 {
                    case_depth -= 1;
                } else if paren_depth == 0 {
                    in_body = false;
                    body_ended = true;
                }
            }
        }
    }

    Ok(())
}

/// Validate a single guarded SQL statement **BEFORE** execution on SQLite (`F5`, `F10`, `E13`, `C9`).
///
/// - Rejects NUL bytes, empty SQL, unterminated block comments, and multi-statement SQL with
///   `InvalidArgument` (allowing semicolons strictly inside literals, quoted identifiers,
///   comments, or a single `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ... END` body).
/// - Rejects `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, and `RELEASE`
///   with `InvalidArgument`.
/// - When `read_only` is `true`, rejects mutating DML/DDL keywords and mutating `PRAGMA`
///   statements (including `PRAGMA query_only = OFF`) with `ReadOnlyTransaction`.
///
/// Returns `Ok(sql)` on success.
pub fn validate_guarded_sql(sql: &str, read_only: bool) -> Result<&str> {
    if sql.contains('\0') {
        return Err(FsqliteError::invalid_argument(
            "NUL byte is forbidden inside guarded SQL statements.",
        ));
    }

    let tokens = scan_sql_tokens(sql)?;
    if tokens.is_empty() {
        return Err(FsqliteError::invalid_argument(
            "Empty SQL statement is forbidden inside guarded transactions.",
        ));
    }

    assert_single_statement(&tokens)?;

    let leading = if tokens[0].kind == SqlTokenKind::Word {
        tokens[0].text.to_ascii_uppercase()
    } else {
        String::new()
    };

    if FORBIDDEN_TX_KEYWORDS.contains(&leading.as_str()) {
        return Err(FsqliteError::invalid_argument(format!(
            "SQL statement starting with {leading:?} is forbidden inside guarded transactions."
        )));
    }

    if read_only {
        if READTX_MUTATING_KEYWORDS.contains(&leading.as_str()) {
            return Err(FsqliteError::read_only_transaction(format!(
                "Mutating SQL statement {leading:?} is forbidden inside ReadTx."
            )));
        }
        if leading == "PRAGMA" {
            check_readtx_pragma(&tokens)?;
        }
    }

    Ok(sql)
}

// ---------------------------------------------------------------------------
// Guarded QueryResult, ReadTx, and Tx (ZERO raw Connection or execute_batch)
// ---------------------------------------------------------------------------

/// Eagerly materialized result of one guarded SQL statement.
///
/// Holds ZERO references to the underlying `rusqlite::Connection` or `rusqlite::Statement`.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryResult {
    pub rows: Vec<Vec<SqlValue>>,
    pub columns: Vec<String>,
    pub rowcount: usize,
    pub last_insert_rowid: Option<i64>,
}

impl QueryResult {
    #[must_use]
    pub fn rows(&self) -> &[Vec<SqlValue>] {
        &self.rows
    }

    #[must_use]
    pub fn first_row(&self) -> Option<&[SqlValue]> {
        self.rows.first().map(Vec::as_slice)
    }

    #[must_use]
    pub fn scalar(&self) -> Option<&SqlValue> {
        self.rows.first().and_then(|row| row.first())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

fn execute_single_statement<P: Params>(
    conn: &Connection,
    sql: &str,
    params: P,
) -> std::result::Result<QueryResult, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let col_count = stmt.column_count();
    if col_count > 0 {
        let columns: Vec<String> = stmt.column_names().map(str::to_owned).collect();
        let mut cursor = stmt.query(params)?;
        let mut rows = Vec::new();
        while let Some(row) = cursor.next()? {
            let mut vals = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                vals.push(row.get::<_, SqlValue>(idx)?);
            }
            rows.push(vals);
        }
        let changes = usize::try_from(conn.changes()).unwrap_or(0);
        Ok(QueryResult {
            rows,
            columns,
            rowcount: changes,
            last_insert_rowid: None,
        })
    } else {
        let rowcount = stmt.execute(params)?;
        let last_rowid = conn.last_insert_rowid();
        Ok(QueryResult {
            rows: Vec::new(),
            columns: Vec::new(),
            rowcount,
            last_insert_rowid: if last_rowid != 0 {
                Some(last_rowid)
            } else {
                None
            },
        })
    }
}

/// Guarded read-only transaction handle passed to `read()`, `read_latest()`, and
/// `read_only_guest()`.
///
/// - Never exposes `rusqlite::Connection` or `execute_batch()`.
/// - Checks `!conn.is_autocommit()` before every statement, on error, and before callback return
///   (`E2`).
/// - Rejects mutating DML/DDL/PRAGMA statements with `ReadOnlyTransaction` (`C9`).
pub struct ReadTx<'a> {
    conn: &'a Connection,
    owner_thread: ThreadId,
    creator_pid: u32,
    invalidated: bool,
    closed: bool,
}

impl fmt::Debug for ReadTx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadTx")
            .field("owner_thread", &self.owner_thread)
            .field("creator_pid", &self.creator_pid)
            .field("invalidated", &self.invalidated)
            .field("closed", &self.closed)
            .finish()
    }
}

impl<'a> ReadTx<'a> {
    pub(crate) fn new(conn: &'a Connection, owner_thread: ThreadId) -> Self {
        Self {
            conn,
            owner_thread,
            creator_pid: std::process::id(),
            invalidated: false,
            closed: false,
        }
    }

    pub(crate) fn is_invalidated(&self) -> bool {
        self.invalidated
    }

    pub(crate) fn is_autocommit(&self) -> bool {
        self.conn.is_autocommit()
    }

    pub(crate) fn mark_closed(&mut self) {
        self.closed = true;
    }

    fn assert_active(&mut self) -> Result<()> {
        let cur_pid = std::process::id();
        if cur_pid != self.creator_pid {
            return Err(FsqliteError::handle_ownership_violation(
                "ReadTx handle cannot be used across fork().",
            )
            .with_detail("creator_pid", Value::Number(self.creator_pid.into()))
            .with_detail("current_pid", Value::Number(cur_pid.into())));
        }
        check_process_not_forked()?;
        if thread::current().id() != self.owner_thread {
            return Err(FsqliteError::handle_ownership_violation(
                "ReadTx handle is owned exclusively by the invoking callback thread.",
            ));
        }
        if self.closed || self.invalidated {
            return Err(FsqliteError::transaction_aborted(
                "ReadTx handle has been invalidated or closed; cannot execute SQL.",
            ));
        }
        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned read transaction; ReadTx permanently invalidated.",
            ));
        }
        Ok(())
    }

    /// Validate and execute one read-only SQL statement, returning an owned [`QueryResult`].
    pub fn execute<P: Params>(&mut self, sql: &str, params: P) -> Result<QueryResult> {
        self.assert_active()?;
        let valid_sql = validate_guarded_sql(sql, true)?;
        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned read transaction before execution.",
            ));
        }

        let res = match execute_single_statement(self.conn, valid_sql, params) {
            Ok(r) => r,
            Err(err) => {
                if self.conn.is_autocommit() {
                    self.invalidated = true;
                }
                return Err(map_readtx_sqlite_error(&err, "SQLite error inside ReadTx"));
            }
        };

        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned read transaction during statement execution.",
            ));
        }
        Ok(res)
    }

    /// Execute one read-only SQL statement and return all rows as owned `Value` vectors.
    pub fn query_rows<P: Params>(&mut self, sql: &str, params: P) -> Result<Vec<Vec<SqlValue>>> {
        Ok(self.execute(sql, params)?.rows)
    }

    /// Execute one read-only SQL statement and return the first row, or `None`.
    pub fn query_row<P: Params>(&mut self, sql: &str, params: P) -> Result<Option<Vec<SqlValue>>> {
        Ok(self.execute(sql, params)?.rows.into_iter().next())
    }

    /// Execute one read-only SQL statement and return the first column of the first row, or `None`.
    pub fn scalar<P: Params>(&mut self, sql: &str, params: P) -> Result<Option<SqlValue>> {
        Ok(self
            .execute(sql, params)?
            .rows
            .into_iter()
            .next()
            .and_then(|row| row.into_iter().next()))
    }
}

/// Guarded write transaction handle passed to `write()` and `write_retryable()`.
///
/// - Never exposes `rusqlite::Connection` or `execute_batch()`.
/// - Checks `!conn.is_autocommit()` BEFORE every statement, on error, and before commit (`C3`,
///   `E13`), permanently invalidating itself if SQLite rolled back the owned transaction (such as
///   `INSERT OR ROLLBACK` or a `RAISE(ROLLBACK)` trigger).
pub struct Tx<'a> {
    conn: &'a Connection,
    owner_thread: ThreadId,
    creator_pid: u32,
    invalidated: bool,
    closed: bool,
}

impl fmt::Debug for Tx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tx")
            .field("owner_thread", &self.owner_thread)
            .field("creator_pid", &self.creator_pid)
            .field("invalidated", &self.invalidated)
            .field("closed", &self.closed)
            .finish()
    }
}

impl<'a> Tx<'a> {
    pub(crate) fn new(conn: &'a Connection, owner_thread: ThreadId) -> Self {
        Self {
            conn,
            owner_thread,
            creator_pid: std::process::id(),
            invalidated: false,
            closed: false,
        }
    }

    pub(crate) fn is_invalidated(&self) -> bool {
        self.invalidated
    }

    pub(crate) fn mark_closed(&mut self) {
        self.closed = true;
    }

    fn assert_active(&mut self) -> Result<()> {
        let cur_pid = std::process::id();
        if cur_pid != self.creator_pid {
            return Err(FsqliteError::handle_ownership_violation(
                "Tx handle cannot be used across fork().",
            )
            .with_detail("creator_pid", Value::Number(self.creator_pid.into()))
            .with_detail("current_pid", Value::Number(cur_pid.into())));
        }
        check_process_not_forked()?;
        if thread::current().id() != self.owner_thread {
            return Err(FsqliteError::handle_ownership_violation(
                "Tx handle is owned exclusively by the invoking callback thread.",
            ));
        }
        if self.closed || self.invalidated {
            return Err(FsqliteError::transaction_aborted(
                "Tx handle has been permanently invalidated or closed; cannot execute SQL.",
            ));
        }
        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned write transaction; Tx permanently invalidated.",
            ));
        }
        Ok(())
    }

    /// Validate and execute one SQL statement inside the active write transaction.
    pub fn execute<P: Params>(&mut self, sql: &str, params: P) -> Result<QueryResult> {
        self.assert_active()?;
        let valid_sql = validate_guarded_sql(sql, false)?;
        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned write transaction before execution.",
            ));
        }

        let res = match execute_single_statement(self.conn, valid_sql, params) {
            Ok(r) => r,
            Err(err) => {
                if self.conn.is_autocommit() {
                    self.invalidated = true;
                }
                return Err(map_tx_sqlite_error(&err, "SQLite error inside Tx"));
            }
        };

        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned write transaction during statement execution.",
            ));
        }
        Ok(res)
    }

    /// Validate and execute one parameterized SQL statement across an iterator of parameter sets.
    pub fn execute_many<P, I>(&mut self, sql: &str, param_sets: I) -> Result<usize>
    where
        P: Params,
        I: IntoIterator<Item = P>,
    {
        self.assert_active()?;
        let valid_sql = validate_guarded_sql(sql, false)?;
        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned write transaction before execute_many.",
            ));
        }

        let mut total_changes = 0usize;
        let mut stmt = match self.conn.prepare(valid_sql) {
            Ok(s) => s,
            Err(err) => {
                if self.conn.is_autocommit() {
                    self.invalidated = true;
                }
                return Err(map_tx_sqlite_error(
                    &err,
                    "SQLite error preparing execute_many",
                ));
            }
        };

        for params in param_sets {
            if self.conn.is_autocommit() {
                self.invalidated = true;
                return Err(FsqliteError::transaction_aborted(
                    "SQLite terminated the owned write transaction during execute_many.",
                ));
            }
            match stmt.execute(params) {
                Ok(n) => total_changes = total_changes.saturating_add(n),
                Err(err) => {
                    if self.conn.is_autocommit() {
                        self.invalidated = true;
                    }
                    return Err(map_tx_sqlite_error(
                        &err,
                        "SQLite error during execute_many",
                    ));
                }
            }
        }

        if self.conn.is_autocommit() {
            self.invalidated = true;
            return Err(FsqliteError::transaction_aborted(
                "SQLite terminated the owned write transaction during execute_many.",
            ));
        }
        Ok(total_changes)
    }

    /// Execute one SQL statement and return all rows as owned `Value` vectors.
    pub fn query_rows<P: Params>(&mut self, sql: &str, params: P) -> Result<Vec<Vec<SqlValue>>> {
        Ok(self.execute(sql, params)?.rows)
    }

    /// Execute one SQL statement and return the first row, or `None`.
    pub fn query_row<P: Params>(&mut self, sql: &str, params: P) -> Result<Option<Vec<SqlValue>>> {
        Ok(self.execute(sql, params)?.rows.into_iter().next())
    }

    /// Execute one SQL statement and return the first column of the first row, or `None`.
    pub fn scalar<P: Params>(&mut self, sql: &str, params: P) -> Result<Option<SqlValue>> {
        Ok(self
            .execute(sql, params)?
            .rows
            .into_iter()
            .next()
            .and_then(|row| row.into_iter().next()))
    }
}

// ---------------------------------------------------------------------------
// Structured operation results matching conformance/schemas/cli-envelopes.json
// ---------------------------------------------------------------------------

/// Result of `PRAGMA wal_checkpoint(TRUNCATE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointResult {
    pub busy: i64,
    pub log: i64,
    pub checkpointed: i64,
}

impl CheckpointResult {
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(3);
        obj.insert("busy".to_owned(), Value::Number(self.busy.into()));
        obj.insert("log".to_owned(), Value::Number(self.log.into()));
        obj.insert(
            "checkpointed".to_owned(),
            Value::Number(self.checkpointed.into()),
        );
        Value::Object(obj)
    }
}

/// Options for [`LocalStore::compact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactOptions {
    pub vacuum: bool,
    pub lock_timeout_ms: u64,
}

impl Default for CompactOptions {
    fn default() -> Self {
        Self {
            vacuum: false,
            lock_timeout_ms: DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
        }
    }
}

/// Result of [`LocalStore::compact`] matching `conformance/schemas/cli-envelopes.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactResult {
    pub vacuum: bool,
    pub optimize_ran: bool,
    pub checkpoint: CheckpointResult,
    pub checkpoint_complete: bool,
    pub db_bytes: u64,
    pub wal_bytes: u64,
    pub epoch_rotated: bool,
    pub vacuum_state: i64,
}

impl CompactResult {
    /// Serialize to the exact 8-key `compact` JSON object in `cli-envelopes.json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(8);
        obj.insert("vacuum".to_owned(), Value::Bool(self.vacuum));
        obj.insert("optimize_ran".to_owned(), Value::Bool(self.optimize_ran));
        obj.insert("checkpoint".to_owned(), self.checkpoint.to_json_value());
        obj.insert(
            "checkpoint_complete".to_owned(),
            Value::Bool(self.checkpoint_complete),
        );
        obj.insert("db_bytes".to_owned(), Value::Number(self.db_bytes.into()));
        obj.insert("wal_bytes".to_owned(), Value::Number(self.wal_bytes.into()));
        obj.insert("epoch_rotated".to_owned(), Value::Bool(self.epoch_rotated));
        obj.insert(
            "vacuum_state".to_owned(),
            Value::Number(self.vacuum_state.into()),
        );
        Value::Object(obj)
    }
}

/// Result of `seal(dest)` matching `conformance/schemas/cli-envelopes.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealResult {
    pub dest: String,
    pub export_scope: String,
    pub has_external_blobs: bool,
    pub bytes: u64,
    pub foreign_key_violations: usize,
    pub warnings: Vec<String>,
}

impl SealResult {
    /// Serialize to the exact 6-key `seal` JSON object in `cli-envelopes.json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(6);
        obj.insert("dest".to_owned(), Value::String(self.dest.clone()));
        obj.insert(
            "export_scope".to_owned(),
            Value::String(self.export_scope.clone()),
        );
        obj.insert(
            "has_external_blobs".to_owned(),
            Value::Bool(self.has_external_blobs),
        );
        obj.insert("bytes".to_owned(), Value::Number(self.bytes.into()));
        obj.insert(
            "foreign_key_violations".to_owned(),
            Value::Number((self.foreign_key_violations as u64).into()),
        );
        obj.insert(
            "warnings".to_owned(),
            Value::Array(self.warnings.iter().cloned().map(Value::String).collect()),
        );
        Value::Object(obj)
    }
}

// ---------------------------------------------------------------------------
// Options and injectable hooks
// ---------------------------------------------------------------------------

/// Options for [`init_wal_store`], [`open_wal_store`], and [`open_or_create_wal_store`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalOpenOptions {
    pub durability: String,
    pub blobs_mode: String,
    pub schema_version: Option<i32>,
    pub exist_ok: bool,
    pub allow_private_fallback: bool,
    pub allow_memory_fallback: bool,
    pub busy_timeout_ms: u64,
    pub init_lock_timeout_ms: u64,
    pub write_acquire_deadline_ms: u64,
    pub sqlite_version_override: Option<(u32, u32, u32)>,
    pub attested_backport: bool,
}

impl Default for WalOpenOptions {
    fn default() -> Self {
        Self {
            durability: "authoritative".to_owned(),
            blobs_mode: "none".to_owned(),
            schema_version: None,
            exist_ok: false,
            allow_private_fallback: false,
            allow_memory_fallback: false,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
            init_lock_timeout_ms: DEFAULT_INIT_LOCK_TIMEOUT_MS,
            write_acquire_deadline_ms: DEFAULT_WRITE_ACQUIRE_DEADLINE_MS,
            sqlite_version_override: None,
            attested_backport: false,
        }
    }
}

impl WalOpenOptions {
    #[must_use]
    pub fn with_durability(mut self, durability: impl Into<String>) -> Self {
        self.durability = durability.into();
        self
    }

    #[must_use]
    pub fn with_blobs_mode(mut self, blobs_mode: impl Into<String>) -> Self {
        self.blobs_mode = blobs_mode.into();
        self
    }

    #[must_use]
    pub fn with_schema_version(mut self, schema_version: Option<i32>) -> Self {
        self.schema_version = schema_version;
        self
    }

    #[must_use]
    pub fn with_exist_ok(mut self, exist_ok: bool) -> Self {
        self.exist_ok = exist_ok;
        self
    }

    #[must_use]
    pub fn with_allow_private_fallback(mut self, allow: bool) -> Self {
        self.allow_private_fallback = allow;
        self
    }

    #[must_use]
    pub fn with_allow_memory_fallback(mut self, allow: bool) -> Self {
        self.allow_memory_fallback = allow;
        self
    }

    #[must_use]
    pub fn with_busy_timeout_ms(mut self, ms: u64) -> Self {
        self.busy_timeout_ms = ms;
        self
    }

    #[must_use]
    pub fn with_init_lock_timeout_ms(mut self, ms: u64) -> Self {
        self.init_lock_timeout_ms = ms;
        self
    }

    #[must_use]
    pub fn with_write_acquire_deadline_ms(mut self, ms: u64) -> Self {
        self.write_acquire_deadline_ms = ms;
        self
    }

    #[must_use]
    pub fn with_sqlite_version_override(mut self, version: Option<(u32, u32, u32)>) -> Self {
        self.sqlite_version_override = version;
        self
    }

    #[must_use]
    pub fn with_attested_backport(mut self, attested: bool) -> Self {
        self.attested_backport = attested;
        self
    }
}

/// Options controlling [`LocalStore::write_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOptions {
    pub bump_revision: bool,
    pub acquire_deadline_ms: Option<u64>,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            bump_revision: true,
            acquire_deadline_ms: None,
        }
    }
}

/// Options controlling [`LocalStore::write_retryable_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteRetryableOptions {
    pub max_retries: u32,
    pub bump_revision: bool,
    pub acquire_deadline_ms: Option<u64>,
}

impl Default for WriteRetryableOptions {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_WRITE_RETRY_MAX,
            bump_revision: true,
            acquire_deadline_ms: None,
        }
    }
}

pub type MountResolverFn = Arc<dyn Fn(&Path) -> Result<MountInfo> + Send + Sync>;
pub type SyncPathFn = Arc<dyn Fn(&Path) -> Result<()> + Send + Sync>;
pub type LinkPathFn = Arc<dyn Fn(&Path, &Path) -> std::io::Result<()> + Send + Sync>;

/// Injectable OS hooks for deterministic testing and fault injection on WAL operations.
#[derive(Clone, Default)]
pub struct WalHooks {
    pub mount_resolver: Option<MountResolverFn>,
    pub env: Option<HashMap<String, String>>,
    pub sync_file_fn: Option<SyncPathFn>,
    pub sync_dir_fn: Option<SyncPathFn>,
    pub link_fn: Option<LinkPathFn>,
}

impl fmt::Debug for WalHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalHooks")
            .field("mount_resolver", &self.mount_resolver.is_some())
            .field("env", &self.env.is_some())
            .field("sync_file_fn", &self.sync_file_fn.is_some())
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .field("link_fn", &self.link_fn.is_some())
            .finish()
    }
}

impl WalHooks {
    fn resolve_mount(&self, path: &Path) -> Result<MountInfo> {
        match &self.mount_resolver {
            Some(f) => f(path),
            None => default_resolve_mount(path),
        }
    }

    fn sync_file(&self, path: &Path) -> Result<()> {
        match &self.sync_file_fn {
            Some(f) => f(path),
            None => default_sync_file(path),
        }
    }

    fn sync_dir(&self, path: &Path) -> Result<()> {
        match &self.sync_dir_fn {
            Some(f) => f(path),
            None => default_sync_dir(path),
        }
    }

    fn link(&self, src: &Path, dst: &Path) -> std::io::Result<()> {
        match &self.link_fn {
            Some(f) => f(src, dst),
            None => fs::hard_link(src, dst),
        }
    }
}

// ---------------------------------------------------------------------------
// Internal SQLite setup, URI encoding, and verification helpers
// ---------------------------------------------------------------------------

pub(crate) fn enable_defensive_mode(conn: &Connection) {
    let _ = conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true);
}

pub(crate) fn exec_pragma_ignore_rows(
    conn: &Connection,
    sql: &str,
) -> std::result::Result<(), rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    if stmt.column_count() > 0 {
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    } else {
        stmt.execute([])?;
    }
    Ok(())
}

pub(crate) fn percent_encode_sqlite_uri_path(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = path.as_os_str().as_bytes();
    let mut out = String::with_capacity(bytes.len() + 16);
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

pub(crate) fn path_lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Resolve the parent directory of `path` to its canonical OS path (so macOS `/var` -> `/private/var`
/// and `/tmp` -> `/private/tmp` symlinks do not trigger `SQLITE_CANTOPEN_SYMLINK`) while keeping
/// the final filename un-followed so `SQLITE_OPEN_NOFOLLOW` strictly rejects leaf symlinks.
pub(crate) fn sqlite_open_path_nofollow(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(FsqliteError::io_error(format!(
                "Refusing to open symlinked SQLite database file: {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to lstat SQLite path {}", path.display()),
            ));
        }
    }
    let Some(parent) = path.parent() else {
        return Ok(path.to_path_buf());
    };
    let Some(file_name) = path.file_name() else {
        return Ok(path.to_path_buf());
    };
    let canon_parent = if parent.as_os_str().is_empty() {
        fs::canonicalize(".").map_err(|err| {
            FsqliteError::from_io_error(err, "Failed to canonicalize current directory")
        })?
    } else {
        fs::canonicalize(parent).map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to canonicalize parent directory {}",
                    parent.display()
                ),
            )
        })?
    };
    Ok(canon_parent.join(file_name))
}

pub(crate) fn absolutize_path(path: &Path) -> Result<PathBuf> {
    let base = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| FsqliteError::from_io_error(err, "Failed to read current directory"))?
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    Ok(out)
}

fn apply_wal_pragmas(
    conn: &Connection,
    durability: &str,
    busy_timeout_ms: u64,
    in_memory: bool,
) -> Result<()> {
    enable_defensive_mode(conn);
    if !in_memory {
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(|err| {
                FsqliteError::io_error(format!("Failed to enable SQLite WAL journal_mode: {err}"))
                    .with_details(sqlite_error_details(&err))
            })?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(FsqliteError::io_error(format!(
                "Failed to enable SQLite WAL journal_mode (got {mode:?})."
            )));
        }
    }

    let sync_mode = if durability == "authoritative" {
        "FULL"
    } else {
        "NORMAL"
    };
    exec_pragma_ignore_rows(conn, &format!("PRAGMA synchronous = {sync_mode};")).map_err(
        |err| {
            FsqliteError::io_error(format!("Failed setting PRAGMA synchronous: {err}"))
                .with_details(sqlite_error_details(&err))
        },
    )?;

    #[cfg(target_os = "macos")]
    if !in_memory && durability == "authoritative" {
        exec_pragma_ignore_rows(conn, "PRAGMA fullfsync = ON;").map_err(|err| {
            FsqliteError::io_error(format!("Failed setting Darwin PRAGMA fullfsync: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
    }

    exec_pragma_ignore_rows(conn, &format!("PRAGMA busy_timeout = {busy_timeout_ms};")).map_err(
        |err| {
            FsqliteError::io_error(format!("Failed setting PRAGMA busy_timeout: {err}"))
                .with_details(sqlite_error_details(&err))
        },
    )?;
    exec_pragma_ignore_rows(conn, "PRAGMA foreign_keys = ON;").map_err(|err| {
        FsqliteError::io_error(format!("Failed setting PRAGMA foreign_keys: {err}"))
            .with_details(sqlite_error_details(&err))
    })?;
    exec_pragma_ignore_rows(conn, "PRAGMA temp_store = MEMORY;").map_err(|err| {
        FsqliteError::io_error(format!("Failed setting PRAGMA temp_store: {err}"))
            .with_details(sqlite_error_details(&err))
    })?;

    if !in_memory {
        exec_pragma_ignore_rows(
            conn,
            &format!("PRAGMA wal_autocheckpoint = {DEFAULT_WAL_AUTOCHECKPOINT};"),
        )
        .map_err(|err| {
            FsqliteError::io_error(format!("Failed setting PRAGMA wal_autocheckpoint: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        exec_pragma_ignore_rows(
            conn,
            &format!("PRAGMA journal_size_limit = {DEFAULT_JOURNAL_SIZE_LIMIT};"),
        )
        .map_err(|err| {
            FsqliteError::io_error(format!("Failed setting PRAGMA journal_size_limit: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
    }

    Ok(())
}

pub(crate) fn read_user_version(conn: &Connection) -> Result<i32> {
    let val: i64 = conn
        .query_row("PRAGMA user_version;", [], |row| row.get(0))
        .map_err(|err| {
            if is_sqlite_ioerr(&err) {
                FsqliteError::io_error(format!("Failed reading PRAGMA user_version: {err}"))
                    .with_details(sqlite_error_details(&err))
            } else {
                FsqliteError::corrupt_store(format!("Failed reading PRAGMA user_version: {err}"))
                    .with_details(sqlite_error_details(&err))
            }
        })?;
    i32::try_from(val).map_err(|_| {
        FsqliteError::corrupt_store(format!(
            "PRAGMA user_version {val} out of signed 32-bit range."
        ))
    })
}

fn read_revision_tuple(conn: &Connection) -> Result<(String, i64, i64)> {
    let row = conn.query_row(
        "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;",
        [],
        |r| {
            Ok((
                r.get::<_, SqlValue>(0)?,
                r.get::<_, SqlValue>(1)?,
                r.get::<_, SqlValue>(2)?,
            ))
        },
    );
    let (epoch_v, rev_v, vac_v) = match row {
        Ok(t) => t,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            return Err(FsqliteError::corrupt_store(
                "fsqlite_revision row id=1 is missing.",
            ));
        }
        Err(err) => {
            if is_sqlite_ioerr(&err) {
                return Err(FsqliteError::io_error(format!(
                    "SQLite I/O error reading fsqlite_revision: {err}"
                ))
                .with_details(sqlite_error_details(&err)));
            }
            return Err(FsqliteError::corrupt_store(format!(
                "Failed reading fsqlite_revision: {err}"
            ))
            .with_details(sqlite_error_details(&err)));
        }
    };

    let SqlValue::Text(epoch) = epoch_v else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_revision.epoch (expected TEXT UUIDv4).",
        ));
    };
    if !is_valid_uuidv4(&epoch) {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.epoch (expected UUIDv4): {epoch:?}."
        )));
    }
    let SqlValue::Integer(rev) = rev_v else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_revision.revision (expected INTEGER).",
        ));
    };
    if rev < 0 {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.revision: {rev}."
        )));
    }
    let SqlValue::Integer(vac_state) = vac_v else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_revision.vacuum_state (expected INTEGER).",
        ));
    };
    if vac_state != 0 && vac_state != 1 {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.vacuum_state: {vac_state}."
        )));
    }
    Ok((epoch, rev, vac_state))
}

fn verify_wal_database_metadata(
    conn: &Connection,
    expected_store_id: &str,
    expected_blobs_mode: &str,
    expected_schema_version: Option<i32>,
    require_exact_schema_version: bool,
    require_quick_check: bool,
) -> Result<i32> {
    let app_id: i64 = conn
        .query_row("PRAGMA application_id;", [], |r| r.get(0))
        .map_err(|err| classify_verify_sqlite_err(&err, "Failed reading PRAGMA application_id"))?;
    if app_id != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "SQLite PRAGMA application_id mismatch: expected {APP_ID}, got {app_id}."
        )));
    }

    if require_quick_check {
        let mut stmt = conn
            .prepare("PRAGMA quick_check;")
            .map_err(|err| classify_verify_sqlite_err(&err, "PRAGMA quick_check prepare failed"))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| classify_verify_sqlite_err(&err, "PRAGMA quick_check query failed"))?;
        let mut results = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|err| classify_verify_sqlite_err(&err, "PRAGMA quick_check step failed"))?
        {
            results.push(row.get::<_, String>(0).unwrap_or_default());
        }
        if results.len() != 1 || results[0] != "ok" {
            return Err(FsqliteError::corrupt_store(format!(
                "SQLite PRAGMA quick_check failed: {results:?}."
            )));
        }
    }

    let mut meta: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT key, value FROM fsqlite_meta;")
            .map_err(|err| classify_verify_sqlite_err(&err, "Failed reading fsqlite_meta"))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| classify_verify_sqlite_err(&err, "Failed querying fsqlite_meta"))?;
        while let Some(row) = rows
            .next()
            .map_err(|err| classify_verify_sqlite_err(&err, "Failed stepping fsqlite_meta"))?
        {
            let k = row.get::<_, SqlValue>(0).map_err(|err| {
                classify_verify_sqlite_err(&err, "Failed reading fsqlite_meta.key")
            })?;
            let v = row.get::<_, SqlValue>(1).map_err(|err| {
                classify_verify_sqlite_err(&err, "Failed reading fsqlite_meta.value")
            })?;
            match (k, v) {
                (SqlValue::Text(ks), SqlValue::Text(vs)) => {
                    meta.insert(ks, vs);
                }
                _ => {
                    return Err(FsqliteError::corrupt_store(
                        "Invalid non-text row in fsqlite_meta.",
                    ));
                }
            }
        }
    }

    for (key, expected) in [
        ("format", FORMAT_VERSION),
        ("store_id", expected_store_id),
        ("engine", "wal"),
        ("blobs_mode", expected_blobs_mode),
    ] {
        let actual = meta.get(key).map(String::as_str);
        if actual != Some(expected) {
            return Err(FsqliteError::corrupt_store(format!(
                "fsqlite_meta[{key:?}] mismatch: expected {expected:?}, got {actual:?}."
            )));
        }
    }

    let _ = read_revision_tuple(conn)?;

    if expected_blobs_mode == "cas" {
        let exists: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_blob_refs';",
                [],
                |r| r.get(0),
            )
            .ok();
        if exists.is_none() {
            return Err(FsqliteError::corrupt_store(
                "Missing required fsqlite_blob_refs table for blobs_mode='cas'.",
            ));
        }
    }

    let user_version = read_user_version(conn)?;
    if let Some(ceiling) = expected_schema_version {
        if require_exact_schema_version {
            if user_version != ceiling {
                return Err(FsqliteError::corrupt_store(format!(
                    "Baseline PRAGMA user_version {user_version} disagrees with \
                     init.intent.json schema_version {ceiling}."
                )));
            }
        } else if user_version > ceiling {
            return Err(FsqliteError::newer_schema(format!(
                "Store PRAGMA user_version ({user_version}) exceeds handle schema_version ceiling ({ceiling})."
            ))
            .with_detail("user_version", Value::Number(user_version.into()))
            .with_detail("schema_version", Value::Number(ceiling.into())));
        }
    }
    Ok(user_version)
}

fn classify_verify_sqlite_err(err: &rusqlite::Error, context: &str) -> FsqliteError {
    let details = sqlite_error_details(err);
    if is_sqlite_corrupt(err) {
        return FsqliteError::corrupt_store(format!("{context}: {err}")).with_details(details);
    }
    if is_sqlite_readonly(err)
        || is_sqlite_ioerr(err)
        || is_sqlite_busy(err)
        || is_sqlite_locked(err)
        || sqlite_primary_code(err) == Some(SQLITE_CANTOPEN)
    {
        return FsqliteError::io_error(format!("{context}: {err}")).with_details(details);
    }
    FsqliteError::corrupt_store(format!("{context}: {err}")).with_details(details)
}

fn validate_init_options(options: &WalOpenOptions) -> Result<()> {
    if !matches!(options.durability.as_str(), "authoritative" | "cache") {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid durability {:?}; expected 'authoritative' or 'cache'.",
            options.durability
        )));
    }
    if !matches!(
        options.blobs_mode.as_str(),
        "none" | "cache" | "cas" | "projection"
    ) {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid blobs_mode {:?}; expected none/cache/cas/projection.",
            options.blobs_mode
        )));
    }
    // E12: Forbidden cross-field combination must fail closed BEFORE any filesystem I/O.
    if options.durability == "cache" && options.blobs_mode == "cas" {
        return Err(FsqliteError::invalid_argument(
            "Invalid f2.0 option combination: durability='cache' cannot be paired with blobs_mode='cas'.",
        ));
    }
    Ok(())
}

pub(crate) fn ensure_dir_tree_0700<F>(target_dir: &Path, mut sync_dir_fn: F) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    match fs::metadata(target_dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(FsqliteError::invalid_argument(format!(
                    "Store path exists and is not a directory: {}",
                    target_dir.display()
                )));
            }
            return Ok(());
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to stat {}", target_dir.display()),
            ));
        }
    }

    let mut missing = Vec::new();
    let mut cur = target_dir.to_path_buf();
    loop {
        match fs::metadata(&cur) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(FsqliteError::invalid_argument(format!(
                        "Ancestor path is not a directory: {}",
                        cur.display()
                    )));
                }
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = cur.parent() else {
                    return Err(FsqliteError::io_error(format!(
                        "No existing ancestor directory for {}.",
                        target_dir.display()
                    )));
                };
                if parent == cur {
                    return Err(FsqliteError::io_error(format!(
                        "No existing ancestor directory for {}.",
                        target_dir.display()
                    )));
                }
                missing.push(cur.clone());
                cur = parent.to_path_buf();
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to stat ancestor {}", cur.display()),
                ));
            }
        }
    }

    for dir in missing.into_iter().rev() {
        ensure_dir_0700_with_sync(&dir, true, &mut sync_dir_fn)?;
    }
    Ok(())
}

/// Return `Ok(true)` iff `store_dir` contains initialization markers or orphaned baseline files.
pub fn has_init_or_baseline_markers(store_dir: &Path) -> Result<bool> {
    let rd = match fs::read_dir(store_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to list {}", store_dir.display()),
            ));
        }
    };

    let mut top_entries = Vec::new();
    for item in rd {
        match item {
            Ok(ent) => top_entries.push(ent.file_name().to_string_lossy().into_owned()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed reading entry in {}", store_dir.display()),
                ));
            }
        }
    }
    top_entries.sort();

    for name in &top_entries {
        if name == "init.intent.json" || name == "data.sqlite" {
            return Ok(true);
        }
        if name.starts_with("init.intent.json.tmp.")
            || name.starts_with("fsqlite.json.tmp.")
            || name.starts_with("data.sqlite.tmp.")
        {
            return Ok(true);
        }
    }

    let init_lock = store_dir.join("locks").join("init.lock");
    match fs::symlink_metadata(&init_lock) {
        Ok(_) => return Ok(true),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to inspect {}", init_lock.display()),
            ));
        }
    }

    for subdir in ["commits", "snapshots"] {
        let sub = store_dir.join(subdir);
        let sub_meta = match fs::symlink_metadata(&sub) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to inspect {}", sub.display()),
                ));
            }
        };
        if sub_meta.file_type().is_dir() {
            let sub_rd = fs::read_dir(&sub).map_err(|err| {
                FsqliteError::from_io_error(err, format!("Failed to list {}", sub.display()))
            })?;
            for item in sub_rd {
                match item {
                    Ok(ent) => {
                        let name = ent.file_name().to_string_lossy().into_owned();
                        if name.starts_with(".tmp-")
                            || name.ends_with(".json")
                            || name.ends_with(".sqlite")
                        {
                            return Ok(true);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(FsqliteError::from_io_error(
                            err,
                            format!("Failed reading entry in {}", sub.display()),
                        ));
                    }
                }
            }
        }
    }

    Ok(false)
}

pub(crate) fn has_orphaned_baseline_artifacts(store_dir: &Path) -> bool {
    path_lexists(&store_dir.join("data.sqlite"))
        || path_lexists(&store_dir.join("commits"))
        || path_lexists(&store_dir.join("snapshots"))
}

/// Execute Steps 1 & 2 of the normative `f2.0` store descriptor recognition sequence.
pub fn read_store_descriptor(store_dir: &Path) -> Result<StoreDescriptor> {
    match fs::metadata(store_dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(FsqliteError::not_a_store(format!(
                    "Path is not a directory: {}",
                    store_dir.display()
                )));
            }
        }
        Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            return Err(FsqliteError::not_a_store(format!(
                "Path does not exist or is not a directory: {}",
                store_dir.display()
            )));
        }
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to stat {}", store_dir.display()),
            ));
        }
    }

    let desc_path = store_dir.join("fsqlite.json");
    let raw = match read_bounded_regular_file(&desc_path, MAX_DESCRIPTOR_BYTES) {
        Ok((bytes, _)) => bytes,
        Err(BoundedReadError::NotFound(_)) => {
            if has_init_or_baseline_markers(store_dir)? {
                return Err(FsqliteError::store_in_flight(format!(
                    "Store initialization is in-flight at {} (fsqlite.json absent).",
                    store_dir.display()
                )));
            }
            return Err(FsqliteError::not_a_store(format!(
                "Directory is not an fsqlite store (missing fsqlite.json): {}",
                store_dir.display()
            )));
        }
        Err(BoundedReadError::NonRegularFile(msg) | BoundedReadError::TooLarge(msg)) => {
            return Err(FsqliteError::invalid_descriptor(format!(
                "Invalid fsqlite.json at {}: {msg}",
                desc_path.display()
            )));
        }
        Err(BoundedReadError::Io(io_err)) => return Err(io_err),
    };

    parse_descriptor_bytes(&raw)
}

fn precreate_blob_dirs<F>(store_dir: &Path, blobs_mode: &str, mut sync_dir_fn: F) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    if !matches!(blobs_mode, "cas" | "cache") {
        return Ok(());
    }
    let blobs_dir = store_dir.join("blobs");
    ensure_dir_0700_with_sync(&blobs_dir, true, &mut sync_dir_fn)?;
    sync_dir_fn(store_dir)?;
    ensure_dir_0700_with_sync(&blobs_dir.join(".trash"), true, &mut sync_dir_fn)?;
    let leaf = if blobs_mode == "cas" { "cas" } else { "cache" };
    ensure_dir_0700_with_sync(&blobs_dir.join(leaf), true, &mut sync_dir_fn)?;
    sync_dir_fn(&blobs_dir)?;
    Ok(())
}

fn create_staged_wal_database(
    tmp_db_path: &Path,
    intent: &InitIntent,
    durability: &str,
) -> Result<()> {
    // Pre-create 0600 file exclusively before SQLite opens it (zero 0644 window).
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(tmp_db_path)
        .map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to pre-create staged WAL database {}",
                    tmp_db_path.display()
                ),
            )
        })?;
    drop(file);

    let open_path = sqlite_open_path_nofollow(tmp_db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    let conn = Connection::open_with_flags(&open_path, flags).map_err(|err| {
        FsqliteError::io_error(format!(
            "Failed to open staged WAL SQLite database {}: {err}",
            tmp_db_path.display()
        ))
        .with_details(sqlite_error_details(&err))
    })?;

    let init_res: Result<()> = (|| {
        apply_wal_pragmas(&conn, durability, DEFAULT_BUSY_TIMEOUT_MS, false)?;
        exec_pragma_ignore_rows(&conn, &format!("PRAGMA application_id = {APP_ID};")).map_err(
            |err| {
                FsqliteError::io_error(format!("Failed setting PRAGMA application_id: {err}"))
                    .with_details(sqlite_error_details(&err))
            },
        )?;
        if let Some(sv) = intent.schema_version {
            exec_pragma_ignore_rows(&conn, &format!("PRAGMA user_version = {sv};")).map_err(
                |err| {
                    FsqliteError::io_error(format!("Failed setting PRAGMA user_version: {err}"))
                        .with_details(sqlite_error_details(&err))
                },
            )?;
        }

        conn.execute_batch("BEGIN IMMEDIATE;").map_err(|err| {
            FsqliteError::io_error(format!("Failed starting WAL init tx: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;

        let tx_res: std::result::Result<(), rusqlite::Error> = (|| {
            conn.execute_batch(FSQLITE_META_DDL)?;
            {
                let mut stmt =
                    conn.prepare("INSERT INTO fsqlite_meta (key, value) VALUES (?1, ?2);")?;
                for (k, v) in [
                    ("format", FORMAT_VERSION),
                    ("store_id", intent.store_id.as_str()),
                    ("engine", "wal"),
                    ("blobs_mode", intent.blobs_mode.as_str()),
                ] {
                    stmt.execute([k, v])?;
                }
            }
            conn.execute_batch(FSQLITE_REVISION_DDL)?;
            let epoch = new_uuidv4();
            conn.execute(
                "INSERT INTO fsqlite_revision (id, epoch, revision, vacuum_state) VALUES (1, ?1, 0, 0);",
                [epoch.as_str()],
            )?;
            if intent.blobs_mode == "cas" {
                conn.execute_batch(FSQLITE_BLOB_REFS_DDL)?;
            }
            conn.execute_batch("COMMIT;")?;
            Ok(())
        })();

        if let Err(err) = tx_res {
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK;");
            }
            return Err(FsqliteError::io_error(format!(
                "Failed initializing staged WAL SQLite database {}: {err}",
                tmp_db_path.display()
            ))
            .with_details(sqlite_error_details(&err)));
        }

        exec_pragma_ignore_rows(&conn, "PRAGMA wal_checkpoint(TRUNCATE);").map_err(|err| {
            FsqliteError::io_error(format!("Failed checkpointing staged WAL database: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        Ok(())
    })();

    drop(conn);
    init_res
}

fn adopt_existing_wal_database(
    data_path: &Path,
    intent: &InitIntent,
    durability: &str,
    hooks: &WalHooks,
) -> Result<()> {
    let header = read_sqlite_header_readonly(data_path)?;
    if i64::from(header.application_id) != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "Adopted data.sqlite header application_id mismatch: expected {APP_ID}, got {}.",
            header.application_id
        )));
    }

    let open_path = sqlite_open_path_nofollow(data_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    let conn = Connection::open_with_flags(&open_path, flags).map_err(|err| {
        FsqliteError::io_error(format!(
            "Failed opening data.sqlite for adoption {}: {err}",
            data_path.display()
        ))
        .with_details(sqlite_error_details(&err))
    })?;

    let verify_res: Result<()> = (|| {
        apply_wal_pragmas(&conn, durability, DEFAULT_BUSY_TIMEOUT_MS, false)?;
        verify_wal_database_metadata(
            &conn,
            &intent.store_id,
            &intent.blobs_mode,
            intent.schema_version,
            intent.schema_version.is_some(),
            true,
        )?;
        exec_pragma_ignore_rows(&conn, "PRAGMA wal_checkpoint(TRUNCATE);").map_err(|err| {
            FsqliteError::io_error(format!("Failed checkpointing adopted WAL database: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        Ok(())
    })();
    drop(conn);
    verify_res?;

    hooks.sync_file(data_path)?;
    if let Some(parent) = data_path.parent() {
        hooks.sync_dir(parent)?;
    }
    Ok(())
}

fn open_or_reuse_registry_entry(
    effective_dir: &Path,
    descriptor: &StoreDescriptor,
    options: &WalOpenOptions,
    mount_info: Option<&MountInfo>,
    hooks: &WalHooks,
) -> Result<(Arc<RegistryEntry>, MountInfo)> {
    check_process_not_forked()?;
    let data_path = effective_dir.join("data.sqlite");
    let meta = fs::symlink_metadata(&data_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            FsqliteError::corrupt_store(format!(
                "WAL store missing required data.sqlite: {}",
                data_path.display()
            ))
        } else {
            FsqliteError::from_io_error(err, format!("Failed to lstat {}", data_path.display()))
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(FsqliteError::corrupt_store(format!(
            "WAL data.sqlite is not a regular file: {}",
            data_path.display()
        )));
    }
    let inode_key = (meta.dev(), meta.ino());

    // Fast path: reuse already-admitted in-process registry connection (ZERO raw open/close!).
    let existing = {
        let _ = mark_registry_initialized()?;
        let reg = REGISTRY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = reg.get(&inode_key) {
            if entry.is_retired() {
                None
            } else {
                let mut rc = entry.refcount.lock().unwrap_or_else(|p| p.into_inner());
                *rc += 1;
                Some(Arc::clone(entry))
            }
        } else {
            None
        }
    };

    if let Some(entry) = existing {
        let resolved_mount = match mount_info {
            Some(m) => m.clone(),
            None => match hooks.resolve_mount(effective_dir) {
                Ok(m) => m,
                Err(err) => {
                    release_registry_entry(&entry);
                    return Err(err);
                }
            },
        };

        let verify_res: Result<()> = (|| {
            if entry.store_id != descriptor.store_id {
                return Err(FsqliteError::corrupt_store(format!(
                    "Registry store_id {:?} disagrees with descriptor {:?}.",
                    entry.store_id, descriptor.store_id
                )));
            }
            if entry.current_owner_thread() == Some(thread::current().id()) {
                return Err(FsqliteError::handle_ownership_violation(
                    "Cannot re-entrantly open the same WAL store from inside an active transaction callback.",
                ));
            }
            let tid = thread::current().id();
            let mut slot = entry.slot.lock().unwrap_or_else(|p| p.into_inner());
            slot = entry
                .avail
                .wait_while(slot, |s| s.in_use && !s.retired)
                .unwrap_or_else(|p| p.into_inner());
            if slot.retired || slot.conn.is_none() {
                return Err(FsqliteError::handle_ownership_violation(
                    "Registry connection was retired concurrently during open.",
                ));
            }
            slot.in_use = true;
            slot.owner_thread = Some(tid);
            let conn = slot.conn.take().expect("checked is_some");
            drop(slot);

            let res = verify_wal_database_metadata(
                &conn,
                &descriptor.store_id,
                &descriptor.blobs_mode,
                options.schema_version,
                false,
                false,
            );

            let mut slot = entry.slot.lock().unwrap_or_else(|p| p.into_inner());
            slot.conn = Some(conn);
            slot.in_use = false;
            slot.owner_thread = None;
            entry.avail.notify_all();
            res.map(|_| ())
        })();

        if let Err(err) = verify_res {
            release_registry_entry(&entry);
            return Err(err);
        }
        return Ok((entry, resolved_mount));
    }

    // Cold open path: enforce mount locality and SQLite >= 3.51.3 BEFORE opening SQLite!
    let resolved_mount = match mount_info {
        Some(m) => m.clone(),
        None => hooks.resolve_mount(effective_dir)?,
    };
    if !admit_mount(&resolved_mount, "wal", &descriptor.durability, false, false)? {
        return Err(FsqliteError::non_local_mount(format!(
            "Mount {:?} (fstype={:?}, local_locks={}, persistent={}) cannot admit wal store with durability={:?}.",
            resolved_mount.mount_point,
            resolved_mount.fstype,
            resolved_mount.local_locks,
            resolved_mount.persistent,
            descriptor.durability
        )));
    }
    check_sqlite_version_with(options.sqlite_version_override, options.attested_backport)?;

    // Verify 100-byte SQLite header before SQLite creates any -wal/-shm sidecars.
    let header = read_sqlite_header_readonly(&data_path)?;
    if i64::from(header.application_id) != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "data.sqlite header application_id mismatch: expected {APP_ID}, got {}.",
            header.application_id
        )));
    }

    let open_path = sqlite_open_path_nofollow(&data_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    let conn = Connection::open_with_flags(&open_path, flags).map_err(|err| {
        if is_sqlite_corrupt(&err) {
            FsqliteError::corrupt_store(format!("SQLite corruption opening WAL store: {err}"))
                .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::io_error(format!("SQLite error opening WAL store: {err}"))
                .with_details(sqlite_error_details(&err))
        }
    })?;

    if let Err(err) = (|| {
        apply_wal_pragmas(
            &conn,
            &descriptor.durability,
            options.busy_timeout_ms,
            false,
        )?;
        verify_wal_database_metadata(
            &conn,
            &descriptor.store_id,
            &descriptor.blobs_mode,
            options.schema_version,
            false,
            false,
        )?;
        Ok(())
    })() {
        drop(conn);
        return Err(err);
    }

    let pid = mark_registry_initialized()?;
    let (entry, extra_conn) = {
        let mut reg = REGISTRY_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(raced) = reg.get(&inode_key)
            && !raced.is_retired()
        {
            let mut rc = raced.refcount.lock().unwrap_or_else(|p| p.into_inner());
            *rc += 1;
            (Arc::clone(raced), Some(conn))
        } else {
            let new_entry = Arc::new(RegistryEntry {
                inode_key,
                slot: Mutex::new(ConnSlot {
                    conn: Some(conn),
                    in_use: false,
                    owner_thread: None,
                    retired: false,
                }),
                avail: Condvar::new(),
                refcount: Mutex::new(1),
                store_id: descriptor.store_id.clone(),
                path: effective_dir.to_path_buf(),
                db_path: data_path,
                durability: descriptor.durability.clone(),
                creator_pid: pid,
                in_memory: false,
                write_counter: AtomicU64::new(0),
                reconnect_gen: AtomicU64::new(1),
            });
            reg.insert(inode_key, Arc::clone(&new_entry));
            (new_entry, None)
        }
    };

    if let Some(conn_to_close) = extra_conn {
        // Safe: single linked libsqlite3 coordinates deferred close via unixInodeInfo.
        drop(conn_to_close);
    }

    Ok((entry, resolved_mount))
}

fn open_memory_cache_store(
    requested_path: &Path,
    mount_info: MountInfo,
    options: &WalOpenOptions,
) -> Result<LocalStore> {
    check_process_not_forked()?;
    let pid = mark_registry_initialized()?;

    let store_id = new_uuidv4();
    let created_at = utc_now_iso();
    let descriptor = StoreDescriptor {
        format: FORMAT_VERSION.to_owned(),
        store_id: store_id.clone(),
        engine: "wal".to_owned(),
        durability: "cache".to_owned(),
        blobs_mode: options.blobs_mode.clone(),
        app_id: APP_ID,
        created_at,
    };

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    let conn = Connection::open_in_memory_with_flags(flags).map_err(|err| {
        FsqliteError::io_error(format!("Failed opening :memory: SQLite cache: {err}"))
            .with_details(sqlite_error_details(&err))
    })?;

    apply_wal_pragmas(&conn, "cache", options.busy_timeout_ms, true)?;
    exec_pragma_ignore_rows(&conn, &format!("PRAGMA application_id = {APP_ID};")).map_err(
        |err| {
            FsqliteError::io_error(format!("Failed setting :memory: application_id: {err}"))
                .with_details(sqlite_error_details(&err))
        },
    )?;
    if let Some(sv) = options.schema_version {
        exec_pragma_ignore_rows(&conn, &format!("PRAGMA user_version = {sv};")).map_err(|err| {
            FsqliteError::io_error(format!("Failed setting :memory: user_version: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
    }

    conn.execute_batch("BEGIN IMMEDIATE;").map_err(|err| {
        FsqliteError::io_error(format!("Failed starting :memory: init tx: {err}"))
            .with_details(sqlite_error_details(&err))
    })?;
    let tx_res: std::result::Result<(), rusqlite::Error> = (|| {
        conn.execute_batch(FSQLITE_META_DDL)?;
        let mut stmt = conn.prepare("INSERT INTO fsqlite_meta (key, value) VALUES (?1, ?2);")?;
        for (k, v) in [
            ("format", FORMAT_VERSION),
            ("store_id", store_id.as_str()),
            ("engine", "wal"),
            ("blobs_mode", options.blobs_mode.as_str()),
        ] {
            stmt.execute([k, v])?;
        }
        conn.execute_batch(FSQLITE_REVISION_DDL)?;
        let epoch = new_uuidv4();
        conn.execute(
            "INSERT INTO fsqlite_revision (id, epoch, revision, vacuum_state) VALUES (1, ?1, 0, 0);",
            [epoch.as_str()],
        )?;
        conn.execute_batch("COMMIT;")?;
        Ok(())
    })();
    if let Err(err) = tx_res {
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("ROLLBACK;");
        }
        return Err(FsqliteError::io_error(format!(
            "Failed initializing :memory: cache DB: {err}"
        ))
        .with_details(sqlite_error_details(&err)));
    }

    let entry = Arc::new(RegistryEntry {
        inode_key: (u64::MAX, JITTER_COUNTER.fetch_add(1, Ordering::Relaxed)),
        slot: Mutex::new(ConnSlot {
            conn: Some(conn),
            in_use: false,
            owner_thread: None,
            retired: false,
        }),
        avail: Condvar::new(),
        refcount: Mutex::new(1),
        store_id,
        path: PathBuf::from(":memory:"),
        db_path: PathBuf::from(":memory:"),
        durability: "cache".to_owned(),
        creator_pid: pid,
        in_memory: true,
        write_counter: AtomicU64::new(0),
        reconnect_gen: AtomicU64::new(1),
    });

    Ok(LocalStore {
        path: requested_path.to_path_buf(),
        effective_path: PathBuf::from(":memory:"),
        relocated: true,
        sharing_scope: SharingScope::ProcessMemory,
        descriptor,
        mount: Mutex::new(mount_info),
        entry: Mutex::new(entry),
        options: options.clone(),
        hooks: WalHooks::default(),
        creator_pid: pid,
        closed: AtomicBool::new(false),
        projection_cache: Mutex::new(HashMap::new()),
    })
}

// ---------------------------------------------------------------------------
// LocalStore (WAL engine)
// ---------------------------------------------------------------------------

type ProjectionCacheEntry = (String, i64, Box<dyn Any + Send + Sync>);

/// Hardened `f2.0` local SQLite WAL store handle.
///
/// Owns all transaction boundaries (`read`, `read_latest`, `write`, `write_retryable`), enforces
/// per-transaction `PRAGMA user_version <= schema_version` (`A13`), guards against post-`fork()`
/// and cross-thread handle misuse (`C8`), maintains `fsqlite_revision` for `cached_projection`
/// (`A15`, `C7`), and provides `compact()`, `read_only_guest()`, and `seal()`.
pub struct LocalStore {
    path: PathBuf,
    effective_path: PathBuf,
    relocated: bool,
    sharing_scope: SharingScope,
    descriptor: StoreDescriptor,
    mount: Mutex<MountInfo>,
    entry: Mutex<Arc<RegistryEntry>>,
    options: WalOpenOptions,
    hooks: WalHooks,
    creator_pid: u32,
    closed: AtomicBool,
    projection_cache: Mutex<HashMap<String, ProjectionCacheEntry>>,
}

impl fmt::Debug for LocalStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalStore")
            .field("path", &self.path)
            .field("effective_path", &self.effective_path)
            .field("relocated", &self.relocated)
            .field("sharing_scope", &self.sharing_scope)
            .field("descriptor", &self.descriptor)
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish()
    }
}

impl LocalStore {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn effective_path(&self) -> &Path {
        &self.effective_path
    }

    #[must_use]
    pub const fn relocated(&self) -> bool {
        self.relocated
    }

    #[must_use]
    pub const fn sharing_scope(&self) -> SharingScope {
        self.sharing_scope
    }

    #[must_use]
    pub fn descriptor(&self) -> &StoreDescriptor {
        &self.descriptor
    }

    #[must_use]
    pub fn store_id(&self) -> &str {
        &self.descriptor.store_id
    }

    #[must_use]
    pub fn engine(&self) -> &str {
        &self.descriptor.engine
    }

    #[must_use]
    pub fn durability(&self) -> &str {
        &self.descriptor.durability
    }

    #[must_use]
    pub fn blobs_mode(&self) -> &str {
        &self.descriptor.blobs_mode
    }

    #[must_use]
    pub const fn schema_version(&self) -> Option<i32> {
        self.options.schema_version
    }

    #[must_use]
    pub fn mount(&self) -> MountInfo {
        self.mount.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn check_handle_usable_pre_lock(&self) -> Result<()> {
        let cur_pid = std::process::id();
        if cur_pid != self.creator_pid {
            return Err(FsqliteError::handle_ownership_violation(format!(
                "LocalStore handle cannot be used across fork() \
                 (creator_pid={}, current_pid={cur_pid}).",
                self.creator_pid
            ))
            .with_detail("creator_pid", Value::Number(self.creator_pid.into()))
            .with_detail("current_pid", Value::Number(cur_pid.into())));
        }
        check_process_not_forked()?;
        if self.closed.load(Ordering::Acquire) {
            return Err(FsqliteError::handle_ownership_violation(
                "LocalStore handle has already been closed.",
            ));
        }
        Ok(())
    }

    fn ensure_live_entry(&self) -> Result<Arc<RegistryEntry>> {
        let current = {
            let guard = self.entry.lock().unwrap_or_else(|p| p.into_inner());
            Arc::clone(&guard)
        };
        if !current.is_retired() {
            return Ok(current);
        }
        if self.sharing_scope == SharingScope::ProcessMemory {
            return Err(FsqliteError::handle_ownership_violation(
                "In-memory LocalStore connection was retired after unconfirmed rollback.",
            ));
        }
        let cur_mount = self.mount();
        let (fresh, resolved_mount) = open_or_reuse_registry_entry(
            &self.effective_path,
            &self.descriptor,
            &self.options,
            Some(&cur_mount),
            &self.hooks,
        )?;
        let next_gen = current.reconnect_gen.load(Ordering::Relaxed) + 1;
        fresh.reconnect_gen.store(next_gen, Ordering::Relaxed);
        {
            let mut guard = self.entry.lock().unwrap_or_else(|p| p.into_inner());
            *guard = Arc::clone(&fresh);
        }
        {
            let mut m = self.mount.lock().unwrap_or_else(|p| p.into_inner());
            *m = resolved_mount;
        }
        self.projection_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        Ok(fresh)
    }

    // ------------------------------------------------------------------
    // Guarded read transactions (C9, E2, F5, A13)
    // ------------------------------------------------------------------

    /// Execute `fn_cb(&mut read_tx)` inside an enforced read-only `BEGIN DEFERRED` transaction.
    pub fn read<T, F>(&self, fn_cb: F) -> Result<T>
    where
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        self.check_handle_usable_pre_lock()?;
        let entry = self.ensure_live_entry()?;
        let (mut lease, tid) = CallbackLease::try_acquire(&entry)?;

        if let Err(err) = exec_pragma_ignore_rows(lease.conn(), "PRAGMA query_only = ON;") {
            return Err(map_readtx_sqlite_error(
                &err,
                "SQLite error enabling PRAGMA query_only",
            ));
        }
        lease.reset_query_only = true;

        if let Err(err) = lease.conn().execute_batch("BEGIN DEFERRED;") {
            return Err(map_readtx_sqlite_error(
                &err,
                "SQLite error starting read transaction",
            ));
        }

        if let Some(ceiling) = self.options.schema_version {
            let uv = read_user_version(lease.conn())?;
            if uv > ceiling {
                return Err(FsqliteError::newer_schema(format!(
                    "Store PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
                ))
                .with_detail("user_version", Value::Number(uv.into()))
                .with_detail("schema_version", Value::Number(ceiling.into())));
            }
        }

        let result = {
            let mut rtx = ReadTx::new(lease.conn(), tid);
            let res = fn_cb(&mut rtx);
            let invalidated = rtx.is_invalidated() || rtx.is_autocommit();
            rtx.mark_closed();
            match res {
                Ok(val) => {
                    if invalidated {
                        return Err(FsqliteError::transaction_aborted(
                            "SQLite terminated the read transaction before callback returned.",
                        ));
                    }
                    Ok(val)
                }
                Err(err) => Err(err),
            }
        };

        // Explicit rollback & PRAGMA query_only = OFF happen deterministically in `lease` drop.
        drop(lease);
        result
    }

    /// Execute a latest consistent read (identical to [`LocalStore::read`] on local WAL).
    pub fn read_latest<T, F>(&self, fn_cb: F) -> Result<T>
    where
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        self.read(fn_cb)
    }

    // ------------------------------------------------------------------
    // Guarded single-invocation write & opt-in write_retryable (A12, C3, F3)
    // ------------------------------------------------------------------

    /// Execute `fn_cb(&mut tx)` **AT MOST ONCE** inside `BEGIN IMMEDIATE ... COMMIT` (`A12`).
    pub fn write<T, F>(&self, fn_cb: F) -> Result<T>
    where
        F: FnOnce(&mut Tx<'_>) -> Result<T>,
    {
        self.write_with_options(WriteOptions::default(), fn_cb)
    }

    /// Execute `fn_cb(&mut tx)` **AT MOST ONCE** with explicit [`WriteOptions`].
    ///
    /// Retries `BEGIN IMMEDIATE` acquisition on `SQLITE_BUSY` ONLY before invoking `fn_cb`.
    /// Never retries `SQLITE_LOCKED`, callback errors, or failed commits (`F3`).
    pub fn write_with_options<T, F>(&self, options: WriteOptions, fn_cb: F) -> Result<T>
    where
        F: FnOnce(&mut Tx<'_>) -> Result<T>,
    {
        self.check_handle_usable_pre_lock()?;
        let deadline_ms = options
            .acquire_deadline_ms
            .unwrap_or(self.options.write_acquire_deadline_ms);

        let entry = self.ensure_live_entry()?;
        let (mut lease, tid) = CallbackLease::try_acquire(&entry)?;

        // Step 1: Acquire BEGIN IMMEDIATE (retry SQLITE_BUSY strictly BEFORE invoking fn_cb).
        let deadline = Instant::now() + Duration::from_millis(deadline_ms);
        let mut attempt: u32 = 0;
        loop {
            match lease.conn().execute_batch("BEGIN IMMEDIATE;") {
                Ok(()) => break,
                Err(err) => {
                    if is_sqlite_locked(&err) {
                        lease.rollback_or_retire();
                        return Err(FsqliteError::io_error(format!(
                            "SQLite table lock error acquiring write transaction: {err}"
                        ))
                        .with_details(sqlite_error_details(&err)));
                    }
                    if is_sqlite_busy(&err) {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(FsqliteError::lock_timeout(format!(
                                "Timed out after {deadline_ms}ms acquiring SQLite BEGIN IMMEDIATE lock."
                            ))
                            .with_details(sqlite_error_details(&err)));
                        }
                        let mult = 1_u64 << attempt.min(10);
                        let cap_ms = DEFAULT_WRITE_ACQUIRE_CAP_MS
                            .min(DEFAULT_WRITE_ACQUIRE_BASE_MS.saturating_mul(mult));
                        let sleep_ms = jitter_sleep_ms(cap_ms);
                        let sleep_dur = remaining.min(Duration::from_millis(sleep_ms));
                        attempt = attempt.saturating_add(1);
                        if !sleep_dur.is_zero() {
                            thread::sleep(sleep_dur);
                        }
                        continue;
                    }
                    if is_sqlite_ioerr(&err) {
                        return Err(FsqliteError::io_error(format!(
                            "SQLite I/O error acquiring write transaction: {err}"
                        ))
                        .with_details(sqlite_error_details(&err)));
                    }
                    if is_sqlite_corrupt(&err) {
                        return Err(FsqliteError::corrupt_store(format!(
                            "SQLite corruption acquiring write transaction: {err}"
                        ))
                        .with_details(sqlite_error_details(&err)));
                    }
                    return Err(map_tx_sqlite_error(
                        &err,
                        "SQLite error acquiring write transaction",
                    ));
                }
            }
        }

        // Step 2: Verify per-transaction schema ceiling BEFORE invoking fn_cb (A13).
        if let Some(ceiling) = self.options.schema_version {
            let uv = read_user_version(lease.conn())?;
            if uv > ceiling {
                return Err(FsqliteError::newer_schema(format!(
                    "Store PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
                ))
                .with_detail("user_version", Value::Number(uv.into()))
                .with_detail("schema_version", Value::Number(ceiling.into())));
            }
        }

        // Step 3: Invoke fn_cb ONCE.
        let result = {
            let mut tx = Tx::new(lease.conn(), tid);
            let res = fn_cb(&mut tx);
            let invalidated = tx.is_invalidated();
            tx.mark_closed();
            let val = res?;
            // Step 4: Pre-commit ownership check BEFORE revision bump & COMMIT (C3, E13).
            if invalidated || lease.conn().is_autocommit() {
                return Err(FsqliteError::transaction_aborted(
                    "SQLite terminated the write transaction before commit; zero changes committed.",
                ));
            }
            val
        };

        // Step 5: Optional revision bump + COMMIT with mandatory F3 rollback on failure.
        if options.bump_revision {
            match lease.conn().execute(
                "UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;",
                [],
            ) {
                Ok(1) => {}
                Ok(_) => {
                    lease.rollback_or_retire();
                    return Err(FsqliteError::corrupt_store(
                        "fsqlite_revision row id=1 is missing during revision bump.",
                    ));
                }
                Err(err) => {
                    lease.rollback_or_retire();
                    return Err(map_tx_sqlite_error(
                        &err,
                        "SQLite error bumping fsqlite_revision before commit",
                    ));
                }
            }
        }

        if let Err(err) = lease.conn().execute_batch("COMMIT;") {
            // F3: Immediately ROLLBACK active tx (retiring connection if unconfirmed),
            // preserve constraint error distinctly, NEVER retry!
            lease.rollback_or_retire();
            return Err(map_tx_sqlite_error(&err, "SQLite error during COMMIT"));
        }

        entry.write_counter.fetch_add(1, Ordering::Relaxed);
        drop(lease);
        Ok(result)
    }

    /// Opt-in replay-safe write retrying **ONLY** `WriteConflict` (`A12`, `F3`).
    pub fn write_retryable<T, F>(&self, max_retries: u32, mut fn_cb: F) -> Result<T>
    where
        F: FnMut(&mut Tx<'_>) -> Result<T>,
    {
        self.write_retryable_with_options(
            WriteRetryableOptions {
                max_retries,
                ..WriteRetryableOptions::default()
            },
            &mut fn_cb,
        )
    }

    /// Opt-in replay-safe write with explicit [`WriteRetryableOptions`].
    ///
    /// NEVER retries constraint errors (including deferred `SQLITE_CONSTRAINT_FOREIGNKEY`),
    /// `SQLITE_LOCKED`, `NewerSchema`, `TransactionAborted`, or `LockTimeout`.
    pub fn write_retryable_with_options<T, F>(
        &self,
        options: WriteRetryableOptions,
        mut fn_cb: F,
    ) -> Result<T>
    where
        F: FnMut(&mut Tx<'_>) -> Result<T>,
    {
        self.check_handle_usable_pre_lock()?;
        let write_opts = WriteOptions {
            bump_revision: options.bump_revision,
            acquire_deadline_ms: options.acquire_deadline_ms,
        };
        let mut attempt: u32 = 0;
        loop {
            match self.write_with_options(write_opts, &mut fn_cb) {
                Ok(val) => return Ok(val),
                Err(err) if err.retryable_in_write_retryable() => {
                    if attempt >= options.max_retries {
                        return Err(err);
                    }
                    let mult = 1_u64 << attempt.min(10);
                    let cap_ms = DEFAULT_WRITE_ACQUIRE_CAP_MS
                        .min(DEFAULT_WRITE_ACQUIRE_BASE_MS.saturating_mul(mult));
                    let sleep_ms = jitter_sleep_ms(cap_ms);
                    attempt = attempt.saturating_add(1);
                    if sleep_ms > 0 {
                        thread::sleep(Duration::from_millis(sleep_ms));
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    // ------------------------------------------------------------------
    // Built-in fsqlite_revision counter and cached_projection (A15, C7)
    // ------------------------------------------------------------------

    /// Return current `(epoch, revision, vacuum_state)` from `fsqlite_revision`.
    pub fn revision(&self) -> Result<(String, i64, i64)> {
        self.read(read_revision_from_rtx)
    }

    /// Compute or return a cached projection keyed by `(key, epoch, revision)` inside ONE
    /// `BEGIN DEFERRED` read transaction (`A15`), bypassing cache fills and reuse whenever
    /// `vacuum_state != 0` (`C7`).
    pub fn cached_projection<T, F>(&self, key: &str, fn_compute: F) -> Result<T>
    where
        T: Clone + Send + Sync + 'static,
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        if key.is_empty() {
            return Err(FsqliteError::invalid_argument(
                "cached_projection key must be a non-empty string.",
            ));
        }

        self.read(|rtx| {
            let (epoch, rev, vac_state) = read_revision_from_rtx(rtx)?;

            // C7: Bypass both reuse AND fill while vacuum_state != 0.
            if vac_state != 0 {
                self.projection_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(key);
                return fn_compute(rtx);
            }

            {
                let cache = self
                    .projection_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                if let Some((c_epoch, c_rev, c_val)) = cache.get(key)
                    && *c_epoch == epoch
                    && *c_rev == rev
                    && let Some(typed) = c_val.downcast_ref::<T>()
                {
                    return Ok(typed.clone());
                }
            }

            let value = fn_compute(rtx)?;
            if !rtx.is_invalidated() && !rtx.is_autocommit() {
                self.projection_cache
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(key.to_owned(), (epoch, rev, Box::new(value.clone())));
            }
            Ok(value)
        })
    }

    // ------------------------------------------------------------------
    // Online compaction: compact(CompactOptions) (A15, A20, B7, C7)
    // ------------------------------------------------------------------

    /// Execute online WAL maintenance under advisory `locks/maintenance.lock/`.
    pub fn compact(&self, options: CompactOptions) -> Result<CompactResult> {
        self.compact_with_before_vacuum_hook(options, None::<fn() -> Result<()>>)
    }

    /// Variant of [`LocalStore::compact`] accepting a deterministic hook executed right after
    /// committing `vacuum_state = 1` and right before running `VACUUM;` (for `C7` crash tests).
    pub fn compact_with_before_vacuum_hook<H>(
        &self,
        options: CompactOptions,
        before_vacuum_hook: Option<H>,
    ) -> Result<CompactResult>
    where
        H: FnOnce() -> Result<()>,
    {
        self.check_handle_usable_pre_lock()?;
        if self.sharing_scope == SharingScope::ProcessMemory {
            return self.compact_locked(options.vacuum, true, before_vacuum_hook);
        }

        let mount = self.mount();
        let mut lock_opts = DirLockOptions::new(mount.local_locks);
        lock_opts.timeout_ms = options.lock_timeout_ms;
        lock_opts.purpose = "compact".to_owned();
        let mut dir_hooks = DirLockHooks::default();
        if let Some(sync_dir_fn) = &self.hooks.sync_dir_fn {
            let f = Arc::clone(sync_dir_fn);
            dir_hooks.sync_dir_fn = Some(Box::new(move |p| f(p)));
        }

        let mut maint_lock = DirLock::with_hooks(
            self.effective_path.join("locks"),
            "maintenance",
            lock_opts,
            dir_hooks,
        )?;
        maint_lock.acquire()?;
        let res = self.compact_locked(options.vacuum, false, before_vacuum_hook);
        let release_res = maint_lock.release();
        match (res, release_res) {
            (Ok(val), Ok(())) => Ok(val),
            (Err(err), _) => Err(err),
            (Ok(_), Err(rel_err)) => Err(rel_err),
        }
    }

    fn run_truncate_checkpoint(conn: &Connection) -> Result<CheckpointResult> {
        let (busy, log, checkpointed): (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(|err| {
                if is_sqlite_ioerr(&err) {
                    FsqliteError::io_error(format!("SQLite I/O error during WAL checkpoint: {err}"))
                        .with_details(sqlite_error_details(&err))
                } else {
                    FsqliteError::io_error(format!("WAL checkpoint failed: {err}"))
                        .with_details(sqlite_error_details(&err))
                }
            })?;
        if busy < 0 || log < 0 || checkpointed < 0 {
            return Err(FsqliteError::corrupt_store(format!(
                "Database is not in WAL mode during checkpoint: ({busy}, {log}, {checkpointed})."
            )));
        }
        Ok(CheckpointResult {
            busy,
            log,
            checkpointed,
        })
    }

    fn compact_locked<H>(
        &self,
        vacuum: bool,
        in_memory: bool,
        before_vacuum_hook: Option<H>,
    ) -> Result<CompactResult>
    where
        H: FnOnce() -> Result<()>,
    {
        let entry = self.ensure_live_entry()?;
        let (mut lease, _tid) = CallbackLease::try_acquire(&entry)?;

        if let Some(ceiling) = self.options.schema_version {
            let uv = read_user_version(lease.conn())?;
            if uv > ceiling {
                return Err(FsqliteError::newer_schema(format!(
                    "Store PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
                ))
                .with_detail("user_version", Value::Number(uv.into()))
                .with_detail("schema_version", Value::Number(ceiling.into())));
            }
        }

        // Step 2: PRAGMA optimize STRICTLY BEFORE checkpointing (A20).
        exec_pragma_ignore_rows(lease.conn(), "PRAGMA optimize;").map_err(|err| {
            FsqliteError::io_error(format!("SQLite error during PRAGMA optimize: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        let optimize_ran = true;

        // Step 3: PRAGMA wal_checkpoint(TRUNCATE) (B7).
        let mut checkpoint = if in_memory {
            CheckpointResult {
                busy: 0,
                log: 0,
                checkpointed: 0,
            }
        } else {
            Self::run_truncate_checkpoint(lease.conn())?
        };

        let (_, _, current_vac_state) = read_revision_tuple(lease.conn())?;
        let should_vacuum = vacuum || current_vac_state != 0;
        let mut epoch_rotated = false;
        let mut final_vac_state = current_vac_state;

        if should_vacuum {
            // 4a: Crash-safe pre-VACUUM state (vacuum_state = 1, fresh epoch, revision + 1).
            let pre_epoch = new_uuidv4();
            let pre_res: std::result::Result<(), rusqlite::Error> = (|| {
                lease.conn().execute_batch("BEGIN IMMEDIATE;")?;
                lease.conn().execute(
                    "UPDATE fsqlite_revision SET epoch = ?1, revision = revision + 1, vacuum_state = 1 WHERE id = 1;",
                    [pre_epoch.as_str()],
                )?;
                lease.conn().execute_batch("COMMIT;")?;
                Ok(())
            })();
            if let Err(err) = pre_res {
                lease.rollback_or_retire();
                return Err(map_tx_sqlite_error(
                    &err,
                    "SQLite error setting pre-VACUUM state",
                ));
            }
            epoch_rotated = true;
            self.projection_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();

            if let Some(hook) = before_vacuum_hook {
                hook()?;
            }

            // 4b: Execute VACUUM outside any transaction; preserve vacuum_state = 1 on failure!
            if let Err(err) = lease.conn().execute_batch("VACUUM;") {
                return Err(map_tx_sqlite_error(
                    &err,
                    "SQLite error during VACUUM (vacuum_state remains 1)",
                ));
            }

            // 4c: Post-VACUUM window-closing invalidation (vacuum_state = 0, second epoch, revision + 1).
            let post_epoch = new_uuidv4();
            let post_res: std::result::Result<(), rusqlite::Error> = (|| {
                lease.conn().execute_batch("BEGIN IMMEDIATE;")?;
                lease.conn().execute(
                    "UPDATE fsqlite_revision SET epoch = ?1, revision = revision + 1, vacuum_state = 0 WHERE id = 1;",
                    [post_epoch.as_str()],
                )?;
                lease.conn().execute_batch("COMMIT;")?;
                Ok(())
            })();
            if let Err(err) = post_res {
                lease.rollback_or_retire();
                return Err(map_tx_sqlite_error(
                    &err,
                    "SQLite error resetting post-VACUUM state",
                ));
            }
            final_vac_state = 0;
            self.projection_cache
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();

            // 4d: Second TRUNCATE checkpoint reclaiming WAL frames generated by VACUUM.
            if !in_memory {
                checkpoint = Self::run_truncate_checkpoint(lease.conn())?;
            }
        }

        // Measure file sizes via stat() only (NEVER raw open/close on data.sqlite!).
        let (db_bytes, wal_bytes) = if in_memory {
            (0, 0)
        } else {
            let db_bytes = fs::metadata(&entry.db_path)
                .map_err(|err| {
                    FsqliteError::from_io_error(
                        err,
                        format!("Failed to stat {} after compact", entry.db_path.display()),
                    )
                })?
                .len();
            let mut wal_os = entry.db_path.as_os_str().to_os_string();
            wal_os.push("-wal");
            let wal_path = PathBuf::from(wal_os);
            let wal_bytes = match fs::metadata(&wal_path) {
                Ok(m) => m.len(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to stat {} after compact", wal_path.display()),
                    ));
                }
            };
            (db_bytes, wal_bytes)
        };

        let checkpoint_complete = checkpoint.busy == 0 && checkpoint.checkpointed == checkpoint.log;
        drop(lease);
        Ok(CompactResult {
            vacuum: should_vacuum,
            optimize_ran,
            checkpoint,
            checkpoint_complete,
            db_bytes,
            wal_bytes,
            epoch_rotated,
            vacuum_state: final_vac_state,
        })
    }

    // ------------------------------------------------------------------
    // Read-only guest view on this store (A3)
    // ------------------------------------------------------------------

    /// Execute a coordinated read-only guest transaction against this store.
    pub fn read_only_guest<T, F>(&self, fn_cb: F, frozen: bool) -> Result<T>
    where
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        self.check_handle_usable_pre_lock()?;
        if self.sharing_scope == SharingScope::ProcessMemory {
            return self.read(fn_cb);
        }
        read_only_guest_with_options(
            &self.effective_path,
            fn_cb,
            frozen,
            &self.options,
            &self.hooks,
        )
    }

    // ------------------------------------------------------------------
    // Atomic database-only immutable export: seal(dest) (A5, A10, A13)
    // ------------------------------------------------------------------

    /// Export a standalone `0600` `DELETE`-journal SQLite database to `dest`.
    pub fn seal(&self, dest: &Path) -> Result<SealResult> {
        self.seal_with_hooks(dest, &self.hooks)
    }

    /// Variant of [`LocalStore::seal`] with injectable durability hooks.
    pub fn seal_with_hooks(&self, dest: &Path, hooks: &WalHooks) -> Result<SealResult> {
        self.check_handle_usable_pre_lock()?;
        let dest_path = absolutize_path(dest)?;

        // Verify dest does not exist via lstat (catches dangling symlinks too!).
        match fs::symlink_metadata(&dest_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to inspect seal destination {}", dest_path.display()),
                ));
            }
            Ok(_) => {
                return Err(FsqliteError::invalid_argument(format!(
                    "Seal destination already exists: {}",
                    dest_path.display()
                )));
            }
        }

        let dest_parent = dest_path.parent().ok_or_else(|| {
            FsqliteError::invalid_argument(format!(
                "Seal destination has no parent directory: {}",
                dest_path.display()
            ))
        })?;
        match fs::metadata(dest_parent) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => {
                return Err(FsqliteError::invalid_argument(format!(
                    "Seal destination parent is not a directory: {}",
                    dest_parent.display()
                )));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(FsqliteError::invalid_argument(format!(
                    "Seal destination parent directory does not exist: {}",
                    dest_parent.display()
                )));
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!(
                        "Failed to inspect seal destination parent {}",
                        dest_parent.display()
                    ),
                ));
            }
        }

        // Verify dest does not resolve inside store_dir (walk EVERY ancestor including '/').
        let mut forbidden_inodes: HashSet<(u64, u64)> = HashSet::new();
        if self.sharing_scope != SharingScope::ProcessMemory {
            let eff_real = fs::canonicalize(&self.effective_path).map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!(
                        "Failed to resolve store directory {}",
                        self.effective_path.display()
                    ),
                )
            })?;
            let eff_meta = fs::metadata(&eff_real).map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!("Failed to stat store directory {}", eff_real.display()),
                )
            })?;
            forbidden_inodes.insert((eff_meta.dev(), eff_meta.ino()));

            if self.path != self.effective_path
                && let Ok(req_real) = fs::canonicalize(&self.path)
                && let Ok(req_meta) = fs::metadata(&req_real)
            {
                forbidden_inodes.insert((req_meta.dev(), req_meta.ino()));
            }
        }

        if !forbidden_inodes.is_empty() {
            let mut cur = fs::canonicalize(dest_parent).map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!("Failed to resolve realpath of {}", dest_parent.display()),
                )
            })?;
            loop {
                let cur_meta = fs::metadata(&cur).map_err(|err| {
                    FsqliteError::from_io_error(
                        err,
                        format!("Failed to stat ancestor {}", cur.display()),
                    )
                })?;
                if forbidden_inodes.contains(&(cur_meta.dev(), cur_meta.ino())) {
                    return Err(FsqliteError::invalid_argument(format!(
                        "Seal destination {} resolves inside store directory {}.",
                        dest_path.display(),
                        self.effective_path.display()
                    )));
                }
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent == cur {
                    break;
                }
                cur = parent.to_path_buf();
            }
        }

        let entry = self.ensure_live_entry()?;
        let (lease, _tid) = CallbackLease::try_acquire(&entry)?;

        let source_uv = read_user_version(lease.conn())?;
        if let Some(ceiling) = self.options.schema_version
            && source_uv > ceiling
        {
            return Err(FsqliteError::newer_schema(format!(
                "Store PRAGMA user_version ({source_uv}) exceeds handle schema_version ceiling ({ceiling})."
            ))
            .with_detail("user_version", Value::Number(source_uv.into()))
            .with_detail("schema_version", Value::Number(ceiling.into())));
        }

        // Create owner-only 0700 sibling staging directory and pre-create 0600 file.
        let staging_dir = dest_parent.join(format!(".fsqlite-seal-{}", new_uuidv4()));
        DirBuilder::new()
            .mode(0o700)
            .create(&staging_dir)
            .map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!(
                        "Failed to create seal staging directory {}",
                        staging_dir.display()
                    ),
                )
            })?;

        struct SealStageGuard {
            staging_dir: PathBuf,
            staged_file: PathBuf,
            linked: bool,
        }
        impl Drop for SealStageGuard {
            fn drop(&mut self) {
                // Clean up staging ONLY if publication did not happen (if sync_dir failed after
                // link(), preserve staged evidence per F9!).
                if !self.linked {
                    let _ = fs::remove_file(&self.staged_file);
                    let _ = fs::remove_dir(&self.staging_dir);
                }
            }
        }

        let staged_file = staging_dir.join("sealed.sqlite");
        let mut guard = SealStageGuard {
            staging_dir: staging_dir.clone(),
            staged_file: staged_file.clone(),
            linked: false,
        };

        let pre = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&staged_file)
            .map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!(
                        "Failed to pre-create 0600 staged seal file {}",
                        staged_file.display()
                    ),
                )
            })?;
        drop(pre);

        let staged_open = sqlite_open_path_nofollow(&staged_file)?;
        let staged_str = staged_open.to_string_lossy().into_owned();
        if let Err(err) = lease
            .conn()
            .execute("VACUUM INTO ?1;", [staged_str.as_str()])
        {
            if is_sqlite_busy(&err) {
                return Err(FsqliteError::write_conflict(format!(
                    "SQLite busy conflict during seal VACUUM INTO: {err}"
                ))
                .with_details(sqlite_error_details(&err)));
            }
            return Err(
                FsqliteError::io_error(format!("VACUUM INTO failed during seal(): {err}"))
                    .with_details(sqlite_error_details(&err)),
            );
        }

        // Enforce 0600 permissions before publishing out of 0700 staging directory.
        fs::set_permissions(&staged_file, fs::Permissions::from_mode(0o600)).map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to enforce 0600 permissions on {}",
                    staged_file.display()
                ),
            )
        })?;

        // Verify standalone DELETE-journal export integrity, header metadata, and FK check.
        let verify_uri = format!(
            "file:{}?mode=ro",
            percent_encode_sqlite_uri_path(&staged_open)
        );
        let vflags = OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_EXRESCODE;
        let vconn = Connection::open_with_flags(&verify_uri, vflags).map_err(|err| {
            FsqliteError::io_error(format!(
                "Failed opening sealed export for verification {}: {err}",
                staged_file.display()
            ))
            .with_details(sqlite_error_details(&err))
        })?;

        let fk_violations = {
            enable_defensive_mode(&vconn);
            let jm: String = vconn
                .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
                .map_err(|err| {
                    FsqliteError::io_error(format!("Failed reading sealed journal_mode: {err}"))
                        .with_details(sqlite_error_details(&err))
                })?;
            if !jm.eq_ignore_ascii_case("delete") {
                return Err(FsqliteError::corrupt_store(format!(
                    "Sealed export expected journal_mode='delete', got {jm:?}."
                )));
            }
            let app_id: i64 = vconn
                .query_row("PRAGMA application_id;", [], |r| r.get(0))
                .map_err(|err| {
                    FsqliteError::io_error(format!("Failed reading sealed application_id: {err}"))
                        .with_details(sqlite_error_details(&err))
                })?;
            if app_id != APP_ID {
                return Err(FsqliteError::corrupt_store(format!(
                    "Sealed export application_id mismatch: got {app_id}."
                )));
            }
            let export_uv = read_user_version(&vconn)?;
            if export_uv != source_uv {
                return Err(FsqliteError::corrupt_store(format!(
                    "Sealed export user_version {export_uv} disagrees with source {source_uv}."
                )));
            }
            {
                let mut stmt = vconn.prepare("PRAGMA quick_check;").map_err(|err| {
                    FsqliteError::io_error(format!("Sealed PRAGMA quick_check failed: {err}"))
                        .with_details(sqlite_error_details(&err))
                })?;
                let mut rows = stmt.query([]).map_err(|err| {
                    FsqliteError::io_error(format!("Sealed PRAGMA quick_check failed: {err}"))
                        .with_details(sqlite_error_details(&err))
                })?;
                let mut qc = Vec::new();
                while let Some(r) = rows.next().map_err(|err| {
                    FsqliteError::io_error(format!("Sealed PRAGMA quick_check failed: {err}"))
                        .with_details(sqlite_error_details(&err))
                })? {
                    qc.push(r.get::<_, String>(0).unwrap_or_default());
                }
                if qc.len() != 1 || qc[0] != "ok" {
                    return Err(FsqliteError::corrupt_store(format!(
                        "Sealed export PRAGMA quick_check failed: {qc:?}."
                    )));
                }
            }
            let mut fk_stmt = vconn.prepare("PRAGMA foreign_key_check;").map_err(|err| {
                FsqliteError::io_error(format!("Sealed PRAGMA foreign_key_check failed: {err}"))
                    .with_details(sqlite_error_details(&err))
            })?;
            let mut fk_rows = fk_stmt.query([]).map_err(|err| {
                FsqliteError::io_error(format!("Sealed PRAGMA foreign_key_check failed: {err}"))
                    .with_details(sqlite_error_details(&err))
            })?;
            let mut count = 0usize;
            while fk_rows
                .next()
                .map_err(|err| {
                    FsqliteError::io_error(format!("Sealed PRAGMA foreign_key_check failed: {err}"))
                        .with_details(sqlite_error_details(&err))
                })?
                .is_some()
            {
                count += 1;
            }
            count
        };
        drop(vconn);

        hooks.sync_file(&staged_file)?;

        // Create-only publication via hard_link() (never overwriting an existing dest).
        match hooks.link(&staged_file, &dest_path) {
            Ok(()) => {
                guard.linked = true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(FsqliteError::invalid_argument(format!(
                    "Seal destination already exists: {}",
                    dest_path.display()
                )));
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!(
                        "Failed to publish sealed export via link({}, {})",
                        staged_file.display(),
                        dest_path.display()
                    ),
                ));
            }
        }

        // F9: sync_dir(dest_parent) STRICTLY BEFORE unlinking staged temp file!
        hooks.sync_dir(dest_parent)?;

        fs::remove_file(&staged_file).map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to remove staged seal file {} after publish",
                    staged_file.display()
                ),
            )
        })?;
        fs::remove_dir(&staging_dir).map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to remove seal staging directory {} after publish",
                    staging_dir.display()
                ),
            )
        })?;

        hooks.sync_dir(dest_parent)?;

        let exported_bytes = fs::metadata(&dest_path)
            .map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!("Failed to stat sealed export {}", dest_path.display()),
                )
            })?
            .len();

        let has_external_blobs = self.descriptor.blobs_mode == "cas";
        let warnings = if has_external_blobs {
            vec![
                "Database-only export: this store uses blobs_mode='cas' and external \
                 content-addressed blobs under blobs/cas/ are NOT bundled in the sealed file; \
                 archive blobs/cas/ separately."
                    .to_owned(),
            ]
        } else {
            Vec::new()
        };

        drop(lease);
        Ok(SealResult {
            dest: dest_path.to_string_lossy().into_owned(),
            export_scope: "database-only".to_owned(),
            has_external_blobs,
            bytes: exported_bytes,
            foreign_key_violations: fk_violations,
            warnings,
        })
    }

    // ------------------------------------------------------------------
    // Handle teardown
    // ------------------------------------------------------------------

    /// Close this store handle, releasing its registry reference safely.
    pub fn close(&self) -> Result<()> {
        let cur_pid = std::process::id();
        if cur_pid != self.creator_pid {
            return Err(FsqliteError::handle_ownership_violation(
                "LocalStore.close() cannot be called in a forked child process.",
            )
            .with_detail("creator_pid", Value::Number(self.creator_pid.into()))
            .with_detail("current_pid", Value::Number(cur_pid.into())));
        }
        check_process_not_forked()?;
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let entry = {
            let guard = self.entry.lock().unwrap_or_else(|p| p.into_inner());
            Arc::clone(&guard)
        };
        if entry.current_owner_thread() == Some(thread::current().id()) {
            return Err(FsqliteError::handle_ownership_violation(
                "Cannot close LocalStore handle from inside an active transaction callback.",
            ));
        }
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.projection_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        release_registry_entry(&entry);
        Ok(())
    }
}

impl Drop for LocalStore {
    fn drop(&mut self) {
        // NEVER acquire inherited mutexes in a forked child process!
        if std::process::id() != self.creator_pid || check_process_not_forked().is_err() {
            return;
        }
        if !self.closed.swap(true, Ordering::AcqRel) {
            let entry = {
                let guard = self.entry.lock().unwrap_or_else(|p| p.into_inner());
                Arc::clone(&guard)
            };
            release_registry_entry(&entry);
        }
    }
}

fn read_revision_from_rtx(rtx: &mut ReadTx<'_>) -> Result<(String, i64, i64)> {
    let Some(row) = rtx.query_row(
        "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;",
        [],
    )?
    else {
        return Err(FsqliteError::corrupt_store(
            "fsqlite_revision row id=1 is missing.",
        ));
    };
    if row.len() < 3 {
        return Err(FsqliteError::corrupt_store(
            "fsqlite_revision returned fewer than 3 columns.",
        ));
    }
    let SqlValue::Text(epoch) = &row[0] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_revision.epoch (expected TEXT).",
        ));
    };
    if !is_valid_uuidv4(epoch) {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.epoch: {epoch:?}."
        )));
    }
    let SqlValue::Integer(rev) = row[1] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_revision.revision.",
        ));
    };
    if rev < 0 {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.revision: {rev}."
        )));
    }
    let SqlValue::Integer(vac) = row[2] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_revision.vacuum_state.",
        ));
    };
    if vac != 0 && vac != 1 {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.vacuum_state: {vac}."
        )));
    }
    Ok((epoch.clone(), rev, vac))
}

// ---------------------------------------------------------------------------
// Public store initialization, open, and guest read entry points
// ---------------------------------------------------------------------------

fn adopt_published_store_for_init(
    requested_path: &Path,
    effective_dir: &Path,
    relocated: bool,
    sharing_scope: SharingScope,
    options: &WalOpenOptions,
    effective_mount: &MountInfo,
    hooks: &WalHooks,
) -> Result<LocalStore> {
    if !options.exist_ok {
        return Err(FsqliteError::store_already_exists(format!(
            "Store already exists at {}.",
            effective_dir.display()
        )));
    }

    let descriptor = read_store_descriptor(effective_dir)?;
    if descriptor.engine != "wal"
        || descriptor.durability != options.durability
        || descriptor.blobs_mode != options.blobs_mode
        || descriptor.app_id != APP_ID
    {
        return Err(FsqliteError::store_config_conflict(format!(
            "Requested options conflict with existing fsqlite.json descriptor \
             (existing: engine={:?}, durability={:?}, blobs_mode={:?}; \
             requested: engine='wal', durability={:?}, blobs_mode={:?}).",
            descriptor.engine,
            descriptor.durability,
            descriptor.blobs_mode,
            options.durability,
            options.blobs_mode
        )));
    }

    let (entry, resolved_mount) = open_or_reuse_registry_entry(
        effective_dir,
        &descriptor,
        options,
        Some(effective_mount),
        hooks,
    )?;

    // C4/D2: Mandatory adoption directory durability barrier BEFORE returning success!
    if let Err(err) = hooks.sync_dir(effective_dir) {
        release_registry_entry(&entry);
        return Err(err);
    }

    Ok(LocalStore {
        path: requested_path.to_path_buf(),
        effective_path: effective_dir.to_path_buf(),
        relocated,
        sharing_scope,
        descriptor,
        mount: Mutex::new(resolved_mount),
        entry: Mutex::new(entry),
        options: options.clone(),
        hooks: hooks.clone(),
        creator_pid: std::process::id(),
        closed: AtomicBool::new(false),
        projection_cache: Mutex::new(HashMap::new()),
    })
}

fn adopt_init_intent(
    store_dir: &Path,
    options: &WalOpenOptions,
    hooks: &WalHooks,
) -> Result<InitIntent> {
    let intent_path = store_dir.join("init.intent.json");
    let (raw, _) = match read_bounded_regular_file(&intent_path, MAX_INTENT_BYTES) {
        Ok(pair) => pair,
        Err(BoundedReadError::Io(io_err)) => return Err(io_err),
        Err(err) => {
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid init.intent.json at {}: {err}",
                intent_path.display()
            )));
        }
    };
    let intent = parse_init_intent_bytes(&raw)?;

    if !options.exist_ok {
        return Err(FsqliteError::store_already_exists(format!(
            "Store initialization is already in progress at {} (init.intent.json present).",
            store_dir.display()
        )));
    }

    if intent.engine != "wal"
        || intent.durability != options.durability
        || intent.blobs_mode != options.blobs_mode
        || intent.app_id != APP_ID
        || intent.schema_version != options.schema_version
    {
        return Err(FsqliteError::store_config_conflict(format!(
            "Requested options conflict with existing init.intent.json \
             (intent: engine={:?}, durability={:?}, blobs_mode={:?}, schema_version={:?}; \
             requested: engine='wal', durability={:?}, blobs_mode={:?}, schema_version={:?}).",
            intent.engine,
            intent.durability,
            intent.blobs_mode,
            intent.schema_version,
            options.durability,
            options.blobs_mode,
            options.schema_version
        )));
    }

    // E3: Mandatory sync_dir(<store_dir>) BEFORE creating or modifying any shared payload!
    hooks.sync_dir(store_dir)?;
    Ok(intent)
}

fn load_or_publish_init_intent(
    store_dir: &Path,
    options: &WalOpenOptions,
    hooks: &WalHooks,
) -> Result<InitIntent> {
    let intent_path = store_dir.join("init.intent.json");
    if path_lexists(&intent_path) {
        return adopt_init_intent(store_dir, options, hooks);
    }

    if has_orphaned_baseline_artifacts(store_dir) {
        if !options.exist_ok {
            return Err(FsqliteError::store_already_exists(format!(
                "Pre-existing baseline artifacts found in {} without fsqlite.json.",
                store_dir.display()
            )));
        }
        return Err(FsqliteError::corrupt_store(format!(
            "Orphaned baseline artifacts found in {} without fsqlite.json or init.intent.json.",
            store_dir.display()
        )));
    }

    let fresh_intent = InitIntent {
        format: FORMAT_VERSION.to_owned(),
        store_id: new_uuidv4(),
        engine: "wal".to_owned(),
        durability: options.durability.clone(),
        blobs_mode: options.blobs_mode.clone(),
        app_id: APP_ID,
        schema_version: options.schema_version,
        attempt_id: new_uuidv4(),
        created_at: utc_now_iso(),
    };
    let intent_bytes = canonical_json_bytes(&fresh_intent.to_json_value()).map_err(|err| {
        FsqliteError::invalid_argument(format!("Failed serializing init.intent.json: {err}"))
    })?;

    let pub_opts = PublishOptions {
        temp_prefix: "init.intent.json.tmp",
        tmp_name: None,
        mode: 0o600,
        unlink_tmp_on_eexist: true,
    };
    let (linked, _) = canonical_publish_create_only_with_ops(
        store_dir,
        "init.intent.json",
        &intent_bytes,
        &pub_opts,
        default_sync_fd,
        |src, dst| hooks.link(src, dst),
        |dir| hooks.sync_dir(dir),
    )?;
    if linked {
        return Ok(fresh_intent);
    }
    adopt_init_intent(store_dir, options, hooks)
}

/// Initialize (or compatibly adopt when `options.exist_ok == true`) an `f2.0` `wal` store.
pub fn init_wal_store(path: &Path, options: WalOpenOptions) -> Result<LocalStore> {
    init_wal_store_with_hooks(path, options, WalHooks::default())
}

/// Variant of [`init_wal_store`] accepting injectable OS hooks for testing/fault injection.
pub fn init_wal_store_with_hooks(
    path: &Path,
    options: WalOpenOptions,
    hooks: WalHooks,
) -> Result<LocalStore> {
    check_process_not_forked()?;

    // Pre-step validation BEFORE any filesystem I/O (E12, A14).
    validate_init_options(&options)?;
    check_sqlite_version_with(options.sqlite_version_override, options.attested_backport)?;

    let req_mount = hooks.resolve_mount(path)?;
    let action = mount_admission_action(&req_mount, "wal", &options.durability)?;
    if action == AdmissionAction::Refuse {
        return Err(FsqliteError::non_local_mount(format!(
            "Mount {:?} (fstype={:?}, local_locks={}, persistent={}) cannot admit wal store with durability={:?}.",
            req_mount.mount_point,
            req_mount.fstype,
            req_mount.local_locks,
            req_mount.persistent,
            options.durability
        )));
    }

    let (effective_dir, effective_mount, relocated, sharing_scope) =
        if action == AdmissionAction::Relocate {
            let env_map = match &hooks.env {
                Some(e) => e.clone(),
                None => std::env::vars().collect(),
            };
            let reloc_opts = RelocationOptions {
                engine: "wal",
                durability: &options.durability,
                allow_private_fallback: options.allow_private_fallback,
                allow_memory_fallback: options.allow_memory_fallback,
                create_dirs: true,
            };
            let reloc = resolve_relocation_with(path, &req_mount, &reloc_opts, &env_map, |p| {
                hooks.resolve_mount(p)
            })?;
            if reloc.sharing_scope == SharingScope::ProcessMemory {
                return open_memory_cache_store(path, req_mount, &options);
            }
            let eff_dir = PathBuf::from(&reloc.effective_path);
            let eff_mount = hooks.resolve_mount(&eff_dir)?;
            (eff_dir, eff_mount, reloc.relocated, reloc.sharing_scope)
        } else {
            (
                path.to_path_buf(),
                req_mount,
                false,
                SharingScope::SharedLocal,
            )
        };

    // Step 1: Fast pre-check for existing fsqlite.json before taking init lock.
    let desc_path = effective_dir.join("fsqlite.json");
    if path_lexists(&desc_path) {
        return adopt_published_store_for_init(
            path,
            &effective_dir,
            relocated,
            sharing_scope,
            &options,
            &effective_mount,
            &hooks,
        );
    }

    // Step 2: Ensure <store_dir> (0700) and acquire advisory locks/init.lock/.
    ensure_dir_tree_0700(&effective_dir, |d| hooks.sync_dir(d))?;

    let mut lock_opts = DirLockOptions::new(effective_mount.local_locks);
    lock_opts.timeout_ms = options.init_lock_timeout_ms;
    lock_opts.purpose = "init".to_owned();
    let mut lock_hooks = DirLockHooks::default();
    if let Some(sync_dir_fn) = &hooks.sync_dir_fn {
        let f = Arc::clone(sync_dir_fn);
        lock_hooks.sync_dir_fn = Some(Box::new(move |p| f(p)));
    }
    let mut init_lock =
        DirLock::with_hooks(effective_dir.join("locks"), "init", lock_opts, lock_hooks)?;
    init_lock.acquire()?;

    let mut adopted_after_lock = false;
    let body_res: Result<()> = (|| {
        // B2: Mandatory immediate post-lock re-check of fsqlite.json.
        if path_lexists(&desc_path) {
            adopted_after_lock = true;
            return Ok(());
        }

        let intent = load_or_publish_init_intent(&effective_dir, &options, &hooks)?;

        // Step 4: Pre-create blobs/ directories (B5) and publish/adopt data.sqlite (F9).
        precreate_blob_dirs(&effective_dir, &intent.blobs_mode, |d| hooks.sync_dir(d))?;

        let data_path = effective_dir.join("data.sqlite");
        if path_lexists(&data_path) {
            adopt_existing_wal_database(&data_path, &intent, &options.durability, &hooks)?;
        } else {
            let tmp_db_path = effective_dir.join(format!("data.sqlite.tmp.{}", new_uuidv4()));
            create_staged_wal_database(&tmp_db_path, &intent, &options.durability)?;
            hooks.sync_file(&tmp_db_path)?;
            match hooks.link(&tmp_db_path, &data_path) {
                Ok(()) => {
                    // F9: sync_dir(<store_dir>) STRICTLY BEFORE unlinking tmp_db_path!
                    hooks.sync_dir(&effective_dir)?;
                    if let Err(err) = fs::remove_file(&tmp_db_path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(FsqliteError::from_io_error(
                            err,
                            format!(
                                "Failed to unlink {} after durable publish",
                                tmp_db_path.display()
                            ),
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if let Err(uerr) = fs::remove_file(&tmp_db_path)
                        && uerr.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(FsqliteError::from_io_error(
                            uerr,
                            format!("Failed to unlink {} after EEXIST", tmp_db_path.display()),
                        ));
                    }
                    if path_lexists(&desc_path) {
                        adopted_after_lock = true;
                    } else if !options.exist_ok {
                        return Err(FsqliteError::store_already_exists(format!(
                            "Concurrent initializer already published data.sqlite at {}.",
                            effective_dir.display()
                        )));
                    } else {
                        adopt_existing_wal_database(
                            &data_path,
                            &intent,
                            &options.durability,
                            &hooks,
                        )?;
                    }
                }
                Err(err) => {
                    if err.raw_os_error().is_some_and(is_link_unsupported_errno) {
                        let _ = fs::remove_file(&tmp_db_path);
                    }
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!(
                            "Create-only link({}, {}) failed",
                            tmp_db_path.display(),
                            data_path.display()
                        ),
                    ));
                }
            }
        }

        // Step 5: Publish fsqlite.json strictly LAST via create-only link() (F9).
        if !adopted_after_lock {
            let descriptor = StoreDescriptor {
                format: FORMAT_VERSION.to_owned(),
                store_id: intent.store_id,
                engine: "wal".to_owned(),
                durability: intent.durability,
                blobs_mode: intent.blobs_mode,
                app_id: APP_ID,
                created_at: intent.created_at,
            };
            let desc_bytes = canonical_json_bytes(&descriptor.to_json_value()).map_err(|err| {
                FsqliteError::invalid_argument(format!("Failed serializing fsqlite.json: {err}"))
            })?;
            let pub_opts = PublishOptions {
                temp_prefix: "fsqlite.json.tmp",
                tmp_name: None,
                mode: 0o600,
                unlink_tmp_on_eexist: true,
            };
            let (linked_desc, _) = canonical_publish_create_only_with_ops(
                &effective_dir,
                "fsqlite.json",
                &desc_bytes,
                &pub_opts,
                default_sync_fd,
                |src, dst| hooks.link(src, dst),
                |dir| hooks.sync_dir(dir),
            )?;
            if linked_desc {
                let _ = fs::remove_file(effective_dir.join("init.intent.json"));
                hooks.sync_dir(&effective_dir)?;
            } else {
                hooks.sync_dir(&effective_dir)?;
                let _ = read_store_descriptor(&effective_dir)?;
                let _ = fs::remove_file(effective_dir.join("init.intent.json"));
                hooks.sync_dir(&effective_dir)?;
                adopted_after_lock = true;
            }
        }

        Ok(())
    })();

    let release_res = init_lock.release();
    body_res?;
    release_res?;

    if adopted_after_lock {
        return adopt_published_store_for_init(
            path,
            &effective_dir,
            relocated,
            sharing_scope,
            &options,
            &effective_mount,
            &hooks,
        );
    }

    let final_descriptor = read_store_descriptor(&effective_dir)?;
    let (entry, resolved_mount) = open_or_reuse_registry_entry(
        &effective_dir,
        &final_descriptor,
        &options,
        Some(&effective_mount),
        &hooks,
    )?;

    Ok(LocalStore {
        path: path.to_path_buf(),
        effective_path: effective_dir,
        relocated,
        sharing_scope,
        descriptor: final_descriptor,
        mount: Mutex::new(resolved_mount),
        entry: Mutex::new(entry),
        options,
        hooks,
        creator_pid: std::process::id(),
        closed: AtomicBool::new(false),
        projection_cache: Mutex::new(HashMap::new()),
    })
}

/// Open an existing `f2.0` `wal` store without upgrading format or caller schema.
pub fn open_wal_store(path: &Path, options: WalOpenOptions) -> Result<LocalStore> {
    open_wal_store_with_hooks(path, options, WalHooks::default())
}

/// Variant of [`open_wal_store`] accepting injectable OS hooks.
pub fn open_wal_store_with_hooks(
    path: &Path,
    options: WalOpenOptions,
    hooks: WalHooks,
) -> Result<LocalStore> {
    check_process_not_forked()?;
    let descriptor = read_store_descriptor(path)?;
    if descriptor.engine != "wal" {
        return Err(FsqliteError::store_config_conflict(format!(
            "Expected wal store at {}, found engine={:?}.",
            path.display(),
            descriptor.engine
        )));
    }

    let (entry, resolved_mount) =
        open_or_reuse_registry_entry(path, &descriptor, &options, None, &hooks)?;
    Ok(LocalStore {
        path: path.to_path_buf(),
        effective_path: path.to_path_buf(),
        relocated: false,
        sharing_scope: SharingScope::SharedLocal,
        descriptor,
        mount: Mutex::new(resolved_mount),
        entry: Mutex::new(entry),
        options,
        hooks,
        creator_pid: std::process::id(),
        closed: AtomicBool::new(false),
        projection_cache: Mutex::new(HashMap::new()),
    })
}

/// Idempotently open or create an `f2.0` `wal` store (`init_wal_store` with `exist_ok = true`).
pub fn open_or_create_wal_store(path: &Path, mut options: WalOpenOptions) -> Result<LocalStore> {
    options.exist_ok = true;
    init_wal_store(path, options)
}

/// Variant of [`open_or_create_wal_store`] accepting injectable OS hooks.
pub fn open_or_create_wal_store_with_hooks(
    path: &Path,
    mut options: WalOpenOptions,
    hooks: WalHooks,
) -> Result<LocalStore> {
    options.exist_ok = true;
    init_wal_store_with_hooks(path, options, hooks)
}

/// Execute a strictly read-only guest callback against `path` (`A3`).
///
/// - Uses `mode=ro&immutable=1` strictly when `frozen == true` (certified frozen media such as a
///   `seal()` export).
/// - On a live WAL store (`frozen == false`), uses SQLite-coordinated `mode=ro` transactions and
///   fails closed with `GuestReadRequiresExport` if coordination is unavailable (e.g. `0555`
///   directory where `-shm` cannot be created).
pub fn read_only_guest<T, F>(path: &Path, fn_cb: F, frozen: bool) -> Result<T>
where
    F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
{
    read_only_guest_with_options(
        path,
        fn_cb,
        frozen,
        &WalOpenOptions::default(),
        &WalHooks::default(),
    )
}

/// Variant of [`read_only_guest`] accepting [`WalOpenOptions`] and [`WalHooks`].
pub fn read_only_guest_with_options<T, F>(
    path: &Path,
    fn_cb: F,
    frozen: bool,
    options: &WalOpenOptions,
    hooks: &WalHooks,
) -> Result<T>
where
    F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
{
    check_process_not_forked()?;
    check_sqlite_version_with(options.sqlite_version_override, options.attested_backport)?;

    let meta = fs::metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            FsqliteError::not_a_store(format!("Target path does not exist: {}", path.display()))
        } else {
            FsqliteError::from_io_error(err, format!("Failed to inspect {}", path.display()))
        }
    })?;

    let (descriptor, db_path) = if meta.is_dir() {
        let desc = read_store_descriptor(path)?;
        if desc.engine != "wal" {
            return Err(FsqliteError::store_config_conflict(format!(
                "Expected wal store at {}, found engine={:?}.",
                path.display(),
                desc.engine
            )));
        }
        let db = path.join("data.sqlite");
        let db_meta = fs::symlink_metadata(&db).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                FsqliteError::corrupt_store(format!(
                    "WAL store missing required data.sqlite: {}",
                    db.display()
                ))
            } else {
                FsqliteError::from_io_error(err, format!("Failed to lstat {}", db.display()))
            }
        })?;
        if !db_meta.file_type().is_file() {
            return Err(FsqliteError::corrupt_store(format!(
                "WAL data.sqlite is not a regular file: {}",
                db.display()
            )));
        }
        if !frozen {
            let mount_info = hooks.resolve_mount(path)?;
            if !admit_mount(&mount_info, "wal", &desc.durability, false, false)? {
                return Err(FsqliteError::non_local_mount(format!(
                    "Mount {:?} (fstype={:?}) cannot admit live WAL guest read.",
                    mount_info.mount_point, mount_info.fstype
                )));
            }
        }
        (Some(desc), db)
    } else if meta.is_file() {
        if !frozen {
            return Err(FsqliteError::not_a_store(format!(
                "Live WAL guest reads require a store directory (pass frozen=true for a sealed file): {}",
                path.display()
            )));
        }
        (None, path.to_path_buf())
    } else {
        return Err(FsqliteError::not_a_store(format!(
            "Target path is neither a store directory nor a frozen file: {}",
            path.display()
        )));
    };

    let resolved_db = fs::canonicalize(&db_path).map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to resolve {}", db_path.display()))
    })?;
    let encoded = percent_encode_sqlite_uri_path(&resolved_db);
    let uri = if frozen {
        format!("file:{encoded}?mode=ro&immutable=1")
    } else {
        format!("file:{encoded}?mode=ro")
    };

    let open_flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_EXRESCODE;

    let map_guest_sqlite_err = |err: rusqlite::Error| -> FsqliteError {
        let details = sqlite_error_details(&err);
        if !frozen && is_guest_coordination_unavailable(&err) {
            return FsqliteError::guest_read_requires_export(format!(
                "Coordinated SQLite WAL read is unavailable on this read-only store; \
                 produce a frozen export via seal(dest) first ({err})."
            ))
            .with_details(details);
        }
        if is_sqlite_corrupt(&err) {
            return FsqliteError::corrupt_store(format!(
                "SQLite corruption detected opening guest read: {err}"
            ))
            .with_details(details);
        }
        FsqliteError::io_error(format!(
            "Failed to open SQLite read-only guest connection: {err}"
        ))
        .with_details(details)
    };

    let conn = Connection::open_with_flags(&uri, open_flags).map_err(map_guest_sqlite_err)?;

    struct GuestConnGuard(Connection);
    impl Drop for GuestConnGuard {
        fn drop(&mut self) {
            if !self.0.is_autocommit() {
                let _ = self.0.execute_batch("ROLLBACK;");
            }
        }
    }
    let guard = GuestConnGuard(conn);

    enable_defensive_mode(&guard.0);
    exec_pragma_ignore_rows(
        &guard.0,
        &format!("PRAGMA busy_timeout = {};", options.busy_timeout_ms),
    )
    .map_err(map_guest_sqlite_err)?;
    exec_pragma_ignore_rows(&guard.0, "PRAGMA query_only = ON;").map_err(map_guest_sqlite_err)?;
    guard
        .0
        .execute_batch("BEGIN DEFERRED;")
        .map_err(map_guest_sqlite_err)?;

    if let Some(desc) = &descriptor {
        if let Err(err) = verify_wal_database_metadata(
            &guard.0,
            &desc.store_id,
            &desc.blobs_mode,
            options.schema_version,
            false,
            false,
        ) {
            // Reclassify SQLite read-only/cantopen/shm IoError during initial WAL table lookup.
            if !frozen && err.kind == ErrorKind::IoError {
                let ext = err
                    .details
                    .get("sqlite_errorcode")
                    .and_then(Value::as_i64)
                    .and_then(|v| i32::try_from(v).ok());
                let prim = ext.map(|c| c & 0xFF);
                if ext.is_some_and(|c| SQLITE_IOERR_SHM_CODES.contains(&c))
                    || matches!(prim, Some(SQLITE_READONLY | SQLITE_CANTOPEN))
                {
                    return Err(FsqliteError::guest_read_requires_export(format!(
                        "Coordinated SQLite WAL read is unavailable on this read-only store; \
                         produce a frozen export via seal(dest) first ({}).",
                        err.message
                    ))
                    .with_details(err.details));
                }
            }
            return Err(err);
        }
    } else if let Some(ceiling) = options.schema_version {
        let uv = read_user_version(&guard.0)?;
        if uv > ceiling {
            return Err(FsqliteError::newer_schema(format!(
                "Frozen export PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
            ))
            .with_detail("user_version", Value::Number(uv.into()))
            .with_detail("schema_version", Value::Number(ceiling.into())));
        }
    }

    let mut rtx = ReadTx::new(&guard.0, thread::current().id());
    let res = fn_cb(&mut rtx);
    let invalidated = rtx.is_invalidated() || rtx.is_autocommit();
    rtx.mark_closed();
    match res {
        Ok(val) => {
            if invalidated {
                return Err(FsqliteError::transaction_aborted(
                    "SQLite terminated the guest read transaction before callback returned.",
                ));
            }
            Ok(val)
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_readtx_internal_rollback_invalidation_e2() {
        let conn = Connection::open_in_memory().expect("open memory");
        conn.execute_batch(
            "CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT);
             INSERT INTO items VALUES (1, 'ok');",
        )
        .expect("seed");
        exec_pragma_ignore_rows(&conn, "PRAGMA query_only = ON;").expect("query_only");
        conn.execute_batch("BEGIN DEFERRED;").expect("begin");

        let mut rtx = ReadTx::new(&conn, thread::current().id());
        assert_eq!(
            rtx.scalar("SELECT val FROM items WHERE id = 1", [])
                .expect("read"),
            Some(SqlValue::Text("ok".to_owned()))
        );

        // Simulate SQLite automatic internal rollback of the read transaction (E2).
        conn.execute_batch("ROLLBACK;").expect("rollback");
        let err = rtx
            .execute("SELECT val FROM items WHERE id = 1", [])
            .expect_err("must refuse next statement after rollback");
        assert_eq!(err.kind, ErrorKind::TransactionAborted);
        assert!(rtx.is_invalidated());
    }

    #[test]
    fn test_parse_sqlite_header_validation_errors() {
        assert_eq!(
            parse_sqlite_header_bytes(&[0_u8; 50]).unwrap_err().kind,
            ErrorKind::CorruptStore
        );
        let mut bad_magic = [0_u8; 100];
        bad_magic[..16].copy_from_slice(b"Not a SQLite db!");
        assert_eq!(
            parse_sqlite_header_bytes(&bad_magic).unwrap_err().kind,
            ErrorKind::CorruptStore
        );
        let mut bad_ps = [0_u8; 100];
        bad_ps[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        bad_ps[16..18].copy_from_slice(&777_u16.to_be_bytes());
        assert_eq!(
            parse_sqlite_header_bytes(&bad_ps).unwrap_err().kind,
            ErrorKind::CorruptStore
        );
        let mut ok_64k = [0_u8; 100];
        ok_64k[..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        ok_64k[16..18].copy_from_slice(&1_u16.to_be_bytes());
        ok_64k[60..64].copy_from_slice(&42_i32.to_be_bytes());
        ok_64k[68..72].copy_from_slice(&(APP_ID as i32).to_be_bytes());
        let parsed = parse_sqlite_header_bytes(&ok_64k).expect("valid 64k header");
        assert_eq!(parsed.page_size, 65_536);
        assert_eq!(parsed.user_version, 42);
        assert_eq!(i64::from(parsed.application_id), APP_ID);
    }

    #[test]
    fn test_retire_registry_entry_and_transparent_reconnect_f3() {
        let dir = std::env::temp_dir().join(format!(
            "fsqlite-unit-retire-{}-{}",
            std::process::id(),
            new_uuidv4()
        ));
        let store = init_wal_store(&dir, WalOpenOptions::default()).expect("init wal");
        store
            .write(|tx| {
                tx.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)", [])?;
                tx.execute("INSERT INTO t VALUES (1)", [])?;
                Ok(())
            })
            .expect("seed");

        let meta = fs::metadata(dir.join("data.sqlite")).expect("stat db");
        let old_entry = {
            let guard = store.entry.lock().unwrap();
            Arc::clone(&guard)
        };
        assert_eq!(
            registry_refcount_for_inode(meta.dev(), meta.ino()).unwrap(),
            Some(1)
        );

        // Simulate unconfirmed ROLLBACK retirement (F3): evicts and closes old entry.
        retire_entry_after_drop(&old_entry);
        assert!(old_entry.is_retired());
        assert_eq!(
            registry_refcount_for_inode(meta.dev(), meta.ino()).unwrap(),
            None
        );

        // Next write transparently opens a fresh clean connection and commits!
        store
            .write(|tx| {
                tx.execute("INSERT INTO t VALUES (2)", [])?;
                Ok(())
            })
            .expect("transparent reconnect write");

        let count = store
            .read(|rtx| rtx.scalar("SELECT COUNT(*) FROM t", []))
            .expect("read count");
        assert_eq!(count, Some(SqlValue::Integer(2)));

        let new_entry = {
            let guard = store.entry.lock().unwrap();
            Arc::clone(&guard)
        };
        assert_eq!(new_entry.reconnect_gen.load(Ordering::Relaxed), 2);

        store.close().expect("close");
        let _ = fs::remove_dir_all(&dir);
    }
}
