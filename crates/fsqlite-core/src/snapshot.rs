//! `f2.0` [`SnapshotStore`] engine: lock-free CAS immutable SQLite snapshots.
//!
//! Implements:
//! - `docs/format-spec.md#initialization-ownership-immutable-initintentjson-and-create-only-publication`
//! - `docs/format-spec.md#snapshot-engine-contract`
//! - Normative invariants: `A1`, `A2`, `A3`, `A4`, `A7`, `A9`, `A12`, `A13`, `B2`, `B5`, `C3`,
//!   `C4`, `C5`, `D1`, `D2`, `E1`, `E2`, `E3`, `E8`, `E12`, `E13`, `F1`, `F3`, `F4`, `F5`, `F6`,
//!   `F9`, `F10`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::blobs::format_sha256_bytes;
use crate::dirlock::{DirLock, DirLockHooks, DirLockOptions};
use crate::durability::{
    PublishOptions, canonical_publish_create_only_with_ops, ensure_dir_0700_with_sync,
    is_link_unsupported_errno, sync_dir as default_sync_dir, sync_fd as default_sync_fd,
    sync_file as default_sync_file, write_file_exclusive_and_sync,
};
use crate::errors::{FsqliteError, Result};
use crate::json_strict::{
    APP_ID, BoundedReadError, FORMAT_VERSION, INT32_MAX, INT32_MIN, MAX_INTENT_BYTES,
    MAX_MANIFEST_BYTES, StoreDescriptor, StrictJsonOptions, canonical_json_bytes,
    is_safe_single_segment, is_valid_rfc3339_utc, is_valid_sha256, is_valid_uuidv4, new_uuidv4,
    parse_json_strict_bytes, read_bounded_regular_file, utc_now_iso,
};
use crate::mount::{MountInfo, SharingScope, admit_mount, resolve_mount as default_resolve_mount};
use crate::wal::{
    DEFAULT_INIT_LOCK_TIMEOUT_MS, DEFAULT_WRITE_ACQUIRE_BASE_MS, DEFAULT_WRITE_ACQUIRE_CAP_MS,
    FSQLITE_BLOB_REFS_DDL, FSQLITE_META_DDL, FSQLITE_REVISION_DDL, InitIntent, LinkPathFn,
    MountResolverFn, ReadTx, SealResult, SyncPathFn, Tx, absolutize_path, cached_local_hostname,
    check_process_not_forked, enable_defensive_mode, ensure_dir_tree_0700, exec_pragma_ignore_rows,
    has_orphaned_baseline_artifacts, is_sqlite_corrupt, is_sqlite_ioerr, jitter_sleep_ms,
    map_tx_sqlite_error, parse_init_intent_bytes, parse_sqlite_header_bytes, path_lexists,
    percent_encode_sqlite_uri_path, read_sqlite_header_readonly, read_store_descriptor,
    sqlite_error_details, sqlite_open_path_nofollow,
};

// ---------------------------------------------------------------------------
// Normative constants & schemas
// ---------------------------------------------------------------------------

pub const MAX_HEAD_REVALIDATIONS: usize = 3;
pub const MAX_SNAPSHOT_VERSION: u64 = 999_999_999_999;
pub const DEFAULT_SNAPSHOT_WRITE_RETRY_MAX: u32 = 8;

/// Exact 10-key schema of `commits/<12-digit>.json`.
pub const COMMIT_MANIFEST_REQUIRED_KEYS: [&str; 10] = [
    "version",
    "attempt_id",
    "snapshot",
    "parent_snapshot",
    "store_id",
    "schema_version",
    "sha256",
    "bytes",
    "created_at",
    "writer_id",
];

pub const BLOB_REFS_REQUIRED_COLUMNS: [&str; 4] =
    ["registry_version", "table_name", "column_name", "nullable"];

/// Exact canonical DDL for `fsqlite_inbox_applied`.
pub const FSQLITE_INBOX_APPLIED_DDL: &str = "\
CREATE TABLE IF NOT EXISTS fsqlite_inbox_applied (
    envelope_id TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT '',
    applied_at_ms INTEGER NOT NULL DEFAULT 0
);";

const IO_CHUNK_BYTES: usize = 65_536;

// ---------------------------------------------------------------------------
// Commit manifest schema & strictly read-only head discovery (F4, A7, E8)
// ---------------------------------------------------------------------------

/// Validated `f2.0` snapshot commit receipt `commits/<12-digit>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitManifest {
    pub version: u64,
    pub attempt_id: String,
    pub snapshot: String,
    pub parent_snapshot: Option<String>,
    pub store_id: String,
    pub schema_version: i32,
    pub sha256: String,
    pub bytes: u64,
    pub created_at: String,
    pub writer_id: String,
}

impl CommitManifest {
    /// Serialize to the exact 10-key JSON object matching `commits/<12-digit>.json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(10);
        obj.insert("version".to_owned(), Value::Number(self.version.into()));
        obj.insert(
            "attempt_id".to_owned(),
            Value::String(self.attempt_id.clone()),
        );
        obj.insert("snapshot".to_owned(), Value::String(self.snapshot.clone()));
        obj.insert(
            "parent_snapshot".to_owned(),
            match &self.parent_snapshot {
                Some(p) => Value::String(p.clone()),
                None => Value::Null,
            },
        );
        obj.insert("store_id".to_owned(), Value::String(self.store_id.clone()));
        obj.insert(
            "schema_version".to_owned(),
            Value::Number(self.schema_version.into()),
        );
        obj.insert("sha256".to_owned(), Value::String(self.sha256.clone()));
        obj.insert("bytes".to_owned(), Value::Number(self.bytes.into()));
        obj.insert(
            "created_at".to_owned(),
            Value::String(self.created_at.clone()),
        );
        obj.insert(
            "writer_id".to_owned(),
            Value::String(self.writer_id.clone()),
        );
        Value::Object(obj)
    }
}

/// Parse a canonical 12-digit commit receipt filename (`^([0-9]{12})\.json$`) into its version.
#[must_use]
pub fn parse_commit_filename(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(".json")?;
    if stem.len() != 12 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ver = stem.parse::<u64>().ok()?;
    if (1..=MAX_SNAPSHOT_VERSION).contains(&ver) {
        Some(ver)
    } else {
        None
    }
}

/// Parse a canonical snapshot filename (`^([0-9]{12})-(<uuidv4>)\.sqlite$`).
#[must_use]
pub fn parse_snapshot_filename(name: &str) -> Option<(u64, &str)> {
    let stem = name.strip_suffix(".sqlite")?;
    if stem.len() != 12 + 1 + 36 {
        return None;
    }
    let bytes = stem.as_bytes();
    if bytes[12] != b'-' {
        return None;
    }
    let ver_str = &stem[..12];
    if !ver_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ver = ver_str.parse::<u64>().ok()?;
    if !(1..=MAX_SNAPSHOT_VERSION).contains(&ver) {
        return None;
    }
    let attempt_id = &stem[13..];
    if !is_valid_uuidv4(attempt_id) {
        return None;
    }
    Some((ver, attempt_id))
}

/// Strictly parse and validate `commits/<12-digit>.json` bytes enforcing `F4` exact filename
/// binding (`<12-digit-version>-<attempt_id>.sqlite`).
pub fn parse_commit_manifest_bytes(
    raw: &[u8],
    expected_version: Option<u64>,
    expected_store_id: Option<&str>,
) -> Result<CommitManifest> {
    let opts = StrictJsonOptions {
        max_bytes: Some(MAX_MANIFEST_BYTES),
        schema_int_keys: &["version", "schema_version", "bytes"],
        nullable_schema_int_keys: &[],
        validate_payload_numbers: true,
    };
    let parsed = parse_json_strict_bytes(raw, &opts).map_err(|err| {
        FsqliteError::corrupt_store(format!("Malformed commit manifest JSON: {err}"))
    })?;
    let obj = parsed.as_object().ok_or_else(|| {
        FsqliteError::corrupt_store("Commit manifest root value must be a JSON object.")
    })?;

    for key in obj.keys() {
        if !COMMIT_MANIFEST_REQUIRED_KEYS.contains(&key.as_str()) {
            return Err(FsqliteError::corrupt_store(format!(
                "Unknown key in commit manifest: {key:?}."
            )));
        }
    }
    for req in COMMIT_MANIFEST_REQUIRED_KEYS {
        if !obj.contains_key(req) {
            return Err(FsqliteError::corrupt_store(format!(
                "Missing required key in commit manifest: {req:?}."
            )));
        }
    }

    let version_i64 = obj["version"]
        .as_i64()
        .filter(|&v| v >= 1 && (v as u64) <= MAX_SNAPSHOT_VERSION)
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid commit manifest version."))?;
    let version = version_i64 as u64;
    if let Some(exp) = expected_version
        && version != exp
    {
        return Err(FsqliteError::corrupt_store(format!(
            "Commit manifest version {version} disagrees with slot {exp}."
        )));
    }

    let attempt_id = obj["attempt_id"]
        .as_str()
        .filter(|s| is_valid_uuidv4(s))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid commit manifest attempt_id."))?;

    // F4: Exact derived filename binding <12-digit-version>-<attempt_id>.sqlite.
    let snapshot = obj["snapshot"]
        .as_str()
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid commit manifest snapshot."))?;
    let expected_snapshot = format!("{version:012}-{attempt_id}.sqlite");
    if !is_safe_single_segment(snapshot)
        || parse_snapshot_filename(snapshot).is_none()
        || snapshot != expected_snapshot
    {
        return Err(FsqliteError::corrupt_store(format!(
            "Commit manifest snapshot {snapshot:?} fails exact derived binding {expected_snapshot:?}."
        )));
    }

    let parent_snapshot = if version == 1 {
        if !obj["parent_snapshot"].is_null() {
            return Err(FsqliteError::corrupt_store(
                "Generation 1 commit manifest must have parent_snapshot=null.",
            ));
        }
        None
    } else {
        let ps = obj["parent_snapshot"]
            .as_str()
            .filter(|s| is_safe_single_segment(s))
            .ok_or_else(|| {
                FsqliteError::corrupt_store(format!(
                    "Generation {version} commit manifest has invalid parent_snapshot."
                ))
            })?;
        let (parent_ver, _) = parse_snapshot_filename(ps).ok_or_else(|| {
            FsqliteError::corrupt_store(format!(
                "Generation {version} parent_snapshot does not match snapshot pattern: {ps:?}."
            ))
        })?;
        if !(1..version).contains(&parent_ver) {
            return Err(FsqliteError::corrupt_store(format!(
                "Generation {version} parent_snapshot version {parent_ver} must be in 1..{}.",
                version - 1
            )));
        }
        Some(ps.to_owned())
    };

    let store_id = obj["store_id"]
        .as_str()
        .filter(|s| is_valid_uuidv4(s))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid commit manifest store_id."))?;
    if let Some(exp_sid) = expected_store_id
        && store_id != exp_sid
    {
        return Err(FsqliteError::corrupt_store(format!(
            "Commit manifest store_id {store_id:?} disagrees with descriptor {exp_sid:?}."
        )));
    }

    let schema_ver_i64 = obj["schema_version"]
        .as_i64()
        .filter(|&v| (INT32_MIN..=INT32_MAX).contains(&v))
        .ok_or_else(|| {
            FsqliteError::corrupt_store("Invalid commit manifest schema_version (expected int32).")
        })?;
    let schema_version = schema_ver_i64 as i32;

    let sha256 = obj["sha256"]
        .as_str()
        .filter(|s| is_valid_sha256(s))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid commit manifest sha256."))?;

    let byte_len_i64 = obj["bytes"].as_i64().filter(|&b| b > 0).ok_or_else(|| {
        FsqliteError::corrupt_store("Invalid commit manifest bytes (expected > 0).")
    })?;
    let bytes = byte_len_i64 as u64;

    let created_at = obj["created_at"]
        .as_str()
        .filter(|s| is_valid_rfc3339_utc(s))
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid commit manifest created_at."))?;

    let writer_id = obj["writer_id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| FsqliteError::corrupt_store("Invalid commit manifest writer_id."))?;

    Ok(CommitManifest {
        version,
        attempt_id: attempt_id.to_owned(),
        snapshot: snapshot.to_owned(),
        parent_snapshot,
        store_id: store_id.to_owned(),
        schema_version,
        sha256: sha256.to_owned(),
        bytes,
        created_at: created_at.to_owned(),
        writer_id: writer_id.to_owned(),
    })
}

/// Strictly parse and validate a 10-key commit receipt enforcing `F4` exact filename binding
/// (`<12-digit-version>-<attempt_id>.sqlite`).
pub fn validate_commit_receipt(
    raw: &[u8],
    expected_version: u64,
    expected_store_id: &str,
) -> Result<CommitManifest> {
    parse_commit_manifest_bytes(raw, Some(expected_version), Some(expected_store_id))
}

/// Strictly read and validate `<store_dir>/commits/<12-digit-version>.json`.
pub fn read_commit_manifest(
    store_dir: &Path,
    version: u64,
    expected_store_id: &str,
) -> Result<CommitManifest> {
    let fname = format!("{version:012}.json");
    let manifest_path = store_dir.join("commits").join(&fname);
    let (raw, _) = match read_bounded_regular_file(&manifest_path, MAX_MANIFEST_BYTES) {
        Ok(pair) => pair,
        Err(BoundedReadError::NotFound(_)) => {
            return Err(FsqliteError::corrupt_store(format!(
                "Missing required commit receipt: {fname}"
            )));
        }
        Err(BoundedReadError::NonRegularFile(msg) | BoundedReadError::TooLarge(msg)) => {
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid commit receipt {}: {msg}",
                manifest_path.display()
            )));
        }
        Err(BoundedReadError::Io(io_err)) => return Err(io_err),
    };
    validate_commit_receipt(&raw, version, expected_store_id)
}

/// Strictly read-only snapshot HEAD discovery (`A7`) with empty-readdir gen-1 probe and forward
/// `H + 1` freshness probes until `ENOENT`.
pub fn discover_snapshot_head(store_dir: &Path) -> Result<u64> {
    let commits_dir = store_dir.join("commits");
    let snapshots_dir = store_dir.join("snapshots");

    for (req_dir, label) in [(&commits_dir, "commits"), (&snapshots_dir, "snapshots")] {
        let meta = fs::symlink_metadata(req_dir).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                FsqliteError::corrupt_store(format!(
                    "Snapshot store missing required {label}/ directory: {}",
                    req_dir.display()
                ))
            } else {
                FsqliteError::from_io_error(err, format!("Failed to lstat {}", req_dir.display()))
            }
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(FsqliteError::corrupt_store(format!(
                "Snapshot store {label} path is not a regular directory: {}",
                req_dir.display()
            )));
        }
    }

    let rd = fs::read_dir(&commits_dir).map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to list {}", commits_dir.display()))
    })?;

    let mut head: u64 = 0;
    for item in rd {
        match item {
            Ok(ent) => {
                let name = ent.file_name().to_string_lossy().into_owned();
                if let Some(ver) = parse_commit_filename(&name)
                    && ver > head
                {
                    head = ver;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed reading entry in {}", commits_dir.display()),
                ));
            }
        }
    }

    // Empty cached readdir probe on generation 1 (A7).
    if head == 0 {
        let gen1 = commits_dir.join("000000000001.json");
        match fs::metadata(&gen1) {
            Ok(_) => head = 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed probing {}", gen1.display()),
                ));
            }
        }
    }

    // Forward freshness probe H + 1 until ENOENT (A7).
    while (1..MAX_SNAPSHOT_VERSION).contains(&head) {
        let nxt = commits_dir.join(format!("{:012}.json", head + 1));
        match fs::metadata(&nxt) {
            Ok(_) => head += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed probing {}", nxt.display()),
                ));
            }
        }
    }

    if head < 1 {
        return Err(FsqliteError::corrupt_store(format!(
            "Snapshot store has no committed generations in {}.",
            commits_dir.display()
        )));
    }
    Ok(head)
}

/// Validate complete gap-free `commits/1..=head` receipts including `parent_snapshot` chaining
/// without requiring legally reclaimed historical snapshot payloads `< head` (`E8`).
pub fn load_verified_receipt_chain(
    store_dir: &Path,
    head: u64,
    expected_store_id: &str,
) -> Result<BTreeMap<u64, CommitManifest>> {
    let mut manifests = BTreeMap::new();
    let mut prev_snapshot: Option<String> = None;
    for version in 1..=head {
        let manifest = read_commit_manifest(store_dir, version, expected_store_id)?;
        if version == 1 {
            if manifest.parent_snapshot.is_some() {
                return Err(FsqliteError::corrupt_store(format!(
                    "Generation 1 parent_snapshot must be null, got {:?}.",
                    manifest.parent_snapshot
                )));
            }
        } else if manifest.parent_snapshot != prev_snapshot {
            return Err(FsqliteError::corrupt_store(format!(
                "Generation {version} parent_snapshot {:?} does not chain to generation {} snapshot {:?}.",
                manifest.parent_snapshot,
                version - 1,
                prev_snapshot
            )));
        }
        prev_snapshot = Some(manifest.snapshot.clone());
        manifests.insert(version, manifest);
    }
    Ok(manifests)
}

// ---------------------------------------------------------------------------
// Shared file hashing, frozen SQLite inspection, & private staging helpers
// ---------------------------------------------------------------------------

/// Stream-hash `path` via `O_RDONLY | O_NOFOLLOW`; returns `Ok(None)` on `ENOENT`,
/// `Err(CorruptStore)` on symlink/directory/non-regular file, `Err(IoError)` on OS error.
pub(crate) fn sha256_regular_file_opt(path: &Path) -> Result<Option<(String, u64)>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EISDIR)) => {
            return Err(FsqliteError::corrupt_store(format!(
                "Expected regular non-symlink file, got symlink or directory: {}",
                path.display()
            )));
        }
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to open {}", path.display()),
            ));
        }
    };

    let meta = file.metadata().map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to fstat {}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(FsqliteError::corrupt_store(format!(
            "Path is not a regular file: {}",
            path.display()
        )));
    }

    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0_u8; IO_CHUNK_BYTES];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to read {}", path.display()),
                ));
            }
        }
    }
    Ok(Some((format_sha256_bytes(&hasher.finalize()), total)))
}

/// Stream-hash regular non-symlink `path` via `O_RDONLY | O_NOFOLLOW`, returning `(sha256, bytes)`.
pub fn sha256_regular_file(path: &Path) -> Result<(String, u64)> {
    match sha256_regular_file_opt(path)? {
        Some(pair) => Ok(pair),
        None => Err(FsqliteError::from_errno(
            libc::ENOENT,
            format!("File not found: {}", path.display()),
        )),
    }
}

/// Open a committed immutable snapshot file strictly read-only (`mode=ro&immutable=1`, zero writes).
pub fn open_frozen_snapshot_readonly(snap_path: &Path) -> Result<Connection> {
    let meta = fs::symlink_metadata(snap_path).map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to stat {}", snap_path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(FsqliteError::corrupt_store(format!(
            "Snapshot path is not a regular non-symlink file: {}",
            snap_path.display()
        )));
    }
    let resolved = sqlite_open_path_nofollow(snap_path)?;
    let uri = format!(
        "file:{}?mode=ro&immutable=1",
        percent_encode_sqlite_uri_path(&resolved)
    );
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    let conn = Connection::open_with_flags(&uri, flags).map_err(|err| {
        if is_sqlite_ioerr(&err) {
            FsqliteError::io_error(format!(
                "SQLite I/O error opening snapshot {}: {err}",
                snap_path.display()
            ))
            .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::corrupt_store(format!(
                "Failed opening snapshot {} as SQLite database: {err}",
                snap_path.display()
            ))
            .with_details(sqlite_error_details(&err))
        }
    })?;
    enable_defensive_mode(&conn);
    exec_pragma_ignore_rows(&conn, "PRAGMA query_only = ON;").map_err(|err| {
        if is_sqlite_ioerr(&err) {
            FsqliteError::io_error(format!("SQLite I/O error setting query_only: {err}"))
                .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::corrupt_store(format!("Failed setting query_only on snapshot: {err}"))
                .with_details(sqlite_error_details(&err))
        }
    })?;
    Ok(conn)
}

/// Verify the 4 normative `fsqlite_meta` rows via O(1) indexed primary-key lookups.
pub fn verify_fsqlite_meta_indexed(conn: &Connection, descriptor: &StoreDescriptor) -> Result<()> {
    for (key, expected) in [
        ("format", FORMAT_VERSION),
        ("store_id", descriptor.store_id.as_str()),
        ("engine", descriptor.engine.as_str()),
        ("blobs_mode", descriptor.blobs_mode.as_str()),
    ] {
        let row = conn.query_row(
            "SELECT value FROM fsqlite_meta WHERE key = ?1;",
            [key],
            |r| r.get::<_, SqlValue>(0),
        );
        match row {
            Ok(SqlValue::Text(actual)) if actual == expected => {}
            Ok(other) => {
                return Err(FsqliteError::corrupt_store(format!(
                    "fsqlite_meta[{key:?}] mismatch: expected {expected:?}, got {other:?}."
                )));
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(FsqliteError::corrupt_store(format!(
                    "fsqlite_meta[{key:?}] mismatch: expected {expected:?}, got None."
                )));
            }
            Err(err) => {
                if is_sqlite_ioerr(&err) {
                    return Err(FsqliteError::io_error(format!(
                        "SQLite I/O error reading fsqlite_meta: {err}"
                    ))
                    .with_details(sqlite_error_details(&err)));
                }
                return Err(FsqliteError::corrupt_store(format!(
                    "Failed verifying fsqlite_meta: {err}"
                ))
                .with_details(sqlite_error_details(&err)));
            }
        }
    }
    Ok(())
}

/// Read an integer SQLite `PRAGMA` result cleanly, separating `SQLITE_IOERR` from corruption.
pub fn read_pragma_i64(conn: &Connection, pragma: &str) -> Result<i64> {
    conn.query_row(&format!("PRAGMA {pragma};"), [], |r| r.get::<_, i64>(0))
        .map_err(|err| {
            if is_sqlite_ioerr(&err) {
                FsqliteError::io_error(format!("SQLite I/O error executing PRAGMA {pragma}: {err}"))
                    .with_details(sqlite_error_details(&err))
            } else {
                FsqliteError::corrupt_store(format!(
                    "SQLite error executing PRAGMA {pragma}: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            }
        })
}

/// Execute `PRAGMA quick_check`, separating `SQLITE_IOERR` from corruption.
pub fn run_pragma_quick_check(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("PRAGMA quick_check;").map_err(|err| {
        if is_sqlite_ioerr(&err) {
            FsqliteError::io_error(format!("SQLite I/O error during PRAGMA quick_check: {err}"))
                .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::corrupt_store(format!("SQLite PRAGMA quick_check failed: {err}"))
                .with_details(sqlite_error_details(&err))
        }
    })?;
    let mut rows = stmt.query([]).map_err(|err| {
        if is_sqlite_ioerr(&err) {
            FsqliteError::io_error(format!("SQLite I/O error during PRAGMA quick_check: {err}"))
                .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::corrupt_store(format!("SQLite PRAGMA quick_check failed: {err}"))
                .with_details(sqlite_error_details(&err))
        }
    })?;
    let mut results = Vec::new();
    while let Some(r) = rows.next().map_err(|err| {
        if is_sqlite_ioerr(&err) {
            FsqliteError::io_error(format!("SQLite I/O error during PRAGMA quick_check: {err}"))
                .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::corrupt_store(format!("SQLite PRAGMA quick_check failed: {err}"))
                .with_details(sqlite_error_details(&err))
        }
    })? {
        results.push(r.get::<_, String>(0).unwrap_or_default());
    }
    if results.len() != 1 || results[0] != "ok" {
        return Err(FsqliteError::corrupt_store(format!(
            "SQLite PRAGMA quick_check reported errors: {results:?}."
        )));
    }
    Ok(())
}

/// Run `PRAGMA foreign_key_check` and return violation count without failing.
pub fn count_foreign_key_violations(conn: &Connection) -> Result<usize> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check;").map_err(|err| {
        if is_sqlite_ioerr(&err) {
            FsqliteError::io_error(format!(
                "SQLite I/O error during PRAGMA foreign_key_check: {err}"
            ))
            .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::corrupt_store(format!("SQLite PRAGMA foreign_key_check failed: {err}"))
                .with_details(sqlite_error_details(&err))
        }
    })?;
    let mut rows = stmt.query([]).map_err(|err| {
        if is_sqlite_ioerr(&err) {
            FsqliteError::io_error(format!(
                "SQLite I/O error during PRAGMA foreign_key_check: {err}"
            ))
            .with_details(sqlite_error_details(&err))
        } else {
            FsqliteError::corrupt_store(format!("SQLite PRAGMA foreign_key_check failed: {err}"))
                .with_details(sqlite_error_details(&err))
        }
    })?;
    let mut count = 0usize;
    while rows
        .next()
        .map_err(|err| {
            if is_sqlite_ioerr(&err) {
                FsqliteError::io_error(format!(
                    "SQLite I/O error during PRAGMA foreign_key_check: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            } else {
                FsqliteError::corrupt_store(format!(
                    "SQLite PRAGMA foreign_key_check failed: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            }
        })?
        .is_some()
    {
        count += 1;
    }
    Ok(count)
}

fn quote_sql_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Validate `fsqlite_blob_refs` schema, `registry_version == 1`, and target table/column existence
/// (`C13`).
pub fn validate_blob_refs_table(conn: &Connection) -> Result<Vec<(String, String, bool)>> {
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

    let mut col_names = HashSet::new();
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info('fsqlite_blob_refs');")
            .map_err(|err| {
                FsqliteError::corrupt_store(format!("Failed inspecting fsqlite_blob_refs: {err}"))
                    .with_details(sqlite_error_details(&err))
            })?;
        let mut rows = stmt.query([]).map_err(|err| {
            FsqliteError::corrupt_store(format!("Failed inspecting fsqlite_blob_refs: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        while let Some(r) = rows.next().map_err(|err| {
            FsqliteError::corrupt_store(format!("Failed inspecting fsqlite_blob_refs: {err}"))
                .with_details(sqlite_error_details(&err))
        })? {
            if let Ok(name) = r.get::<_, String>(1) {
                col_names.insert(name);
            }
        }
    }
    for req in BLOB_REFS_REQUIRED_COLUMNS {
        if !col_names.contains(req) {
            return Err(FsqliteError::corrupt_store(format!(
                "fsqlite_blob_refs missing required column: {req:?}."
            )));
        }
    }

    let mut raw_rows = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT registry_version, table_name, column_name, nullable FROM fsqlite_blob_refs;",
            )
            .map_err(|err| {
                FsqliteError::corrupt_store(format!("Failed reading fsqlite_blob_refs: {err}"))
                    .with_details(sqlite_error_details(&err))
            })?;
        let mut rows = stmt.query([]).map_err(|err| {
            FsqliteError::corrupt_store(format!("Failed reading fsqlite_blob_refs: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        while let Some(r) = rows.next().map_err(|err| {
            FsqliteError::corrupt_store(format!("Failed reading fsqlite_blob_refs: {err}"))
                .with_details(sqlite_error_details(&err))
        })? {
            raw_rows.push((
                r.get::<_, SqlValue>(0).unwrap_or(SqlValue::Null),
                r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null),
                r.get::<_, SqlValue>(2).unwrap_or(SqlValue::Null),
                r.get::<_, SqlValue>(3).unwrap_or(SqlValue::Null),
            ));
        }
    }

    let mut validated = Vec::with_capacity(raw_rows.len());
    for (reg_ver, tbl_v, col_v, null_v) in raw_rows {
        let SqlValue::Integer(1) = reg_ver else {
            return Err(FsqliteError::corrupt_store(format!(
                "Unsupported fsqlite_blob_refs.registry_version: expected 1, got {reg_ver:?}."
            )));
        };
        let SqlValue::Text(table_name) = tbl_v else {
            return Err(FsqliteError::corrupt_store(
                "Invalid fsqlite_blob_refs.table_name.",
            ));
        };
        if table_name.is_empty() || table_name.contains('\0') {
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid fsqlite_blob_refs.table_name: {table_name:?}."
            )));
        }
        let SqlValue::Text(column_name) = col_v else {
            return Err(FsqliteError::corrupt_store(
                "Invalid fsqlite_blob_refs.column_name.",
            ));
        };
        if column_name.is_empty() || column_name.contains('\0') {
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid fsqlite_blob_refs.column_name: {column_name:?}."
            )));
        }
        let nullable = match null_v {
            SqlValue::Integer(0) => false,
            SqlValue::Integer(1) => true,
            other => {
                return Err(FsqliteError::corrupt_store(format!(
                    "Invalid fsqlite_blob_refs.nullable: expected 0 or 1, got {other:?}."
                )));
            }
        };

        let target_tbl: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1;",
                [table_name.as_str()],
                |r| r.get(0),
            )
            .ok();
        if target_tbl.is_none() {
            return Err(FsqliteError::corrupt_store(format!(
                "fsqlite_blob_refs references non-existent table {table_name:?}."
            )));
        }
        let mut target_cols = HashSet::new();
        {
            let q = format!("PRAGMA table_info({});", quote_sql_ident(&table_name));
            let mut stmt = conn.prepare(&q).map_err(|err| {
                FsqliteError::corrupt_store(format!(
                    "Failed validating fsqlite_blob_refs target {table_name:?}: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            })?;
            let mut rows = stmt.query([]).map_err(|err| {
                FsqliteError::corrupt_store(format!(
                    "Failed validating fsqlite_blob_refs target {table_name:?}: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            })?;
            while let Some(r) = rows.next().map_err(|err| {
                FsqliteError::corrupt_store(format!(
                    "Failed validating fsqlite_blob_refs target {table_name:?}: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            })? {
                if let Ok(name) = r.get::<_, String>(1) {
                    target_cols.insert(name);
                }
            }
        }
        if !target_cols.contains(&column_name) {
            return Err(FsqliteError::corrupt_store(format!(
                "fsqlite_blob_refs references non-existent column {table_name:?}.{column_name:?}."
            )));
        }
        validated.push((table_name, column_name, nullable));
    }

    Ok(validated)
}

fn select_verified_local_temp_base() -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        let trimmed = tmpdir.trim();
        if !trimmed.is_empty() {
            candidates.push(PathBuf::from(trimmed));
        }
    }
    candidates.push(std::env::temp_dir());
    candidates.push(PathBuf::from("/tmp"));

    let mut seen = HashSet::new();
    for base in candidates {
        if !seen.insert(base.clone()) || !base.is_dir() {
            continue;
        }
        if let Ok(info) = default_resolve_mount(&base)
            && info.local_locks
        {
            return base;
        }
    }
    std::env::temp_dir()
}

/// RAII owner-only `0700` private local staging directory (NEVER inside `<store_dir>`, `A9`).
pub(crate) struct PrivateLocalStagingDir {
    path: PathBuf,
}

impl PrivateLocalStagingDir {
    pub(crate) fn create() -> Result<Self> {
        let base = select_verified_local_temp_base();
        for _ in 0..8 {
            let candidate = base.join(format!("fsqlite-snap-stage-{}", new_uuidv4()));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => {
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).map_err(
                        |err| {
                            let _ = fs::remove_dir(&candidate);
                            FsqliteError::from_io_error(
                                err,
                                format!(
                                    "Failed setting 0700 mode on local staging dir {}",
                                    candidate.display()
                                ),
                            )
                        },
                    )?;
                    return Ok(Self { path: candidate });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!(
                            "Failed creating private local staging dir {}",
                            candidate.display()
                        ),
                    ));
                }
            }
        }
        Err(FsqliteError::io_error(
            "Failed creating unique private local staging directory after 8 attempts.",
        ))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateLocalStagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn copy_file_to_exclusive_and_hash(
    src: &mut File,
    dst_path: &Path,
    mode: u32,
) -> Result<(String, u64)> {
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst_path)
        .map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed creating exclusive staging file {}",
                    dst_path.display()
                ),
            )
        })?;

    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0_u8; IO_CHUNK_BYTES];

    let copy_res: Result<()> = (|| {
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed reading source snapshot into {}", dst_path.display()),
                    ));
                }
            };
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n]).map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!("Failed writing staging file {}", dst_path.display()),
                )
            })?;
            total = total.saturating_add(n as u64);
        }
        Ok(())
    })();

    drop(dst);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(dst_path);
        return Err(err);
    }

    Ok((format_sha256_bytes(&hasher.finalize()), total))
}

fn make_writer_id(attempt_id: &str) -> String {
    let prefix = &attempt_id[..attempt_id.len().min(8)];
    format!(
        "{}:{}:{prefix}",
        cached_local_hostname(),
        std::process::id()
    )
}

fn precreate_snapshot_subdirs<F>(
    store_dir: &Path,
    blobs_mode: &str,
    mut sync_dir_fn: F,
) -> Result<()>
where
    F: FnMut(&Path) -> Result<()>,
{
    ensure_dir_0700_with_sync(&store_dir.join("commits"), true, &mut sync_dir_fn)?;
    ensure_dir_0700_with_sync(&store_dir.join("snapshots"), true, &mut sync_dir_fn)?;
    ensure_dir_0700_with_sync(
        &store_dir.join("snapshots").join(".trash"),
        true,
        &mut sync_dir_fn,
    )?;
    ensure_dir_0700_with_sync(&store_dir.join("locks"), true, &mut sync_dir_fn)?;
    ensure_dir_0700_with_sync(&store_dir.join("inbox"), true, &mut sync_dir_fn)?;

    if matches!(blobs_mode, "cas" | "cache") {
        let blobs_dir = store_dir.join("blobs");
        ensure_dir_0700_with_sync(&blobs_dir, true, &mut sync_dir_fn)?;
        sync_dir_fn(store_dir)?;
        ensure_dir_0700_with_sync(&blobs_dir.join(".trash"), true, &mut sync_dir_fn)?;
        let leaf = if blobs_mode == "cas" { "cas" } else { "cache" };
        ensure_dir_0700_with_sync(&blobs_dir.join(leaf), true, &mut sync_dir_fn)?;
        sync_dir_fn(&blobs_dir)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn transfer_and_publish_snapshot_payload<SyncFile, SyncDir, Link>(
    local_db_path: &Path,
    snapshots_dir: &Path,
    attempt_id: &str,
    snapshot_name: &str,
    expected_sha256: &str,
    expected_bytes: u64,
    sync_file_fn: SyncFile,
    sync_dir_fn: SyncDir,
    link_fn: Link,
) -> Result<PathBuf>
where
    SyncFile: Fn(&Path) -> Result<()>,
    SyncDir: Fn(&Path) -> Result<()>,
    Link: Fn(&Path, &Path) -> std::io::Result<()>,
{
    let tmp_snap_path = snapshots_dir.join(format!(".tmp-{attempt_id}.sqlite"));
    let final_snap_path = snapshots_dir.join(snapshot_name);

    let mut src_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(local_db_path)
        .map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed opening local staged snapshot {}",
                    local_db_path.display()
                ),
            )
        })?;
    let (copied_sha256, copied_bytes) =
        copy_file_to_exclusive_and_hash(&mut src_file, &tmp_snap_path, 0o600)?;
    drop(src_file);

    if copied_bytes != expected_bytes || copied_sha256 != expected_sha256 {
        let _ = fs::remove_file(&tmp_snap_path);
        return Err(FsqliteError::io_error(format!(
            "Transferred snapshot digest/size mismatch for {}: \
             expected ({expected_bytes}, {expected_sha256}), got ({copied_bytes}, {copied_sha256}).",
            tmp_snap_path.display()
        )));
    }

    // Re-verify transferred file on destination mount BEFORE sync and publication.
    let (dest_sha256, dest_bytes) = match sha256_regular_file(&tmp_snap_path) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = fs::remove_file(&tmp_snap_path);
            return Err(err);
        }
    };
    if dest_bytes != expected_bytes || dest_sha256 != expected_sha256 {
        let _ = fs::remove_file(&tmp_snap_path);
        return Err(FsqliteError::io_error(format!(
            "Destination snapshot verification mismatch for {}: \
             expected ({expected_bytes}, {expected_sha256}), got ({dest_bytes}, {dest_sha256}).",
            tmp_snap_path.display()
        )));
    }

    if let Err(err) = sync_file_fn(&tmp_snap_path) {
        let _ = fs::remove_file(&tmp_snap_path);
        return Err(err);
    }

    // Create-only link into final snapshot filename.
    if let Err(err) = link_fn(&tmp_snap_path, &final_snap_path) {
        if err.raw_os_error().is_some_and(is_link_unsupported_errno) {
            let _ = fs::remove_file(&tmp_snap_path);
        }
        return Err(FsqliteError::from_io_error(
            err,
            format!(
                "Create-only link({}, {}) failed",
                tmp_snap_path.display(),
                final_snap_path.display()
            ),
        ));
    }

    // F9: sync_dir(snapshots/) STRICTLY BEFORE unlinking temp staging file.
    sync_dir_fn(snapshots_dir)?;

    if let Err(err) = fs::remove_file(&tmp_snap_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(FsqliteError::from_io_error(
            err,
            format!(
                "Failed unlinking staged snapshot temp file {}",
                tmp_snap_path.display()
            ),
        ));
    }

    Ok(final_snap_path)
}

fn assert_no_sqlite_sidecars(db_path: &Path) -> Result<()> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let sidecar = PathBuf::from(os);
        if path_lexists(&sidecar) {
            return Err(FsqliteError::io_error(format!(
                "Unexpected SQLite sidecar {} remained after closing DELETE-journal snapshot.",
                sidecar.display()
            )));
        }
    }
    Ok(())
}

fn rollback_local_conn_or_close(conn: &mut Option<Connection>) {
    let Some(c) = conn.as_ref() else {
        return;
    };
    if c.is_autocommit() {
        return;
    }
    if c.execute_batch("ROLLBACK;").is_err() || !c.is_autocommit() {
        let _ = conn.take();
    }
}

// ---------------------------------------------------------------------------
// Shared Irrevocable link(2) CAS & Receipt-First Reconciliation (D1, A1, A2, A3, F4)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotOutcome {
    Won,
    ForeignWin,
}

#[allow(clippy::too_many_arguments)]
fn reconcile_commit_slot_publication<SyncDir, Link, PostLinkHook>(
    store_dir: &Path,
    target_version: u64,
    expected_store_id: &str,
    attempt_id: &str,
    snapshot_name: &str,
    tmp_manifest_path: &Path,
    target_manifest_path: &Path,
    staged_snapshot_path: &Path,
    sync_dir_fn: SyncDir,
    link_fn: Link,
    post_link_before_sync_hook: Option<PostLinkHook>,
) -> Result<(SlotOutcome, Option<CommitManifest>)>
where
    SyncDir: Fn(&Path) -> Result<()>,
    Link: Fn(&Path, &Path) -> std::io::Result<()>,
    PostLinkHook: FnOnce(u64) -> Result<()>,
{
    let commits_dir = store_dir.join("commits");
    let snapshots_dir = store_dir.join("snapshots");

    match link_fn(tmp_manifest_path, target_manifest_path) {
        Ok(()) => {
            // Outcome A: link() returned 0 -> publication is IRREVOCABLE (A1)!
            if let Some(hook) = post_link_before_sync_hook {
                hook(target_version)?;
            }
            if let Err(err) = sync_dir_fn(&commits_dir) {
                // Post-link durability failure: preserve ALL files!
                return Err(FsqliteError::commit_outcome_unknown(
                    format!(
                        "Post-link sync_dir(commits/) failed for generation {target_version}: {err}"
                    ),
                    attempt_id,
                    target_version,
                ));
            }
            if let Err(err) = fs::remove_file(tmp_manifest_path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!(
                        "Failed to unlink staged commit manifest {} after durable publish",
                        tmp_manifest_path.display()
                    ),
                ));
            }
            return Ok((SlotOutcome::Won, None));
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) if err.raw_os_error().is_some_and(is_link_unsupported_errno) => {
            let _ = fs::remove_file(tmp_manifest_path);
            let _ = fs::remove_file(staged_snapshot_path);
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Create-only link({}, {}) unsupported",
                    tmp_manifest_path.display(),
                    target_manifest_path.display()
                ),
            ));
        }
        Err(_ambiguous) => {
            // Ambiguous link() error (ETIMEDOUT, EIO, ESTALE, ...): receipt-first reconciliation!
        }
    }

    // Outcome B: EEXIST or ambiguous link() error -> STRICT RECEIPT-FIRST RECONCILIATION!
    let (raw, _) = match read_bounded_regular_file(target_manifest_path, MAX_MANIFEST_BYTES) {
        Ok(pair) => pair,
        Err(err) => {
            return Err(FsqliteError::commit_outcome_unknown(
                format!(
                    "Unable to read commit receipt {} for reconciliation: {err}",
                    target_manifest_path.display()
                ),
                attempt_id,
                target_version,
            ));
        }
    };

    let winning = match validate_commit_receipt(&raw, target_version, expected_store_id) {
        Ok(m) => m,
        Err(err) => {
            return Err(FsqliteError::commit_outcome_unknown(
                format!(
                    "Commit receipt {} failed strict reconciliation validation: {err}",
                    target_manifest_path.display()
                ),
                attempt_id,
                target_version,
            ));
        }
    };

    // Own attempt won: BOTH attempt_id AND exact derived snapshot filename match ours.
    if winning.attempt_id == attempt_id && winning.snapshot == snapshot_name {
        let (actual_sha256, actual_bytes) = match sha256_regular_file(staged_snapshot_path) {
            Ok(pair) => pair,
            Err(err) => {
                return Err(FsqliteError::commit_outcome_unknown(
                    format!(
                        "Own winning snapshot {} could not be verified during reconciliation: {err}",
                        staged_snapshot_path.display()
                    ),
                    attempt_id,
                    target_version,
                ));
            }
        };
        if actual_bytes != winning.bytes || actual_sha256 != winning.sha256 {
            return Err(FsqliteError::commit_outcome_unknown(
                format!(
                    "Own winning snapshot {} digest/size mismatch during reconciliation.",
                    staged_snapshot_path.display()
                ),
                attempt_id,
                target_version,
            ));
        }

        if let Some(hook) = post_link_before_sync_hook {
            hook(target_version)?;
        }

        if let Err(err) = sync_dir_fn(&snapshots_dir).and_then(|()| sync_dir_fn(&commits_dir)) {
            return Err(FsqliteError::commit_outcome_unknown(
                format!(
                    "Durability sync_dir failed after own-win reconciliation for generation {target_version}: {err}"
                ),
                attempt_id,
                target_version,
            ));
        }

        if let Err(err) = fs::remove_file(tmp_manifest_path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to unlink staged commit manifest {} after own-win sync",
                    tmp_manifest_path.display()
                ),
            ));
        }

        return Ok((SlotOutcome::Won, Some(winning)));
    }

    // Proven distinct foreign winner: schema-valid AND BOTH attempt_id and snapshot differ.
    if winning.attempt_id != attempt_id && winning.snapshot != snapshot_name {
        let _ = fs::remove_file(tmp_manifest_path);
        let _ = fs::remove_file(staged_snapshot_path);
        return Ok((SlotOutcome::ForeignWin, Some(winning)));
    }

    // Defensive guard for any inconsistent identity (preserve ALL files!).
    Err(FsqliteError::commit_outcome_unknown(
        format!(
            "Inconsistent commit receipt identity at {}; preserving all files.",
            target_manifest_path.display()
        ),
        attempt_id,
        target_version,
    ))
}

// ---------------------------------------------------------------------------
// Options and injectable hooks
// ---------------------------------------------------------------------------

/// Options for [`init_snapshot_store`], [`open_snapshot_store`], and
/// [`open_or_create_snapshot_store`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOpenOptions {
    pub durability: String,
    pub blobs_mode: String,
    pub schema_version: Option<i32>,
    pub allow_qualified_shared: bool,
    pub allow_unverified_snapshot_cache: bool,
    pub freshness_qualified: bool,
    pub exist_ok: bool,
    pub init_lock_timeout_ms: u64,
}

impl Default for SnapshotOpenOptions {
    fn default() -> Self {
        Self {
            durability: "authoritative".to_owned(),
            blobs_mode: "none".to_owned(),
            schema_version: None,
            allow_qualified_shared: false,
            allow_unverified_snapshot_cache: false,
            freshness_qualified: true,
            exist_ok: false,
            init_lock_timeout_ms: DEFAULT_INIT_LOCK_TIMEOUT_MS,
        }
    }
}

impl SnapshotOpenOptions {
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
    pub fn with_allow_qualified_shared(mut self, allow: bool) -> Self {
        self.allow_qualified_shared = allow;
        self
    }

    #[must_use]
    pub fn with_allow_unverified_snapshot_cache(mut self, allow: bool) -> Self {
        self.allow_unverified_snapshot_cache = allow;
        self
    }

    #[must_use]
    pub fn with_freshness_qualified(mut self, qualified: bool) -> Self {
        self.freshness_qualified = qualified;
        self
    }

    #[must_use]
    pub fn with_exist_ok(mut self, exist_ok: bool) -> Self {
        self.exist_ok = exist_ok;
        self
    }

    #[must_use]
    pub fn with_init_lock_timeout_ms(mut self, ms: u64) -> Self {
        self.init_lock_timeout_ms = ms;
        self
    }
}

pub type DiscoverHeadFn = Arc<dyn Fn(&Path) -> Result<u64> + Send + Sync>;
pub type VersionHookFn = Box<dyn FnOnce(u64) -> Result<()>>;

/// Injectable OS hooks for [`SnapshotStore`] initialization, open, read, and seal.
#[derive(Clone, Default)]
pub struct SnapshotHooks {
    pub mount_resolver: Option<MountResolverFn>,
    pub sync_file_fn: Option<SyncPathFn>,
    pub sync_dir_fn: Option<SyncPathFn>,
    pub link_fn: Option<LinkPathFn>,
    pub discover_head_fn: Option<DiscoverHeadFn>,
    pub gen1_link_fn: Option<LinkPathFn>,
    pub gen1_attempt_id_override: Option<String>,
}

impl fmt::Debug for SnapshotHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotHooks")
            .field("mount_resolver", &self.mount_resolver.is_some())
            .field("sync_file_fn", &self.sync_file_fn.is_some())
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .field("link_fn", &self.link_fn.is_some())
            .field("discover_head_fn", &self.discover_head_fn.is_some())
            .field("gen1_link_fn", &self.gen1_link_fn.is_some())
            .field("gen1_attempt_id_override", &self.gen1_attempt_id_override)
            .finish()
    }
}

impl SnapshotHooks {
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

    fn gen1_link(&self, src: &Path, dst: &Path) -> std::io::Result<()> {
        match &self.gen1_link_fn {
            Some(f) => f(src, dst),
            None => self.link(src, dst),
        }
    }

    fn discover_head(&self, path: &Path) -> Result<u64> {
        match &self.discover_head_fn {
            Some(f) => f(path),
            None => discover_snapshot_head(path),
        }
    }
}

/// Per-call fault-injection hooks for [`SnapshotStore::write_with_hooks`].
#[derive(Default)]
pub struct SnapshotWriteHooks {
    pub sync_file_fn: Option<SyncPathFn>,
    pub sync_dir_fn: Option<SyncPathFn>,
    pub link_fn: Option<LinkPathFn>,
    pub commit_link_fn: Option<LinkPathFn>,
    pub discover_head_fn: Option<DiscoverHeadFn>,
    pub before_commit_link_hook: Option<VersionHookFn>,
    pub post_link_before_sync_hook: Option<VersionHookFn>,
    pub attempt_id_override: Option<String>,
}

impl fmt::Debug for SnapshotWriteHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotWriteHooks")
            .field("sync_file_fn", &self.sync_file_fn.is_some())
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .field("link_fn", &self.link_fn.is_some())
            .field("commit_link_fn", &self.commit_link_fn.is_some())
            .field("discover_head_fn", &self.discover_head_fn.is_some())
            .field(
                "before_commit_link_hook",
                &self.before_commit_link_hook.is_some(),
            )
            .field(
                "post_link_before_sync_hook",
                &self.post_link_before_sync_hook.is_some(),
            )
            .field("attempt_id_override", &self.attempt_id_override)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// SnapshotStore Handle
// ---------------------------------------------------------------------------

/// Lock-free CAS immutable SQLite snapshot store handle (`engine == "snapshot"`).
pub struct SnapshotStore {
    path: PathBuf,
    descriptor: StoreDescriptor,
    mount: MountInfo,
    options: SnapshotOpenOptions,
    hooks: SnapshotHooks,
    cached_head: AtomicU64,
    creator_pid: u32,
    closed: AtomicBool,
}

impl fmt::Debug for SnapshotStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotStore")
            .field("path", &self.path)
            .field("descriptor", &self.descriptor)
            .field("cached_head", &self.cached_head.load(Ordering::Acquire))
            .field("closed", &self.closed.load(Ordering::Acquire))
            .finish()
    }
}

impl SnapshotStore {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn effective_path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn relocated(&self) -> bool {
        false
    }

    #[must_use]
    pub const fn sharing_scope(&self) -> SharingScope {
        SharingScope::SharedLocal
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
    pub fn mount(&self) -> &MountInfo {
        &self.mount
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn freshness_qualified(&self) -> bool {
        self.options.freshness_qualified
    }

    pub(crate) fn discover_head_via_hooks(&self) -> Result<u64> {
        self.hooks.discover_head(&self.path)
    }

    pub(crate) fn sync_dir_via_hooks(&self, dir: &Path) -> Result<()> {
        self.hooks.sync_dir(dir)
    }

    pub(crate) fn sync_dir_hook_clone(&self) -> Option<SyncPathFn> {
        self.hooks.sync_dir_fn.clone()
    }

    pub(crate) fn link_hook_clone(&self) -> Option<LinkPathFn> {
        self.hooks.link_fn.clone()
    }

    pub(crate) fn check_handle_usable(&self) -> Result<()> {
        let cur_pid = std::process::id();
        if cur_pid != self.creator_pid {
            return Err(FsqliteError::handle_ownership_violation(format!(
                "SnapshotStore handle cannot be used across fork() \
                 (creator_pid={}, current_pid={cur_pid}).",
                self.creator_pid
            ))
            .with_detail("creator_pid", Value::Number(self.creator_pid.into()))
            .with_detail("current_pid", Value::Number(cur_pid.into())));
        }
        check_process_not_forked()?;
        if self.closed.load(Ordering::Acquire) {
            return Err(FsqliteError::handle_ownership_violation(
                "SnapshotStore handle has already been closed.",
            ));
        }
        Ok(())
    }

    fn resolve_head_with_revalidation_for_read(
        &self,
        use_cached_first: bool,
        discover_override: Option<&DiscoverHeadFn>,
    ) -> Result<(CommitManifest, PathBuf)> {
        let discover = |p: &Path| -> Result<u64> {
            match discover_override {
                Some(f) => f(p),
                None => self.hooks.discover_head(p),
            }
        };

        let cached = self.cached_head.load(Ordering::Acquire);
        let mut head = if use_cached_first && cached >= 1 {
            cached
        } else {
            discover(&self.path)?
        };

        for reval in 0..=MAX_HEAD_REVALIDATIONS {
            let manifest = read_commit_manifest(&self.path, head, &self.descriptor.store_id)?;
            let snap_path = self.path.join("snapshots").join(&manifest.snapshot);

            let mut file = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&snap_path)
            {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if reval < MAX_HEAD_REVALIDATIONS {
                        let fresh_head = discover(&self.path)?;
                        if fresh_head > head {
                            head = fresh_head;
                            self.cached_head.store(head, Ordering::Release);
                            continue;
                        }
                    }
                    if !self.options.freshness_qualified {
                        return Err(FsqliteError::io_error(format!(
                            "Cannot establish snapshot freshness for missing head candidate {head} \
                             on unqualified mount: {}",
                            snap_path.display()
                        )));
                    }
                    return Err(FsqliteError::corrupt_store(format!(
                        "Missing HEAD snapshot file for generation {head}: {}",
                        manifest.snapshot
                    )));
                }
                Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EISDIR)) => {
                    return Err(FsqliteError::corrupt_store(format!(
                        "HEAD snapshot is not a regular non-symlink file: {}",
                        snap_path.display()
                    )));
                }
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed opening {}", snap_path.display()),
                    ));
                }
            };

            let meta = file.metadata().map_err(|err| {
                FsqliteError::from_io_error(
                    err,
                    format!("Failed inspecting HEAD snapshot {}", snap_path.display()),
                )
            })?;
            if !meta.file_type().is_file() {
                return Err(FsqliteError::corrupt_store(format!(
                    "HEAD snapshot is not a regular non-symlink file: {}",
                    snap_path.display()
                )));
            }
            if meta.len() != manifest.bytes {
                return Err(FsqliteError::corrupt_store(format!(
                    "HEAD snapshot size mismatch for {}: expected {}, got {}.",
                    manifest.snapshot,
                    manifest.bytes,
                    meta.len()
                )));
            }

            let mut header_buf = Vec::with_capacity(100);
            let mut chunk = [0_u8; 100];
            while header_buf.len() < 100 {
                let need = 100 - header_buf.len();
                match file.read(&mut chunk[..need]) {
                    Ok(0) => break,
                    Ok(n) => header_buf.extend_from_slice(&chunk[..n]),
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(FsqliteError::from_io_error(
                            err,
                            format!("Failed inspecting HEAD snapshot {}", snap_path.display()),
                        ));
                    }
                }
            }
            drop(file);

            let header = parse_sqlite_header_bytes(&header_buf)?;
            if i64::from(header.application_id) != APP_ID {
                return Err(FsqliteError::corrupt_store(format!(
                    "HEAD snapshot {} application_id mismatch: expected {APP_ID}, got {}.",
                    manifest.snapshot, header.application_id
                )));
            }
            if header.user_version != manifest.schema_version {
                return Err(FsqliteError::corrupt_store(format!(
                    "HEAD snapshot {} header user_version {} disagrees with manifest schema_version {}.",
                    manifest.snapshot, header.user_version, manifest.schema_version
                )));
            }

            self.cached_head.store(head, Ordering::Release);
            return Ok((manifest, snap_path));
        }

        Err(FsqliteError::corrupt_store(format!(
            "Exhausted head revalidations for snapshot store {}.",
            self.path.display()
        )))
    }

    // ------------------------------------------------------------------
    // 100% Read-Only Reads (A7, A13, C9, E2, F5, F6)
    // ------------------------------------------------------------------

    fn execute_read<T, F>(
        &self,
        fn_cb: F,
        use_cached_first: bool,
        discover_override: Option<&DiscoverHeadFn>,
    ) -> Result<T>
    where
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        self.check_handle_usable()?;
        let (manifest, snap_path) =
            self.resolve_head_with_revalidation_for_read(use_cached_first, discover_override)?;

        let conn = open_frozen_snapshot_readonly(&snap_path)?;
        struct FrozenConnGuard(Connection);
        impl Drop for FrozenConnGuard {
            fn drop(&mut self) {
                if !self.0.is_autocommit() {
                    let _ = self.0.execute_batch("ROLLBACK;");
                }
            }
        }
        let guard = FrozenConnGuard(conn);

        guard.0.execute_batch("BEGIN DEFERRED;").map_err(|err| {
            if is_sqlite_ioerr(&err) {
                FsqliteError::io_error(format!(
                    "SQLite I/O error starting snapshot read on {}: {err}",
                    snap_path.display()
                ))
                .with_details(sqlite_error_details(&err))
            } else {
                FsqliteError::corrupt_store(format!(
                    "Failed starting snapshot read on {}: {err}",
                    snap_path.display()
                ))
                .with_details(sqlite_error_details(&err))
            }
        })?;

        verify_fsqlite_meta_indexed(&guard.0, &self.descriptor)?;
        let app_id = read_pragma_i64(&guard.0, "application_id")?;
        if app_id != APP_ID {
            return Err(FsqliteError::corrupt_store(format!(
                "Snapshot {} application_id mismatch: expected {APP_ID}, got {app_id}.",
                manifest.snapshot
            )));
        }
        let uv_i64 = read_pragma_i64(&guard.0, "user_version")?;
        let uv = i32::try_from(uv_i64).map_err(|_| {
            FsqliteError::corrupt_store(format!(
                "Snapshot user_version {uv_i64} out of int32 range."
            ))
        })?;
        if uv != manifest.schema_version {
            return Err(FsqliteError::corrupt_store(format!(
                "Snapshot {} PRAGMA user_version {uv} disagrees with manifest schema_version {}.",
                manifest.snapshot, manifest.schema_version
            )));
        }
        if let Some(ceiling) = self.options.schema_version
            && uv > ceiling
        {
            return Err(FsqliteError::newer_schema(format!(
                "Store PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
            ))
            .with_detail("user_version", Value::Number(uv.into()))
            .with_detail("schema_version", Value::Number(ceiling.into())));
        }

        let mut rtx = ReadTx::new(&guard.0, thread::current().id());
        let res = fn_cb(&mut rtx);
        let invalidated = rtx.is_invalidated() || rtx.is_autocommit();
        rtx.mark_closed();
        match res {
            Ok(val) => {
                if invalidated {
                    return Err(FsqliteError::transaction_aborted(
                        "SQLite terminated the snapshot read transaction before callback returned.",
                    ));
                }
                Ok(val)
            }
            Err(err) => Err(err),
        }
    }

    /// Execute 100% read-only callback against a committed snapshot generation (`0555`/`0444` safe).
    pub fn read<T, F>(&self, fn_cb: F) -> Result<T>
    where
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        self.execute_read(fn_cb, false, None)
    }

    /// Execute 100% read-only callback against freshly discovered HEAD (`A7`, `F6`).
    pub fn read_latest<T, F>(&self, fn_cb: F) -> Result<T>
    where
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        self.execute_read(fn_cb, false, None)
    }

    /// Execute a read starting from an explicit stale cached head candidate to verify `F6`
    /// bounded `ENOENT` revalidation.
    pub fn read_with_stale_head_candidate<T, F>(&self, stale_head: u64, fn_cb: F) -> Result<T>
    where
        F: FnOnce(&mut ReadTx<'_>) -> Result<T>,
    {
        self.cached_head.store(stale_head, Ordering::Release);
        self.execute_read(fn_cb, true, None)
    }

    // ------------------------------------------------------------------
    // Local Private Staging & Irrevocable CAS Write (F1, A1, A2, A9, A12, A13, C3, C5, E13, F3, F4)
    // ------------------------------------------------------------------

    /// Execute single-invocation `fn_cb(&mut tx)` locally and publish via irrevocable `link(2)` CAS.
    ///
    /// Returns `Ok((committed_version, result))`. NEVER silently replays `fn_cb` on
    /// `WriteConflict` (`A12`).
    pub fn write<T, F>(&self, fn_cb: F) -> Result<(u64, T)>
    where
        F: FnOnce(&mut Tx<'_>) -> Result<T>,
    {
        self.write_with_hooks(SnapshotWriteHooks::default(), fn_cb)
    }

    /// Variant of [`SnapshotStore::write`] accepting per-call fault-injection hooks.
    pub fn write_with_hooks<T, F>(
        &self,
        mut whooks: SnapshotWriteHooks,
        fn_cb: F,
    ) -> Result<(u64, T)>
    where
        F: FnOnce(&mut Tx<'_>) -> Result<T>,
    {
        self.check_handle_usable()?;

        let do_sync_file = |p: &Path| -> Result<()> {
            match &whooks.sync_file_fn {
                Some(f) => f(p),
                None => self.hooks.sync_file(p),
            }
        };
        let do_sync_dir = |p: &Path| -> Result<()> {
            match &whooks.sync_dir_fn {
                Some(f) => f(p),
                None => self.hooks.sync_dir(p),
            }
        };
        let do_link = |s: &Path, d: &Path| -> std::io::Result<()> {
            match &whooks.link_fn {
                Some(f) => f(s, d),
                None => self.hooks.link(s, d),
            }
        };
        let do_commit_link = |s: &Path, d: &Path| -> std::io::Result<()> {
            match &whooks.commit_link_fn {
                Some(f) => f(s, d),
                None => do_link(s, d),
            }
        };
        let do_discover = |p: &Path| -> Result<u64> {
            match &whooks.discover_head_fn {
                Some(f) => f(p),
                None => self.hooks.discover_head(p),
            }
        };

        let attempt_id = whooks.attempt_id_override.unwrap_or_else(new_uuidv4);

        // Steps 1-4 run inside a local private 0700 staging directory (NEVER inside store_dir, A9).
        let (
            parent_manifest,
            target_version,
            snapshot_name,
            final_snap_path,
            new_user_version,
            new_sha256,
            new_bytes,
            result,
        ) = {
            let local_tmp_dir = PrivateLocalStagingDir::create()?;
            let local_db_path = local_tmp_dir.path().join("stage.sqlite");

            let mut head = do_discover(&self.path)?;
            let mut resolved_parent: Option<CommitManifest> = None;

            for reval in 0..=MAX_HEAD_REVALIDATIONS {
                let candidate = read_commit_manifest(&self.path, head, &self.descriptor.store_id)?;
                let base_snap_path = self.path.join("snapshots").join(&candidate.snapshot);

                let mut src_file = match OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&base_snap_path)
                {
                    Ok(f) => f,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        if reval < MAX_HEAD_REVALIDATIONS {
                            let fresh_head = do_discover(&self.path)?;
                            if fresh_head > head {
                                head = fresh_head;
                                continue;
                            }
                        }
                        if !self.options.freshness_qualified {
                            return Err(FsqliteError::io_error(format!(
                                "Cannot establish snapshot freshness for missing base candidate {head}: {}",
                                base_snap_path.display()
                            )));
                        }
                        return Err(FsqliteError::corrupt_store(format!(
                            "Missing HEAD snapshot file for generation {head}: {}",
                            candidate.snapshot
                        )));
                    }
                    Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EISDIR)) => {
                        return Err(FsqliteError::corrupt_store(format!(
                            "Base snapshot is not a regular non-symlink file: {}",
                            base_snap_path.display()
                        )));
                    }
                    Err(err) => {
                        return Err(FsqliteError::from_io_error(
                            err,
                            format!("Failed opening base snapshot {}", base_snap_path.display()),
                        ));
                    }
                };

                let src_meta = src_file.metadata().map_err(|err| {
                    FsqliteError::from_io_error(
                        err,
                        format!("Failed fstat base snapshot {}", base_snap_path.display()),
                    )
                })?;
                if !src_meta.file_type().is_file() {
                    return Err(FsqliteError::corrupt_store(format!(
                        "Base snapshot is not a regular non-symlink file: {}",
                        base_snap_path.display()
                    )));
                }

                let _ = fs::remove_file(&local_db_path);
                let (copied_sha256, copied_bytes) =
                    copy_file_to_exclusive_and_hash(&mut src_file, &local_db_path, 0o600)?;
                drop(src_file);

                // C5: Verify unmodified local private base copy byte length & full SHA-256
                // STRICTLY BEFORE opening SQLite or invoking caller callback fn_cb!
                let (staged_sha256, staged_bytes) = sha256_regular_file(&local_db_path)?;
                if copied_bytes != candidate.bytes
                    || copied_sha256 != candidate.sha256
                    || staged_bytes != candidate.bytes
                    || staged_sha256 != candidate.sha256
                {
                    return Err(FsqliteError::corrupt_store(format!(
                        "Unmodified base snapshot {} checksum/size mismatch: \
                         expected ({}, {}), got ({staged_bytes}, {staged_sha256}).",
                        candidate.snapshot, candidate.bytes, candidate.sha256
                    )));
                }

                resolved_parent = Some(candidate);
                break;
            }

            let parent_manifest = resolved_parent.ok_or_else(|| {
                FsqliteError::corrupt_store(format!(
                    "Exhausted base head revalidations for {}.",
                    self.path.display()
                ))
            })?;

            let target_version = parent_manifest.version + 1;
            if target_version > MAX_SNAPSHOT_VERSION {
                return Err(FsqliteError::io_error(format!(
                    "Snapshot generation {target_version} exceeds f2.0 maximum {MAX_SNAPSHOT_VERSION}."
                )));
            }

            // Step 3: Execute mutable SQLite transaction on local private copy ONLY (A9).
            let open_path = sqlite_open_path_nofollow(&local_db_path)?;
            let open_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_EXRESCODE;
            let conn = Connection::open_with_flags(&open_path, open_flags).map_err(|err| {
                if is_sqlite_corrupt(&err) {
                    FsqliteError::corrupt_store(format!(
                        "SQLite corruption opening local snapshot staging DB: {err}"
                    ))
                    .with_details(sqlite_error_details(&err))
                } else {
                    FsqliteError::io_error(format!(
                        "SQLite I/O error opening local snapshot staging DB: {err}"
                    ))
                    .with_details(sqlite_error_details(&err))
                }
            })?;
            let mut conn_opt = Some(conn);
            let mut committed = false;

            let stage_result: Result<(T, i32)> = (|| {
                let c = conn_opt.as_ref().expect("conn open");
                enable_defensive_mode(c);
                let jm: String = c
                    .query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))
                    .map_err(|err| {
                        FsqliteError::io_error(format!(
                            "Failed setting local snapshot staging journal_mode=DELETE: {err}"
                        ))
                        .with_details(sqlite_error_details(&err))
                    })?;
                if !jm.eq_ignore_ascii_case("delete") {
                    return Err(FsqliteError::io_error(format!(
                        "Failed setting local snapshot staging journal_mode=DELETE (got {jm:?})."
                    )));
                }
                exec_pragma_ignore_rows(c, "PRAGMA foreign_keys = ON;").map_err(|err| {
                    FsqliteError::io_error(format!("Failed setting foreign_keys=ON: {err}"))
                        .with_details(sqlite_error_details(&err))
                })?;
                exec_pragma_ignore_rows(c, "PRAGMA temp_store = MEMORY;").map_err(|err| {
                    FsqliteError::io_error(format!("Failed setting temp_store=MEMORY: {err}"))
                        .with_details(sqlite_error_details(&err))
                })?;
                c.execute_batch("BEGIN IMMEDIATE;").map_err(|err| {
                    map_tx_sqlite_error(&err, "Failed starting local snapshot transaction")
                })?;

                let app_id = read_pragma_i64(c, "application_id")?;
                if app_id != APP_ID {
                    return Err(FsqliteError::corrupt_store(format!(
                        "Base snapshot {} application_id mismatch: expected {APP_ID}, got {app_id}.",
                        parent_manifest.snapshot
                    )));
                }
                verify_fsqlite_meta_indexed(c, &self.descriptor)?;
                let base_uv_i64 = read_pragma_i64(c, "user_version")?;
                let base_uv = i32::try_from(base_uv_i64).map_err(|_| {
                    FsqliteError::corrupt_store("Base snapshot user_version out of int32 range.")
                })?;
                if base_uv != parent_manifest.schema_version {
                    return Err(FsqliteError::corrupt_store(format!(
                        "Base snapshot {} PRAGMA user_version {base_uv} disagrees with manifest schema_version {}.",
                        parent_manifest.snapshot, parent_manifest.schema_version
                    )));
                }
                if let Some(ceiling) = self.options.schema_version
                    && base_uv > ceiling
                {
                    return Err(FsqliteError::newer_schema(format!(
                        "Store PRAGMA user_version ({base_uv}) exceeds handle schema_version ceiling ({ceiling})."
                    ))
                    .with_detail("user_version", Value::Number(base_uv.into()))
                    .with_detail("schema_version", Value::Number(ceiling.into())));
                }

                // Invoke fn_cb(&mut tx) AT MOST ONCE (A12).
                let cb_result = {
                    let mut tx = Tx::new(c, thread::current().id());
                    let r = fn_cb(&mut tx);
                    let invalidated = tx.is_invalidated();
                    tx.mark_closed();
                    match r {
                        Ok(val) => {
                            // C3/E13: Final pre-commit transaction ownership verification!
                            if invalidated || c.is_autocommit() {
                                return Err(FsqliteError::transaction_aborted(
                                    "SQLite terminated the write transaction before commit; zero snapshots published.",
                                ));
                            }
                            val
                        }
                        Err(err) => return Err(err),
                    }
                };

                // Increment fsqlite_revision if present, then COMMIT with F3 rollback on error.
                let has_rev: Option<i64> = c
                    .query_row(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_revision';",
                        [],
                        |r| r.get(0),
                    )
                    .ok();
                if has_rev.is_some()
                    && let Err(err) = c.execute(
                        "UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;",
                        [],
                    )
                {
                    rollback_local_conn_or_close(&mut conn_opt);
                    return Err(map_tx_sqlite_error(
                        &err,
                        "SQLite error updating fsqlite_revision during local snapshot commit",
                    ));
                }

                if let Err(err) = c.execute_batch("COMMIT;") {
                    rollback_local_conn_or_close(&mut conn_opt);
                    return Err(map_tx_sqlite_error(
                        &err,
                        "SQLite error during local snapshot COMMIT",
                    ));
                }
                // E13: Record commit success IMMEDIATELY after COMMIT succeeds and BEFORE closing!
                committed = true;

                // Post-COMMIT integrity & metadata verification before closing SQLite.
                let post_app_id = read_pragma_i64(c, "application_id")?;
                if post_app_id != APP_ID {
                    committed = false;
                    return Err(FsqliteError::corrupt_store(format!(
                        "Callback mutated PRAGMA application_id to {post_app_id}; expected {APP_ID}."
                    )));
                }
                if let Err(err) = verify_fsqlite_meta_indexed(c, &self.descriptor) {
                    committed = false;
                    return Err(err);
                }
                let post_jm: String = c
                    .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
                    .map_err(|err| {
                        committed = false;
                        FsqliteError::corrupt_store(format!(
                            "Failed verifying local snapshot journal_mode: {err}"
                        ))
                        .with_details(sqlite_error_details(&err))
                    })?;
                if !post_jm.eq_ignore_ascii_case("delete") {
                    committed = false;
                    return Err(FsqliteError::corrupt_store(format!(
                        "Callback changed journal_mode to {post_jm:?}; snapshot requires 'delete'."
                    )));
                }
                if let Err(err) = run_pragma_quick_check(c) {
                    committed = false;
                    return Err(err);
                }
                let new_uv_i64 = read_pragma_i64(c, "user_version")?;
                let new_uv = i32::try_from(new_uv_i64).map_err(|_| {
                    committed = false;
                    FsqliteError::corrupt_store("Committed user_version out of int32 range.")
                })?;

                Ok((cb_result, new_uv))
            })();

            if !committed {
                rollback_local_conn_or_close(&mut conn_opt);
            }
            drop(conn_opt);

            let (result, new_user_version) = stage_result?;
            if !committed {
                return Err(FsqliteError::transaction_aborted(
                    "Local snapshot commit did not succeed; aborting publication.",
                ));
            }
            assert_no_sqlite_sidecars(&local_db_path)?;

            let (new_sha256, new_bytes) = sha256_regular_file(&local_db_path)?;
            let snapshot_name = format!("{target_version:012}-{attempt_id}.sqlite");
            let snapshots_dir = self.path.join("snapshots");
            let final_snap_path = transfer_and_publish_snapshot_payload(
                &local_db_path,
                &snapshots_dir,
                &attempt_id,
                &snapshot_name,
                &new_sha256,
                new_bytes,
                do_sync_file,
                do_sync_dir,
                do_link,
            )?;

            (
                parent_manifest,
                target_version,
                snapshot_name,
                final_snap_path,
                new_user_version,
                new_sha256,
                new_bytes,
                result,
            )
        };

        // Step 5: Stage commit manifest & execute MANDATORY PREDECESSOR DURABILITY BARRIER (F1)!
        let commits_dir = self.path.join("commits");
        let tmp_manifest_path = commits_dir.join(format!(".tmp-{attempt_id}.json"));
        let target_manifest_path = commits_dir.join(format!("{target_version:012}.json"));

        let manifest_obj = CommitManifest {
            version: target_version,
            attempt_id: attempt_id.clone(),
            snapshot: snapshot_name.clone(),
            parent_snapshot: Some(parent_manifest.snapshot),
            store_id: self.descriptor.store_id.clone(),
            schema_version: new_user_version,
            sha256: new_sha256,
            bytes: new_bytes,
            created_at: utc_now_iso(),
            writer_id: make_writer_id(&attempt_id),
        };
        let manifest_bytes =
            canonical_json_bytes(&manifest_obj.to_json_value()).map_err(|err| {
                FsqliteError::invalid_argument(format!("Failed serializing commit manifest: {err}"))
            })?;

        if let Err(err) = write_file_exclusive_and_sync(&tmp_manifest_path, &manifest_bytes, 0o600)
        {
            let _ = fs::remove_file(&tmp_manifest_path);
            let _ = fs::remove_file(&final_snap_path);
            return Err(err);
        }

        // F1: Mandatory predecessor durability barrier sync_dir(commits/) for validated parent N
        // STRICTLY BEFORE calling link() on commits/<N+1>.json!
        if let Err(err) = do_sync_dir(&commits_dir) {
            let _ = fs::remove_file(&tmp_manifest_path);
            let _ = fs::remove_file(&final_snap_path);
            return Err(err);
        }

        if let Some(hook) = whooks.before_commit_link_hook.take() {
            hook(target_version)?;
        }

        // Step 6: Irrevocable slot publication via link(2) & receipt-first reconciliation (A1, A2, F4).
        let (outcome, winning_manifest) = reconcile_commit_slot_publication(
            &self.path,
            target_version,
            &self.descriptor.store_id,
            &attempt_id,
            &snapshot_name,
            &tmp_manifest_path,
            &target_manifest_path,
            &final_snap_path,
            do_sync_dir,
            do_commit_link,
            whooks.post_link_before_sync_hook.take(),
        )?;

        if outcome == SlotOutcome::Won {
            self.cached_head.fetch_max(target_version, Ordering::AcqRel);
            return Ok((target_version, result));
        }

        let mut err = FsqliteError::write_conflict(format!(
            "Concurrent writer committed generation {target_version}; attempt {attempt_id} lost CAS race."
        ))
        .with_detail("version", Value::Number(target_version.into()))
        .with_detail("attempt_id", Value::String(attempt_id));
        if let Some(w) = winning_manifest {
            err = err.with_detail("winning_attempt_id", Value::String(w.attempt_id));
        }
        Err(err)
    }

    /// Opt-in replay-safe write retrying **ONLY** `WriteConflict` (`A12`, `F3`).
    ///
    /// NEVER retries `CommitOutcomeUnknown`, constraint errors (`F3`), `TransactionAborted` (`C3`),
    /// `CorruptStore` (`C5`), `NewerSchema` (`A13`), or `IoError`.
    pub fn write_retryable<T, F>(&self, max_retries: u32, mut fn_cb: F) -> Result<(u64, T)>
    where
        F: FnMut(&mut Tx<'_>) -> Result<T>,
    {
        self.check_handle_usable()?;
        let mut attempt: u32 = 0;
        loop {
            match self.write(&mut fn_cb) {
                Ok(pair) => return Ok(pair),
                Err(err) if err.retryable_in_write_retryable() => {
                    if attempt >= max_retries {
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
    // Metadata, Export, & Teardown
    // ------------------------------------------------------------------

    /// Return `(store_id, head_version)` from freshly discovered HEAD.
    pub fn revision(&self) -> Result<(String, u64)> {
        self.check_handle_usable()?;
        let head = self.hooks.discover_head(&self.path)?;
        self.cached_head.store(head, Ordering::Release);
        Ok((self.descriptor.store_id.clone(), head))
    }

    /// Atomically export a standalone `0600` `DELETE`-journal SQLite copy of HEAD (ZERO source writes).
    pub fn seal(&self, dest: &Path) -> Result<SealResult> {
        self.seal_with_hooks(dest, &self.hooks)
    }

    /// Variant of [`SnapshotStore::seal`] with injectable durability hooks.
    pub fn seal_with_hooks(&self, dest: &Path, hooks: &SnapshotHooks) -> Result<SealResult> {
        self.check_handle_usable()?;
        seal_snapshot_store_dir(
            &self.path,
            dest,
            &self.descriptor,
            self.options.freshness_qualified,
            hooks,
        )
    }

    /// Close this [`SnapshotStore`] handle safely.
    pub fn close(&self) -> Result<()> {
        let cur_pid = std::process::id();
        if cur_pid != self.creator_pid {
            return Err(FsqliteError::handle_ownership_violation(
                "SnapshotStore.close() cannot be called in a forked child process.",
            )
            .with_detail("creator_pid", Value::Number(self.creator_pid.into()))
            .with_detail("current_pid", Value::Number(cur_pid.into())));
        }
        check_process_not_forked()?;
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

/// Export a standalone `0600` `DELETE`-journal copy of HEAD snapshot from `store_dir` (ZERO
/// source writes; safe on `0555`/`0444` trees).
pub fn seal_snapshot_store_dir(
    store_dir: &Path,
    dest: &Path,
    descriptor: &StoreDescriptor,
    freshness_qualified: bool,
    hooks: &SnapshotHooks,
) -> Result<SealResult> {
    let dest_path = absolutize_path(dest)?;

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
    let store_real = fs::canonicalize(store_dir).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to resolve store directory {}", store_dir.display()),
        )
    })?;
    let store_meta = fs::metadata(&store_real).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to stat store directory {}", store_real.display()),
        )
    })?;
    let forbidden_inode = (store_meta.dev(), store_meta.ino());

    let mut cur = fs::canonicalize(dest_parent).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to resolve realpath of {}", dest_parent.display()),
        )
    })?;
    loop {
        let cur_meta = fs::metadata(&cur).map_err(|err| {
            FsqliteError::from_io_error(err, format!("Failed to stat ancestor {}", cur.display()))
        })?;
        if (cur_meta.dev(), cur_meta.ino()) == forbidden_inode {
            return Err(FsqliteError::invalid_argument(format!(
                "Seal destination {} resolves inside store directory {}.",
                dest_path.display(),
                store_dir.display()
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

    // Resolve HEAD with bounded F6 stale-head revalidation (strictly read-only on source).
    let mut head = hooks.discover_head(store_dir)?;
    let mut resolved: Option<(CommitManifest, PathBuf)> = None;
    for reval in 0..=MAX_HEAD_REVALIDATIONS {
        let manifest = read_commit_manifest(store_dir, head, &descriptor.store_id)?;
        let snap_path = store_dir.join("snapshots").join(&manifest.snapshot);
        match fs::symlink_metadata(&snap_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(FsqliteError::corrupt_store(format!(
                        "HEAD snapshot is not a regular non-symlink file: {}",
                        snap_path.display()
                    )));
                }
                resolved = Some((manifest, snap_path));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if reval < MAX_HEAD_REVALIDATIONS {
                    let fresh_head = hooks.discover_head(store_dir)?;
                    if fresh_head > head {
                        head = fresh_head;
                        continue;
                    }
                }
                if !freshness_qualified {
                    return Err(FsqliteError::io_error(format!(
                        "Cannot establish snapshot freshness for missing head candidate {head}: {}",
                        snap_path.display()
                    )));
                }
                return Err(FsqliteError::corrupt_store(format!(
                    "Missing HEAD snapshot file for generation {head}: {}",
                    manifest.snapshot
                )));
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to lstat {}", snap_path.display()),
                ));
            }
        }
    }
    let (manifest, snap_path) = resolved.ok_or_else(|| {
        FsqliteError::corrupt_store(format!(
            "Exhausted head revalidations during seal for {}.",
            store_dir.display()
        ))
    })?;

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

    struct SnapSealGuard {
        staging_dir: PathBuf,
        staged_file: PathBuf,
        linked: bool,
    }
    impl Drop for SnapSealGuard {
        fn drop(&mut self) {
            if !self.linked {
                let _ = fs::remove_file(&self.staged_file);
                let _ = fs::remove_dir(&self.staging_dir);
            }
        }
    }

    let staged_file = staging_dir.join("sealed.sqlite");
    let mut guard = SnapSealGuard {
        staging_dir: staging_dir.clone(),
        staged_file: staged_file.clone(),
        linked: false,
    };

    let mut src_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&snap_path)
        .map_err(|err| match err.raw_os_error() {
            Some(libc::ENOENT) => FsqliteError::corrupt_store(format!(
                "HEAD snapshot disappeared during seal: {}",
                snap_path.display()
            )),
            Some(libc::ELOOP | libc::EISDIR) => FsqliteError::corrupt_store(format!(
                "HEAD snapshot is not a regular file: {}",
                snap_path.display()
            )),
            _ => {
                FsqliteError::from_io_error(err, format!("Failed to open {}", snap_path.display()))
            }
        })?;
    let src_meta = src_file.metadata().map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed fstat {}", snap_path.display()))
    })?;
    if !src_meta.file_type().is_file() {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot is not a regular file: {}",
            snap_path.display()
        )));
    }

    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&staged_file)
        .map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!("Failed creating staged seal file {}", staged_file.display()),
            )
        })?;

    let mut hasher = Sha256::new();
    let mut copied: u64 = 0;
    let mut buf = [0_u8; IO_CHUNK_BYTES];
    loop {
        match src_file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                dst_file.write_all(&buf[..n]).map_err(|err| {
                    FsqliteError::from_io_error(
                        err,
                        format!("Failed writing staged seal file {}", staged_file.display()),
                    )
                })?;
                copied = copied.saturating_add(n as u64);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed reading {}", snap_path.display()),
                ));
            }
        }
    }
    drop(src_file);

    let actual_digest = format_sha256_bytes(&hasher.finalize());
    if copied != manifest.bytes || actual_digest != manifest.sha256 {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot {} checksum/size mismatch during seal: \
             expected ({}, {}), got ({copied}, {actual_digest}).",
            manifest.snapshot, manifest.bytes, manifest.sha256
        )));
    }
    default_sync_fd(dst_file.as_raw_fd())?;
    drop(dst_file);

    fs::set_permissions(&staged_file, fs::Permissions::from_mode(0o600)).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed enforcing 0600 mode on {}", staged_file.display()),
        )
    })?;

    // Verify standalone DELETE-journal export integrity, metadata, and FK count on staged file.
    let staged_open = sqlite_open_path_nofollow(&staged_file)?;
    let verify_uri = format!(
        "file:{}?mode=ro",
        percent_encode_sqlite_uri_path(&staged_open)
    );
    let vflags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    let vconn = Connection::open_with_flags(&verify_uri, vflags).map_err(|err| {
        FsqliteError::corrupt_store(format!(
            "Failed opening sealed snapshot for verification {}: {err}",
            staged_file.display()
        ))
        .with_details(sqlite_error_details(&err))
    })?;
    let fk_violations = {
        enable_defensive_mode(&vconn);
        let jm: String = vconn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .map_err(|err| {
                FsqliteError::corrupt_store(format!(
                    "Failed verifying sealed snapshot journal_mode: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            })?;
        if !jm.eq_ignore_ascii_case("delete") {
            return Err(FsqliteError::corrupt_store(format!(
                "Sealed snapshot export expected journal_mode='delete', got {jm:?}."
            )));
        }
        let app_id = read_pragma_i64(&vconn, "application_id")?;
        if app_id != APP_ID {
            return Err(FsqliteError::corrupt_store(format!(
                "Sealed snapshot export application_id mismatch: expected {APP_ID}, got {app_id}."
            )));
        }
        let uv = read_pragma_i64(&vconn, "user_version")?;
        if uv != i64::from(manifest.schema_version) {
            return Err(FsqliteError::corrupt_store(format!(
                "Sealed snapshot export user_version {uv} disagrees with manifest {}.",
                manifest.schema_version
            )));
        }
        verify_fsqlite_meta_indexed(&vconn, descriptor)?;
        run_pragma_quick_check(&vconn)?;
        count_foreign_key_violations(&vconn)?
    };
    drop(vconn);

    hooks.sync_file(&staged_file)?;

    match hooks.link(&staged_file, &dest_path) {
        Ok(()) => guard.linked = true,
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
                    "Failed publishing sealed export via link({}, {})",
                    staged_file.display(),
                    dest_path.display()
                ),
            ));
        }
    }

    // F9: sync_dir(dest_parent) STRICTLY BEFORE unlinking staging files!
    hooks.sync_dir(dest_parent)?;

    fs::remove_file(&staged_file).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!(
                "Failed removing staged seal file {} after publish",
                staged_file.display()
            ),
        )
    })?;
    fs::remove_dir(&staging_dir).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!(
                "Failed removing seal staging directory {} after publish",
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

    let has_external_blobs = descriptor.blobs_mode == "cas";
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

    Ok(SealResult {
        dest: dest_path.to_string_lossy().into_owned(),
        export_scope: "database-only".to_owned(),
        has_external_blobs,
        bytes: exported_bytes,
        foreign_key_violations: fk_violations,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Initialization, Crash Recovery (Branch A & Branch B), & Open Entry Points
// ---------------------------------------------------------------------------

fn validate_snapshot_init_options(options: &SnapshotOpenOptions) -> Result<()> {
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

fn check_snapshot_mount_admission(
    mount_info: &MountInfo,
    options: &SnapshotOpenOptions,
) -> Result<()> {
    if !admit_mount(
        mount_info,
        "snapshot",
        &options.durability,
        options.allow_qualified_shared,
        options.allow_unverified_snapshot_cache,
    )? {
        return Err(FsqliteError::non_local_mount(format!(
            "Mount {:?} (fstype={:?}, local_locks={}, persistent={}) cannot admit snapshot store with durability={:?}.",
            mount_info.mount_point,
            mount_info.fstype,
            mount_info.local_locks,
            mount_info.persistent,
            options.durability
        )));
    }
    Ok(())
}

fn create_gen1_local_database(local_db_path: &Path, intent: &InitIntent) -> Result<i32> {
    let pre = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(local_db_path)
        .map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!(
                    "Failed pre-creating generation-1 staging DB {}",
                    local_db_path.display()
                ),
            )
        })?;
    drop(pre);

    let open_path = sqlite_open_path_nofollow(local_db_path)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | OpenFlags::SQLITE_OPEN_EXRESCODE;
    let conn = Connection::open_with_flags(&open_path, flags).map_err(|err| {
        FsqliteError::io_error(format!(
            "Failed opening generation-1 staging DB {}: {err}",
            local_db_path.display()
        ))
        .with_details(sqlite_error_details(&err))
    })?;

    let init_res: Result<i32> = (|| {
        enable_defensive_mode(&conn);
        let jm: String = conn
            .query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))
            .map_err(|err| {
                FsqliteError::io_error(format!(
                    "Failed setting journal_mode=DELETE for generation 1: {err}"
                ))
                .with_details(sqlite_error_details(&err))
            })?;
        if !jm.eq_ignore_ascii_case("delete") {
            return Err(FsqliteError::io_error(format!(
                "Failed setting journal_mode=DELETE for generation 1 (got {jm:?})."
            )));
        }
        exec_pragma_ignore_rows(&conn, "PRAGMA foreign_keys = ON;").map_err(|err| {
            FsqliteError::io_error(format!("Failed setting foreign_keys: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        exec_pragma_ignore_rows(&conn, "PRAGMA temp_store = MEMORY;").map_err(|err| {
            FsqliteError::io_error(format!("Failed setting temp_store: {err}"))
                .with_details(sqlite_error_details(&err))
        })?;
        exec_pragma_ignore_rows(&conn, &format!("PRAGMA application_id = {APP_ID};")).map_err(
            |err| {
                FsqliteError::io_error(format!("Failed setting application_id: {err}"))
                    .with_details(sqlite_error_details(&err))
            },
        )?;
        if let Some(sv) = intent.schema_version {
            exec_pragma_ignore_rows(&conn, &format!("PRAGMA user_version = {sv};")).map_err(
                |err| {
                    FsqliteError::io_error(format!("Failed setting user_version: {err}"))
                        .with_details(sqlite_error_details(&err))
                },
            )?;
        }

        conn.execute_batch("BEGIN IMMEDIATE;").map_err(|err| {
            FsqliteError::io_error(format!("Failed starting gen-1 init tx: {err}"))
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
                    ("engine", "snapshot"),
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
            conn.execute_batch(FSQLITE_INBOX_APPLIED_DDL)?;
            conn.execute_batch("COMMIT;")?;
            Ok(())
        })();

        if let Err(err) = tx_res {
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK;");
            }
            return Err(FsqliteError::io_error(format!(
                "Failed initializing generation-1 snapshot database {}: {err}",
                local_db_path.display()
            ))
            .with_details(sqlite_error_details(&err)));
        }

        run_pragma_quick_check(&conn)?;
        let uv_i64 = read_pragma_i64(&conn, "user_version")?;
        i32::try_from(uv_i64).map_err(|_| {
            FsqliteError::corrupt_store("Generation-1 PRAGMA user_version out of int32 range.")
        })
    })();

    drop(conn);
    init_res
}

fn adopt_gen1_baseline(store_dir: &Path, intent: &InitIntent, hooks: &SnapshotHooks) -> Result<()> {
    let commits_dir = store_dir.join("commits");
    let snapshots_dir = store_dir.join("snapshots");
    let gen1_path = commits_dir.join("000000000001.json");

    let (raw, _) = match read_bounded_regular_file(&gen1_path, MAX_MANIFEST_BYTES) {
        Ok(pair) => pair,
        Err(BoundedReadError::NotFound(_)) => {
            return Err(FsqliteError::corrupt_store(format!(
                "Missing generation-1 commit receipt: {}",
                gen1_path.display()
            )));
        }
        Err(BoundedReadError::Io(io_err)) => return Err(io_err),
        Err(err) => {
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid generation-1 commit receipt {}: {err}",
                gen1_path.display()
            )));
        }
    };

    let manifest = validate_commit_receipt(&raw, 1, &intent.store_id)?;
    if manifest.parent_snapshot.is_some() {
        return Err(FsqliteError::corrupt_store(
            "Generation-1 receipt must have parent_snapshot=null.",
        ));
    }

    let snap_path = snapshots_dir.join(&manifest.snapshot);
    let Some((actual_sha256, actual_bytes)) = sha256_regular_file_opt(&snap_path)? else {
        return Err(FsqliteError::corrupt_store(format!(
            "Missing generation-1 snapshot file referenced by receipt: {}",
            snap_path.display()
        )));
    };
    if actual_bytes != manifest.bytes || actual_sha256 != manifest.sha256 {
        return Err(FsqliteError::corrupt_store(format!(
            "Adopted generation-1 snapshot {} checksum/size mismatch: \
             expected ({}, {}), got ({actual_bytes}, {actual_sha256}).",
            manifest.snapshot, manifest.bytes, manifest.sha256
        )));
    }

    let header = read_sqlite_header_readonly(&snap_path)?;
    if i64::from(header.application_id) != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "Adopted generation-1 snapshot application_id mismatch: expected {APP_ID}, got {}.",
            header.application_id
        )));
    }
    if header.user_version != manifest.schema_version {
        return Err(FsqliteError::corrupt_store(format!(
            "Adopted generation-1 snapshot header user_version {} disagrees with manifest schema_version {}.",
            header.user_version, manifest.schema_version
        )));
    }

    let expected_desc = StoreDescriptor {
        format: FORMAT_VERSION.to_owned(),
        store_id: intent.store_id.clone(),
        engine: "snapshot".to_owned(),
        durability: intent.durability.clone(),
        blobs_mode: intent.blobs_mode.clone(),
        app_id: APP_ID,
        created_at: intent.created_at.clone(),
    };
    let conn = open_frozen_snapshot_readonly(&snap_path)?;
    verify_fsqlite_meta_indexed(&conn, &expected_desc)?;
    let uv = read_pragma_i64(&conn, "user_version")?;
    if uv != i64::from(manifest.schema_version) {
        return Err(FsqliteError::corrupt_store(format!(
            "Adopted generation-1 snapshot PRAGMA user_version {uv} disagrees with manifest schema_version {}.",
            manifest.schema_version
        )));
    }
    if let Some(intent_sv) = intent.schema_version
        && uv != i64::from(intent_sv)
    {
        return Err(FsqliteError::corrupt_store(format!(
            "Adopted generation-1 snapshot PRAGMA user_version {uv} disagrees with init.intent.json schema_version {intent_sv}."
        )));
    }
    run_pragma_quick_check(&conn)?;
    if intent.blobs_mode == "cas" {
        validate_blob_refs_table(&conn)?;
    }
    drop(conn);

    // D2: Unconditional durability barriers BEFORE proceeding to Step 5 (fsqlite.json).
    hooks.sync_file(&snap_path)?;
    hooks.sync_dir(&snapshots_dir)?;
    hooks.sync_dir(&commits_dir)?;
    Ok(())
}

fn adopt_init_intent_snapshot(
    store_dir: &Path,
    options: &SnapshotOpenOptions,
    hooks: &SnapshotHooks,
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

    if intent.engine != "snapshot"
        || intent.durability != options.durability
        || intent.blobs_mode != options.blobs_mode
        || intent.app_id != APP_ID
        || intent.schema_version != options.schema_version
    {
        return Err(FsqliteError::store_config_conflict(format!(
            "Requested options conflict with existing init.intent.json \
             (intent: engine={:?}, durability={:?}, blobs_mode={:?}, schema_version={:?}; \
             requested: engine='snapshot', durability={:?}, blobs_mode={:?}, schema_version={:?}).",
            intent.engine,
            intent.durability,
            intent.blobs_mode,
            intent.schema_version,
            options.durability,
            options.blobs_mode,
            options.schema_version
        )));
    }

    // E3: Mandatory sync_dir(<store_dir>) IMMEDIATELY upon adopting existing intent!
    hooks.sync_dir(store_dir)?;
    Ok(intent)
}

fn load_or_publish_init_intent_snapshot(
    store_dir: &Path,
    options: &SnapshotOpenOptions,
    hooks: &SnapshotHooks,
) -> Result<InitIntent> {
    let intent_path = store_dir.join("init.intent.json");
    if path_lexists(&intent_path) {
        return adopt_init_intent_snapshot(store_dir, options, hooks);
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
        engine: "snapshot".to_owned(),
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
        |s, d| hooks.link(s, d),
        |dir| hooks.sync_dir(dir),
    )?;
    if linked {
        return Ok(fresh_intent);
    }
    adopt_init_intent_snapshot(store_dir, options, hooks)
}

fn adopt_published_snapshot_store_for_init(
    store_dir: &Path,
    options: &SnapshotOpenOptions,
    mount_info: MountInfo,
    hooks: &SnapshotHooks,
) -> Result<SnapshotStore> {
    if !options.exist_ok {
        return Err(FsqliteError::store_already_exists(format!(
            "Store already exists at {}.",
            store_dir.display()
        )));
    }

    let descriptor = read_store_descriptor(store_dir)?;
    if descriptor.engine != "snapshot"
        || descriptor.durability != options.durability
        || descriptor.blobs_mode != options.blobs_mode
        || descriptor.app_id != APP_ID
    {
        return Err(FsqliteError::store_config_conflict(format!(
            "Requested options conflict with existing fsqlite.json descriptor \
             (existing: engine={:?}, durability={:?}, blobs_mode={:?}; \
             requested: engine='snapshot', durability={:?}, blobs_mode={:?}).",
            descriptor.engine,
            descriptor.durability,
            descriptor.blobs_mode,
            options.durability,
            options.blobs_mode
        )));
    }

    let mut head = hooks.discover_head(store_dir)?;
    let mut resolved: Option<(CommitManifest, PathBuf)> = None;

    for reval in 0..=MAX_HEAD_REVALIDATIONS {
        // E8: Verify gap-free receipts 1..=head WITHOUT requiring reclaimed historical snapshots < head!
        let manifests = load_verified_receipt_chain(store_dir, head, &descriptor.store_id)?;
        let candidate = manifests
            .get(&head)
            .expect("load_verified_receipt_chain includes head")
            .clone();
        let snap_path = store_dir.join("snapshots").join(&candidate.snapshot);

        let Some((actual_sha256, actual_bytes)) = sha256_regular_file_opt(&snap_path)? else {
            if reval < MAX_HEAD_REVALIDATIONS {
                let fresh_head = hooks.discover_head(store_dir)?;
                if fresh_head > head {
                    head = fresh_head;
                    continue;
                }
            }
            if !options.freshness_qualified {
                return Err(FsqliteError::io_error(format!(
                    "Cannot establish snapshot freshness for missing HEAD candidate {head}: {}",
                    snap_path.display()
                )));
            }
            return Err(FsqliteError::corrupt_store(format!(
                "Missing HEAD snapshot file for generation {head}: {}",
                candidate.snapshot
            )));
        };

        if actual_bytes != candidate.bytes || actual_sha256 != candidate.sha256 {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot {} checksum/size mismatch: \
                 expected ({}, {}), got ({actual_bytes}, {actual_sha256}).",
                candidate.snapshot, candidate.bytes, candidate.sha256
            )));
        }

        resolved = Some((candidate, snap_path));
        break;
    }

    let (head_manifest, head_snap_path) = resolved.ok_or_else(|| {
        FsqliteError::corrupt_store(format!(
            "Exhausted HEAD revalidations adopting snapshot store {}.",
            store_dir.display()
        ))
    })?;

    let header = read_sqlite_header_readonly(&head_snap_path)?;
    if i64::from(header.application_id) != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot application_id mismatch: expected {APP_ID}, got {}.",
            header.application_id
        )));
    }
    if header.user_version != head_manifest.schema_version {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot header user_version {} disagrees with manifest schema_version {}.",
            header.user_version, head_manifest.schema_version
        )));
    }

    let conn = open_frozen_snapshot_readonly(&head_snap_path)?;
    verify_fsqlite_meta_indexed(&conn, &descriptor)?;
    let uv_i64 = read_pragma_i64(&conn, "user_version")?;
    let uv = i32::try_from(uv_i64).map_err(|_| {
        FsqliteError::corrupt_store("HEAD snapshot user_version out of int32 range.")
    })?;
    if uv != head_manifest.schema_version {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot PRAGMA user_version {uv} disagrees with manifest schema_version {}.",
            head_manifest.schema_version
        )));
    }
    if descriptor.blobs_mode == "cas" {
        validate_blob_refs_table(&conn)?;
    }
    // A4: Verify HEAD snapshot user_version <= schema_version ceiling!
    if let Some(ceiling) = options.schema_version
        && uv > ceiling
    {
        return Err(FsqliteError::newer_schema(format!(
            "Store PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
        ))
        .with_detail("user_version", Value::Number(uv.into()))
        .with_detail("schema_version", Value::Number(ceiling.into())));
    }
    drop(conn);

    // D2: Mandatory adoption durability barriers BEFORE returning success!
    hooks.sync_dir(&store_dir.join("snapshots"))?;
    hooks.sync_dir(&store_dir.join("commits"))?;
    hooks.sync_dir(store_dir)?;

    Ok(SnapshotStore {
        path: store_dir.to_path_buf(),
        descriptor,
        mount: mount_info,
        options: options.clone(),
        hooks: hooks.clone(),
        cached_head: AtomicU64::new(head),
        creator_pid: std::process::id(),
        closed: AtomicBool::new(false),
    })
}

/// Initialize (or compatibly adopt when `options.exist_ok == true`) an `f2.0` `snapshot` store.
pub fn init_snapshot_store(path: &Path, options: SnapshotOpenOptions) -> Result<SnapshotStore> {
    init_snapshot_store_with_hooks(path, options, SnapshotHooks::default())
}

/// Variant of [`init_snapshot_store`] accepting injectable [`SnapshotHooks`].
pub fn init_snapshot_store_with_hooks(
    path: &Path,
    options: SnapshotOpenOptions,
    hooks: SnapshotHooks,
) -> Result<SnapshotStore> {
    check_process_not_forked()?;
    validate_snapshot_init_options(&options)?;

    let req_mount = hooks.resolve_mount(path)?;
    check_snapshot_mount_admission(&req_mount, &options)?;

    // Step 1: Fast pre-check for existing fsqlite.json before taking init lock.
    let desc_path = path.join("fsqlite.json");
    if path_lexists(&desc_path) {
        return adopt_published_snapshot_store_for_init(path, &options, req_mount, &hooks);
    }

    // Step 2: Ensure <store_dir> (0700) and acquire advisory locks/init.lock/.
    ensure_dir_tree_0700(path, |d| hooks.sync_dir(d))?;

    let mut lock_opts = DirLockOptions::new(req_mount.local_locks);
    lock_opts.timeout_ms = options.init_lock_timeout_ms;
    lock_opts.purpose = "init".to_owned();
    let mut lock_hooks = DirLockHooks::default();
    if let Some(sync_dir_fn) = &hooks.sync_dir_fn {
        let f = Arc::clone(sync_dir_fn);
        lock_hooks.sync_dir_fn = Some(Box::new(move |p| f(p)));
    }
    let mut init_lock = DirLock::with_hooks(path.join("locks"), "init", lock_opts, lock_hooks)?;
    init_lock.acquire()?;

    let mut adopted_after_lock = false;
    let body_res: Result<()> = (|| {
        // B2: Mandatory immediate post-lock re-check of fsqlite.json.
        if path_lexists(&desc_path) {
            adopted_after_lock = true;
            return Ok(());
        }

        let intent = load_or_publish_init_intent_snapshot(path, &options, &hooks)?;
        precreate_snapshot_subdirs(path, &intent.blobs_mode, |d| hooks.sync_dir(d))?;

        let commits_dir = path.join("commits");
        let snapshots_dir = path.join("snapshots");
        let gen1_receipt_path = commits_dir.join("000000000001.json");

        if path_lexists(&gen1_receipt_path) {
            // Branch A (D2): Generation 1 receipt already exists -> verify & sync barriers.
            adopt_gen1_baseline(path, &intent, &hooks)?;
        } else {
            // Branch B (E1): NEVER delete pre-existing foreign snapshot or staging files!
            let my_attempt_id = hooks
                .gen1_attempt_id_override
                .clone()
                .unwrap_or_else(new_uuidv4);
            let my_snapshot = format!("000000000001-{my_attempt_id}.sqlite");

            let (actual_uv, gen1_sha256, gen1_bytes, final_snap_path) = {
                let local_tmp_dir = PrivateLocalStagingDir::create()?;
                let local_db_path = local_tmp_dir.path().join("gen1.sqlite");
                let uv = create_gen1_local_database(&local_db_path, &intent)?;
                assert_no_sqlite_sidecars(&local_db_path)?;
                let (sha, bytes) = sha256_regular_file(&local_db_path)?;
                let final_snap = transfer_and_publish_snapshot_payload(
                    &local_db_path,
                    &snapshots_dir,
                    &my_attempt_id,
                    &my_snapshot,
                    &sha,
                    bytes,
                    |p| hooks.sync_file(p),
                    |p| hooks.sync_dir(p),
                    |s, d| hooks.link(s, d),
                )?;
                (uv, sha, bytes, final_snap)
            };

            let tmp_manifest_path = commits_dir.join(format!(".tmp-{my_attempt_id}.json"));
            let gen1_manifest = CommitManifest {
                version: 1,
                attempt_id: my_attempt_id.clone(),
                snapshot: my_snapshot.clone(),
                parent_snapshot: None,
                store_id: intent.store_id.clone(),
                schema_version: actual_uv,
                sha256: gen1_sha256,
                bytes: gen1_bytes,
                created_at: utc_now_iso(),
                writer_id: make_writer_id(&my_attempt_id),
            };
            let manifest_bytes =
                canonical_json_bytes(&gen1_manifest.to_json_value()).map_err(|err| {
                    FsqliteError::invalid_argument(format!(
                        "Failed serializing gen-1 manifest: {err}"
                    ))
                })?;
            write_file_exclusive_and_sync(&tmp_manifest_path, &manifest_bytes, 0o600)?;

            let (outcome, _winning) = reconcile_commit_slot_publication(
                path,
                1,
                &intent.store_id,
                &my_attempt_id,
                &my_snapshot,
                &tmp_manifest_path,
                &gen1_receipt_path,
                &final_snap_path,
                |d| hooks.sync_dir(d),
                |s, d| hooks.gen1_link(s, d),
                None::<fn(u64) -> Result<()>>,
            )?;
            if outcome == SlotOutcome::ForeignWin {
                if path_lexists(&desc_path) {
                    adopted_after_lock = true;
                } else if !options.exist_ok {
                    return Err(FsqliteError::store_already_exists(format!(
                        "Concurrent initializer already published generation 1 at {}.",
                        path.display()
                    )));
                } else {
                    adopt_gen1_baseline(path, &intent, &hooks)?;
                }
            }
        }

        // Step 5: Publish fsqlite.json strictly LAST via F9 create-only link().
        if !adopted_after_lock {
            let descriptor = StoreDescriptor {
                format: FORMAT_VERSION.to_owned(),
                store_id: intent.store_id,
                engine: "snapshot".to_owned(),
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
                path,
                "fsqlite.json",
                &desc_bytes,
                &pub_opts,
                default_sync_fd,
                |s, d| hooks.link(s, d),
                |d| hooks.sync_dir(d),
            )?;
            if linked_desc {
                let _ = fs::remove_file(path.join("init.intent.json"));
                hooks.sync_dir(path)?;
            } else {
                hooks.sync_dir(path)?;
                let _ = read_store_descriptor(path)?;
                let _ = fs::remove_file(path.join("init.intent.json"));
                hooks.sync_dir(path)?;
                adopted_after_lock = true;
            }
        }

        Ok(())
    })();

    let release_res = init_lock.release();
    body_res?;
    release_res?;

    if adopted_after_lock {
        return adopt_published_snapshot_store_for_init(path, &options, req_mount, &hooks);
    }

    let final_descriptor = read_store_descriptor(path)?;
    let head = hooks.discover_head(path)?;
    Ok(SnapshotStore {
        path: path.to_path_buf(),
        descriptor: final_descriptor,
        mount: req_mount,
        options,
        hooks,
        cached_head: AtomicU64::new(head),
        creator_pid: std::process::id(),
        closed: AtomicBool::new(false),
    })
}

/// Open an existing `f2.0` `snapshot` store strictly read-only without upgrading format or schema.
pub fn open_snapshot_store(path: &Path, options: SnapshotOpenOptions) -> Result<SnapshotStore> {
    open_snapshot_store_with_hooks(path, options, SnapshotHooks::default())
}

/// Variant of [`open_snapshot_store`] accepting injectable [`SnapshotHooks`].
pub fn open_snapshot_store_with_hooks(
    path: &Path,
    mut options: SnapshotOpenOptions,
    hooks: SnapshotHooks,
) -> Result<SnapshotStore> {
    check_process_not_forked()?;
    let descriptor = read_store_descriptor(path)?;
    if descriptor.engine != "snapshot" {
        return Err(FsqliteError::store_config_conflict(format!(
            "Expected snapshot store at {}, found engine={:?}.",
            path.display(),
            descriptor.engine
        )));
    }

    options.durability = descriptor.durability.clone();
    options.blobs_mode = descriptor.blobs_mode.clone();

    let mount_info = hooks.resolve_mount(path)?;
    check_snapshot_mount_admission(&mount_info, &options)?;

    let store = SnapshotStore {
        path: path.to_path_buf(),
        descriptor: descriptor.clone(),
        mount: mount_info,
        options: options.clone(),
        hooks,
        cached_head: AtomicU64::new(0),
        creator_pid: std::process::id(),
        closed: AtomicBool::new(false),
    };

    // Structural read-only verification on open (ZERO writes, works on 0555/0444 trees, A13 & F6).
    let (manifest, snap_path) = store.resolve_head_with_revalidation_for_read(false, None)?;
    let conn = open_frozen_snapshot_readonly(&snap_path)?;
    verify_fsqlite_meta_indexed(&conn, &descriptor)?;
    let app_id = read_pragma_i64(&conn, "application_id")?;
    if app_id != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot {} application_id mismatch: expected {APP_ID}, got {app_id}.",
            manifest.snapshot
        )));
    }
    let uv_i64 = read_pragma_i64(&conn, "user_version")?;
    let uv = i32::try_from(uv_i64).map_err(|_| {
        FsqliteError::corrupt_store("HEAD snapshot user_version out of int32 range.")
    })?;
    if uv != manifest.schema_version {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot {} PRAGMA user_version {uv} disagrees with manifest schema_version {}.",
            manifest.snapshot, manifest.schema_version
        )));
    }
    if let Some(ceiling) = options.schema_version
        && uv > ceiling
    {
        return Err(FsqliteError::newer_schema(format!(
            "Store PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
        ))
        .with_detail("user_version", Value::Number(uv.into()))
        .with_detail("schema_version", Value::Number(ceiling.into())));
    }
    drop(conn);

    Ok(store)
}

/// Idempotently open or create an `f2.0` `snapshot` store (`init_snapshot_store` with `exist_ok = true`).
pub fn open_or_create_snapshot_store(
    path: &Path,
    mut options: SnapshotOpenOptions,
) -> Result<SnapshotStore> {
    options.exist_ok = true;
    init_snapshot_store(path, options)
}

/// Variant of [`open_or_create_snapshot_store`] accepting injectable [`SnapshotHooks`].
pub fn open_or_create_snapshot_store_with_hooks(
    path: &Path,
    mut options: SnapshotOpenOptions,
    hooks: SnapshotHooks,
) -> Result<SnapshotStore> {
    options.exist_ok = true;
    init_snapshot_store_with_hooks(path, options, hooks)
}
