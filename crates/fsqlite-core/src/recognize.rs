//! Store recognition, deep verification, filesystem inspection, stats, doctor, compact, and seal.
//!
//! Implements:
//! - `docs/format-spec.md#store-recognition-deep-verification-and-error-taxonomy`
//! - `docs/format-spec.md#cli---json-output-schemas-and-golden-normalization-rules`
//! - `docs/format-spec.md#snapshot-engine-contract` (strictly read-only recognition, validation, seal)
//! - `conformance/schemas/cli-envelopes.json`

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value};

use crate::dirlock::{InspectedLock, inspect_locks_readonly};
use crate::errors::{ErrorKind, FsqliteError, Result};
use crate::json_strict::{APP_ID, StoreDescriptor, is_valid_sha256, is_valid_uuidv4};
use crate::mount::{
    MountInfo, RelocationOptions, admit_mount, resolve_mount as default_resolve_mount,
    resolve_nearest_existing_ancestor, resolve_relocation_with,
};
use crate::snapshot::{SnapshotHooks, seal_snapshot_store_dir, sha256_regular_file_opt};
use crate::wal::{
    CompactOptions, DEFAULT_BUSY_TIMEOUT_MS, DEFAULT_JOURNAL_SIZE_LIMIT, LinkPathFn,
    MountResolverFn, SyncPathFn, WalHooks, WalOpenOptions, borrow_registry_connection,
    check_process_not_forked, check_sqlite_version_with, enable_defensive_mode,
    exec_pragma_ignore_rows, is_guest_coordination_unavailable, is_sqlite_corrupt, is_sqlite_ioerr,
    open_wal_store_with_hooks, percent_encode_sqlite_uri_path, read_sqlite_header_readonly,
    sqlite_error_details,
};
use crate::{MIN_SQLITE_VERSION, sqlite_version, sqlite_version_tuple};

// Re-export shared recognition/snapshot primitives for full module parity.
pub use crate::snapshot::{
    BLOB_REFS_REQUIRED_COLUMNS, COMMIT_MANIFEST_REQUIRED_KEYS, CommitManifest,
    MAX_HEAD_REVALIDATIONS, MAX_SNAPSHOT_VERSION, count_foreign_key_violations,
    discover_snapshot_head, load_verified_receipt_chain, open_frozen_snapshot_readonly,
    parse_commit_filename, parse_commit_manifest_bytes, parse_snapshot_filename,
    read_commit_manifest, read_pragma_i64, run_pragma_quick_check, sha256_regular_file,
    verify_fsqlite_meta_indexed,
};
pub use crate::wal::{has_init_or_baseline_markers, read_store_descriptor};

// ---------------------------------------------------------------------------
// Normative checks, revision, options, and hooks structs
// ---------------------------------------------------------------------------

/// Exact 6-key `checks` object defined in `conformance/schemas/cli-envelopes.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreChecks {
    pub verified_checksums: Option<bool>,
    pub verified_sqlite_integrity: Option<bool>,
    pub verified_blobs: Option<bool>,
    pub foreign_key_violations: Option<usize>,
    pub present_snapshots: Option<u64>,
    pub reclaimed_snapshots: Option<u64>,
}

impl StoreChecks {
    /// Return the normative 6-key `checks` object with every field explicitly `null`.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            verified_checksums: None,
            verified_sqlite_integrity: None,
            verified_blobs: None,
            foreign_key_violations: None,
            present_snapshots: None,
            reclaimed_snapshots: None,
        }
    }

    /// Return the normative 6-key `checks` object for healthy structural recognition.
    #[must_use]
    pub const fn structural_healthy() -> Self {
        Self {
            verified_checksums: Some(false),
            verified_sqlite_integrity: Some(false),
            verified_blobs: None,
            foreign_key_violations: None,
            present_snapshots: None,
            reclaimed_snapshots: None,
        }
    }

    /// Serialize to a JSON object with all 6 keys present (never omitted).
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(6);
        obj.insert(
            "verified_checksums".to_owned(),
            self.verified_checksums.map_or(Value::Null, Value::Bool),
        );
        obj.insert(
            "verified_sqlite_integrity".to_owned(),
            self.verified_sqlite_integrity
                .map_or(Value::Null, Value::Bool),
        );
        obj.insert(
            "verified_blobs".to_owned(),
            self.verified_blobs.map_or(Value::Null, Value::Bool),
        );
        obj.insert(
            "foreign_key_violations".to_owned(),
            self.foreign_key_violations
                .map_or(Value::Null, |n| Value::Number((n as u64).into())),
        );
        obj.insert(
            "present_snapshots".to_owned(),
            self.present_snapshots
                .map_or(Value::Null, |n| Value::Number(n.into())),
        );
        obj.insert(
            "reclaimed_snapshots".to_owned(),
            self.reclaimed_snapshots
                .map_or(Value::Null, |n| Value::Number(n.into())),
        );
        Value::Object(obj)
    }
}

/// Return the normative 6-key `checks` object with every field explicitly `null`.
#[must_use]
pub const fn empty_checks() -> StoreChecks {
    StoreChecks::empty()
}

/// Return the normative 6-key `checks` object for healthy structural recognition.
#[must_use]
pub const fn structural_healthy_checks() -> StoreChecks {
    StoreChecks::structural_healthy()
}

/// Validated `fsqlite_revision` row (`id = 1`) for WAL stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRevisionInfo {
    pub epoch: String,
    pub revision: i64,
    pub vacuum_state: i64,
}

impl WalRevisionInfo {
    /// Serialize to the exact 3-key `revision` object in `cli-envelopes.json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(3);
        obj.insert("epoch".to_owned(), Value::String(self.epoch.clone()));
        obj.insert("revision".to_owned(), Value::Number(self.revision.into()));
        obj.insert(
            "vacuum_state".to_owned(),
            Value::Number(self.vacuum_state.into()),
        );
        Value::Object(obj)
    }
}

/// Options for [`validate_store`] and [`validate_store_with_hooks`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ValidateOptions {
    pub deep: bool,
    pub verify_blobs: bool,
}

/// Injectable hooks for deterministic testing of inspection, recognition, stats, doctor, compact,
/// and seal operations.
#[derive(Clone)]
pub struct InspectHooks {
    pub mount_resolver: Option<MountResolverFn>,
    pub env: Option<HashMap<String, String>>,
    pub sqlite_version_override: Option<(u32, u32, u32)>,
    pub attested_backport: bool,
    pub freshness_qualified: bool,
    pub allow_header_only_fallback: bool,
    pub sync_file_fn: Option<SyncPathFn>,
    pub sync_dir_fn: Option<SyncPathFn>,
    pub link_fn: Option<LinkPathFn>,
}

impl Default for InspectHooks {
    fn default() -> Self {
        Self {
            mount_resolver: None,
            env: None,
            sqlite_version_override: None,
            attested_backport: false,
            freshness_qualified: true,
            allow_header_only_fallback: true,
            sync_file_fn: None,
            sync_dir_fn: None,
            link_fn: None,
        }
    }
}

impl fmt::Debug for InspectHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectHooks")
            .field("mount_resolver", &self.mount_resolver.is_some())
            .field("env", &self.env.is_some())
            .field("sqlite_version_override", &self.sqlite_version_override)
            .field("attested_backport", &self.attested_backport)
            .field("freshness_qualified", &self.freshness_qualified)
            .field(
                "allow_header_only_fallback",
                &self.allow_header_only_fallback,
            )
            .field("sync_file_fn", &self.sync_file_fn.is_some())
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .field("link_fn", &self.link_fn.is_some())
            .finish()
    }
}

impl InspectHooks {
    fn resolve_mount(&self, path: &Path) -> Result<MountInfo> {
        match &self.mount_resolver {
            Some(f) => f(path),
            None => default_resolve_mount(path),
        }
    }

    fn to_wal_hooks(&self) -> WalHooks {
        WalHooks {
            mount_resolver: self.mount_resolver.clone(),
            env: self.env.clone(),
            sync_file_fn: self.sync_file_fn.clone(),
            sync_dir_fn: self.sync_dir_fn.clone(),
            link_fn: self.link_fn.clone(),
        }
    }

    fn to_snapshot_hooks(&self) -> SnapshotHooks {
        SnapshotHooks {
            mount_resolver: self.mount_resolver.clone(),
            sync_file_fn: self.sync_file_fn.clone(),
            sync_dir_fn: self.sync_dir_fn.clone(),
            link_fn: self.link_fn.clone(),
            ..SnapshotHooks::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Shared envelope builders matching conformance/schemas/cli-envelopes.json
// ---------------------------------------------------------------------------

/// Parameters for [`build_store_base_envelope`].
#[derive(Debug, Clone)]
pub struct BaseEnvelopeParams<'a> {
    pub ok: bool,
    pub state: &'a str,
    pub depth: Option<&'a str>,
    pub path: &'a Path,
    pub effective_path: Option<&'a Path>,
    pub relocated: Option<bool>,
    pub sharing_scope: Option<&'a str>,
    pub descriptor: Option<&'a StoreDescriptor>,
    pub checks: Option<&'a StoreChecks>,
    pub error: Option<&'a FsqliteError>,
}

/// Construct the exact 10-key `store_command_base_envelope` with no omitted keys.
#[must_use]
pub fn build_store_base_envelope(params: &BaseEnvelopeParams<'_>) -> Map<String, Value> {
    let mut obj = Map::with_capacity(16);
    obj.insert("ok".to_owned(), Value::Bool(params.ok));
    obj.insert("state".to_owned(), Value::String(params.state.to_owned()));
    obj.insert(
        "depth".to_owned(),
        params
            .depth
            .map_or(Value::Null, |d| Value::String(d.to_owned())),
    );
    obj.insert(
        "path".to_owned(),
        Value::String(params.path.to_string_lossy().into_owned()),
    );
    obj.insert(
        "effective_path".to_owned(),
        params.effective_path.map_or(Value::Null, |p| {
            Value::String(p.to_string_lossy().into_owned())
        }),
    );
    obj.insert(
        "relocated".to_owned(),
        params.relocated.map_or(Value::Null, Value::Bool),
    );
    obj.insert(
        "sharing_scope".to_owned(),
        params
            .sharing_scope
            .map_or(Value::Null, |s| Value::String(s.to_owned())),
    );
    obj.insert(
        "descriptor".to_owned(),
        params
            .descriptor
            .map_or(Value::Null, StoreDescriptor::to_json_value),
    );
    let checks_val = params.checks.map_or_else(
        || empty_checks().to_json_value(),
        StoreChecks::to_json_value,
    );
    obj.insert("checks".to_owned(), checks_val);
    obj.insert(
        "error".to_owned(),
        params
            .error
            .map_or(Value::Null, FsqliteError::to_json_value),
    );
    obj
}

/// Parameters for [`build_error_envelope_for_store_command`].
#[derive(Debug, Clone)]
pub struct ErrorEnvelopeParams<'a> {
    pub command: &'a str,
    pub error: &'a FsqliteError,
    pub path: &'a Path,
    pub depth: Option<&'a str>,
    pub effective_path: Option<&'a Path>,
    pub relocated: Option<bool>,
    pub sharing_scope: Option<&'a str>,
    pub descriptor: Option<&'a StoreDescriptor>,
    pub checks: Option<&'a StoreChecks>,
    pub mount: Option<&'a MountInfo>,
    pub sqlite_version_str: Option<&'a str>,
    pub sqlite_version_supported: Option<bool>,
}

impl<'a> ErrorEnvelopeParams<'a> {
    /// Construct minimal error envelope params for `command`, `error`, and `path`.
    #[must_use]
    pub const fn new(command: &'a str, error: &'a FsqliteError, path: &'a Path) -> Self {
        Self {
            command,
            error,
            path,
            depth: None,
            effective_path: None,
            relocated: None,
            sharing_scope: None,
            descriptor: None,
            checks: None,
            mount: None,
            sqlite_version_str: None,
            sqlite_version_supported: None,
        }
    }
}

/// Build a schema-exact error or non-healthy envelope for any of the 7 store CLI subcommands.
#[must_use]
pub fn build_error_envelope_for_store_command(params: &ErrorEnvelopeParams<'_>) -> Value {
    let state = params.error.envelope_state;
    let mut eff_depth = params.depth;

    // State matrix: recognition states require depth in {"structural", "deep"} (never null).
    if matches!(
        state,
        "in-flight" | "corrupt" | "not-a-store" | "invalid" | "unsupported"
    ) {
        if eff_depth.is_none() {
            eff_depth = Some("structural");
        }
    } else if matches!(params.command, "info" | "doctor") && eff_depth.is_none() {
        eff_depth = Some("structural");
    }

    let mut eff_path = params.effective_path;
    let mut eff_relocated = params.relocated;
    let mut eff_scope = params.sharing_scope;
    let mut eff_desc = params.descriptor;
    let empty = empty_checks();
    let mut eff_checks: &StoreChecks = &empty;

    match state {
        "corrupt" => {
            if eff_path.is_none() {
                eff_path = Some(params.path);
            }
            if eff_relocated.is_none() {
                eff_relocated = Some(false);
            }
            if let Some(c) = params.checks {
                eff_checks = c;
            }
        }
        "not-a-store" | "invalid" | "unsupported" => {
            eff_scope = None;
            eff_desc = None;
        }
        "in-flight" => {
            eff_desc = None;
        }
        _ => {
            // state == "error": checks MUST be all-six null.
        }
    }

    let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
        ok: false,
        state,
        depth: eff_depth,
        path: params.path,
        effective_path: eff_path,
        relocated: eff_relocated,
        sharing_scope: eff_scope,
        descriptor: eff_desc,
        checks: Some(eff_checks),
        error: Some(params.error),
    });

    match params.command {
        "info" => {
            envelope.insert(
                "sqlite_version".to_owned(),
                params
                    .sqlite_version_str
                    .map_or(Value::Null, |s| Value::String(s.to_owned())),
            );
            envelope.insert("user_version".to_owned(), Value::Null);
            envelope.insert("wal_bytes".to_owned(), Value::Null);
            envelope.insert("head_version".to_owned(), Value::Null);
            envelope.insert("revision".to_owned(), Value::Null);
            envelope.insert(
                "mount".to_owned(),
                params.mount.map_or(Value::Null, MountInfo::to_json_value),
            );
            envelope.insert("diagnostics".to_owned(), Value::Array(Vec::new()));
        }
        "stats" => {
            envelope.insert("stats".to_owned(), Value::Null);
        }
        "doctor" => {
            envelope.insert(
                "mount".to_owned(),
                params.mount.map_or(Value::Null, MountInfo::to_json_value),
            );
            envelope.insert(
                "sqlite_version".to_owned(),
                params
                    .sqlite_version_str
                    .map_or(Value::Null, |s| Value::String(s.to_owned())),
            );
            envelope.insert(
                "sqlite_version_supported".to_owned(),
                params
                    .sqlite_version_supported
                    .map_or(Value::Null, Value::Bool),
            );
            envelope.insert("locks".to_owned(), Value::Array(Vec::new()));
            envelope.insert(
                "findings".to_owned(),
                Value::Array(vec![make_finding(
                    "error",
                    params.error.code,
                    &params.error.message,
                    None,
                )]),
            );
        }
        "compact" => {
            envelope.insert("compact".to_owned(), Value::Null);
        }
        "gc" => {
            envelope.insert("gc".to_owned(), Value::Null);
        }
        "seal" => {
            envelope.insert("seal".to_owned(), Value::Null);
        }
        _ => {
            // command == "validate" has no additional top-level keys.
        }
    }

    Value::Object(envelope)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Return `true` iff `s` is a 2-character lowercase hexadecimal shard (`^[0-9a-f]{2}$`).
#[must_use]
pub fn is_hex_shard(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 2 && b.iter().all(|&ch| matches!(ch, b'0'..=b'9' | b'a'..=b'f'))
}

fn quote_sql_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn make_finding(severity: &str, code: &str, message: &str, hint: Option<&str>) -> Value {
    let mut obj = Map::with_capacity(4);
    obj.insert("severity".to_owned(), Value::String(severity.to_owned()));
    obj.insert("code".to_owned(), Value::String(code.to_owned()));
    obj.insert("message".to_owned(), Value::String(message.to_owned()));
    obj.insert(
        "hint".to_owned(),
        hint.map_or(Value::Null, |h| Value::String(h.to_owned())),
    );
    Value::Object(obj)
}

fn inspected_lock_to_json(lock: &InspectedLock) -> Value {
    let mut obj = Map::with_capacity(5);
    obj.insert("name".to_owned(), Value::String(lock.name.clone()));
    obj.insert("stale".to_owned(), Value::Bool(lock.stale));
    obj.insert(
        "token".to_owned(),
        lock.token
            .as_ref()
            .map_or(Value::Null, |t| Value::String(t.clone())),
    );
    obj.insert(
        "host".to_owned(),
        lock.host
            .as_ref()
            .map_or(Value::Null, |h| Value::String(h.clone())),
    );
    obj.insert(
        "pid".to_owned(),
        lock.pid.map_or(Value::Null, |p| Value::Number(p.into())),
    );
    Value::Object(obj)
}

fn format_sqlite_version(override_ver: Option<(u32, u32, u32)>) -> ((u32, u32, u32), String) {
    match override_ver {
        Some(v) => (v, format!("{}.{}.{}", v.0, v.1, v.2)),
        None => {
            let raw = sqlite_version();
            let tuple = sqlite_version_tuple().unwrap_or((0, 0, 0));
            (tuple, raw.to_owned())
        }
    }
}

fn is_descriptor_recognition_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::NotAStore
            | ErrorKind::StoreInFlight
            | ErrorKind::InvalidDescriptor
            | ErrorKind::UnsupportedFormat
    )
}

fn map_sqlite_inspection_err(err: &rusqlite::Error, context: &str) -> FsqliteError {
    if is_sqlite_ioerr(err) {
        FsqliteError::io_error(format!("SQLite I/O error {context}: {err}"))
            .with_details(sqlite_error_details(err))
    } else {
        FsqliteError::corrupt_store(format!("Failed {context}: {err}"))
            .with_details(sqlite_error_details(err))
    }
}

fn wal_sidecar_bytes(store_dir: &Path) -> Result<u64> {
    let wal_path = store_dir.join("data.sqlite-wal");
    match fs::metadata(&wal_path) {
        Ok(meta) => Ok(meta.len()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(err) => Err(FsqliteError::from_io_error(
            err,
            format!("Failed to stat {}", wal_path.display()),
        )),
    }
}

fn list_dir_sorted(dir: &Path) -> Result<Vec<String>> {
    let rd = fs::read_dir(dir).map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to list {}", dir.display()))
    })?;
    let mut names = Vec::new();
    for item in rd {
        match item {
            Ok(ent) => names.push(ent.file_name().to_string_lossy().into_owned()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed reading directory entry in {}", dir.display()),
                ));
            }
        }
    }
    names.sort();
    Ok(names)
}

fn path_lexists_checked(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(FsqliteError::from_io_error(
            err,
            format!("Failed to lstat {}", path.display()),
        )),
    }
}

// ---------------------------------------------------------------------------
// Shared SQLite structural & deep verification helpers (used by gc.rs too)
// ---------------------------------------------------------------------------

/// Read and validate the single `fsqlite_revision` row `id = 1`.
pub fn read_wal_revision(conn: &Connection) -> Result<WalRevisionInfo> {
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
        Ok(triple) => triple,
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            return Err(FsqliteError::corrupt_store(
                "fsqlite_revision row id=1 is missing.",
            ));
        }
        Err(err) => return Err(map_sqlite_inspection_err(&err, "reading fsqlite_revision")),
    };

    let SqlValue::Text(epoch) = epoch_v else {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.epoch: {epoch_v:?}."
        )));
    };
    if !is_valid_uuidv4(&epoch) {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.epoch: {epoch:?}."
        )));
    }

    let SqlValue::Integer(revision) = rev_v else {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.revision: {rev_v:?}."
        )));
    };
    if revision < 0 {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.revision: {revision}."
        )));
    }

    let SqlValue::Integer(vacuum_state) = vac_v else {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.vacuum_state: {vac_v:?}."
        )));
    };
    if vacuum_state != 0 && vacuum_state != 1 {
        return Err(FsqliteError::corrupt_store(format!(
            "Invalid fsqlite_revision.vacuum_state: {vacuum_state}."
        )));
    }

    Ok(WalRevisionInfo {
        epoch,
        revision,
        vacuum_state,
    })
}

/// Validate `fsqlite_blob_refs` schema, `registry_version == 1`, and target table/column existence
/// (`C13`), cleanly distinguishing `SQLITE_IOERR` (`IoError`) from corruption (`CorruptStore`).
pub fn validate_blob_refs_table(conn: &Connection) -> Result<Vec<(String, String, bool)>> {
    let exists = conn.query_row(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_blob_refs';",
        [],
        |r| r.get::<_, String>(0),
    );
    match exists {
        Ok(_) => {}
        Err(rusqlite::Error::QueryReturnedNoRows) => {
            return Err(FsqliteError::corrupt_store(
                "Missing required fsqlite_blob_refs table for blobs_mode='cas'.",
            ));
        }
        Err(err) => {
            return Err(map_sqlite_inspection_err(
                &err,
                "inspecting fsqlite_blob_refs",
            ));
        }
    }

    let mut col_names = HashSet::new();
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info('fsqlite_blob_refs');")
            .map_err(|err| map_sqlite_inspection_err(&err, "inspecting fsqlite_blob_refs"))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| map_sqlite_inspection_err(&err, "inspecting fsqlite_blob_refs"))?;
        while let Some(r) = rows
            .next()
            .map_err(|err| map_sqlite_inspection_err(&err, "inspecting fsqlite_blob_refs"))?
        {
            if let Ok(name) = r.get::<_, String>(1) {
                col_names.insert(name);
            }
        }
    }
    let mut missing_cols: Vec<&str> = BLOB_REFS_REQUIRED_COLUMNS
        .iter()
        .copied()
        .filter(|req| !col_names.contains(*req))
        .collect();
    missing_cols.sort_unstable();
    if !missing_cols.is_empty() {
        return Err(FsqliteError::corrupt_store(format!(
            "fsqlite_blob_refs missing required columns: {missing_cols:?}."
        )));
    }

    let mut raw_rows = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT registry_version, table_name, column_name, nullable FROM fsqlite_blob_refs;",
            )
            .map_err(|err| map_sqlite_inspection_err(&err, "inspecting fsqlite_blob_refs"))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| map_sqlite_inspection_err(&err, "inspecting fsqlite_blob_refs"))?;
        while let Some(r) = rows
            .next()
            .map_err(|err| map_sqlite_inspection_err(&err, "inspecting fsqlite_blob_refs"))?
        {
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
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid fsqlite_blob_refs.table_name: {tbl_v:?}."
            )));
        };
        if table_name.is_empty() || table_name.contains('\0') {
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid fsqlite_blob_refs.table_name: {table_name:?}."
            )));
        }
        let SqlValue::Text(column_name) = col_v else {
            return Err(FsqliteError::corrupt_store(format!(
                "Invalid fsqlite_blob_refs.column_name: {col_v:?}."
            )));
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

        let target_tbl = conn.query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1;",
            [table_name.as_str()],
            |r| r.get::<_, String>(0),
        );
        match target_tbl {
            Ok(_) => {}
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(FsqliteError::corrupt_store(format!(
                    "fsqlite_blob_refs references non-existent table {table_name:?}."
                )));
            }
            Err(err) => {
                return Err(map_sqlite_inspection_err(
                    &err,
                    &format!("validating fsqlite_blob_refs target {table_name:?}"),
                ));
            }
        }

        let mut target_cols = HashSet::new();
        {
            let q = format!("PRAGMA table_info({});", quote_sql_ident(&table_name));
            let ctx = format!("validating fsqlite_blob_refs target {table_name:?}");
            let mut stmt = conn
                .prepare(&q)
                .map_err(|err| map_sqlite_inspection_err(&err, &ctx))?;
            let mut rows = stmt
                .query([])
                .map_err(|err| map_sqlite_inspection_err(&err, &ctx))?;
            while let Some(r) = rows
                .next()
                .map_err(|err| map_sqlite_inspection_err(&err, &ctx))?
            {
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

/// Collect all non-null 64-hex SHA-256 hashes referenced via validated `fsqlite_blob_refs`.
pub fn collect_referenced_cas_hashes(
    conn: &Connection,
    refs: &[(String, String, bool)],
) -> Result<HashSet<String>> {
    let mut hashes = HashSet::new();
    for (table_name, column_name, nullable) in refs {
        let q_tbl = quote_sql_ident(table_name);
        let q_col = quote_sql_ident(column_name);
        let ctx = format!("scanning blob references in {table_name:?}.{column_name:?}");

        if !*nullable {
            let null_check = conn.query_row(
                &format!("SELECT 1 FROM {q_tbl} WHERE {q_col} IS NULL LIMIT 1;"),
                [],
                |r| r.get::<_, i64>(0),
            );
            match null_check {
                Ok(_) => {
                    return Err(FsqliteError::corrupt_store(format!(
                        "Non-nullable blob reference column {table_name:?}.{column_name:?} contains NULL."
                    )));
                }
                Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Err(err) => return Err(map_sqlite_inspection_err(&err, &ctx)),
            }
        }

        let mut stmt = conn
            .prepare(&format!(
                "SELECT {q_col} FROM {q_tbl} WHERE {q_col} IS NOT NULL;"
            ))
            .map_err(|err| map_sqlite_inspection_err(&err, &ctx))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| map_sqlite_inspection_err(&err, &ctx))?;
        while let Some(r) = rows
            .next()
            .map_err(|err| map_sqlite_inspection_err(&err, &ctx))?
        {
            let val = r
                .get::<_, SqlValue>(0)
                .map_err(|err| map_sqlite_inspection_err(&err, &ctx))?;
            let SqlValue::Text(digest) = val else {
                return Err(FsqliteError::corrupt_store(format!(
                    "Invalid CAS SHA-256 reference in {table_name:?}.{column_name:?}: {val:?}."
                )));
            };
            if !is_valid_sha256(&digest) {
                return Err(FsqliteError::corrupt_store(format!(
                    "Invalid CAS SHA-256 reference in {table_name:?}.{column_name:?}: {digest:?}."
                )));
            }
            hashes.insert(digest);
        }
    }
    Ok(hashes)
}

/// Verify every referenced CAS blob exists as a regular non-symlink file matching its SHA-256.
pub fn verify_cas_blobs(store_dir: &Path, hashes: &HashSet<String>) -> Result<()> {
    let cas_root = store_dir.join("blobs").join("cas");
    let sorted: BTreeSet<&str> = hashes.iter().map(String::as_str).collect();
    for digest in sorted {
        let shard = &digest[..2];
        let blob_path = cas_root.join(shard).join(digest);
        let Some((actual_digest, _)) = sha256_regular_file_opt(&blob_path)? else {
            return Err(FsqliteError::corrupt_store(format!(
                "Missing referenced CAS blob: blobs/cas/{shard}/{digest}"
            )));
        };
        if actual_digest != digest {
            return Err(FsqliteError::corrupt_store(format!(
                "CAS blob SHA-256 mismatch for blobs/cas/{shard}/{digest}: got {actual_digest}."
            )));
        }
    }
    Ok(())
}

/// Options for [`with_wal_readonly_inspection`].
#[derive(Debug, Clone)]
pub struct WalInspectionOptions<'a> {
    pub descriptor: &'a StoreDescriptor,
    pub mount_info: &'a MountInfo,
    pub allow_header_only_fallback: bool,
    pub sqlite_version_override: Option<(u32, u32, u32)>,
    pub attested_backport: bool,
}

/// Inspect `data.sqlite` safely: reuse an already-open in-process registry connection or enforce
/// pre-SQLite mount-locality and SQLite `>= 3.51.3` gates (`B6`).
///
/// Invokes `f(conn_opt, user_version, diagnostics)` where `conn_opt` is `None` ONLY when
/// `allow_header_only_fallback == true` and mount/SQLite/guest coordination disallowed opening WAL.
pub fn with_wal_readonly_inspection<T, F>(
    store_dir: &Path,
    options: &WalInspectionOptions<'_>,
    f: F,
) -> Result<T>
where
    F: FnOnce(Option<&Connection>, i32, &[String]) -> Result<T>,
{
    let data_path = store_dir.join("data.sqlite");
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

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(FsqliteError::corrupt_store(format!(
            "WAL data.sqlite is not a regular non-symlink file: {}",
            data_path.display()
        )));
    }

    // Fast path: reuse already-open process registry connection (NEVER raw open/close!).
    if let Some(borrowed) = borrow_registry_connection(meta.dev(), meta.ino())? {
        let conn = borrowed.conn();
        let app_id = read_pragma_i64(conn, "application_id")?;
        if app_id != APP_ID {
            return Err(FsqliteError::corrupt_store(format!(
                "WAL data.sqlite application_id mismatch: expected {APP_ID}, got {app_id}."
            )));
        }
        let uv_i64 = read_pragma_i64(conn, "user_version")?;
        let uv = i32::try_from(uv_i64).map_err(|_| {
            FsqliteError::corrupt_store(format!(
                "PRAGMA user_version out of int32 range: {uv_i64}."
            ))
        })?;
        return f(Some(conn), uv, &[]);
    }

    // Cold path: enforce mount locality and SQLite >= 3.51.3 BEFORE opening SQLite (B6).
    let mut diagnostics = Vec::new();
    let mount_ok = admit_mount(
        options.mount_info,
        "wal",
        &options.descriptor.durability,
        false,
        false,
    )?;
    let (ver_tuple, ver_str) = format_sqlite_version(options.sqlite_version_override);
    let sqlite_ok = options.attested_backport || ver_tuple >= MIN_SQLITE_VERSION;

    if !mount_ok {
        let msg = format!(
            "Disallowed WAL mount {:?} (fstype={:?}, local_locks={}, persistent={}) for durability={:?}.",
            options.mount_info.mount_point,
            options.mount_info.fstype,
            options.mount_info.local_locks,
            options.mount_info.persistent,
            options.descriptor.durability
        );
        if !options.allow_header_only_fallback {
            return Err(FsqliteError::non_local_mount(msg));
        }
        diagnostics.push(msg);
    }

    if !sqlite_ok {
        let msg = format!(
            "Linked SQLite {ver_str} is older than required minimum {}.{}.{} for concurrent WAL.",
            MIN_SQLITE_VERSION.0, MIN_SQLITE_VERSION.1, MIN_SQLITE_VERSION.2
        );
        if !options.allow_header_only_fallback {
            check_sqlite_version_with(options.sqlite_version_override, options.attested_backport)?;
        }
        diagnostics.push(msg);
    }

    // Verify 100-byte SQLite header before opening SQLite (ZERO -wal/-shm sidecars on corrupt header).
    let header = read_sqlite_header_readonly(&data_path)?;
    if i64::from(header.application_id) != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "data.sqlite header application_id mismatch: expected {APP_ID}, got {}.",
            header.application_id
        )));
    }

    if !diagnostics.is_empty() {
        return f(None, header.user_version, &diagnostics);
    }

    let resolved = fs::canonicalize(&data_path).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to resolve realpath of {}", data_path.display()),
        )
    })?;
    let uri = format!("file:{}?mode=ro", percent_encode_sqlite_uri_path(&resolved));
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_EXRESCODE;

    struct RoConnGuard(Connection);
    impl Drop for RoConnGuard {
        fn drop(&mut self) {
            if !self.0.is_autocommit() {
                let _ = self.0.execute_batch("ROLLBACK;");
            }
        }
    }

    let open_res: std::result::Result<(RoConnGuard, i32), rusqlite::Error> = (|| {
        let conn = Connection::open_with_flags(&uri, flags)?;
        let guard = RoConnGuard(conn);
        enable_defensive_mode(&guard.0);
        exec_pragma_ignore_rows(
            &guard.0,
            &format!("PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS};"),
        )?;
        exec_pragma_ignore_rows(&guard.0, "PRAGMA query_only = ON;")?;
        guard.0.execute_batch("BEGIN DEFERRED;")?;
        // Execute initial read inside coordination guard so first-read -shm errors map cleanly.
        let uv_i64: i64 = guard
            .0
            .query_row("PRAGMA user_version;", [], |r| r.get(0))?;
        let uv = i32::try_from(uv_i64).unwrap_or(header.user_version);
        Ok((guard, uv))
    })();

    let (guard, uv) = match open_res {
        Ok(pair) => pair,
        Err(err) => {
            if is_sqlite_corrupt(&err) {
                return Err(FsqliteError::corrupt_store(format!(
                    "SQLite corruption opening WAL data.sqlite: {err}"
                ))
                .with_details(sqlite_error_details(&err)));
            }
            if is_guest_coordination_unavailable(&err) {
                if options.allow_header_only_fallback {
                    diagnostics.push(format!(
                        "Coordinated WAL read unavailable (header-only fallback): {err}"
                    ));
                    return f(None, header.user_version, &diagnostics);
                }
                return Err(FsqliteError::guest_read_requires_export(format!(
                    "Coordinated read-only WAL inspection unavailable on {}: {err}",
                    store_dir.display()
                ))
                .with_details(sqlite_error_details(&err)));
            }
            if is_sqlite_ioerr(&err) {
                return Err(FsqliteError::io_error(format!(
                    "SQLite I/O error opening WAL data.sqlite: {err}"
                ))
                .with_details(sqlite_error_details(&err)));
            }
            return Err(FsqliteError::io_error(format!(
                "SQLite error opening WAL data.sqlite: {err}"
            ))
            .with_details(sqlite_error_details(&err)));
        }
    };

    f(Some(&guard.0), uv, &diagnostics)
}

fn verify_snapshot_structural_with_revalidation(
    store_dir: &Path,
    descriptor: &StoreDescriptor,
    freshness_qualified: bool,
) -> Result<(CommitManifest, PathBuf, i32)> {
    let mut head = discover_snapshot_head(store_dir)?;
    for reval in 0..=MAX_HEAD_REVALIDATIONS {
        let manifest = read_commit_manifest(store_dir, head, &descriptor.store_id)?;
        let snap_path = store_dir.join("snapshots").join(&manifest.snapshot);
        let snap_meta = match fs::symlink_metadata(&snap_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if reval < MAX_HEAD_REVALIDATIONS {
                    let fresh_head = discover_snapshot_head(store_dir)?;
                    if fresh_head > head {
                        head = fresh_head;
                        continue;
                    }
                }
                if !freshness_qualified {
                    return Err(FsqliteError::io_error(format!(
                        "Cannot establish snapshot freshness for missing head candidate {head} on unqualified mount: {}",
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
        };

        if snap_meta.file_type().is_symlink() || !snap_meta.file_type().is_file() {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot is not a regular non-symlink file: {}",
                snap_path.display()
            )));
        }
        if snap_meta.len() != manifest.bytes {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot size mismatch: expected {}, got {}.",
                manifest.bytes,
                snap_meta.len()
            )));
        }

        let header = read_sqlite_header_readonly(&snap_path)?;
        if i64::from(header.application_id) != APP_ID {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot header application_id mismatch: expected {APP_ID}, got {}.",
                header.application_id
            )));
        }
        if header.user_version != manifest.schema_version {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot header user_version {} disagrees with manifest schema_version {}.",
                header.user_version, manifest.schema_version
            )));
        }

        let conn = open_frozen_snapshot_readonly(&snap_path)?;
        verify_fsqlite_meta_indexed(&conn, descriptor)?;
        let uv = read_pragma_i64(&conn, "user_version")?;
        if uv != i64::from(manifest.schema_version) {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot PRAGMA user_version {uv} disagrees with manifest schema_version {}.",
                manifest.schema_version
            )));
        }
        return Ok((manifest, snap_path, header.user_version));
    }

    Err(FsqliteError::corrupt_store(format!(
        "Exhausted head revalidations for snapshot store {}.",
        store_dir.display()
    )))
}

fn scan_blob_subtree_stats(root: &Path, cas_mode: bool) -> Result<(u64, u64)> {
    let root_meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to stat {}", root.display()),
            ));
        }
    };
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Ok((0, 0));
    }

    let mut count: u64 = 0;
    let mut total_bytes: u64 = 0;

    for shard in list_dir_sorted(root)? {
        if !is_hex_shard(&shard) {
            continue;
        }
        let shard_path = root.join(&shard);
        let shard_meta = match fs::symlink_metadata(&shard_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to stat {}", shard_path.display()),
                ));
            }
        };
        if shard_meta.file_type().is_symlink() || !shard_meta.file_type().is_dir() {
            continue;
        }

        for name in list_dir_sorted(&shard_path)? {
            if name.starts_with('.') {
                continue;
            }
            if cas_mode && (!is_valid_sha256(&name) || &name[..2] != shard.as_str()) {
                continue;
            }
            let fpath = shard_path.join(&name);
            let fmeta = match fs::symlink_metadata(&fpath) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to stat {}", fpath.display()),
                    ));
                }
            };
            if fmeta.file_type().is_file() && !fmeta.file_type().is_symlink() {
                count = count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(fmeta.len());
            }
        }
    }

    Ok((count, total_bytes))
}

// ---------------------------------------------------------------------------
// Public Entry Point #1: inspect_filesystem (fsinspect, D7/E11)
// ---------------------------------------------------------------------------

/// Strictly mount-only read-only inspection (ZERO writes, `store` ALWAYS `null`).
pub fn inspect_filesystem(path: &Path) -> Result<Value> {
    inspect_filesystem_with_hooks(path, &InspectHooks::default())
}

/// Variant of [`inspect_filesystem`] accepting injectable [`InspectHooks`].
pub fn inspect_filesystem_with_hooks(path: &Path, hooks: &InspectHooks) -> Result<Value> {
    check_process_not_forked()?;
    let (ancestor, _tail, path_exists) = resolve_nearest_existing_ancestor(path)?;
    let mount_info = hooks.resolve_mount(path)?;

    let env_map: HashMap<String, String> = match &hooks.env {
        Some(custom) => custom.clone(),
        None => std::env::vars().collect(),
    };
    let reloc_opts = RelocationOptions {
        engine: "wal",
        durability: "cache",
        allow_private_fallback: false,
        allow_memory_fallback: false,
        create_dirs: false,
    };
    let reloc = resolve_relocation_with(path, &mount_info, &reloc_opts, &env_map, |p| {
        hooks.resolve_mount(p)
    })?;

    let mut obj = Map::with_capacity(8);
    obj.insert("ok".to_owned(), Value::Bool(true));
    obj.insert(
        "path".to_owned(),
        Value::String(path.to_string_lossy().into_owned()),
    );
    obj.insert(
        "resolved_ancestor".to_owned(),
        Value::String(ancestor.to_string_lossy().into_owned()),
    );
    obj.insert("path_exists".to_owned(), Value::Bool(path_exists));
    obj.insert("mount".to_owned(), mount_info.to_json_value());
    obj.insert("relocation".to_owned(), reloc.to_fsinspect_json_value());
    obj.insert("store".to_owned(), Value::Null);
    obj.insert("error".to_owned(), Value::Null);
    Ok(Value::Object(obj))
}

// ---------------------------------------------------------------------------
// Public Entry Point #2: recognize_store (info, structural 6-state tree)
// ---------------------------------------------------------------------------

/// Run fast structural 6-state recognition returning the exact `info` JSON envelope.
pub fn recognize_store(path: &Path) -> Result<Value> {
    recognize_store_with_hooks(path, &InspectHooks::default())
}

/// Variant of [`recognize_store`] accepting injectable [`InspectHooks`].
pub fn recognize_store_with_hooks(path: &Path, hooks: &InspectHooks) -> Result<Value> {
    check_process_not_forked()?;
    let (_, sqlite_ver_str) = format_sqlite_version(hooks.sqlite_version_override);

    let descriptor = match read_store_descriptor(path) {
        Ok(desc) => desc,
        Err(err) if is_descriptor_recognition_error(err.kind) => {
            let mut params = ErrorEnvelopeParams::new("info", &err, path);
            params.depth = Some("structural");
            params.effective_path = Some(path);
            params.relocated = Some(false);
            params.sqlite_version_str = Some(&sqlite_ver_str);
            return Ok(build_error_envelope_for_store_command(&params));
        }
        Err(err) => return Err(err),
    };

    let mount_info = hooks.resolve_mount(path)?;

    let res: Result<Value> = if descriptor.engine == "wal" {
        let wal_opts = WalInspectionOptions {
            descriptor: &descriptor,
            mount_info: &mount_info,
            allow_header_only_fallback: hooks.allow_header_only_fallback,
            sqlite_version_override: hooks.sqlite_version_override,
            attested_backport: hooks.attested_backport,
        };
        let (user_version, revision, diagnostics) =
            with_wal_readonly_inspection(path, &wal_opts, |conn_opt, uv, diags| {
                let mut rev = None;
                if let Some(conn) = conn_opt {
                    verify_fsqlite_meta_indexed(conn, &descriptor)?;
                    rev = Some(read_wal_revision(conn)?);
                }
                Ok((uv, rev, diags.to_vec()))
            })?;
        let wal_bytes = wal_sidecar_bytes(path)?;
        let healthy_checks = structural_healthy_checks();
        let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
            ok: true,
            state: "healthy",
            depth: Some("structural"),
            path,
            effective_path: Some(path),
            relocated: Some(false),
            sharing_scope: Some("shared-local"),
            descriptor: Some(&descriptor),
            checks: Some(&healthy_checks),
            error: None,
        });
        envelope.insert(
            "sqlite_version".to_owned(),
            Value::String(sqlite_ver_str.clone()),
        );
        envelope.insert(
            "user_version".to_owned(),
            Value::Number(user_version.into()),
        );
        envelope.insert("wal_bytes".to_owned(), Value::Number(wal_bytes.into()));
        envelope.insert("head_version".to_owned(), Value::Null);
        envelope.insert(
            "revision".to_owned(),
            revision.map_or(Value::Null, |r| r.to_json_value()),
        );
        envelope.insert("mount".to_owned(), mount_info.to_json_value());
        envelope.insert(
            "diagnostics".to_owned(),
            Value::Array(diagnostics.into_iter().map(Value::String).collect()),
        );
        Ok(Value::Object(envelope))
    } else {
        let (manifest, _snap_path, user_version) = verify_snapshot_structural_with_revalidation(
            path,
            &descriptor,
            hooks.freshness_qualified,
        )?;
        let healthy_checks = structural_healthy_checks();
        let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
            ok: true,
            state: "healthy",
            depth: Some("structural"),
            path,
            effective_path: Some(path),
            relocated: Some(false),
            sharing_scope: Some("shared-local"),
            descriptor: Some(&descriptor),
            checks: Some(&healthy_checks),
            error: None,
        });
        envelope.insert(
            "sqlite_version".to_owned(),
            Value::String(sqlite_ver_str.clone()),
        );
        envelope.insert(
            "user_version".to_owned(),
            Value::Number(user_version.into()),
        );
        envelope.insert("wal_bytes".to_owned(), Value::Null);
        envelope.insert(
            "head_version".to_owned(),
            Value::Number(manifest.version.into()),
        );
        envelope.insert("revision".to_owned(), Value::Null);
        envelope.insert("mount".to_owned(), mount_info.to_json_value());
        envelope.insert("diagnostics".to_owned(), Value::Array(Vec::new()));
        Ok(Value::Object(envelope))
    };

    match res {
        Ok(env) => Ok(env),
        Err(err) if err.kind == ErrorKind::CorruptStore => {
            let empty = empty_checks();
            let mut params = ErrorEnvelopeParams::new("info", &err, path);
            params.depth = Some("structural");
            params.effective_path = Some(path);
            params.relocated = Some(false);
            params.sharing_scope = Some("shared-local");
            params.descriptor = Some(&descriptor);
            params.checks = Some(&empty);
            params.mount = Some(&mount_info);
            params.sqlite_version_str = Some(&sqlite_ver_str);
            Ok(build_error_envelope_for_store_command(&params))
        }
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// Public Entry Point #3: validate_store (structural, --deep, --deep --blobs)
// ---------------------------------------------------------------------------

/// Validate an `f2.0` store enforcing all 4 `(deep, verify_blobs)` combinations (`D6`).
pub fn validate_store(path: &Path, options: ValidateOptions) -> Result<Value> {
    validate_store_with_hooks(path, options, &InspectHooks::default())
}

/// Variant of [`validate_store`] accepting injectable [`InspectHooks`].
pub fn validate_store_with_hooks(
    path: &Path,
    options: ValidateOptions,
    hooks: &InspectHooks,
) -> Result<Value> {
    check_process_not_forked()?;
    if !options.deep && options.verify_blobs {
        return Err(FsqliteError::invalid_argument("--blobs requires --deep."));
    }

    let depth_str = if options.deep { "deep" } else { "structural" };

    let descriptor = match read_store_descriptor(path) {
        Ok(desc) => desc,
        Err(err) if is_descriptor_recognition_error(err.kind) => {
            let mut params = ErrorEnvelopeParams::new("validate", &err, path);
            params.depth = Some(depth_str);
            params.effective_path = Some(path);
            params.relocated = Some(false);
            return Ok(build_error_envelope_for_store_command(&params));
        }
        Err(err) => return Err(err),
    };

    // D6: (deep=true, verify_blobs=true) on non-CAS store -> InvalidArgument (exit 1).
    if options.deep && options.verify_blobs && descriptor.blobs_mode != "cas" {
        return Err(FsqliteError::invalid_argument(format!(
            "--blobs requires blobs_mode='cas' (store has blobs_mode={:?}).",
            descriptor.blobs_mode
        ))
        .with_detail("blobs_mode", Value::String(descriptor.blobs_mode.clone())));
    }

    let mount_info = hooks.resolve_mount(path)?;

    // Structural validation path (deep=false, verify_blobs=false).
    if !options.deep {
        let res: Result<()> = if descriptor.engine == "wal" {
            let wal_opts = WalInspectionOptions {
                descriptor: &descriptor,
                mount_info: &mount_info,
                allow_header_only_fallback: false,
                sqlite_version_override: hooks.sqlite_version_override,
                attested_backport: hooks.attested_backport,
            };
            with_wal_readonly_inspection(path, &wal_opts, |conn_opt, _uv, _diags| {
                let conn = conn_opt.ok_or_else(|| {
                    FsqliteError::io_error(
                        "Unexpected null SQLite connection during structural validation.",
                    )
                })?;
                verify_fsqlite_meta_indexed(conn, &descriptor)?;
                read_wal_revision(conn)?;
                Ok(())
            })
        } else {
            verify_snapshot_structural_with_revalidation(
                path,
                &descriptor,
                hooks.freshness_qualified,
            )
            .map(|_| ())
        };

        return match res {
            Ok(()) => {
                let healthy_checks = structural_healthy_checks();
                Ok(Value::Object(build_store_base_envelope(
                    &BaseEnvelopeParams {
                        ok: true,
                        state: "healthy",
                        depth: Some("structural"),
                        path,
                        effective_path: Some(path),
                        relocated: Some(false),
                        sharing_scope: Some("shared-local"),
                        descriptor: Some(&descriptor),
                        checks: Some(&healthy_checks),
                        error: None,
                    },
                )))
            }
            Err(err) if err.kind == ErrorKind::CorruptStore => {
                let empty = empty_checks();
                let mut params = ErrorEnvelopeParams::new("validate", &err, path);
                params.depth = Some("structural");
                params.effective_path = Some(path);
                params.relocated = Some(false);
                params.sharing_scope = Some("shared-local");
                params.descriptor = Some(&descriptor);
                params.checks = Some(&empty);
                Ok(build_error_envelope_for_store_command(&params))
            }
            Err(err) => Err(err),
        };
    }

    // Deep validation path (deep=true).
    let mut checks = empty_checks();
    let deep_res: Result<()> = if descriptor.engine == "wal" {
        let wal_opts = WalInspectionOptions {
            descriptor: &descriptor,
            mount_info: &mount_info,
            allow_header_only_fallback: false,
            sqlite_version_override: hooks.sqlite_version_override,
            attested_backport: hooks.attested_backport,
        };
        with_wal_readonly_inspection(path, &wal_opts, |conn_opt, _uv, _diags| {
            let conn = conn_opt.ok_or_else(|| {
                FsqliteError::io_error("Unexpected null SQLite connection during deep validation.")
            })?;
            verify_fsqlite_meta_indexed(conn, &descriptor)?;
            read_wal_revision(conn)?;
            if let Err(err) = run_pragma_quick_check(conn) {
                if err.kind == ErrorKind::CorruptStore {
                    checks.verified_sqlite_integrity = Some(false);
                }
                return Err(err);
            }
            checks.verified_sqlite_integrity = Some(true);
            checks.foreign_key_violations = Some(count_foreign_key_violations(conn)?);

            if descriptor.blobs_mode == "cas" {
                let refs = validate_blob_refs_table(conn)?;
                if options.verify_blobs {
                    let hashes = collect_referenced_cas_hashes(conn, &refs)?;
                    if let Err(err) = verify_cas_blobs(path, &hashes) {
                        if err.kind == ErrorKind::CorruptStore {
                            checks.verified_blobs = Some(false);
                        }
                        return Err(err);
                    }
                    checks.verified_blobs = Some(true);
                } else {
                    checks.verified_blobs = Some(false);
                }
            } else {
                checks.verified_blobs = None;
            }
            Ok(())
        })
    } else {
        validate_snapshot_deep(
            path,
            &descriptor,
            options.verify_blobs,
            hooks.freshness_qualified,
            &mut checks,
        )
    };

    match deep_res {
        Ok(()) => Ok(Value::Object(build_store_base_envelope(
            &BaseEnvelopeParams {
                ok: true,
                state: "healthy",
                depth: Some("deep"),
                path,
                effective_path: Some(path),
                relocated: Some(false),
                sharing_scope: Some("shared-local"),
                descriptor: Some(&descriptor),
                checks: Some(&checks),
                error: None,
            },
        ))),
        Err(err) if err.kind == ErrorKind::CorruptStore => {
            let mut params = ErrorEnvelopeParams::new("validate", &err, path);
            params.depth = Some("deep");
            params.effective_path = Some(path);
            params.relocated = Some(false);
            params.sharing_scope = Some("shared-local");
            params.descriptor = Some(&descriptor);
            params.checks = Some(&checks);
            Ok(build_error_envelope_for_store_command(&params))
        }
        Err(err) => Err(err),
    }
}

fn validate_snapshot_deep(
    store_dir: &Path,
    descriptor: &StoreDescriptor,
    verify_blobs: bool,
    freshness_qualified: bool,
    checks: &mut StoreChecks,
) -> Result<()> {
    let mut head = discover_snapshot_head(store_dir)?;
    let mut resolved = None;

    for reval in 0..=MAX_HEAD_REVALIDATIONS {
        let manifests = load_verified_receipt_chain(store_dir, head, &descriptor.store_id)?;
        let head_manifest = manifests[&head].clone();
        let head_snap_path = store_dir.join("snapshots").join(&head_manifest.snapshot);
        match sha256_regular_file_opt(&head_snap_path)? {
            Some((head_digest, head_size)) => {
                resolved = Some((
                    manifests,
                    head_manifest,
                    head_snap_path,
                    head_digest,
                    head_size,
                ));
                break;
            }
            None => {
                if reval < MAX_HEAD_REVALIDATIONS {
                    let fresh_head = discover_snapshot_head(store_dir)?;
                    if fresh_head > head {
                        head = fresh_head;
                        continue;
                    }
                }
                if !freshness_qualified {
                    return Err(FsqliteError::io_error(format!(
                        "Cannot establish snapshot freshness for missing head candidate {head}: {}",
                        head_snap_path.display()
                    )));
                }
                return Err(FsqliteError::corrupt_store(format!(
                    "Missing HEAD snapshot file for generation {head}: {}",
                    head_manifest.snapshot
                )));
            }
        }
    }

    let (manifests, head_manifest, head_snap_path, head_digest, head_size) =
        resolved.ok_or_else(|| {
            FsqliteError::corrupt_store(format!(
                "Exhausted head revalidations for {}.",
                store_dir.display()
            ))
        })?;

    if head_size != head_manifest.bytes || head_digest != head_manifest.sha256 {
        checks.verified_checksums = Some(false);
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot checksum/size mismatch for {}: expected ({}, {}), got ({head_size}, {head_digest}).",
            head_manifest.snapshot, head_manifest.bytes, head_manifest.sha256
        )));
    }

    let head_header = read_sqlite_header_readonly(&head_snap_path)?;
    if i64::from(head_header.application_id) != APP_ID {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot application_id mismatch: expected {APP_ID}, got {}.",
            head_header.application_id
        )));
    }
    if head_header.user_version != head_manifest.schema_version {
        return Err(FsqliteError::corrupt_store(format!(
            "HEAD snapshot header user_version {} disagrees with manifest schema_version {}.",
            head_header.user_version, head_manifest.schema_version
        )));
    }

    let mut all_cas_hashes = HashSet::new();
    let fk_violations = {
        let hconn = open_frozen_snapshot_readonly(&head_snap_path)?;
        verify_fsqlite_meta_indexed(&hconn, descriptor)?;
        let h_uv = read_pragma_i64(&hconn, "user_version")?;
        if h_uv != i64::from(head_manifest.schema_version) {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot PRAGMA user_version {h_uv} disagrees with manifest schema_version {}.",
                head_manifest.schema_version
            )));
        }
        if let Err(err) = run_pragma_quick_check(&hconn) {
            if err.kind == ErrorKind::CorruptStore {
                checks.verified_sqlite_integrity = Some(false);
            }
            return Err(err);
        }
        let fk = count_foreign_key_violations(&hconn)?;
        if descriptor.blobs_mode == "cas" {
            let h_refs = validate_blob_refs_table(&hconn)?;
            if verify_blobs {
                all_cas_hashes.extend(collect_referenced_cas_hashes(&hconn, &h_refs)?);
            }
        }
        fk
    };

    let mut present_snapshots: u64 = 1;
    let mut reclaimed_snapshots: u64 = 0;

    for generation in 1..head {
        let m = &manifests[&generation];
        let hist_path = store_dir.join("snapshots").join(&m.snapshot);
        let Some((hist_digest, hist_size)) = sha256_regular_file_opt(&hist_path)? else {
            reclaimed_snapshots = reclaimed_snapshots.saturating_add(1);
            continue;
        };

        if hist_size != m.bytes || hist_digest != m.sha256 {
            checks.verified_checksums = Some(false);
            return Err(FsqliteError::corrupt_store(format!(
                "Historical snapshot {} checksum/size mismatch: expected ({}, {}), got ({hist_size}, {hist_digest}).",
                m.snapshot, m.bytes, m.sha256
            )));
        }

        let hist_header = read_sqlite_header_readonly(&hist_path)?;
        if i64::from(hist_header.application_id) != APP_ID {
            return Err(FsqliteError::corrupt_store(format!(
                "Historical snapshot {} application_id mismatch: expected {APP_ID}, got {}.",
                m.snapshot, hist_header.application_id
            )));
        }
        if hist_header.user_version != m.schema_version {
            return Err(FsqliteError::corrupt_store(format!(
                "Historical snapshot {} user_version {} disagrees with manifest {}.",
                m.snapshot, hist_header.user_version, m.schema_version
            )));
        }

        {
            let pconn = open_frozen_snapshot_readonly(&hist_path)?;
            verify_fsqlite_meta_indexed(&pconn, descriptor)?;
            let p_uv = read_pragma_i64(&pconn, "user_version")?;
            if p_uv != i64::from(m.schema_version) {
                return Err(FsqliteError::corrupt_store(format!(
                    "Historical snapshot {} PRAGMA user_version {p_uv} disagrees with manifest {}.",
                    m.snapshot, m.schema_version
                )));
            }
            if let Err(err) = run_pragma_quick_check(&pconn) {
                if err.kind == ErrorKind::CorruptStore {
                    checks.verified_sqlite_integrity = Some(false);
                }
                return Err(err);
            }
            if descriptor.blobs_mode == "cas" {
                let p_refs = validate_blob_refs_table(&pconn)?;
                if verify_blobs {
                    all_cas_hashes.extend(collect_referenced_cas_hashes(&pconn, &p_refs)?);
                }
            }
        }

        present_snapshots = present_snapshots.saturating_add(1);
    }

    checks.verified_checksums = Some(true);
    checks.verified_sqlite_integrity = Some(true);
    checks.foreign_key_violations = Some(fk_violations);
    checks.present_snapshots = Some(present_snapshots);
    checks.reclaimed_snapshots = Some(reclaimed_snapshots);

    if descriptor.blobs_mode == "cas" {
        if verify_blobs {
            if let Err(err) = verify_cas_blobs(store_dir, &all_cas_hashes) {
                if err.kind == ErrorKind::CorruptStore {
                    checks.verified_blobs = Some(false);
                }
                return Err(err);
            }
            checks.verified_blobs = Some(true);
        } else {
            checks.verified_blobs = Some(false);
        }
    } else {
        checks.verified_blobs = None;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Public Entry Point #4: stats_store (strictly read-only)
// ---------------------------------------------------------------------------

/// Collect read-only storage statistics returning the exact `stats` JSON envelope.
pub fn stats_store(path: &Path) -> Result<Value> {
    stats_store_with_hooks(path, &InspectHooks::default())
}

/// Variant of [`stats_store`] accepting injectable [`InspectHooks`].
pub fn stats_store_with_hooks(path: &Path, hooks: &InspectHooks) -> Result<Value> {
    check_process_not_forked()?;

    let descriptor = match read_store_descriptor(path) {
        Ok(desc) => desc,
        Err(err) if is_descriptor_recognition_error(err.kind) => {
            let mut params = ErrorEnvelopeParams::new("stats", &err, path);
            params.depth = Some("structural");
            params.effective_path = Some(path);
            params.relocated = Some(false);
            return Ok(build_error_envelope_for_store_command(&params));
        }
        Err(err) => return Err(err),
    };

    let mount_info = hooks.resolve_mount(path)?;

    let res: Result<Value> = (|| {
        let (
            page_size,
            page_count,
            freelist_count,
            db_bytes,
            wal_bytes,
            wal_soft_limit_bytes,
            snapshot_count,
            receipt_count,
        ) = if descriptor.engine == "wal" {
            let wal_opts = WalInspectionOptions {
                descriptor: &descriptor,
                mount_info: &mount_info,
                allow_header_only_fallback: false,
                sqlite_version_override: hooks.sqlite_version_override,
                attested_backport: hooks.attested_backport,
            };
            let (ps, pc, fc) =
                with_wal_readonly_inspection(path, &wal_opts, |conn_opt, _uv, _diags| {
                    let conn = conn_opt.ok_or_else(|| {
                        FsqliteError::io_error("Unexpected null SQLite connection during stats.")
                    })?;
                    verify_fsqlite_meta_indexed(conn, &descriptor)?;
                    read_wal_revision(conn)?;
                    Ok((
                        read_pragma_i64(conn, "page_size")?,
                        read_pragma_i64(conn, "page_count")?,
                        read_pragma_i64(conn, "freelist_count")?,
                    ))
                })?;

            let db_bytes = fs::metadata(path.join("data.sqlite"))
                .map_err(|err| {
                    FsqliteError::from_io_error(
                        err,
                        format!("Failed to stat data.sqlite in {}", path.display()),
                    )
                })?
                .len();
            let wb = wal_sidecar_bytes(path)?;
            (
                ps,
                pc,
                fc,
                db_bytes,
                Some(wb),
                Some(DEFAULT_JOURNAL_SIZE_LIMIT),
                None,
                None,
            )
        } else {
            let (manifest, snap_path, _uv) = verify_snapshot_structural_with_revalidation(
                path,
                &descriptor,
                hooks.freshness_qualified,
            )?;
            let (ps, pc, fc) = {
                let sconn = open_frozen_snapshot_readonly(&snap_path)?;
                (
                    read_pragma_i64(&sconn, "page_size")?,
                    read_pragma_i64(&sconn, "page_count")?,
                    read_pragma_i64(&sconn, "freelist_count")?,
                )
            };
            let db_bytes = fs::metadata(&snap_path)
                .map_err(|err| {
                    FsqliteError::from_io_error(
                        err,
                        format!("Failed to stat {}", snap_path.display()),
                    )
                })?
                .len();

            let commit_entries = list_dir_sorted(&path.join("commits"))?;
            let snap_entries = list_dir_sorted(&path.join("snapshots"))?;

            let mut receipt_versions = HashSet::new();
            for name in commit_entries {
                if let Some(ver) = parse_commit_filename(&name) {
                    receipt_versions.insert(ver);
                }
            }
            let r_count = if receipt_versions.is_empty() {
                manifest.version
            } else {
                receipt_versions.len() as u64
            };

            let mut present_snap_count: u64 = 0;
            for name in snap_entries {
                if parse_snapshot_filename(&name).is_none() {
                    continue;
                }
                let p = path.join("snapshots").join(&name);
                let pmeta = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(FsqliteError::from_io_error(
                            err,
                            format!("Failed to lstat {}", p.display()),
                        ));
                    }
                };
                if pmeta.file_type().is_file() && !pmeta.file_type().is_symlink() {
                    present_snap_count = present_snap_count.saturating_add(1);
                }
            }

            (
                ps,
                pc,
                fc,
                db_bytes,
                None,
                None,
                Some(present_snap_count),
                Some(r_count),
            )
        };

        let (blobs_cas_count, blobs_cas_bytes) =
            scan_blob_subtree_stats(&path.join("blobs").join("cas"), true)?;
        let (blobs_cache_count, blobs_cache_bytes) =
            scan_blob_subtree_stats(&path.join("blobs").join("cache"), false)?;

        let healthy_checks = structural_healthy_checks();
        let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
            ok: true,
            state: "healthy",
            depth: Some("structural"),
            path,
            effective_path: Some(path),
            relocated: Some(false),
            sharing_scope: Some("shared-local"),
            descriptor: Some(&descriptor),
            checks: Some(&healthy_checks),
            error: None,
        });

        let mut stats_obj = Map::with_capacity(12);
        stats_obj.insert("page_size".to_owned(), Value::Number(page_size.into()));
        stats_obj.insert("page_count".to_owned(), Value::Number(page_count.into()));
        stats_obj.insert(
            "freelist_count".to_owned(),
            Value::Number(freelist_count.into()),
        );
        stats_obj.insert("db_bytes".to_owned(), Value::Number(db_bytes.into()));
        stats_obj.insert(
            "wal_bytes".to_owned(),
            wal_bytes.map_or(Value::Null, |v| Value::Number(v.into())),
        );
        stats_obj.insert(
            "wal_soft_limit_bytes".to_owned(),
            wal_soft_limit_bytes.map_or(Value::Null, |v| Value::Number(v.into())),
        );
        stats_obj.insert(
            "snapshot_count".to_owned(),
            snapshot_count.map_or(Value::Null, |v| Value::Number(v.into())),
        );
        stats_obj.insert(
            "receipt_count".to_owned(),
            receipt_count.map_or(Value::Null, |v| Value::Number(v.into())),
        );
        stats_obj.insert(
            "blobs_cas_count".to_owned(),
            Value::Number(blobs_cas_count.into()),
        );
        stats_obj.insert(
            "blobs_cas_bytes".to_owned(),
            Value::Number(blobs_cas_bytes.into()),
        );
        stats_obj.insert(
            "blobs_cache_count".to_owned(),
            Value::Number(blobs_cache_count.into()),
        );
        stats_obj.insert(
            "blobs_cache_bytes".to_owned(),
            Value::Number(blobs_cache_bytes.into()),
        );
        envelope.insert("stats".to_owned(), Value::Object(stats_obj));
        Ok(Value::Object(envelope))
    })();

    match res {
        Ok(env) => Ok(env),
        Err(err) if err.kind == ErrorKind::CorruptStore => {
            let empty = empty_checks();
            let mut params = ErrorEnvelopeParams::new("stats", &err, path);
            params.depth = Some("structural");
            params.effective_path = Some(path);
            params.relocated = Some(false);
            params.sharing_scope = Some("shared-local");
            params.descriptor = Some(&descriptor);
            params.checks = Some(&empty);
            Ok(build_error_envelope_for_store_command(&params))
        }
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// Public Entry Point #5: doctor_store (strictly read-only, zero clock probes)
// ---------------------------------------------------------------------------

/// Run read-only diagnostics returning the exact `doctor` JSON envelope (ZERO writes).
pub fn doctor_store(path: &Path) -> Result<Value> {
    doctor_store_with_hooks(path, &InspectHooks::default())
}

/// Variant of [`doctor_store`] accepting injectable [`InspectHooks`].
pub fn doctor_store_with_hooks(path: &Path, hooks: &InspectHooks) -> Result<Value> {
    check_process_not_forked()?;
    let (ver_tuple, sqlite_ver_str) = format_sqlite_version(hooks.sqlite_version_override);
    let sqlite_supported = hooks.attested_backport || ver_tuple >= MIN_SQLITE_VERSION;

    let descriptor = match read_store_descriptor(path) {
        Ok(desc) => desc,
        Err(err) if is_descriptor_recognition_error(err.kind) => {
            let mut params = ErrorEnvelopeParams::new("doctor", &err, path);
            params.depth = Some("structural");
            params.effective_path = Some(path);
            params.relocated = Some(false);
            params.sqlite_version_str = Some(&sqlite_ver_str);
            params.sqlite_version_supported = Some(sqlite_supported);
            return Ok(build_error_envelope_for_store_command(&params));
        }
        Err(err) => return Err(err),
    };

    let mount_info = hooks.resolve_mount(path)?;
    let locks = inspect_locks_readonly(&path.join("locks"), mount_info.local_locks, None);
    let locks_json: Vec<Value> = locks.iter().map(inspected_lock_to_json).collect();
    let mut findings: Vec<Value> = Vec::new();

    for lock in &locks {
        if lock.stale {
            findings.push(make_finding(
                "warning",
                "STALE_LOCK",
                &format!(
                    "Advisory lock {:?} appears stale (host={:?}, pid={:?}).",
                    lock.name, lock.host, lock.pid
                ),
                Some(
                    "Next contender will reclaim it safely, or run quiescent GC if store is idle.",
                ),
            ));
        }
    }

    if path_lexists_checked(&path.join("init.intent.json"))? {
        findings.push(make_finding(
            "info",
            "LEFTOVER_INIT_INTENT",
            "Leftover init.intent.json present alongside published fsqlite.json.",
            Some("Run 'fsqlite gc <path> --apply --quiescent' during maintenance to remove it."),
        ));
    }

    let check_res: Result<()> = if descriptor.engine == "wal" {
        let wal_opts = WalInspectionOptions {
            descriptor: &descriptor,
            mount_info: &mount_info,
            allow_header_only_fallback: true,
            sqlite_version_override: hooks.sqlite_version_override,
            attested_backport: hooks.attested_backport,
        };
        with_wal_readonly_inspection(path, &wal_opts, |conn_opt, _uv, diagnostics| {
            for diag in diagnostics {
                let code = if diag.contains("SQLite") {
                    "UNSUPPORTED_SQLITE_VERSION"
                } else if diag.to_ascii_lowercase().contains("mount") {
                    "NON_LOCAL_MOUNT"
                } else {
                    "HEADER_ONLY_FALLBACK"
                };
                findings.push(make_finding(
                    "warning",
                    code,
                    diag,
                    Some("Use a local persistent mount and SQLite >= 3.51.3 for live WAL access."),
                ));
            }
            if let Some(conn) = conn_opt {
                verify_fsqlite_meta_indexed(conn, &descriptor)?;
                let rev = read_wal_revision(conn)?;
                if rev.vacuum_state != 0 {
                    findings.push(make_finding(
                        "warning",
                        "INCOMPLETE_VACUUM",
                        "fsqlite_revision.vacuum_state == 1 indicates an interrupted VACUUM.",
                        Some("Run 'fsqlite compact <path> --vacuum' to finish recovery."),
                    ));
                }
            }
            Ok(())
        })?;
        let wal_bytes = wal_sidecar_bytes(path)?;
        if wal_bytes > DEFAULT_JOURNAL_SIZE_LIMIT as u64 {
            findings.push(make_finding(
                "warning",
                "WAL_SOFT_LIMIT_EXCEEDED",
                &format!("data.sqlite-wal ({wal_bytes} bytes) exceeds 64 MiB soft limit."),
                Some("Run 'fsqlite compact <path>' to checkpoint and truncate WAL."),
            ));
        }
        Ok(())
    } else {
        verify_snapshot_structural_with_revalidation(path, &descriptor, hooks.freshness_qualified)
            .map(|_| ())
    };

    if let Err(err) = check_res {
        if err.kind == ErrorKind::CorruptStore {
            let empty = empty_checks();
            let mut params = ErrorEnvelopeParams::new("doctor", &err, path);
            params.depth = Some("structural");
            params.effective_path = Some(path);
            params.relocated = Some(false);
            params.sharing_scope = Some("shared-local");
            params.descriptor = Some(&descriptor);
            params.checks = Some(&empty);
            params.mount = Some(&mount_info);
            params.sqlite_version_str = Some(&sqlite_ver_str);
            params.sqlite_version_supported = Some(sqlite_supported);
            let mut env_val = build_error_envelope_for_store_command(&params);
            if let Some(obj) = env_val.as_object_mut() {
                obj.insert("locks".to_owned(), Value::Array(locks_json));
                findings.push(make_finding(
                    "error",
                    err.code,
                    &err.message,
                    Some("Run 'fsqlite validate <path> --deep' to inspect integrity failures."),
                ));
                obj.insert("findings".to_owned(), Value::Array(findings));
            }
            return Ok(env_val);
        }
        return Err(err);
    }

    let healthy_checks = structural_healthy_checks();
    let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
        ok: true,
        state: "healthy",
        depth: Some("structural"),
        path,
        effective_path: Some(path),
        relocated: Some(false),
        sharing_scope: Some("shared-local"),
        descriptor: Some(&descriptor),
        checks: Some(&healthy_checks),
        error: None,
    });
    envelope.insert("mount".to_owned(), mount_info.to_json_value());
    envelope.insert("sqlite_version".to_owned(), Value::String(sqlite_ver_str));
    envelope.insert(
        "sqlite_version_supported".to_owned(),
        Value::Bool(sqlite_supported),
    );
    envelope.insert("locks".to_owned(), Value::Array(locks_json));
    envelope.insert("findings".to_owned(), Value::Array(findings));
    Ok(Value::Object(envelope))
}

// ---------------------------------------------------------------------------
// Public Entry Point #6: compact_store (WAL online maintenance)
// ---------------------------------------------------------------------------

/// Run online WAL compaction returning the exact `compact` JSON envelope.
pub fn compact_store(path: &Path, options: CompactOptions) -> Result<Value> {
    compact_store_with_hooks(path, options, &InspectHooks::default())
}

/// Variant of [`compact_store`] accepting injectable [`InspectHooks`].
pub fn compact_store_with_hooks(
    path: &Path,
    options: CompactOptions,
    hooks: &InspectHooks,
) -> Result<Value> {
    check_process_not_forked()?;
    let descriptor = read_store_descriptor(path)?;
    if descriptor.engine != "wal" {
        return Err(FsqliteError::invalid_argument(format!(
            "compact is only supported on wal stores (found engine={:?}).",
            descriptor.engine
        )));
    }

    let wal_opts = WalOpenOptions {
        durability: descriptor.durability.clone(),
        blobs_mode: descriptor.blobs_mode.clone(),
        sqlite_version_override: hooks.sqlite_version_override,
        attested_backport: hooks.attested_backport,
        ..WalOpenOptions::default()
    };
    let wal_hooks = hooks.to_wal_hooks();
    let store = open_wal_store_with_hooks(path, wal_opts, wal_hooks)?;
    let result = store.compact(options)?;

    let empty = empty_checks();
    let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
        ok: true,
        state: "healthy",
        depth: None,
        path,
        effective_path: Some(store.effective_path()),
        relocated: Some(store.relocated()),
        sharing_scope: Some(store.sharing_scope().as_str()),
        descriptor: Some(store.descriptor()),
        checks: Some(&empty),
        error: None,
    });
    envelope.insert("compact".to_owned(), result.to_json_value());
    let _ = store.close();
    Ok(Value::Object(envelope))
}

// ---------------------------------------------------------------------------
// Public Entry Point #7: seal_store (WAL & snapshot atomic database-only export)
// ---------------------------------------------------------------------------

/// Export a standalone `0600` `DELETE`-journal SQLite file from a `wal` or `snapshot` store.
pub fn seal_store(path: &Path, dest: &Path) -> Result<Value> {
    seal_store_with_hooks(path, dest, &InspectHooks::default())
}

/// Variant of [`seal_store`] accepting injectable [`InspectHooks`].
pub fn seal_store_with_hooks(path: &Path, dest: &Path, hooks: &InspectHooks) -> Result<Value> {
    check_process_not_forked()?;
    let descriptor = read_store_descriptor(path)?;

    if descriptor.engine == "wal" {
        let wal_opts = WalOpenOptions {
            durability: descriptor.durability.clone(),
            blobs_mode: descriptor.blobs_mode.clone(),
            sqlite_version_override: hooks.sqlite_version_override,
            attested_backport: hooks.attested_backport,
            ..WalOpenOptions::default()
        };
        let wal_hooks = hooks.to_wal_hooks();
        let store = open_wal_store_with_hooks(path, wal_opts, wal_hooks.clone())?;
        let result = store.seal_with_hooks(dest, &wal_hooks)?;
        let empty = empty_checks();
        let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
            ok: true,
            state: "healthy",
            depth: None,
            path,
            effective_path: Some(store.effective_path()),
            relocated: Some(store.relocated()),
            sharing_scope: Some(store.sharing_scope().as_str()),
            descriptor: Some(store.descriptor()),
            checks: Some(&empty),
            error: None,
        });
        envelope.insert("seal".to_owned(), result.to_json_value());
        let _ = store.close();
        return Ok(Value::Object(envelope));
    }

    let snap_hooks = hooks.to_snapshot_hooks();
    let result = seal_snapshot_store_dir(
        path,
        dest,
        &descriptor,
        hooks.freshness_qualified,
        &snap_hooks,
    )?;
    let empty = empty_checks();
    let mut envelope = build_store_base_envelope(&BaseEnvelopeParams {
        ok: true,
        state: "healthy",
        depth: None,
        path,
        effective_path: Some(path),
        relocated: Some(false),
        sharing_scope: Some("shared-local"),
        descriptor: Some(&descriptor),
        checks: Some(&empty),
        error: None,
    });
    envelope.insert("seal".to_owned(), result.to_json_value());
    Ok(Value::Object(envelope))
}
