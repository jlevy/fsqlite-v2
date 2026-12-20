//! `f2.0` append-only `inbox/` coalescer for [`SnapshotStore`].
//!
//! Implements `docs/format-spec.md#optional-inbox-coalescing-envelope-contract` and normative
//! invariants `A5`, `C1`, `E5`, `E10`, `F1`, `F9`.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use serde_json::{Map, Value};

use crate::durability::{
    PublishOptions, canonical_publish_create_only_with_ops, ensure_dir_0700_with_sync,
    fs_now_ms as default_fs_now_ms, sync_dir as default_sync_dir, sync_fd as default_sync_fd,
};
use crate::errors::{FsqliteError, Result};
use crate::json_strict::{
    APP_ID, BoundedReadError, MAX_INBOX_BYTES, StrictJsonOptions, canonical_json_bytes,
    format_system_time_rfc3339_utc, is_safe_single_segment, is_valid_rfc3339_utc, new_uuidv4,
    parse_json_strict_bytes, read_bounded_regular_file, utc_now_iso,
};
use crate::snapshot::{
    CommitManifest, FSQLITE_INBOX_APPLIED_DDL, MAX_HEAD_REVALIDATIONS, PrivateLocalStagingDir,
    SnapshotStore, SnapshotWriteHooks, copy_file_to_exclusive_and_hash,
    open_frozen_snapshot_readonly, read_commit_manifest, read_pragma_i64,
    verify_fsqlite_meta_indexed,
};
use crate::wal::{
    LinkPathFn, ReadTx, SyncPathFn, Tx, cached_local_hostname, check_process_not_forked,
    is_sqlite_ioerr, path_lexists, sqlite_error_details,
};

// ---------------------------------------------------------------------------
// Normative constants & types
// ---------------------------------------------------------------------------

pub const DEFAULT_BATCH_LIMIT: usize = 100;

/// Exact required 5-key schema for `inbox/<envelope_id>.json`.
pub const INBOX_ENVELOPE_REQUIRED_KEYS: [&str; 5] =
    ["id", "created_at", "producer", "kind", "payload"];

// Lowercase Crockford Base32 alphabet (time-sortable, matches ^[a-z0-9_-]{8,64}$).
const CROCKFORD_B32_LOWER: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Validated pending `inbox/<envelope_id>.json` envelope.
#[derive(Debug, Clone, PartialEq)]
pub struct InboxEnvelope {
    pub id: String,
    pub created_at: String,
    pub producer: String,
    pub kind: String,
    pub payload: Value,
    pub path: PathBuf,
}

/// Structured outcome of one [`drain_inbox`] pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainResult {
    pub committed_version: Option<u64>,
    pub applied_ids: Vec<String>,
    pub skipped_already_applied_ids: Vec<String>,
    pub unlinked_ids: Vec<String>,
    pub quarantined_files: Vec<String>,
    pub fast_path_unlinked: bool,
}

/// Structured outcome of one [`prune_applied`] pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneResult {
    pub committed_version: Option<u64>,
    pub pruned_ids: Vec<String>,
    pub retained_count: usize,
}

/// Options for [`append_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendEnvelopeOptions {
    pub envelope_id: Option<String>,
    pub created_at: Option<String>,
    pub producer: Option<String>,
    pub kind: String,
}

impl Default for AppendEnvelopeOptions {
    fn default() -> Self {
        Self {
            envelope_id: None,
            created_at: None,
            producer: None,
            kind: "event".to_owned(),
        }
    }
}

/// Options for [`drain_inbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainInboxOptions {
    pub batch_limit: usize,
    pub max_batch_bytes: Option<usize>,
    pub quarantine_malformed: bool,
    pub now_ms: Option<i64>,
}

impl Default for DrainInboxOptions {
    fn default() -> Self {
        Self {
            batch_limit: DEFAULT_BATCH_LIMIT,
            max_batch_bytes: None,
            quarantine_malformed: false,
            now_ms: None,
        }
    }
}

/// Options for [`prune_applied`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PruneAppliedOptions {
    /// Default `None` = unbounded retention (`A5`).
    pub replay_window_ms: Option<i64>,
    pub now_ms: Option<i64>,
}

pub type AfterCommitBeforeUnlinkHook = Box<dyn FnOnce(u64, &[String]) -> Result<()>>;

/// Injectable OS and fault-injection hooks for inbox operations.
#[derive(Default)]
pub struct InboxHooks {
    pub sync_dir_fn: Option<SyncPathFn>,
    pub link_fn: Option<LinkPathFn>,
    pub after_commit_before_unlink_hook: Option<AfterCommitBeforeUnlinkHook>,
}

impl fmt::Debug for InboxHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboxHooks")
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .field("link_fn", &self.link_fn.is_some())
            .field(
                "after_commit_before_unlink_hook",
                &self.after_commit_before_unlink_hook.is_some(),
            )
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Envelope ID & RFC 3339 timestamp helpers
// ---------------------------------------------------------------------------

fn encode_crockford_base32(mut value: u128, width: usize) -> String {
    let mut chars = vec![b'0'; width];
    for idx in (0..width).rev() {
        chars[idx] = CROCKFORD_B32_LOWER[(value & 0x1F) as usize];
        value >>= 5;
    }
    String::from_utf8(chars).expect("ASCII Crockford Base32")
}

/// Generate a lexicographically time-sortable lowercase `<ulid>-<8hex>` envelope ID matching
/// `^[a-z0-9_-]{8,64}$`.
#[must_use]
pub fn generate_envelope_id(timestamp_ms: Option<u64>) -> String {
    let ts_ms = timestamp_ms.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    });
    let ts_part = encode_crockford_base32(u128::from(ts_ms & ((1_u64 << 48) - 1)), 10);

    // Source 14 CSPRNG bytes from two UUIDv4 values (zero extra crates).
    let u1 = *uuid::Uuid::new_v4().as_bytes();
    let u2 = *uuid::Uuid::new_v4().as_bytes();
    let mut rand_80: u128 = 0;
    for &b in &u1[..10] {
        rand_80 = (rand_80 << 8) | u128::from(b);
    }
    let rand_part = encode_crockford_base32(rand_80, 16);
    let suffix = format!("{:02x}{:02x}{:02x}{:02x}", u2[0], u2[1], u2[2], u2[3]);
    format!("{ts_part}{rand_part}-{suffix}")
}

/// Return `true` iff `id` matches `^[a-z0-9_-]{8,64}$` and is a safe single path segment.
#[must_use]
pub fn is_valid_envelope_id(id: &str) -> bool {
    let b = id.as_bytes();
    (8..=64).contains(&b.len())
        && is_safe_single_segment(id)
        && b.iter()
            .all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn validate_envelope_id(id: &str) -> Result<&str> {
    if !is_valid_envelope_id(id) {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid envelope_id: expected lowercase alphanumeric/ULID/UUID token matching \
             ^[a-z0-9_-]{{8,64}}$, got {id:?}."
        )));
    }
    Ok(id)
}

fn ms_to_rfc3339_utc(ms: i64) -> String {
    let t = if ms >= 0 {
        UNIX_EPOCH + Duration::from_millis(ms as u64)
    } else {
        UNIX_EPOCH - Duration::from_millis(ms.unsigned_abs())
    };
    format_system_time_rfc3339_utc(t)
}

/// Convert proleptic Gregorian `(year, month, day)` to Unix epoch days (Howard Hinnant's
/// `days_from_civil`).
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn rfc3339_utc_to_ms(ts: &str) -> Option<i64> {
    if !is_valid_rfc3339_utc(ts) {
        return None;
    }
    let year: i64 = ts[0..4].parse().ok()?;
    let month: u32 = ts[5..7].parse().ok()?;
    let day: u32 = ts[8..10].parse().ok()?;
    let hour: i64 = ts[11..13].parse().ok()?;
    let minute: i64 = ts[14..16].parse().ok()?;
    let second: i64 = ts[17..19].parse().ok()?;

    let tail = &ts[19..ts.len() - 1];
    let millis: i64 = if tail.is_empty() {
        0
    } else {
        let frac = tail.strip_prefix('.')?;
        let mut padded = [b'0'; 3];
        for (i, &b) in frac.as_bytes().iter().take(3).enumerate() {
            padded[i] = b;
        }
        std::str::from_utf8(&padded).ok()?.parse().ok()?
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    secs.checked_mul(1_000)?.checked_add(millis)
}

fn current_store_time_ms(store: &SnapshotStore, now_ms: Option<i64>) -> Result<i64> {
    if let Some(ms) = now_ms {
        if ms < 0 {
            return Err(FsqliteError::invalid_argument(format!(
                "now_ms must be a non-negative exact integer, got {ms}."
            )));
        }
        return Ok(ms);
    }
    let locks_dir = store.path().join("locks");
    if locks_dir.is_dir() {
        return default_fs_now_ms(&locks_dir);
    }
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64))
}

// ---------------------------------------------------------------------------
// Public API #1: append_envelope (E10, F9)
// ---------------------------------------------------------------------------

/// Validate and atomically publish an immutable envelope into `<store_dir>/inbox/<id>.json`.
///
/// Enforces:
/// - Cross-Language JSON Numeric Profile (`E10`) and `<= 1 MiB` (`MAX_INBOX_BYTES`).
/// - `F9` canonical create-only publication (`temp -> sync_fd -> close -> link -> sync_dir -> unlink`).
pub fn append_envelope(
    store_dir: &Path,
    payload: Value,
    options: AppendEnvelopeOptions,
) -> Result<(String, PathBuf)> {
    append_envelope_with_hooks(store_dir, payload, options, &InboxHooks::default())
}

/// Variant of [`append_envelope`] accepting injectable [`InboxHooks`].
pub fn append_envelope_with_hooks(
    store_dir: &Path,
    payload: Value,
    options: AppendEnvelopeOptions,
    hooks: &InboxHooks,
) -> Result<(String, PathBuf)> {
    check_process_not_forked()?;

    let resolved_id = match options.envelope_id {
        Some(id) => validate_envelope_id(&id)?.to_owned(),
        None => generate_envelope_id(None),
    };
    let resolved_created_at = options.created_at.unwrap_or_else(utc_now_iso);
    if !is_valid_rfc3339_utc(&resolved_created_at) {
        return Err(FsqliteError::invalid_argument(format!(
            "created_at must be a valid RFC 3339 UTC timestamp ending in Z, got {resolved_created_at:?}."
        )));
    }
    let resolved_producer = options
        .producer
        .unwrap_or_else(|| format!("{}:{}", cached_local_hostname(), std::process::id()));
    if resolved_producer.trim().is_empty() {
        return Err(FsqliteError::invalid_argument(format!(
            "producer must be a non-empty string, got {resolved_producer:?}."
        )));
    }
    if options.kind.trim().is_empty() {
        return Err(FsqliteError::invalid_argument(format!(
            "kind must be a non-empty string, got {:?}.",
            options.kind
        )));
    }

    let mut env_obj = Map::with_capacity(5);
    env_obj.insert("id".to_owned(), Value::String(resolved_id.clone()));
    env_obj.insert("created_at".to_owned(), Value::String(resolved_created_at));
    env_obj.insert("producer".to_owned(), Value::String(resolved_producer));
    env_obj.insert("kind".to_owned(), Value::String(options.kind));
    env_obj.insert("payload".to_owned(), payload);

    let raw_bytes = canonical_json_bytes(&Value::Object(env_obj)).map_err(|err| {
        FsqliteError::invalid_argument(format!(
            "Inbox envelope payload violates Cross-Language JSON Numeric Profile / strict JSON: {err}"
        ))
    })?;

    if raw_bytes.len() > MAX_INBOX_BYTES {
        return Err(FsqliteError::invalid_argument(format!(
            "Serialized inbox envelope exceeds maximum size of {MAX_INBOX_BYTES} bytes (got {} bytes).",
            raw_bytes.len()
        )));
    }

    // Round-trip strict decode check guarantees cross-language E10 acceptance parity.
    let strict_opts = StrictJsonOptions {
        max_bytes: Some(MAX_INBOX_BYTES),
        schema_int_keys: &[],
        nullable_schema_int_keys: &[],
        validate_payload_numbers: true,
    };
    parse_json_strict_bytes(&raw_bytes, &strict_opts).map_err(|err| {
        FsqliteError::invalid_argument(format!(
            "Inbox envelope failed strict E10 JSON validation: {err}"
        ))
    })?;

    match fs::metadata(store_dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(FsqliteError::not_a_store(format!(
                "Store path is not a directory: {}",
                store_dir.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(FsqliteError::not_a_store(format!(
                "Store directory does not exist: {}",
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

    let do_sync_dir = |p: &Path| -> Result<()> {
        match &hooks.sync_dir_fn {
            Some(f) => f(p),
            None => default_sync_dir(p),
        }
    };
    let do_link = |s: &Path, d: &Path| -> std::io::Result<()> {
        match &hooks.link_fn {
            Some(f) => f(s, d),
            None => fs::hard_link(s, d),
        }
    };

    let inbox_dir = store_dir.join("inbox");
    ensure_dir_0700_with_sync(&inbox_dir, true, do_sync_dir)?;
    let ist = fs::symlink_metadata(&inbox_dir).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to inspect inbox directory {}", inbox_dir.display()),
        )
    })?;
    if ist.file_type().is_symlink() || !ist.file_type().is_dir() {
        return Err(FsqliteError::corrupt_store(format!(
            "inbox path is not a regular directory: {}",
            inbox_dir.display()
        )));
    }

    let target_name = format!("{resolved_id}.json");
    let staged_tmp = format!(".tmp-{}.json", new_uuidv4());
    let pub_opts = PublishOptions {
        temp_prefix: ".tmp-inbox",
        tmp_name: Some(&staged_tmp),
        mode: 0o600,
        unlink_tmp_on_eexist: true,
    };
    let (linked, _) = canonical_publish_create_only_with_ops(
        &inbox_dir,
        &target_name,
        &raw_bytes,
        &pub_opts,
        default_sync_fd,
        do_link,
        do_sync_dir,
    )?;
    if !linked {
        return Err(FsqliteError::invalid_argument(format!(
            "Inbox envelope {target_name:?} already exists in {}.",
            inbox_dir.display()
        ))
        .with_detail("envelope_id", Value::String(resolved_id)));
    }

    Ok((resolved_id, inbox_dir.join(target_name)))
}

// ---------------------------------------------------------------------------
// Internal helpers for strict envelope parsing, quarantine, & verified HEAD inspection
// ---------------------------------------------------------------------------

enum ReadEnvelopeOutcome {
    Found(InboxEnvelope),
    NotFound,
}

fn read_and_validate_inbox_envelope(
    file_path: &Path,
    filename: &str,
) -> Result<ReadEnvelopeOutcome> {
    let raw = match read_bounded_regular_file(file_path, MAX_INBOX_BYTES) {
        Ok((bytes, _)) => bytes,
        Err(BoundedReadError::NotFound(_)) => return Ok(ReadEnvelopeOutcome::NotFound),
        Err(BoundedReadError::NonRegularFile(msg) | BoundedReadError::TooLarge(msg)) => {
            return Err(FsqliteError::invalid_argument(format!(
                "Malformed inbox envelope {filename:?}: {msg}"
            )));
        }
        Err(BoundedReadError::Io(io_err)) => return Err(io_err),
    };

    let strict_opts = StrictJsonOptions {
        max_bytes: Some(MAX_INBOX_BYTES),
        schema_int_keys: &[],
        nullable_schema_int_keys: &[],
        validate_payload_numbers: true,
    };
    let parsed = parse_json_strict_bytes(&raw, &strict_opts).map_err(|err| {
        FsqliteError::invalid_argument(format!(
            "Malformed inbox envelope {filename:?} (strict JSON / E10 violation): {err}"
        ))
    })?;
    let obj = parsed.as_object().ok_or_else(|| {
        FsqliteError::invalid_argument(format!(
            "Malformed inbox envelope {filename:?}: root value must be a JSON object."
        ))
    })?;

    for key in obj.keys() {
        if !INBOX_ENVELOPE_REQUIRED_KEYS.contains(&key.as_str()) {
            return Err(FsqliteError::invalid_argument(format!(
                "Malformed inbox envelope {filename:?}: unknown top-level key {key:?}."
            )));
        }
    }
    for req in INBOX_ENVELOPE_REQUIRED_KEYS {
        if !obj.contains_key(req) {
            return Err(FsqliteError::invalid_argument(format!(
                "Malformed inbox envelope {filename:?}: missing required key {req:?}."
            )));
        }
    }

    let env_id = obj["id"].as_str().ok_or_else(|| {
        FsqliteError::invalid_argument(format!(
            "Malformed inbox envelope {filename:?}: id must be a string."
        ))
    })?;
    validate_envelope_id(env_id)?;

    let stem = filename.strip_suffix(".json").unwrap_or("");
    if env_id != stem {
        return Err(FsqliteError::invalid_argument(format!(
            "Malformed inbox envelope {filename:?}: envelope id {env_id:?} disagrees with filename stem {stem:?}."
        )));
    }

    let created_at = obj["created_at"]
        .as_str()
        .filter(|s| is_valid_rfc3339_utc(s))
        .ok_or_else(|| {
            FsqliteError::invalid_argument(format!(
                "Malformed inbox envelope {filename:?}: invalid created_at."
            ))
        })?;

    let producer = obj["producer"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            FsqliteError::invalid_argument(format!(
                "Malformed inbox envelope {filename:?}: invalid producer."
            ))
        })?;

    let kind = obj["kind"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            FsqliteError::invalid_argument(format!(
                "Malformed inbox envelope {filename:?}: invalid kind."
            ))
        })?;

    Ok(ReadEnvelopeOutcome::Found(InboxEnvelope {
        id: env_id.to_owned(),
        created_at: created_at.to_owned(),
        producer: producer.to_owned(),
        kind: kind.to_owned(),
        payload: obj["payload"].clone(),
        path: file_path.to_path_buf(),
    }))
}

fn quarantine_malformed_envelope<F>(
    inbox_dir: &Path,
    filename: &str,
    mut sync_dir_fn: F,
) -> Result<bool>
where
    F: FnMut(&Path) -> Result<()>,
{
    let src_path = inbox_dir.join(filename);
    let quarantine_dir = inbox_dir.join(".quarantine");
    ensure_dir_0700_with_sync(&quarantine_dir, true, &mut sync_dir_fn)?;
    let dst_path = quarantine_dir.join(format!("{filename}-{}.json", new_uuidv4()));
    match fs::rename(&src_path, &dst_path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed quarantining malformed envelope {} -> {}",
                    src_path.display(),
                    dst_path.display()
                ),
            ));
        }
    }
    sync_dir_fn(&quarantine_dir)?;
    sync_dir_fn(inbox_dir)?;
    Ok(true)
}

fn decode_applied_row(
    eid_v: &SqlValue,
    iso_v: Option<&SqlValue>,
    ms_v: Option<&SqlValue>,
) -> Result<(String, i64)> {
    let SqlValue::Text(eid) = eid_v else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_inbox_applied.envelope_id.",
        ));
    };
    let ms = match (iso_v, ms_v) {
        (Some(SqlValue::Text(iso)), Some(SqlValue::Integer(ms_val))) => {
            if *ms_val != 0 || iso.is_empty() {
                *ms_val
            } else {
                rfc3339_utc_to_ms(iso).unwrap_or(0)
            }
        }
        (_, Some(SqlValue::Integer(ms_val))) => *ms_val,
        (Some(SqlValue::Text(iso)), None) => rfc3339_utc_to_ms(iso).unwrap_or(0),
        (None, None) => 0,
        _ => {
            return Err(FsqliteError::corrupt_store(
                "Invalid row types in fsqlite_inbox_applied.",
            ));
        }
    };
    Ok((eid.clone(), ms))
}

fn read_applied_map_from_conn(conn: &Connection) -> Result<HashMap<String, i64>> {
    let tbl: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_inbox_applied';",
            [],
            |r| r.get(0),
        )
        .ok();
    if tbl.is_none() {
        return Ok(HashMap::new());
    }

    let mut col_names = HashSet::new();
    {
        let mut stmt = conn
            .prepare("PRAGMA table_info('fsqlite_inbox_applied');")
            .map_err(|err| map_inbox_sql_err(&err, "Failed inspecting fsqlite_inbox_applied"))?;
        let mut rows = stmt
            .query([])
            .map_err(|err| map_inbox_sql_err(&err, "Failed inspecting fsqlite_inbox_applied"))?;
        while let Some(r) = rows
            .next()
            .map_err(|err| map_inbox_sql_err(&err, "Failed inspecting fsqlite_inbox_applied"))?
        {
            if let Ok(name) = r.get::<_, String>(1) {
                col_names.insert(name);
            }
        }
    }
    if !col_names.contains("envelope_id") {
        return Err(FsqliteError::corrupt_store(
            "fsqlite_inbox_applied table is missing envelope_id column.",
        ));
    }
    let has_ms = col_names.contains("applied_at_ms");
    let has_iso = col_names.contains("applied_at");

    let sql = match (has_iso, has_ms) {
        (true, true) => "SELECT envelope_id, applied_at, applied_at_ms FROM fsqlite_inbox_applied;",
        (false, true) => "SELECT envelope_id, applied_at_ms FROM fsqlite_inbox_applied;",
        (true, false) => "SELECT envelope_id, applied_at FROM fsqlite_inbox_applied;",
        (false, false) => "SELECT envelope_id FROM fsqlite_inbox_applied;",
    };

    let mut applied = HashMap::new();
    let mut stmt = conn
        .prepare(sql)
        .map_err(|err| map_inbox_sql_err(&err, "Failed reading fsqlite_inbox_applied"))?;
    let mut rows = stmt
        .query([])
        .map_err(|err| map_inbox_sql_err(&err, "Failed reading fsqlite_inbox_applied"))?;
    while let Some(r) = rows
        .next()
        .map_err(|err| map_inbox_sql_err(&err, "Failed reading fsqlite_inbox_applied"))?
    {
        let eid_v = r.get::<_, SqlValue>(0).unwrap_or(SqlValue::Null);
        let (iso_v, ms_v) = match (has_iso, has_ms) {
            (true, true) => (
                Some(r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null)),
                Some(r.get::<_, SqlValue>(2).unwrap_or(SqlValue::Null)),
            ),
            (false, true) => (
                None,
                Some(r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null)),
            ),
            (true, false) => (
                Some(r.get::<_, SqlValue>(1).unwrap_or(SqlValue::Null)),
                None,
            ),
            (false, false) => (None, None),
        };
        let (eid, ms) = decode_applied_row(&eid_v, iso_v.as_ref(), ms_v.as_ref())?;
        applied.insert(eid, ms);
    }
    Ok(applied)
}

fn map_inbox_sql_err(err: &rusqlite::Error, context: &str) -> FsqliteError {
    if is_sqlite_ioerr(err) {
        FsqliteError::io_error(format!("{context}: {err}")).with_details(sqlite_error_details(err))
    } else {
        FsqliteError::corrupt_store(format!("{context}: {err}"))
            .with_details(sqlite_error_details(err))
    }
}

fn read_applied_map_from_rows(
    col_names: &HashSet<String>,
    rows: Vec<Vec<SqlValue>>,
) -> Result<HashMap<String, i64>> {
    let has_ms = col_names.contains("applied_at_ms");
    let has_iso = col_names.contains("applied_at");
    let mut applied = HashMap::with_capacity(rows.len());
    for row in rows {
        let Some(eid_v) = row.first() else {
            return Err(FsqliteError::corrupt_store(
                "Empty row returned from fsqlite_inbox_applied.",
            ));
        };
        let (iso_v, ms_v) = match (has_iso, has_ms) {
            (true, true) => (row.get(1), row.get(2)),
            (false, true) => (None, row.get(1)),
            (true, false) => (row.get(1), None),
            (false, false) => (None, None),
        };
        let (eid, ms) = decode_applied_row(eid_v, iso_v, ms_v)?;
        applied.insert(eid, ms);
    }
    Ok(applied)
}

fn applied_select_sql(col_names: &HashSet<String>) -> &'static str {
    match (
        col_names.contains("applied_at"),
        col_names.contains("applied_at_ms"),
    ) {
        (true, true) => "SELECT envelope_id, applied_at, applied_at_ms FROM fsqlite_inbox_applied;",
        (false, true) => "SELECT envelope_id, applied_at_ms FROM fsqlite_inbox_applied;",
        (true, false) => "SELECT envelope_id, applied_at FROM fsqlite_inbox_applied;",
        (false, false) => "SELECT envelope_id FROM fsqlite_inbox_applied;",
    }
}

fn read_applied_map_from_rtx(rtx: &mut ReadTx<'_>) -> Result<HashMap<String, i64>> {
    let tbl = rtx.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_inbox_applied';",
        [],
    )?;
    if tbl.is_none() {
        return Ok(HashMap::new());
    }
    let col_rows = rtx.query_rows("PRAGMA table_info('fsqlite_inbox_applied');", [])?;
    let mut col_names = HashSet::new();
    for r in col_rows {
        if let Some(SqlValue::Text(name)) = r.get(1) {
            col_names.insert(name.clone());
        }
    }
    if !col_names.contains("envelope_id") {
        return Err(FsqliteError::corrupt_store(
            "fsqlite_inbox_applied table is missing envelope_id column.",
        ));
    }
    let rows = rtx.query_rows(applied_select_sql(&col_names), [])?;
    read_applied_map_from_rows(&col_names, rows)
}

fn read_applied_map_from_tx(tx: &mut Tx<'_>) -> Result<(HashSet<String>, HashMap<String, i64>)> {
    let tbl = tx.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_inbox_applied';",
        [],
    )?;
    if tbl.is_none() {
        return Ok((HashSet::new(), HashMap::new()));
    }
    let col_rows = tx.query_rows("PRAGMA table_info('fsqlite_inbox_applied');", [])?;
    let mut col_names = HashSet::new();
    for r in col_rows {
        if let Some(SqlValue::Text(name)) = r.get(1) {
            col_names.insert(name.clone());
        }
    }
    if !col_names.contains("envelope_id") {
        return Err(FsqliteError::corrupt_store(
            "fsqlite_inbox_applied table is missing envelope_id column.",
        ));
    }
    let rows = tx.query_rows(applied_select_sql(&col_names), [])?;
    let map = read_applied_map_from_rows(&col_names, rows)?;
    Ok((col_names, map))
}

fn insert_applied_row_in_tx(
    tx: &mut Tx<'_>,
    envelope_id: &str,
    applied_at_iso: &str,
    applied_at_ms: i64,
    col_names: &HashSet<String>,
) -> Result<()> {
    if col_names.contains("applied_at_ms") && col_names.contains("applied_at") {
        tx.execute(
            "INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at, applied_at_ms) \
             VALUES (?1, ?2, ?3);",
            rusqlite::params![envelope_id, applied_at_iso, applied_at_ms],
        )?;
    } else if col_names.contains("applied_at_ms") {
        tx.execute(
            "INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at_ms) VALUES (?1, ?2);",
            rusqlite::params![envelope_id, applied_at_ms],
        )?;
    } else {
        tx.execute(
            "INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at) VALUES (?1, ?2);",
            rusqlite::params![envelope_id, applied_at_iso],
        )?;
    }
    Ok(())
}

/// Verify HEAD snapshot byte length + SHA-256 against `commits/<H>.json` (`E5`) and execute
/// `sync_dir(commits/)` (`C1`) BEFORE reading `fsqlite_inbox_applied`.
fn load_verified_head_applied_ids<F>(
    store: &SnapshotStore,
    mut sync_dir_fn: F,
) -> Result<(CommitManifest, HashMap<String, i64>)>
where
    F: FnMut(&Path) -> Result<()>,
{
    let commits_dir = store.path().join("commits");
    let mut head = store.discover_head_via_hooks()?;

    let local_tmp_dir = PrivateLocalStagingDir::create()?;
    let local_copy = local_tmp_dir.path().join("head-verify.sqlite");
    let mut resolved_manifest: Option<CommitManifest> = None;

    for reval in 0..=MAX_HEAD_REVALIDATIONS {
        let candidate = read_commit_manifest(store.path(), head, store.store_id())?;
        let snap_path = store.path().join("snapshots").join(&candidate.snapshot);

        let mut src_file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&snap_path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if reval < MAX_HEAD_REVALIDATIONS {
                    let fresh_head = store.discover_head_via_hooks()?;
                    if fresh_head > head {
                        head = fresh_head;
                        continue;
                    }
                }
                if !store.freshness_qualified() {
                    return Err(FsqliteError::io_error(format!(
                        "Cannot establish snapshot freshness for missing HEAD candidate {head}: {}",
                        snap_path.display()
                    )));
                }
                return Err(FsqliteError::corrupt_store(format!(
                    "Missing HEAD snapshot file for generation {head}: {}",
                    candidate.snapshot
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
                    format!("Failed opening HEAD snapshot {}", snap_path.display()),
                ));
            }
        };

        let meta = src_file.metadata().map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!("Failed fstat HEAD snapshot {}", snap_path.display()),
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot is not a regular non-symlink file: {}",
                snap_path.display()
            )));
        }

        let _ = fs::remove_file(&local_copy);
        let (copied_sha256, copied_bytes) =
            copy_file_to_exclusive_and_hash(&mut src_file, &local_copy, 0o600)?;
        drop(src_file);

        // E5: Exact observed snapshot byte length AND full SHA-256 against the SAME receipt!
        if copied_bytes != candidate.bytes || copied_sha256 != candidate.sha256 {
            return Err(FsqliteError::corrupt_store(format!(
                "HEAD snapshot {} checksum/size mismatch against commits/{:012}.json: \
                 expected ({}, {}), got ({copied_bytes}, {copied_sha256}).",
                candidate.snapshot, candidate.version, candidate.bytes, candidate.sha256
            )));
        }

        resolved_manifest = Some(candidate);
        break;
    }

    let manifest = resolved_manifest.ok_or_else(|| {
        FsqliteError::corrupt_store(format!(
            "Exhausted HEAD revalidations for {}.",
            store.path().display()
        ))
    })?;

    // C1: Mandatory durable receipt barrier BEFORE trusting fsqlite_inbox_applied!
    sync_dir_fn(&commits_dir)?;

    let conn = open_frozen_snapshot_readonly(&local_copy)?;
    verify_fsqlite_meta_indexed(&conn, store.descriptor())?;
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
    if let Some(ceiling) = store.schema_version()
        && uv > ceiling
    {
        return Err(FsqliteError::newer_schema(format!(
            "Store PRAGMA user_version ({uv}) exceeds handle schema_version ceiling ({ceiling})."
        ))
        .with_detail("user_version", Value::Number(uv.into()))
        .with_detail("schema_version", Value::Number(ceiling.into())));
    }
    let applied_map = read_applied_map_from_conn(&conn)?;
    drop(conn);

    Ok((manifest, applied_map))
}

// ---------------------------------------------------------------------------
// Public API #2: drain_inbox (C1, E5, E10, F1)
// ---------------------------------------------------------------------------

/// Drain pending `inbox/*.json` envelopes into [`SnapshotStore`] idempotently (`C1`, `E5`, `E10`, `F1`).
pub fn drain_inbox<F>(
    store: &SnapshotStore,
    options: DrainInboxOptions,
    apply_fn: F,
) -> Result<DrainResult>
where
    F: FnMut(&mut Tx<'_>, &str, &Value) -> Result<()>,
{
    drain_inbox_with_hooks(store, options, InboxHooks::default(), apply_fn)
}

/// Variant of [`drain_inbox`] accepting injectable [`InboxHooks`].
pub fn drain_inbox_with_hooks<F>(
    store: &SnapshotStore,
    options: DrainInboxOptions,
    mut hooks: InboxHooks,
    mut apply_fn: F,
) -> Result<DrainResult>
where
    F: FnMut(&mut Tx<'_>, &str, &Value) -> Result<()>,
{
    check_process_not_forked()?;
    store.check_handle_usable()?;

    if options.batch_limit < 1 {
        return Err(FsqliteError::invalid_argument(format!(
            "batch_limit must be >= 1, got {}.",
            options.batch_limit
        )));
    }
    if let Some(max_b) = options.max_batch_bytes
        && max_b < 1
    {
        return Err(FsqliteError::invalid_argument(format!(
            "max_batch_bytes must be >= 1, got {max_b}."
        )));
    }
    if let Some(ms) = options.now_ms
        && ms < 0
    {
        return Err(FsqliteError::invalid_argument(format!(
            "now_ms must be non-negative, got {ms}."
        )));
    }

    let sync_override = hooks.sync_dir_fn.clone();
    let do_sync_dir = |p: &Path| -> Result<()> {
        match &sync_override {
            Some(f) => f(p),
            None => store.sync_dir_via_hooks(p),
        }
    };

    let inbox_dir = store.path().join("inbox");
    let inbox_meta = match fs::symlink_metadata(&inbox_dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DrainResult {
                committed_version: None,
                applied_ids: Vec::new(),
                skipped_already_applied_ids: Vec::new(),
                unlinked_ids: Vec::new(),
                quarantined_files: Vec::new(),
                fast_path_unlinked: false,
            });
        }
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to inspect inbox directory {}", inbox_dir.display()),
            ));
        }
    };
    if inbox_meta.file_type().is_symlink() || !inbox_meta.file_type().is_dir() {
        return Err(FsqliteError::corrupt_store(format!(
            "inbox path is not a regular directory: {}",
            inbox_dir.display()
        )));
    }

    let rd = fs::read_dir(&inbox_dir).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to list inbox directory {}", inbox_dir.display()),
        )
    })?;
    let mut entries = Vec::new();
    for item in rd {
        match item {
            Ok(ent) => entries.push(ent.file_name().to_string_lossy().into_owned()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed reading inbox entry in {}", inbox_dir.display()),
                ));
            }
        }
    }
    entries.sort();

    let mut batch: Vec<InboxEnvelope> = Vec::new();
    let mut quarantined: Vec<String> = Vec::new();
    let mut batch_bytes: usize = 0;

    for name in entries {
        if batch.len() >= options.batch_limit {
            break;
        }
        if name.starts_with('.') || !name.ends_with(".json") {
            continue;
        }
        let fpath = inbox_dir.join(&name);
        let env = match read_and_validate_inbox_envelope(&fpath, &name) {
            Ok(ReadEnvelopeOutcome::Found(e)) => e,
            Ok(ReadEnvelopeOutcome::NotFound) => continue,
            Err(err) if err.kind == crate::errors::ErrorKind::InvalidArgument => {
                if !options.quarantine_malformed {
                    return Err(err);
                }
                if quarantine_malformed_envelope(&inbox_dir, &name, do_sync_dir)? {
                    quarantined.push(name);
                }
                continue;
            }
            Err(err) => return Err(err),
        };

        if let Some(max_b) = options.max_batch_bytes {
            let fsize = match fs::symlink_metadata(&fpath) {
                Ok(m) => usize::try_from(m.len()).unwrap_or(usize::MAX),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to stat {}", fpath.display()),
                    ));
                }
            };
            if !batch.is_empty() && batch_bytes.saturating_add(fsize) > max_b {
                break;
            }
            batch_bytes = batch_bytes.saturating_add(fsize);
        }

        batch.push(env);
    }

    if batch.is_empty() {
        return Ok(DrainResult {
            committed_version: None,
            applied_ids: Vec::new(),
            skipped_already_applied_ids: Vec::new(),
            unlinked_ids: Vec::new(),
            quarantined_files: quarantined,
            fast_path_unlinked: false,
        });
    }

    // Step 2: Fast-path idempotent unlink (E5 verified SHA-256 & bytes + C1 sync_dir(commits/)).
    let (_head_manifest, applied_map) = load_verified_head_applied_ids(store, do_sync_dir)?;

    let mut already_applied = Vec::new();
    let mut new_envelopes = Vec::new();
    for env in batch {
        if applied_map.contains_key(&env.id) {
            already_applied.push(env);
        } else {
            new_envelopes.push(env);
        }
    }

    let mut fast_unlinked_ids = Vec::new();
    if !already_applied.is_empty() {
        for env in &already_applied {
            if let Err(err) = fs::remove_file(&env.path)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!(
                        "Failed unlinking already-applied inbox envelope {}",
                        env.path.display()
                    ),
                ));
            }
            fast_unlinked_ids.push(env.id.clone());
        }
        do_sync_dir(&inbox_dir)?;
    }

    if new_envelopes.is_empty() {
        return Ok(DrainResult {
            committed_version: None,
            applied_ids: Vec::new(),
            skipped_already_applied_ids: fast_unlinked_ids.clone(),
            unlinked_ids: fast_unlinked_ids,
            quarantined_files: quarantined,
            fast_path_unlinked: true,
        });
    }

    // Step 3: Coalescing commit of remaining envelopes via ONE SnapshotStore.write (C1, F1).
    let applied_at_ms = current_store_time_ms(store, options.now_ms)?;
    let applied_at_iso = ms_to_rfc3339_utc(applied_at_ms);

    let mut all_already_applied = false;
    let write_hooks = SnapshotWriteHooks {
        sync_dir_fn: sync_override.clone(),
        ..SnapshotWriteHooks::default()
    };

    let write_res = store.write_with_hooks(write_hooks, |tx| {
        tx.execute(FSQLITE_INBOX_APPLIED_DDL, [])?;
        let (col_names, existing_in_tx) = read_applied_map_from_tx(tx)?;

        let mut to_apply = Vec::new();
        let mut skipped_in_tx = Vec::new();
        for env in &new_envelopes {
            if existing_in_tx.contains_key(&env.id) {
                skipped_in_tx.push(env.id.clone());
            } else {
                to_apply.push(env);
            }
        }

        if to_apply.is_empty() {
            all_already_applied = true;
            return Err(FsqliteError::invalid_argument(
                "internal:all_already_applied",
            ));
        }

        let mut newly_applied = Vec::with_capacity(to_apply.len());
        for env in to_apply {
            apply_fn(tx, &env.id, &env.payload)?;
            insert_applied_row_in_tx(tx, &env.id, &applied_at_iso, applied_at_ms, &col_names)?;
            newly_applied.push(env.id.clone());
        }
        Ok((newly_applied, skipped_in_tx))
    });

    let (committed_version, (newly_applied_ids, skipped_in_tx_ids)) = match write_res {
        Ok(pair) => pair,
        Err(_) if all_already_applied => {
            // Concurrent drainer committed all remaining IDs; verify HEAD receipt + sync_dir(commits/)
            // and unlink via verified fast-path without publishing an empty generation!
            let (_head_manifest_2, applied_map_2) =
                load_verified_head_applied_ids(store, do_sync_dir)?;
            let mut extra_unlinked = Vec::new();
            for env in &new_envelopes {
                if applied_map_2.contains_key(&env.id) {
                    if let Err(err) = fs::remove_file(&env.path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        return Err(FsqliteError::from_io_error(
                            err,
                            format!(
                                "Failed unlinking concurrently applied envelope {}",
                                env.path.display()
                            ),
                        ));
                    }
                    extra_unlinked.push(env.id.clone());
                }
            }
            if !extra_unlinked.is_empty() {
                do_sync_dir(&inbox_dir)?;
            }
            let mut all_skipped = fast_unlinked_ids;
            all_skipped.extend(extra_unlinked);
            return Ok(DrainResult {
                committed_version: None,
                applied_ids: Vec::new(),
                skipped_already_applied_ids: all_skipped.clone(),
                unlinked_ids: all_skipped,
                quarantined_files: quarantined,
                fast_path_unlinked: true,
            });
        }
        Err(err) => return Err(err),
    };

    if let Some(hook) = hooks.after_commit_before_unlink_hook.take() {
        hook(committed_version, &newly_applied_ids)?;
    }

    // Post-commit cleanup ONLY AFTER durable sync_dir(commits/) succeeded inside store.write()!
    let mut post_unlinked_ids = Vec::with_capacity(new_envelopes.len());
    for env in &new_envelopes {
        if let Err(err) = fs::remove_file(&env.path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed unlinking committed inbox envelope {}",
                    env.path.display()
                ),
            ));
        }
        post_unlinked_ids.push(env.id.clone());
    }
    do_sync_dir(&inbox_dir)?;

    let fast_flag = !fast_unlinked_ids.is_empty();
    let mut all_skipped = fast_unlinked_ids.clone();
    all_skipped.extend(skipped_in_tx_ids);
    let mut all_unlinked = fast_unlinked_ids;
    all_unlinked.extend(post_unlinked_ids);

    Ok(DrainResult {
        committed_version: Some(committed_version),
        applied_ids: newly_applied_ids,
        skipped_already_applied_ids: all_skipped,
        unlinked_ids: all_unlinked,
        quarantined_files: quarantined,
        fast_path_unlinked: fast_flag,
    })
}

// ---------------------------------------------------------------------------
// Public API #3: prune_applied (A5, C1)
// ---------------------------------------------------------------------------

/// Prune expired rows from `fsqlite_inbox_applied` safely (`A5`, `C1`).
///
/// - Defaults to unbounded retention (`replay_window_ms: None` -> prunes 0 rows, zero commits).
/// - When `replay_window_ms: Some(window_ms)` (`>= 0`):
///   1. Confirms each candidate's `inbox/<id>.json` is absent AND `now_ms - applied_at_ms >= window_ms`.
///   2. Executes `sync_dir(inbox/)` STRICTLY AFTER observing absence and STRICTLY BEFORE
///      committing the pruning snapshot generation via `SnapshotStore::write`.
pub fn prune_applied(store: &SnapshotStore, options: PruneAppliedOptions) -> Result<PruneResult> {
    prune_applied_with_hooks(store, options, &InboxHooks::default())
}

/// Variant of [`prune_applied`] accepting injectable [`InboxHooks`].
pub fn prune_applied_with_hooks(
    store: &SnapshotStore,
    options: PruneAppliedOptions,
    hooks: &InboxHooks,
) -> Result<PruneResult> {
    check_process_not_forked()?;
    store.check_handle_usable()?;

    let Some(replay_window_ms) = options.replay_window_ms else {
        let retained_count = store.read_latest(|rtx| Ok(read_applied_map_from_rtx(rtx)?.len()))?;
        return Ok(PruneResult {
            committed_version: None,
            pruned_ids: Vec::new(),
            retained_count,
        });
    };

    if replay_window_ms < 0 {
        return Err(FsqliteError::invalid_argument(format!(
            "replay_window_ms must be a non-negative integer, got {replay_window_ms}."
        )));
    }

    let effective_now_ms = current_store_time_ms(store, options.now_ms)?;
    let sync_override = hooks.sync_dir_fn.clone();
    let do_sync_dir = |p: &Path| -> Result<()> {
        match &sync_override {
            Some(f) => f(p),
            None => store.sync_dir_via_hooks(p),
        }
    };

    let inbox_dir = store.path().join("inbox");
    let applied_map = store.read_latest(read_applied_map_from_rtx)?;
    let mut candidates: Vec<String> = applied_map
        .iter()
        .filter(|(eid, applied_at_ms)| {
            (i128::from(effective_now_ms) - i128::from(**applied_at_ms))
                >= i128::from(replay_window_ms)
                && !path_lexists(&inbox_dir.join(format!("{eid}.json")))
        })
        .map(|(eid, _)| eid.clone())
        .collect();
    candidates.sort();

    if candidates.is_empty() {
        return Ok(PruneResult {
            committed_version: None,
            pruned_ids: Vec::new(),
            retained_count: applied_map.len(),
        });
    }

    // C1: Mandatory sync_dir(inbox/) STRICTLY AFTER observing absence and BEFORE pruning commit!
    if inbox_dir.is_dir() {
        do_sync_dir(&inbox_dir)?;
    }

    let still_absent: Vec<String> = candidates
        .into_iter()
        .filter(|eid| !path_lexists(&inbox_dir.join(format!("{eid}.json"))))
        .collect();
    if still_absent.is_empty() {
        return Ok(PruneResult {
            committed_version: None,
            pruned_ids: Vec::new(),
            retained_count: applied_map.len(),
        });
    }

    let mut nothing_to_prune = false;
    let write_hooks = SnapshotWriteHooks {
        sync_dir_fn: sync_override,
        ..SnapshotWriteHooks::default()
    };
    let write_res = store.write_with_hooks(write_hooks, |tx| {
        let (_cols, current_map) = read_applied_map_from_tx(tx)?;
        let to_delete: Vec<String> = still_absent
            .iter()
            .filter(|eid| {
                current_map.get(*eid).is_some_and(|&ams| {
                    (i128::from(effective_now_ms) - i128::from(ams)) >= i128::from(replay_window_ms)
                }) && !path_lexists(&inbox_dir.join(format!("{eid}.json")))
            })
            .cloned()
            .collect();
        if to_delete.is_empty() {
            nothing_to_prune = true;
            return Err(FsqliteError::invalid_argument("internal:nothing_to_prune"));
        }
        for eid in &to_delete {
            tx.execute(
                "DELETE FROM fsqlite_inbox_applied WHERE envelope_id = ?1;",
                [eid.as_str()],
            )?;
        }
        let remaining = match tx.scalar("SELECT COUNT(*) FROM fsqlite_inbox_applied;", [])? {
            Some(SqlValue::Integer(n)) if n >= 0 => usize::try_from(n).unwrap_or(0),
            _ => 0,
        };
        Ok((to_delete, remaining))
    });

    match write_res {
        Ok((committed_version, (pruned_ids, retained_count))) => Ok(PruneResult {
            committed_version: Some(committed_version),
            pruned_ids,
            retained_count,
        }),
        Err(_) if nothing_to_prune => {
            let retained_count =
                store.read_latest(|rtx| Ok(read_applied_map_from_rtx(rtx)?.len()))?;
            Ok(PruneResult {
                committed_version: None,
                pruned_ids: Vec::new(),
                retained_count,
            })
        }
        Err(err) => Err(err),
    }
}

// ---------------------------------------------------------------------------
// Convenience Wrapper: InboxCoalescer
// ---------------------------------------------------------------------------

/// High-level wrapper composing [`append_envelope`], [`drain_inbox`], and [`prune_applied`].
#[derive(Debug)]
pub struct InboxCoalescer<'a> {
    store: &'a SnapshotStore,
}

impl<'a> InboxCoalescer<'a> {
    #[must_use]
    pub const fn new(store: &'a SnapshotStore) -> Self {
        Self { store }
    }

    #[must_use]
    pub const fn store(&self) -> &'a SnapshotStore {
        self.store
    }

    pub fn append(
        &self,
        payload: Value,
        options: AppendEnvelopeOptions,
    ) -> Result<(String, PathBuf)> {
        let custom_hooks = InboxHooks {
            sync_dir_fn: self.store.sync_dir_hook_clone(),
            link_fn: self.store.link_hook_clone(),
            after_commit_before_unlink_hook: None,
        };
        append_envelope_with_hooks(self.store.path(), payload, options, &custom_hooks)
    }

    pub fn drain<F>(&self, options: DrainInboxOptions, apply_fn: F) -> Result<DrainResult>
    where
        F: FnMut(&mut Tx<'_>, &str, &Value) -> Result<()>,
    {
        drain_inbox(self.store, options, apply_fn)
    }

    pub fn prune_applied(&self, options: PruneAppliedOptions) -> Result<PruneResult> {
        prune_applied(self.store, options)
    }
}
