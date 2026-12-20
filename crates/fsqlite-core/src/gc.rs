//! Unified 4-phase quiescent garbage collection for `fsqlite` `f2.0` (`wal` and `snapshot` stores).
//!
//! Implements:
//! - `docs/format-spec.md#mandatory-explicit-quiescence-and-unified-cli-gc-flag-matrix` (`E7`, `F2`)
//! - `docs/format-spec.md#unified-quiescent-gc-protocol-dry_runfalse-quiescenttrue` (`E4`, `E6`, `E8`, `D5`)
//! - `docs/format-spec.md#safe-casblobs-mark-and-sweep-gc-contract-quiescent-only-in-f20`

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::dirlock::{DirLock, DirLockHooks, DirLockOptions};
use crate::durability::{ensure_dir_0700_with_sync, sync_dir as default_sync_dir};
use crate::errors::{FsqliteError, Result};
use crate::json_strict::{APP_ID, StoreDescriptor, is_valid_sha256, new_uuidv4};
use crate::mount::{MountInfo, admit_mount, resolve_mount as default_resolve_mount};
use crate::recognize::{
    BaseEnvelopeParams, WalInspectionOptions, build_store_base_envelope,
    collect_referenced_cas_hashes, discover_snapshot_head, empty_checks, is_hex_shard,
    load_verified_receipt_chain, open_frozen_snapshot_readonly, parse_snapshot_filename,
    read_pragma_i64, read_store_descriptor, read_wal_revision, run_pragma_quick_check,
    validate_blob_refs_table, verify_fsqlite_meta_indexed, with_wal_readonly_inspection,
};
use crate::snapshot::sha256_regular_file_opt;
use crate::wal::{
    DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS, MountResolverFn, SyncPathFn, check_process_not_forked,
    check_sqlite_version_with, read_sqlite_header_readonly,
};

// ---------------------------------------------------------------------------
// Normative GC options & hooks (F2)
// ---------------------------------------------------------------------------

/// Named options struct for [`gc_store`] (`F2`).
///
/// Defaults to strictly read-only preview mode (`dry_run: true`, `quiescent: false`, `retain: 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcOptions {
    pub dry_run: bool,
    pub quiescent: bool,
    pub retain: usize,
}

impl Default for GcOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            quiescent: false,
            retain: 2,
        }
    }
}

/// Injectable OS hooks for deterministic testing and fault injection on [`gc_store_with_hooks`].
#[derive(Clone)]
pub struct GcHooks {
    pub lock_timeout_ms: u64,
    pub allow_qualified_shared: bool,
    pub mount_resolver: Option<MountResolverFn>,
    pub sqlite_version_override: Option<(u32, u32, u32)>,
    pub attested_backport: bool,
    pub sync_dir_fn: Option<SyncPathFn>,
}

impl Default for GcHooks {
    fn default() -> Self {
        Self {
            lock_timeout_ms: DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
            allow_qualified_shared: false,
            mount_resolver: None,
            sqlite_version_override: None,
            attested_backport: false,
            sync_dir_fn: None,
        }
    }
}

impl fmt::Debug for GcHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcHooks")
            .field("lock_timeout_ms", &self.lock_timeout_ms)
            .field("allow_qualified_shared", &self.allow_qualified_shared)
            .field("mount_resolver", &self.mount_resolver.is_some())
            .field("sqlite_version_override", &self.sqlite_version_override)
            .field("attested_backport", &self.attested_backport)
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .finish()
    }
}

impl GcHooks {
    fn resolve_mount(&self, path: &Path) -> Result<MountInfo> {
        match &self.mount_resolver {
            Some(f) => f(path),
            None => default_resolve_mount(path),
        }
    }

    fn sync_dir(&self, path: &Path) -> Result<()> {
        match &self.sync_dir_fn {
            Some(f) => f(path),
            None => default_sync_dir(path),
        }
    }
}

// ---------------------------------------------------------------------------
// Internal helpers for two-phase trash deletion & abandoned staging discovery
// ---------------------------------------------------------------------------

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
                    format!("Failed reading entry in {}", dir.display()),
                ));
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Move `src_path` to `trash_dir`, sync `src_dir`, unlink trashed file, sync `trash_dir`.
fn two_phase_delete_file(
    src_path: &Path,
    src_dir: &Path,
    trash_dir: &Path,
    hooks: &GcHooks,
) -> Result<bool> {
    ensure_dir_0700_with_sync(trash_dir, true, |dir| hooks.sync_dir(dir))?;
    let base_name = src_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_owned());
    let trashed = trash_dir.join(format!("{base_name}-{}", new_uuidv4()));

    match fs::rename(src_path, &trashed) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed moving {} to trash {}",
                    src_path.display(),
                    trashed.display()
                ),
            ));
        }
    }

    hooks.sync_dir(src_dir)?;

    if let Err(err) = fs::remove_file(&trashed)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(FsqliteError::from_io_error(
            err,
            format!("Failed unlinking trashed file {}", trashed.display()),
        ));
    }

    hooks.sync_dir(trash_dir)?;
    Ok(true)
}

/// Return `[(shard_dir, blob_path), ...]` for all `blobs/cas/<xx>/<sha256>` not in `live_hashes`.
fn discover_unreferenced_cas_blobs(
    store_dir: &Path,
    live_hashes: &HashSet<String>,
) -> Result<Vec<(PathBuf, PathBuf)>> {
    let cas_root = store_dir.join("blobs").join("cas");
    let st = match fs::symlink_metadata(&cas_root) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to stat {}", cas_root.display()),
            ));
        }
    };
    if st.file_type().is_symlink() || !st.file_type().is_dir() {
        return Ok(Vec::new());
    }

    let mut reclaimable = Vec::new();
    for shard in list_dir_sorted(&cas_root)? {
        if !is_hex_shard(&shard) {
            continue;
        }
        let shard_dir = cas_root.join(&shard);
        let sst = match fs::symlink_metadata(&shard_dir) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to stat {}", shard_dir.display()),
                ));
            }
        };
        if sst.file_type().is_symlink() || !sst.file_type().is_dir() {
            continue;
        }

        for name in list_dir_sorted(&shard_dir)? {
            if !is_valid_sha256(&name) || &name[..2] != shard.as_str() {
                continue;
            }
            if live_hashes.contains(&name) {
                continue;
            }
            let blob_path = shard_dir.join(&name);
            let bst = match fs::symlink_metadata(&blob_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", blob_path.display()),
                    ));
                }
            };
            if bst.file_type().is_file() && !bst.file_type().is_symlink() {
                reclaimable.push((shard_dir.clone(), blob_path));
            }
        }
    }

    Ok(reclaimable)
}

struct AbandonedStaging {
    files: Vec<(PathBuf, PathBuf)>,
    lock_dirs: Vec<PathBuf>,
}

/// Discover abandoned regular staging files and `locks/.tmp-*` directories.
fn discover_abandoned_staging(store_dir: &Path) -> Result<AbandonedStaging> {
    let mut staging_files = Vec::new();
    let mut staging_lock_dirs = Vec::new();

    // 1. Top-level staging files + leftover init.intent.json (safe because fsqlite.json is valid).
    for name in list_dir_sorted(store_dir)? {
        if name == "init.intent.json"
            || name.starts_with("fsqlite.json.tmp.")
            || name.starts_with("data.sqlite.tmp.")
            || name.starts_with("init.intent.json.tmp.")
        {
            let p = store_dir.join(&name);
            let st = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", p.display()),
                    ));
                }
            };
            if st.file_type().is_file() && !st.file_type().is_symlink() {
                staging_files.push((store_dir.to_path_buf(), p));
            }
        }
    }

    // 2. Subdirectory .tmp-* regular files in commits/, snapshots/, inbox/, blobs/.
    for subdir_name in ["commits", "snapshots", "inbox", "blobs"] {
        let subdir = store_dir.join(subdir_name);
        let dst = match fs::symlink_metadata(&subdir) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to lstat {}", subdir.display()),
                ));
            }
        };
        if dst.file_type().is_symlink() || !dst.file_type().is_dir() {
            continue;
        }
        for name in list_dir_sorted(&subdir)? {
            if !name.starts_with(".tmp-") {
                continue;
            }
            let p = subdir.join(&name);
            let st = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", p.display()),
                    ));
                }
            };
            if st.file_type().is_file() && !st.file_type().is_symlink() {
                staging_files.push((subdir.clone(), p));
            }
        }
    }

    // 2b. Leftover regular files from interrupted prior GC inside snapshots/.trash/ and blobs/.trash/.
    for (parent_name, trash_name) in [("snapshots", ".trash"), ("blobs", ".trash")] {
        let trash_dir = store_dir.join(parent_name).join(trash_name);
        let tst = match fs::symlink_metadata(&trash_dir) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to lstat {}", trash_dir.display()),
                ));
            }
        };
        if tst.file_type().is_symlink() || !tst.file_type().is_dir() {
            continue;
        }
        for name in list_dir_sorted(&trash_dir)? {
            let p = trash_dir.join(&name);
            let st = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", p.display()),
                    ));
                }
            };
            if st.file_type().is_file() && !st.file_type().is_symlink() {
                staging_files.push((trash_dir.clone(), p));
            }
        }
    }

    // 3. Abandoned DirLock staging directories: locks/.tmp-<token>/ (NEVER locks/<name>.lock/).
    let locks_dir = store_dir.join("locks");
    let lst = match fs::symlink_metadata(&locks_dir) {
        Ok(m) => Some(m),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to lstat {}", locks_dir.display()),
            ));
        }
    };

    if let Some(meta) = lst
        && meta.file_type().is_dir()
        && !meta.file_type().is_symlink()
    {
        for name in list_dir_sorted(&locks_dir)? {
            if !name.starts_with(".tmp-") {
                continue;
            }
            let p = locks_dir.join(&name);
            let st = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", p.display()),
                    ));
                }
            };
            if st.file_type().is_dir() && !st.file_type().is_symlink() {
                staging_lock_dirs.push(p);
            } else if st.file_type().is_file() && !st.file_type().is_symlink() {
                staging_files.push((locks_dir.clone(), p));
            }
        }
    }

    Ok(AbandonedStaging {
        files: staging_files,
        lock_dirs: staging_lock_dirs,
    })
}

/// Safely remove `locks/.tmp-<token>/` via child `unlink` + `rmdir` (NEVER direct dir unlink, `D5`).
fn remove_abandoned_lock_tmp_dir(
    tmp_lock_dir: &Path,
    locks_dir: &Path,
    hooks: &GcHooks,
) -> Result<bool> {
    let children = match list_dir_sorted(tmp_lock_dir) {
        Ok(list) => list,
        Err(err) if err.raw_os_errno() == Some(libc::ENOENT) => return Ok(false),
        Err(err) => return Err(err),
    };

    for child in children {
        let child_path = tmp_lock_dir.join(&child);
        let cst = match fs::symlink_metadata(&child_path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to lstat {}", child_path.display()),
                ));
            }
        };
        if cst.file_type().is_dir() && !cst.file_type().is_symlink() {
            return Err(FsqliteError::io_error(format!(
                "Unexpected nested subdirectory inside abandoned lock staging dir: {}",
                child_path.display()
            )));
        }
        if let Err(err) = fs::remove_file(&child_path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed unlinking {} inside {}",
                    child_path.display(),
                    tmp_lock_dir.display()
                ),
            ));
        }
    }

    match fs::remove_dir(tmp_lock_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) if err.raw_os_error() == Some(libc::ENOTEMPTY) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Abandoned lock staging directory {} was not empty on rmdir",
                    tmp_lock_dir.display()
                ),
            ));
        }
        Err(err) => {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed removing abandoned lock staging directory {}",
                    tmp_lock_dir.display()
                ),
            ));
        }
    }

    hooks.sync_dir(locks_dir)?;
    Ok(true)
}

fn run_gc_four_phases(
    store_dir: &Path,
    descriptor: &StoreDescriptor,
    mount_info: &MountInfo,
    options: GcOptions,
    hooks: &GcHooks,
) -> Result<Value> {
    let mut live_blob_hashes: HashSet<String> = HashSet::new();
    let mut retained_receipts: Option<u64> = None;
    let mut excluded_snapshot_paths: Vec<PathBuf> = Vec::new();
    let mut orphan_snapshot_paths: Vec<PathBuf> = Vec::new();

    // ------------------------------------------------------------------
    // Phase 1 (Preflight) & Phase 2 (Mark live CAS blob hashes)
    // ZERO deletions permitted until Phases 1 & 2 succeed completely!
    // ------------------------------------------------------------------
    if descriptor.engine == "snapshot" {
        let commits_dir = store_dir.join("commits");
        let snapshots_dir = store_dir.join("snapshots");

        let head = discover_snapshot_head(store_dir)?;
        let manifests = load_verified_receipt_chain(store_dir, head, &descriptor.store_id)?;
        retained_receipts = Some(head);

        let referenced_snapshots: HashSet<&str> =
            manifests.values().map(|m| m.snapshot.as_str()).collect();

        // Mandatory durable-receipt directory barrier BEFORE any deletion (E4/E6).
        if !options.dry_run {
            hooks.sync_dir(&commits_dir)?;
            hooks.sync_dir(&snapshots_dir)?;
        }

        let retain_u64 = options.retain as u64;
        let window_start = if retain_u64 >= head {
            1
        } else {
            head - retain_u64 + 1
        };

        // Verify HEAD H (mandatory present) and every still-present snapshot in [window_start .. H-1].
        for generation in (window_start..=head).rev() {
            let manifest = &manifests[&generation];
            let snap_path = snapshots_dir.join(&manifest.snapshot);
            let Some((digest, byte_len)) = sha256_regular_file_opt(&snap_path)? else {
                if generation == head {
                    return Err(FsqliteError::corrupt_store(format!(
                        "Missing HEAD snapshot file for generation {head}: {}",
                        manifest.snapshot
                    )));
                }
                // E8: Absent historical snapshot (< H) with intact receipt is legally reclaimed!
                continue;
            };

            if byte_len != manifest.bytes || digest != manifest.sha256 {
                return Err(FsqliteError::corrupt_store(format!(
                    "Protected snapshot {} checksum/size mismatch: expected ({}, {}), got ({byte_len}, {digest}).",
                    manifest.snapshot, manifest.bytes, manifest.sha256
                )));
            }

            let header = read_sqlite_header_readonly(&snap_path)?;
            if i64::from(header.application_id) != APP_ID {
                return Err(FsqliteError::corrupt_store(format!(
                    "Protected snapshot {} application_id mismatch: expected {APP_ID}, got {}.",
                    manifest.snapshot, header.application_id
                )));
            }
            if header.user_version != manifest.schema_version {
                return Err(FsqliteError::corrupt_store(format!(
                    "Protected snapshot {} header user_version {} disagrees with manifest {}.",
                    manifest.snapshot, header.user_version, manifest.schema_version
                )));
            }

            let sconn = open_frozen_snapshot_readonly(&snap_path)?;
            verify_fsqlite_meta_indexed(&sconn, descriptor)?;
            let uv = read_pragma_i64(&sconn, "user_version")?;
            if uv != i64::from(manifest.schema_version) {
                return Err(FsqliteError::corrupt_store(format!(
                    "Protected snapshot {} PRAGMA user_version {uv} disagrees with manifest {}.",
                    manifest.snapshot, manifest.schema_version
                )));
            }
            run_pragma_quick_check(&sconn)?;
            if descriptor.blobs_mode == "cas" {
                let refs = validate_blob_refs_table(&sconn)?;
                live_blob_hashes.extend(collect_referenced_cas_hashes(&sconn, &refs)?);
            }
        }

        // Identify Phase 3 candidates: excluded historical snapshots (< window_start).
        for generation in 1..window_start {
            let snap_path = snapshots_dir.join(&manifests[&generation].snapshot);
            let st = match fs::symlink_metadata(&snap_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", snap_path.display()),
                    ));
                }
            };
            if st.file_type().is_file() && !st.file_type().is_symlink() {
                excluded_snapshot_paths.push(snap_path);
            }
        }

        // Identify Phase 3 candidates: final-name orphans unreferenced by commits/1..H.
        for name in list_dir_sorted(&snapshots_dir)? {
            if parse_snapshot_filename(&name).is_none() {
                continue;
            }
            if referenced_snapshots.contains(name.as_str()) {
                continue;
            }
            let orphan_path = snapshots_dir.join(&name);
            let ost = match fs::symlink_metadata(&orphan_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", orphan_path.display()),
                    ));
                }
            };
            if ost.file_type().is_file() && !ost.file_type().is_symlink() {
                orphan_snapshot_paths.push(orphan_path);
            }
        }
    } else {
        // engine == "wal": verify data.sqlite + quick_check + fsqlite_blob_refs (if cas).
        let wal_opts = WalInspectionOptions {
            descriptor,
            mount_info,
            allow_header_only_fallback: false,
            sqlite_version_override: hooks.sqlite_version_override,
            attested_backport: hooks.attested_backport,
        };
        with_wal_readonly_inspection(store_dir, &wal_opts, |conn_opt, _uv, _diags| {
            let conn = conn_opt.ok_or_else(|| {
                FsqliteError::io_error("Unexpected null SQLite connection during WAL GC preflight.")
            })?;
            verify_fsqlite_meta_indexed(conn, descriptor)?;
            read_wal_revision(conn)?;
            run_pragma_quick_check(conn)?;
            if descriptor.blobs_mode == "cas" {
                let refs = validate_blob_refs_table(conn)?;
                live_blob_hashes.extend(collect_referenced_cas_hashes(conn, &refs)?);
            }
            Ok(())
        })?;
    }

    // Identify Phase 4 candidates (CAS blobs + abandoned staging).
    let reclaimable_blob_entries = if descriptor.blobs_mode == "cas" {
        discover_unreferenced_cas_blobs(store_dir, &live_blob_hashes)?
    } else {
        Vec::new()
    };
    let abandoned = discover_abandoned_staging(store_dir)?;
    let staging_files = abandoned.files;
    let staging_lock_dirs = abandoned.lock_dirs;

    let reclaimable_snapshots = excluded_snapshot_paths.len() as u64;
    let reclaimable_orphans = orphan_snapshot_paths.len() as u64;
    let reclaimable_blobs = reclaimable_blob_entries.len() as u64;
    let reclaimable_staging = (staging_files.len() + staging_lock_dirs.len()) as u64;

    let mut deleted_snapshots: u64 = 0;
    let mut deleted_orphans: u64 = 0;
    let mut deleted_blobs: u64 = 0;
    let mut deleted_staging: u64 = 0;

    if !options.dry_run {
        // ------------------------------------------------------------------
        // Phase 3: Durably retire excluded snapshots & final-name orphans
        // STRICTLY BEFORE Phase 4 sweeps blobs/cas/ (E4)!
        // Permanent commits/1..H receipts are NEVER deleted.
        // ------------------------------------------------------------------
        if descriptor.engine == "snapshot" {
            let snapshots_dir = store_dir.join("snapshots");
            let snap_trash_dir = snapshots_dir.join(".trash");
            for snap_path in &excluded_snapshot_paths {
                if two_phase_delete_file(snap_path, &snapshots_dir, &snap_trash_dir, hooks)? {
                    deleted_snapshots = deleted_snapshots.saturating_add(1);
                }
            }
            for orphan_path in &orphan_snapshot_paths {
                if two_phase_delete_file(orphan_path, &snapshots_dir, &snap_trash_dir, hooks)? {
                    deleted_orphans = deleted_orphans.saturating_add(1);
                }
            }
        }

        // ------------------------------------------------------------------
        // Phase 4: Sweep unreferenced blobs/cas/ & clean abandoned staging
        // ------------------------------------------------------------------
        if descriptor.blobs_mode == "cas" && !reclaimable_blob_entries.is_empty() {
            let blobs_trash_dir = store_dir.join("blobs").join(".trash");
            for (shard_dir, blob_path) in &reclaimable_blob_entries {
                if two_phase_delete_file(blob_path, shard_dir, &blobs_trash_dir, hooks)? {
                    deleted_blobs = deleted_blobs.saturating_add(1);
                }
            }
        }

        // Sync <store_dir> first if removing leftover init.intent.json alongside valid fsqlite.json.
        if staging_files.iter().any(|(parent_dir, fpath)| {
            parent_dir == store_dir
                && fpath
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy() == "init.intent.json")
        }) {
            hooks.sync_dir(store_dir)?;
        }

        let mut touched_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        for (parent_dir, fpath) in &staging_files {
            match fs::remove_file(fpath) {
                Ok(()) => {
                    deleted_staging = deleted_staging.saturating_add(1);
                    touched_dirs.insert(parent_dir.clone());
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!(
                            "Failed unlinking abandoned staging file {}",
                            fpath.display()
                        ),
                    ));
                }
            }
        }

        for touched in &touched_dirs {
            hooks.sync_dir(touched)?;
        }

        let locks_dir = store_dir.join("locks");
        for tmp_lock_dir in &staging_lock_dirs {
            if remove_abandoned_lock_tmp_dir(tmp_lock_dir, &locks_dir, hooks)? {
                deleted_staging = deleted_staging.saturating_add(1);
            }
        }
    }

    let mut payload = Map::with_capacity(12);
    payload.insert("dry_run".to_owned(), Value::Bool(options.dry_run));
    payload.insert("quiescent".to_owned(), Value::Bool(options.quiescent));
    payload.insert(
        "retain".to_owned(),
        Value::Number((options.retain as u64).into()),
    );
    payload.insert(
        "reclaimable_snapshots".to_owned(),
        Value::Number(reclaimable_snapshots.into()),
    );
    payload.insert(
        "reclaimable_orphans".to_owned(),
        Value::Number(reclaimable_orphans.into()),
    );
    payload.insert(
        "reclaimable_blobs".to_owned(),
        Value::Number(reclaimable_blobs.into()),
    );
    payload.insert(
        "reclaimable_staging".to_owned(),
        Value::Number(reclaimable_staging.into()),
    );
    payload.insert(
        "deleted_snapshots".to_owned(),
        Value::Number(deleted_snapshots.into()),
    );
    payload.insert(
        "deleted_orphans".to_owned(),
        Value::Number(deleted_orphans.into()),
    );
    payload.insert(
        "deleted_blobs".to_owned(),
        Value::Number(deleted_blobs.into()),
    );
    payload.insert(
        "deleted_staging".to_owned(),
        Value::Number(deleted_staging.into()),
    );
    payload.insert(
        "retained_receipts".to_owned(),
        retained_receipts.map_or(Value::Null, |v| Value::Number(v.into())),
    );
    Ok(Value::Object(payload))
}

// ---------------------------------------------------------------------------
// Public Entry Point: named-struct gc_store (F2, E4, E6, E7, E8)
// ---------------------------------------------------------------------------

/// Run unified 4-phase preview or quiescent destructive GC returning the exact `gc` JSON envelope.
///
/// Requires [`GcOptions`] (`F2`) and fails closed on `!options.dry_run && !options.quiescent` with
/// `QuiescenceRequired` (`QUIESCENCE_REQUIRED`, exit `1`, zero deletions).
pub fn gc_store(path: &Path, options: GcOptions) -> Result<Value> {
    gc_store_with_hooks(path, options, &GcHooks::default())
}

/// Variant of [`gc_store`] accepting injectable [`GcHooks`].
pub fn gc_store_with_hooks(path: &Path, options: GcOptions, hooks: &GcHooks) -> Result<Value> {
    check_process_not_forked()?;

    if options.retain < 1 {
        return Err(FsqliteError::invalid_argument(format!(
            "retain must be an integer >= 1, got {}.",
            options.retain
        )));
    }
    if !options.dry_run && !options.quiescent {
        return Err(FsqliteError::quiescence_required(
            "Destructive garbage collection (dry_run=false / --apply) requires explicit \
             quiescent=true (--quiescent).",
        ));
    }

    let descriptor = read_store_descriptor(path)?;
    let mount_info = hooks.resolve_mount(path)?;

    if descriptor.engine == "wal" {
        if !admit_mount(&mount_info, "wal", &descriptor.durability, false, false)? {
            return Err(FsqliteError::non_local_mount(format!(
                "Mount {:?} (fstype={:?}) cannot admit wal GC for durability={:?}.",
                mount_info.mount_point, mount_info.fstype, descriptor.durability
            )));
        }
        check_sqlite_version_with(hooks.sqlite_version_override, hooks.attested_backport)?;
    } else if !options.dry_run
        && !admit_mount(
            &mount_info,
            "snapshot",
            &descriptor.durability,
            hooks.allow_qualified_shared,
            false,
        )?
    {
        // Shared-mount prerequisite for destructive snapshot GC (E6).
        return Err(FsqliteError::non_local_mount(format!(
            "Mount {:?} (fstype={:?}, local_locks={}, persistent={}) cannot admit destructive \
             snapshot GC without a qualified coherent mount profile.",
            mount_info.mount_point,
            mount_info.fstype,
            mount_info.local_locks,
            mount_info.persistent
        )));
    }

    let gc_payload = if options.dry_run {
        // Strictly zero writes on preview modes (never creates locks/gc.lock/).
        run_gc_four_phases(path, &descriptor, &mount_info, options, hooks)?
    } else {
        let mut lock_opts = DirLockOptions::new(mount_info.local_locks);
        lock_opts.timeout_ms = hooks.lock_timeout_ms;
        lock_opts.purpose = "gc".to_owned();

        let mut lock_hooks = DirLockHooks::default();
        if let Some(sync_fn) = &hooks.sync_dir_fn {
            let cloned = sync_fn.clone();
            lock_hooks.sync_dir_fn = Some(Box::new(move |dir| cloned(dir)));
        }

        let mut gc_lock = DirLock::with_hooks(path.join("locks"), "gc", lock_opts, lock_hooks)?;
        gc_lock.acquire()?;
        let res = run_gc_four_phases(
            path,
            &descriptor,
            &mount_info,
            GcOptions {
                dry_run: false,
                quiescent: true,
                retain: options.retain,
            },
            hooks,
        );
        match res {
            Ok(payload) => {
                gc_lock.release()?;
                payload
            }
            Err(err) => {
                let _ = gc_lock.release();
                return Err(err);
            }
        }
    };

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
    envelope.insert("gc".to_owned(), gc_payload);
    Ok(Value::Object(envelope))
}
