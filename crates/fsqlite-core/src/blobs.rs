//! `f2.0` Hybrid Blobs: [`CacheBlobs`], [`CasBlobs`], and [`ProjectionManifest`].
//!
//! Implements `docs/format-spec.md#hybrid-blobs-contract`:
//! - [`CacheBlobs`] (`blobs/cache/<shard>/<key>`): rebuildable cache blobs with strict validation,
//!   `0600` staging in `blobs/.tmp-<uuid>`, atomic `rename(2)`, and `O_NOFOLLOW` symlink rejection.
//! - [`CasBlobs`] (`blobs/cas/<h[0:2]>/<sha256>`): authoritative content-addressed blobs enforcing
//!   `blobs_mode == "cas"` + `durability == "authoritative"` (`E12`), transactional
//!   `fsqlite_blob_refs` registration, `blobs/.tmp-<uuid>` staging with dual-path `link()` /
//!   `EEXIST` durability barriers (`A6`, `F9`), and temp retention strictly until post-commit
//!   (`A5`).
//! - [`ProjectionManifest`] (`fsqlite_source_manifest`): lossless 5-field
//!   `(dev, ino, ctime_ns, size_bytes, mtime_ns)` identity storage with 8-byte unsigned big-endian
//!   `BLOB` encoding for `dev`/`ino` (`F8`), verified pre-read source-filesystem clock lower bound
//!   (`F7`), persistent `racy` flag (`C16`, `E9`), pre/post `lstat`/`fstat` stability retry loop
//!   (`A27`), POSIX relative paths, and no-follow symlinks.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{self, DirBuilder, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use rusqlite::types::Value as SqlValue;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::durability::{
    is_link_unsupported_errno, sync_dir as default_sync_dir, sync_fd as default_sync_fd,
    sync_file as default_sync_file, write_file_exclusive_and_sync_with,
};
use crate::errors::{ErrorKind, FsqliteError, Result};
use crate::json_strict::{
    StoreDescriptor, is_safe_single_segment, is_valid_sha256, new_uuidv4, sha256_hex, utc_now_iso,
};
use crate::wal::{
    FSQLITE_BLOB_REFS_DDL, LinkPathFn, LocalStore, ReadTx, SyncPathFn, Tx, WriteOptions,
    absolutize_path, read_store_descriptor,
};

// ---------------------------------------------------------------------------
// Normative constants & strict validation helpers
// ---------------------------------------------------------------------------

pub const DEFAULT_CLOCK_GRANULARITY_NS: i64 = 1_000_000_000; // 1 second
pub const DEFAULT_MAX_FILE_RETRIES: u32 = 3;

const RESERVED_INTERNAL_TABLES: [&str; 5] = [
    "fsqlite_meta",
    "fsqlite_revision",
    "fsqlite_blob_refs",
    "fsqlite_source_manifest",
    "fsqlite_inbox_applied",
];

/// Exact canonical DDL for `fsqlite_source_manifest` (`F8`, `C16`).
pub const FSQLITE_SOURCE_MANIFEST_DDL: &str = "\
CREATE TABLE IF NOT EXISTS fsqlite_source_manifest (
    rel_path TEXT PRIMARY KEY,
    dev BLOB NOT NULL CHECK (TYPEOF(dev) = 'blob' AND LENGTH(dev) = 8),
    ino BLOB NOT NULL CHECK (TYPEOF(ino) = 'blob' AND LENGTH(ino) = 8),
    ctime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    mtime_ns INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL CHECK (TYPEOF(content_sha256) = 'text' AND LENGTH(content_sha256) = 64),
    indexed_at TEXT NOT NULL,
    racy INTEGER NOT NULL DEFAULT 1 CHECK (racy IN (0, 1))
);";

const CLOCK_PROBE_PREFIX: &str = ".fsqlite-clock-";
const READ_CHUNK_BYTES: usize = 65_536;

pub type SyncFdFn = Arc<dyn Fn(RawFd) -> Result<()> + Send + Sync>;

/// Injectable durability hooks for testing [`CacheBlobs`] and [`CasBlobs`].
#[derive(Clone, Default)]
pub struct BlobHooks {
    pub sync_fd_fn: Option<SyncFdFn>,
    pub sync_file_fn: Option<SyncPathFn>,
    pub sync_dir_fn: Option<SyncPathFn>,
    pub link_fn: Option<LinkPathFn>,
}

impl fmt::Debug for BlobHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobHooks")
            .field("sync_fd_fn", &self.sync_fd_fn.is_some())
            .field("sync_file_fn", &self.sync_file_fn.is_some())
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .field("link_fn", &self.link_fn.is_some())
            .finish()
    }
}

impl BlobHooks {
    fn sync_fd(&self, fd: RawFd) -> Result<()> {
        match &self.sync_fd_fn {
            Some(f) => f(fd),
            None => default_sync_fd(fd),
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

fn is_lower_hex_byte(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Validate a 2-character lowercase hex shard segment (`^[0-9a-f]{2}$`).
pub fn validate_shard(shard: &str) -> Result<&str> {
    let b = shard.as_bytes();
    if b.len() != 2 || !is_lower_hex_byte(b[0]) || !is_lower_hex_byte(b[1]) {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid blob shard {shard:?}; expected 2 lowercase hex characters (^[0-9a-f]{{2}}$)."
        )));
    }
    Ok(shard)
}

/// Validate a [`CacheBlobs`] key against `^[a-z0-9][a-z0-9._-]{0,199}$` with no `..`.
pub fn validate_cache_key(key: &str) -> Result<&str> {
    let b = key.as_bytes();
    let ok_len = (1..=200).contains(&b.len());
    let ok_first = ok_len && matches!(b[0], b'a'..=b'z' | b'0'..=b'9');
    let ok_rest = ok_len
        && b[1..]
            .iter()
            .all(|&c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    if !ok_first || !ok_rest || key.contains("..") || !is_safe_single_segment(key) {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid CacheBlobs key {key:?}; must match ^[a-z0-9][a-z0-9._-]{{0,199}}$ \
             and must not contain '..' or path separators."
        )));
    }
    Ok(key)
}

/// Return default 2-hex shard `sha256(key)[..2]` for validated `key`.
pub fn derive_cache_shard(key: &str) -> Result<String> {
    let validated = validate_cache_key(key)?;
    Ok(sha256_hex(validated.as_bytes())[..2].to_owned())
}

/// Validate a lowercase 64-character hex SHA-256 digest string.
pub fn validate_sha256_hex(sha256: &str) -> Result<&str> {
    if !is_valid_sha256(sha256) {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid SHA-256 digest {sha256:?}; expected 64 lowercase hexadecimal characters."
        )));
    }
    Ok(sha256)
}

fn validate_sql_identifier<'a>(name: &'a str, kind: &str) -> Result<&'a str> {
    let b = name.as_bytes();
    let ok = (1..=128).contains(&b.len())
        && matches!(b[0], b'A'..=b'Z' | b'a'..=b'z' | b'_')
        && b[1..]
            .iter()
            .all(|&c| matches!(c, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_'));
    if !ok {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid SQL {kind} identifier {name:?}; expected ^[A-Za-z_][A-Za-z0-9_]{{0,127}}$."
        )));
    }
    Ok(name)
}

fn ensure_real_dir_0700<F>(dir_path: &Path, sync_parent: bool, mut sync_dir_fn: F) -> Result<bool>
where
    F: FnMut(&Path) -> Result<()>,
{
    match DirBuilder::new().mode(0o700).create(dir_path) {
        Ok(()) => {
            if sync_parent && let Some(parent) = dir_path.parent() {
                sync_dir_fn(parent)?;
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(dir_path).map_err(|lerr| {
                FsqliteError::from_io_error(
                    lerr,
                    format!("Failed to lstat directory {}", dir_path.display()),
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(FsqliteError::corrupt_store(format!(
                    "Expected regular non-symlink directory, found non-directory/symlink: {}",
                    dir_path.display()
                )));
            }
            Ok(false)
        }
        Err(err) => Err(FsqliteError::from_io_error(
            err,
            format!("Failed to create directory {}", dir_path.display()),
        )),
    }
}

fn assert_not_symlink_dir_if_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(FsqliteError::from_io_error(
            err,
            format!("Failed to lstat {}", path.display()),
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(FsqliteError::corrupt_store(format!(
                    "Expected regular non-symlink directory, found non-directory/symlink: {}",
                    path.display()
                )));
            }
            Ok(true)
        }
    }
}

fn write_exclusive_file(
    path: &Path,
    data: &[u8],
    mode: u32,
    durable: bool,
    hooks: &BlobHooks,
) -> Result<()> {
    if durable {
        return write_file_exclusive_and_sync_with(path, data, mode, |fd| hooks.sync_fd(fd));
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!("Failed to stage exclusive file {}", path.display()),
            )
        })?;
    file.write_all(data).map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed writing {}", path.display()))
    })?;
    Ok(())
}

enum ReadNofollowResult<T> {
    Found(T),
    NotFound,
}

fn read_regular_file_nofollow_opt(path: &Path) -> Result<ReadNofollowResult<Vec<u8>>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReadNofollowResult::NotFound);
        }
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
            "Expected regular file, got non-regular file: {}",
            path.display()
        )));
    }

    let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.read_to_end(&mut data).map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to read {}", path.display()))
    })?;
    Ok(ReadNofollowResult::Found(data))
}

fn hash_regular_file_nofollow_opt(path: &Path) -> Result<ReadNofollowResult<(String, usize)>> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReadNofollowResult::NotFound);
        }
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
            "Expected regular file, got non-regular file: {}",
            path.display()
        )));
    }

    let mut hasher = Sha256::new();
    let mut total = 0usize;
    let mut buf = [0_u8; READ_CHUNK_BYTES];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                total += n;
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

    let digest = format_sha256_bytes(&hasher.finalize());
    Ok(ReadNofollowResult::Found((digest, total)))
}

pub(crate) fn format_sha256_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// 1. CacheBlobs (blobs/cache/<shard>/<key>)
// ---------------------------------------------------------------------------

/// Rebuildable, non-authoritative cache blobs stored under `blobs/cache/<shard>/<key>`.
#[derive(Debug, Clone)]
pub struct CacheBlobs {
    store_dir: PathBuf,
    hooks: BlobHooks,
}

impl CacheBlobs {
    #[must_use]
    pub fn new(store_dir: impl Into<PathBuf>) -> Self {
        Self::with_hooks(store_dir, BlobHooks::default())
    }

    #[must_use]
    pub fn with_hooks(store_dir: impl Into<PathBuf>, hooks: BlobHooks) -> Self {
        Self {
            store_dir: store_dir.into(),
            hooks,
        }
    }

    #[must_use]
    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    fn resolve_shard_and_key<'a>(
        &self,
        key: &'a str,
        shard: Option<&str>,
    ) -> Result<(String, &'a str)> {
        let validated_key = validate_cache_key(key)?;
        let resolved_shard = match shard {
            Some(s) => validate_shard(s)?.to_owned(),
            None => derive_cache_shard(validated_key)?,
        };
        Ok((resolved_shard, validated_key))
    }

    /// Return canonical target path `<store_dir>/blobs/cache/<shard>/<key>`.
    pub fn path_for(&self, key: &str, shard: Option<&str>) -> Result<PathBuf> {
        let (resolved_shard, validated_key) = self.resolve_shard_and_key(key, shard)?;
        Ok(self
            .store_dir
            .join("blobs")
            .join("cache")
            .join(resolved_shard)
            .join(validated_key))
    }

    /// Atomically stage `data` in `blobs/.tmp-<uuid>` (`0600`) and publish via `rename(2)`.
    pub fn put(
        &self,
        key: &str,
        data: &[u8],
        shard: Option<&str>,
        durable: bool,
    ) -> Result<PathBuf> {
        let (resolved_shard, validated_key) = self.resolve_shard_and_key(key, shard)?;
        let blobs_dir = self.store_dir.join("blobs");
        let cache_dir = blobs_dir.join("cache");
        let shard_dir = cache_dir.join(&resolved_shard);
        let target_path = shard_dir.join(validated_key);

        ensure_real_dir_0700(&blobs_dir, durable, |d| self.hooks.sync_dir(d))?;
        ensure_real_dir_0700(&cache_dir, durable, |d| self.hooks.sync_dir(d))?;
        ensure_real_dir_0700(&shard_dir, durable, |d| self.hooks.sync_dir(d))?;

        let tmp_path = blobs_dir.join(format!(".tmp-{}", new_uuidv4()));
        if let Err(err) = write_exclusive_file(&tmp_path, data, 0o600, durable, &self.hooks) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp_path, &target_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to publish cache blob {}", target_path.display()),
            ));
        }

        if durable {
            self.hooks.sync_dir(&shard_dir)?;
        }
        Ok(target_path)
    }

    /// Read cache blob via `O_NOFOLLOW`; returns `Ok(None)` on cache miss, rejects symlinks.
    pub fn get(&self, key: &str, shard: Option<&str>) -> Result<Option<Vec<u8>>> {
        let (resolved_shard, validated_key) = self.resolve_shard_and_key(key, shard)?;
        let blobs_dir = self.store_dir.join("blobs");
        let cache_dir = blobs_dir.join("cache");
        let shard_dir = cache_dir.join(&resolved_shard);

        if !assert_not_symlink_dir_if_exists(&blobs_dir)?
            || !assert_not_symlink_dir_if_exists(&cache_dir)?
            || !assert_not_symlink_dir_if_exists(&shard_dir)?
        {
            return Ok(None);
        }

        let target_path = shard_dir.join(validated_key);
        match read_regular_file_nofollow_opt(&target_path)? {
            ReadNofollowResult::Found(bytes) => Ok(Some(bytes)),
            ReadNofollowResult::NotFound => Ok(None),
        }
    }

    /// Return `Ok(true)` iff `blobs/cache/<shard>/<key>` exists as a regular non-symlink file.
    pub fn exists(&self, key: &str, shard: Option<&str>) -> Result<bool> {
        let (resolved_shard, validated_key) = self.resolve_shard_and_key(key, shard)?;
        let blobs_dir = self.store_dir.join("blobs");
        let cache_dir = blobs_dir.join("cache");
        let shard_dir = cache_dir.join(&resolved_shard);

        if !assert_not_symlink_dir_if_exists(&blobs_dir)?
            || !assert_not_symlink_dir_if_exists(&cache_dir)?
            || !assert_not_symlink_dir_if_exists(&shard_dir)?
        {
            return Ok(false);
        }

        let target_path = shard_dir.join(validated_key);
        match fs::symlink_metadata(&target_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(FsqliteError::from_io_error(
                err,
                format!("Failed to lstat {}", target_path.display()),
            )),
            Ok(meta) => Ok(meta.file_type().is_file() && !meta.file_type().is_symlink()),
        }
    }

    /// Delete a regular cache blob file; returns `Ok(false)` on miss, rejects symlinks/dirs.
    pub fn delete(&self, key: &str, shard: Option<&str>, durable: bool) -> Result<bool> {
        let (resolved_shard, validated_key) = self.resolve_shard_and_key(key, shard)?;
        let blobs_dir = self.store_dir.join("blobs");
        let cache_dir = blobs_dir.join("cache");
        let shard_dir = cache_dir.join(&resolved_shard);

        if !assert_not_symlink_dir_if_exists(&blobs_dir)?
            || !assert_not_symlink_dir_if_exists(&cache_dir)?
            || !assert_not_symlink_dir_if_exists(&shard_dir)?
        {
            return Ok(false);
        }

        let target_path = shard_dir.join(validated_key);
        let meta = match fs::symlink_metadata(&target_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to lstat {}", target_path.display()),
                ));
            }
            Ok(m) => m,
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(FsqliteError::corrupt_store(format!(
                "Refusing to delete non-regular or symlink cache target: {}",
                target_path.display()
            )));
        }

        match fs::remove_file(&target_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to delete cache blob {}", target_path.display()),
                ));
            }
        }

        if durable {
            self.hooks.sync_dir(&shard_dir)?;
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// 2. CasBlobs (blobs/cas/<h[0:2]>/<sha256>)
// ---------------------------------------------------------------------------

/// Handle to a durably published CAS blob retaining `blobs/.tmp-<uuid>` strictly until post-commit.
#[derive(Debug, Clone)]
pub struct StagedCasBlob {
    pub sha256: String,
    pub size_bytes: usize,
    pub path: PathBuf,
    pub tmp_path: PathBuf,
    pub deduplicated: bool,
    cleaned: bool,
}

impl StagedCasBlob {
    /// Unlink retained `blobs/.tmp-<uuid>` AFTER Step 3 SQLite commit completes (`A5`, `F9`).
    pub fn cleanup_temp(&mut self) -> Result<bool> {
        if self.cleaned {
            return Ok(false);
        }
        match fs::remove_file(&self.tmp_path) {
            Ok(()) => {
                self.cleaned = true;
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.cleaned = true;
                Ok(false)
            }
            Err(err) => Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to unlink staged CAS temp file {}",
                    self.tmp_path.display()
                ),
            )),
        }
    }
}

/// Authoritative content-addressed blobs under `blobs/cas/<h[0:2]>/<sha256>`.
#[derive(Debug, Clone)]
pub struct CasBlobs {
    store_dir: PathBuf,
    descriptor: StoreDescriptor,
    hooks: BlobHooks,
}

impl CasBlobs {
    /// Open [`CasBlobs`] for `store_dir`, enforcing `durability == "authoritative"` and
    /// `blobs_mode == "cas"` (`E12`).
    pub fn new(store_dir: impl Into<PathBuf>) -> Result<Self> {
        Self::with_hooks(store_dir, BlobHooks::default())
    }

    /// Variant of [`CasBlobs::new`] accepting injectable [`BlobHooks`].
    pub fn with_hooks(store_dir: impl Into<PathBuf>, hooks: BlobHooks) -> Result<Self> {
        let store_dir = store_dir.into();
        let descriptor = read_store_descriptor(&store_dir)?;
        if descriptor.durability != "authoritative" || descriptor.blobs_mode != "cas" {
            return Err(FsqliteError::invalid_argument(format!(
                "CasBlobs requires blobs_mode='cas' and durability='authoritative' \
                 (got blobs_mode={:?}, durability={:?}).",
                descriptor.blobs_mode, descriptor.durability
            )));
        }
        Ok(Self {
            store_dir,
            descriptor,
            hooks,
        })
    }

    #[must_use]
    pub fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    #[must_use]
    pub fn descriptor(&self) -> &StoreDescriptor {
        &self.descriptor
    }

    /// Return canonical CAS blob path `<store_dir>/blobs/cas/<h[0:2]>/<sha256>`.
    pub fn path_for(&self, sha256: &str) -> Result<PathBuf> {
        let digest = validate_sha256_hex(sha256)?;
        Ok(self
            .store_dir
            .join("blobs")
            .join("cas")
            .join(&digest[..2])
            .join(digest))
    }

    /// Validate `(table_name, column_name)` and register it transactionally in `fsqlite_blob_refs`.
    pub fn register_column(
        &self,
        tx: &mut Tx<'_>,
        table_name: &str,
        column_name: &str,
        nullable: Option<bool>,
    ) -> Result<()> {
        let tname = validate_sql_identifier(table_name, "table")?;
        let cname = validate_sql_identifier(column_name, "column")?;
        let lower_tbl = tname.to_ascii_lowercase();
        if lower_tbl.starts_with("sqlite_")
            || RESERVED_INTERNAL_TABLES.contains(&lower_tbl.as_str())
        {
            return Err(FsqliteError::invalid_argument(format!(
                "Cannot register reserved SQLite/fsqlite internal table {tname:?} in fsqlite_blob_refs."
            )));
        }

        let tbl_row = tx.query_row(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1;",
            [tname],
        )?;
        if tbl_row.is_none() {
            return Err(FsqliteError::invalid_argument(format!(
                "Table {tname:?} does not exist."
            )));
        }

        let col_rows = tx.query_rows(&format!("PRAGMA table_info(\"{tname}\");"), [])?;
        let matched = col_rows
            .into_iter()
            .find(|row| row.len() >= 4 && matches!(&row[1], SqlValue::Text(name) if name == cname));
        let Some(col_row) = matched else {
            return Err(FsqliteError::invalid_argument(format!(
                "Column {tname:?}.{cname:?} does not exist."
            )));
        };

        let nullable_int: i64 = match nullable {
            None => match col_row[3] {
                SqlValue::Integer(notnull) if notnull != 0 => 0,
                _ => 1,
            },
            Some(true) => 1,
            Some(false) => 0,
        };

        tx.execute(FSQLITE_BLOB_REFS_DDL, [])?;
        tx.execute(
            "INSERT INTO fsqlite_blob_refs (registry_version, table_name, column_name, nullable) \
             VALUES (1, ?1, ?2, ?3) \
             ON CONFLICT(table_name, column_name) DO UPDATE SET \
             registry_version = excluded.registry_version, \
             nullable = excluded.nullable;",
            rusqlite::params![tname, cname, nullable_int],
        )?;
        Ok(())
    }

    /// Remove `(table_name, column_name)` from `fsqlite_blob_refs` inside `tx`.
    pub fn unregister_column(
        &self,
        tx: &mut Tx<'_>,
        table_name: &str,
        column_name: &str,
    ) -> Result<bool> {
        let tname = validate_sql_identifier(table_name, "table")?;
        let cname = validate_sql_identifier(column_name, "column")?;
        let res = tx.execute(
            "DELETE FROM fsqlite_blob_refs WHERE table_name = ?1 AND column_name = ?2;",
            [tname, cname],
        )?;
        Ok(res.rowcount > 0)
    }

    /// Execute Steps 1 & 2 of the 3-step Write-Ahead CAS protocol (`A5`, `A6`, `F9`).
    ///
    /// Retains `blobs/.tmp-<uuid>` inside [`StagedCasBlob`] until the caller invokes
    /// [`StagedCasBlob::cleanup_temp`] strictly AFTER Step 3 SQLite pointer commit succeeds.
    /// Preserves `blobs/.tmp-<uuid>` on any durability barrier failure.
    pub fn put_staged(&self, data: &[u8]) -> Result<StagedCasBlob> {
        let digest = sha256_hex(data);
        let byte_len = data.len();

        let blobs_dir = self.store_dir.join("blobs");
        let trash_dir = blobs_dir.join(".trash");
        let cas_dir = blobs_dir.join("cas");
        let shard_dir = cas_dir.join(&digest[..2]);
        let target_path = shard_dir.join(&digest);

        ensure_real_dir_0700(&blobs_dir, true, |d| self.hooks.sync_dir(d))?;
        ensure_real_dir_0700(&trash_dir, true, |d| self.hooks.sync_dir(d))?;
        ensure_real_dir_0700(&cas_dir, true, |d| self.hooks.sync_dir(d))?;
        ensure_real_dir_0700(&shard_dir, true, |d| self.hooks.sync_dir(d))?;

        // Step 1: Same-filesystem staging in blobs/.tmp-<uuid> (0600) + sync_fd + close.
        let tmp_path = blobs_dir.join(format!(".tmp-{}", new_uuidv4()));
        write_file_exclusive_and_sync_with(&tmp_path, data, 0o600, |fd| self.hooks.sync_fd(fd))?;

        // Step 2: Create-only link() with full durability barriers on BOTH link and EEXIST paths.
        for _attempt in 0..3 {
            match self.hooks.link(&tmp_path, &target_path) {
                Ok(()) => {
                    // New link path (F9): BOTH sync_dir(shard) AND sync_dir(blobs/cas) strictly
                    // BEFORE Step 3; retain tmp_path until after Step 3 SQLite commit succeeds!
                    self.hooks.sync_dir(&shard_dir)?;
                    self.hooks.sync_dir(&cas_dir)?;
                    return Ok(StagedCasBlob {
                        sha256: digest,
                        size_bytes: byte_len,
                        path: target_path,
                        tmp_path,
                        deduplicated: false,
                        cleaned: false,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    // EEXIST dedup path (A6): verify regular non-symlink file, exact bytes & SHA-256,
                    // then unconditionally sync_file(target) + sync_dir(shard) + sync_dir(blobs/cas).
                    let hashed = match hash_regular_file_nofollow_opt(&target_path) {
                        Ok(ReadNofollowResult::NotFound) => continue,
                        Ok(ReadNofollowResult::Found(pair)) => pair,
                        Err(err) => {
                            if err.kind == ErrorKind::CorruptStore {
                                let _ = fs::remove_file(&tmp_path);
                            }
                            return Err(err);
                        }
                    };
                    let (actual_digest, actual_len) = hashed;
                    if actual_len != byte_len || actual_digest != digest {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(FsqliteError::corrupt_store(format!(
                            "Existing CAS blob at {} failed integrity check on dedup: \
                             expected ({byte_len}, {digest}), got ({actual_len}, {actual_digest}).",
                            target_path.display()
                        )));
                    }

                    // Unconditional durability barriers BEFORE returning for Step 3 pointer commit.
                    // Preserve tmp_path as crash evidence if any barrier fails (F9).
                    self.hooks.sync_file(&target_path)?;
                    self.hooks.sync_dir(&shard_dir)?;
                    self.hooks.sync_dir(&cas_dir)?;
                    return Ok(StagedCasBlob {
                        sha256: digest,
                        size_bytes: byte_len,
                        path: target_path,
                        tmp_path,
                        deduplicated: true,
                        cleaned: false,
                    });
                }
                Err(err) => {
                    if err.raw_os_error().is_some_and(is_link_unsupported_errno) {
                        let _ = fs::remove_file(&tmp_path);
                    }
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!(
                            "Create-only link({}, {}) failed",
                            tmp_path.display(),
                            target_path.display()
                        ),
                    ));
                }
            }
        }

        Err(FsqliteError::io_error(format!(
            "Repeated EEXIST/ENOENT race while linking CAS blob {}.",
            target_path.display()
        )))
    }

    /// Stage & durably publish `data`, commit SQLite pointer via `store.write()`, then unlink temp.
    pub fn put_and_commit<T, F>(
        &self,
        store: &LocalStore,
        data: &[u8],
        bump_revision: bool,
        commit_fn: F,
    ) -> Result<(String, T)>
    where
        F: FnOnce(&mut Tx<'_>, &str) -> Result<T>,
    {
        if store.store_id() != self.descriptor.store_id
            || store.blobs_mode() != "cas"
            || store.durability() != "authoritative"
        {
            return Err(FsqliteError::invalid_argument(
                "CasBlobs.put_and_commit requires a matching authoritative blobs_mode='cas' LocalStore.",
            ));
        }

        let mut staged = self.put_staged(data)?;
        let write_opts = WriteOptions {
            bump_revision,
            acquire_deadline_ms: None,
        };
        let result = match store.write_with_options(write_opts, |tx| commit_fn(tx, &staged.sha256))
        {
            Ok(res) => res,
            Err(err) => {
                // Indeterminate durability outcome: preserve blobs/.tmp-<uuid> as evidence (F9).
                if !matches!(
                    err.kind,
                    ErrorKind::IoError | ErrorKind::CommitOutcomeUnknown
                ) {
                    let _ = staged.cleanup_temp();
                }
                return Err(err);
            }
        };

        // Unlink blobs/.tmp-<uuid> strictly AFTER Step 3 SQLite commit succeeded (A5/F9).
        staged.cleanup_temp()?;
        Ok((staged.sha256, result))
    }

    /// Return `Ok(true)` iff `blobs/cas/<h[0:2]>/<sha256>` exists as a regular non-symlink file.
    pub fn exists(&self, sha256: &str) -> Result<bool> {
        let target = self.path_for(sha256)?;
        match fs::symlink_metadata(&target) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(FsqliteError::from_io_error(
                err,
                format!("Failed to lstat {}", target.display()),
            )),
            Ok(meta) => Ok(meta.file_type().is_file() && !meta.file_type().is_symlink()),
        }
    }

    /// Read CAS blob via `O_NOFOLLOW`; verifies SHA-256 when `verify == true`.
    pub fn get(&self, sha256: &str, verify: bool) -> Result<Vec<u8>> {
        let digest = validate_sha256_hex(sha256)?;
        let target = self
            .store_dir
            .join("blobs")
            .join("cas")
            .join(&digest[..2])
            .join(digest);
        let data = match read_regular_file_nofollow_opt(&target)? {
            ReadNofollowResult::Found(bytes) => bytes,
            ReadNofollowResult::NotFound => {
                return Err(FsqliteError::from_errno(
                    libc::ENOENT,
                    format!("CAS blob not found: {}", target.display()),
                ));
            }
        };
        if verify {
            let actual = sha256_hex(&data);
            if actual != digest {
                return Err(FsqliteError::corrupt_store(format!(
                    "CAS blob SHA-256 mismatch for {}: expected {digest}, got {actual}.",
                    target.display()
                )));
            }
        }
        Ok(data)
    }
}

// ---------------------------------------------------------------------------
// 3. ProjectionManifest (fsqlite_source_manifest)
// ---------------------------------------------------------------------------

/// Encode an unsigned 64-bit integer `[0, u64::MAX]` to an exact 8-byte big-endian array (`F8`).
#[must_use]
pub const fn encode_u64_be(value: u64) -> [u8; 8] {
    value.to_be_bytes()
}

/// Decode an exact 8-byte big-endian `BLOB` into an unsigned 64-bit integer `[0, u64::MAX]` (`F8`).
pub fn decode_u64_be(raw: &[u8]) -> Result<u64> {
    if raw.len() != 8 {
        return Err(FsqliteError::invalid_argument(format!(
            "Expected exactly 8 bytes for big-endian u64 decode, got {} bytes.",
            raw.len()
        )));
    }
    let mut arr = [0_u8; 8];
    arr.copy_from_slice(raw);
    Ok(u64::from_be_bytes(arr))
}

fn canonicalize_allowing_nonexistent_tail(path: &Path) -> Result<PathBuf> {
    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        match fs::canonicalize(&cur) {
            Ok(mut resolved) => {
                for seg in tail.into_iter().rev() {
                    resolved.push(seg);
                }
                return Ok(resolved);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to resolve realpath for {}", path.display()),
                    ));
                };
                let Some(parent) = cur.parent() else {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to resolve realpath for {}", path.display()),
                    ));
                };
                if parent == cur {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to resolve realpath for {}", path.display()),
                    ));
                }
                tail.push(name.to_os_string());
                cur = parent.to_path_buf();
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to resolve realpath for {}", cur.display()),
                ));
            }
        }
    }
}

/// Normalize `file_path` relative to `source_root` as a safe POSIX `/`-separated path.
///
/// Rejects leading `/`, `..`, `.`, backslashes, NUL bytes, paths outside `source_root`,
/// and symlinks (unless `follow_symlinks == true`, in which case escaping symlinks are still
/// rejected).
pub fn normalize_rel_path(
    source_root: &Path,
    file_path: &Path,
    follow_symlinks: bool,
) -> Result<String> {
    use std::os::unix::ffi::OsStrExt;
    if source_root.as_os_str().as_bytes().contains(&0)
        || file_path.as_os_str().as_bytes().contains(&0)
    {
        return Err(FsqliteError::invalid_argument(
            "NUL byte is forbidden in source_root or file_path.",
        ));
    }
    let raw_file = file_path.to_string_lossy();
    if raw_file.is_empty() {
        return Err(FsqliteError::invalid_argument(
            "file_path must be non-empty.",
        ));
    }

    let root_abs = absolutize_path(source_root)?;
    let root_real = canonicalize_allowing_nonexistent_tail(&root_abs)?;

    if file_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(FsqliteError::invalid_argument(format!(
            "Parent traversal ('..') is forbidden in file_path: {raw_file:?}."
        )));
    }

    let parts: Vec<String> = if file_path.is_absolute() {
        if raw_file.contains('\\') {
            return Err(FsqliteError::invalid_argument(format!(
                "Backslash separator is forbidden in file_path: {raw_file:?}."
            )));
        }
        let rel = file_path
            .strip_prefix(&root_abs)
            .or_else(|_| file_path.strip_prefix(&root_real))
            .map_err(|_| {
                FsqliteError::invalid_argument(format!(
                    "Path {raw_file:?} is outside source_root {} (leading '/' rejected).",
                    source_root.display()
                ))
            })?;
        let mut segs = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(os) => segs.push(os.to_string_lossy().into_owned()),
                _ => {
                    return Err(FsqliteError::invalid_argument(format!(
                        "Unsupported path component in {raw_file:?}."
                    )));
                }
            }
        }
        segs
    } else {
        if raw_file.starts_with('/') || raw_file.starts_with('\\') || raw_file.contains('\\') {
            return Err(FsqliteError::invalid_argument(format!(
                "Relative path {raw_file:?} must use POSIX '/' separators with no leading slash."
            )));
        }
        let raw_parts: Vec<&str> = raw_file.split('/').collect();
        if raw_parts
            .iter()
            .any(|&s| s.is_empty() || s == "." || s == "..")
        {
            return Err(FsqliteError::invalid_argument(format!(
                "Relative path {raw_file:?} contains empty, '.', or '..' segments."
            )));
        }
        raw_parts.into_iter().map(str::to_owned).collect()
    };

    if parts.is_empty() {
        return Err(FsqliteError::invalid_argument(
            "file_path cannot resolve to source_root itself.",
        ));
    }

    for seg in &parts {
        if !is_safe_single_segment(seg) {
            return Err(FsqliteError::invalid_argument(format!(
                "Unsafe path segment {seg:?} in {raw_file:?}."
            )));
        }
    }

    // Walk each component under root_real via lstat() to reject symlinks / escapes.
    let mut cur = root_real.clone();
    for seg in &parts {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to lstat {}", cur.display()),
                ));
            }
        };
        if meta.file_type().is_symlink() {
            if !follow_symlinks {
                return Err(FsqliteError::invalid_argument(format!(
                    "Symlink component rejected with follow_symlinks=false: {}",
                    cur.display()
                )));
            }
            let target_real = canonicalize_allowing_nonexistent_tail(&cur)?;
            if !target_real.starts_with(&root_real) {
                return Err(FsqliteError::invalid_argument(format!(
                    "Symlink {} escapes source_root {}.",
                    cur.display(),
                    root_real.display()
                )));
            }
        }
    }

    // Final realpath containment check.
    let mut full = root_real.clone();
    for seg in &parts {
        full.push(seg);
    }
    let final_real = canonicalize_allowing_nonexistent_tail(&full)?;
    if final_real == root_real || !final_real.starts_with(&root_real) {
        return Err(FsqliteError::invalid_argument(format!(
            "Path {raw_file:?} escapes source_root {}.",
            root_real.display()
        )));
    }

    Ok(parts.join("/"))
}

/// Lossless row stored in `fsqlite_source_manifest` (`F8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub rel_path: String,
    pub dev: u64,
    pub ino: u64,
    pub ctime_ns: i64,
    pub size_bytes: i64,
    pub mtime_ns: i64,
    pub content_sha256: String,
    pub indexed_at: String,
    pub racy: i64,
}

/// Summary metrics returned by [`ProjectionManifest::sync_tree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncStats {
    pub scanned: usize,
    pub indexed: usize,
    pub skipped: usize,
    pub deleted: usize,
    pub racy: usize,
    pub retries: usize,
    pub skipped_symlinks: usize,
}

/// Options controlling [`ProjectionManifest::sync_tree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTreeOptions {
    pub probe_dir: Option<PathBuf>,
    pub probe_source_clock: bool,
    pub clock_granularity_ns: i64,
    pub max_retries: u32,
    pub follow_symlinks: bool,
    pub bump_revision: bool,
}

impl Default for SyncTreeOptions {
    fn default() -> Self {
        Self {
            probe_dir: None,
            probe_source_clock: true,
            clock_granularity_ns: DEFAULT_CLOCK_GRANULARITY_NS,
            max_retries: DEFAULT_MAX_FILE_RETRIES,
            follow_symlinks: false,
            bump_revision: true,
        }
    }
}

type OnDeleteHook<'a> = Box<dyn FnMut(&mut Tx<'_>, &str) -> Result<()> + 'a>;
type ClockSamplerHook<'a> = Box<dyn FnMut(u64) -> Result<Option<i64>> + 'a>;
type AfterReadHook<'a> = Box<dyn FnMut(&str, u32) + 'a>;

/// Optional callbacks and test hooks for [`ProjectionManifest::sync_tree_with_hooks`].
#[derive(Default)]
pub struct SyncTreeHooks<'a> {
    pub on_delete: Option<OnDeleteHook<'a>>,
    pub clock_sampler: Option<ClockSamplerHook<'a>>,
    pub after_read_hook: Option<AfterReadHook<'a>>,
}

impl fmt::Debug for SyncTreeHooks<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncTreeHooks")
            .field("on_delete", &self.on_delete.is_some())
            .field("clock_sampler", &self.clock_sampler.is_some())
            .field("after_read_hook", &self.after_read_hook.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatTuple {
    dev: u64,
    ino: u64,
    ctime_ns: i64,
    size_u64: u64,
    mtime_ns: i64,
}

fn stat_tuple_from_meta(meta: &Metadata) -> StatTuple {
    let ctime_ns = meta
        .ctime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.ctime_nsec());
    let mtime_ns = meta
        .mtime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec());
    StatTuple {
        dev: meta.dev(),
        ino: meta.ino(),
        ctime_ns,
        size_u64: meta.size(),
        mtime_ns,
    }
}

#[derive(Debug, Clone, Copy)]
struct EncodedIdentity {
    dev_blob: [u8; 8],
    ino_blob: [u8; 8],
    ctime_ns: i64,
    size_bytes: i64,
    mtime_ns: i64,
    lossless: bool,
}

fn encode_stat_identity(st: StatTuple) -> EncodedIdentity {
    if let Ok(size_bytes) = i64::try_from(st.size_u64) {
        EncodedIdentity {
            dev_blob: encode_u64_be(st.dev),
            ino_blob: encode_u64_be(st.ino),
            ctime_ns: st.ctime_ns,
            size_bytes,
            mtime_ns: st.mtime_ns,
            lossless: true,
        }
    } else {
        EncodedIdentity {
            dev_blob: [0_u8; 8],
            ino_blob: [0_u8; 8],
            ctime_ns: 0,
            size_bytes: 0,
            mtime_ns: 0,
            lossless: false,
        }
    }
}

/// Sample verified source-filesystem clock via ephemeral probe file ONLY if on `expected_dev` (`F7`).
fn probe_directory_clock_ns(probe_dir: &Path, expected_dev: u64) -> Option<i64> {
    let dir_meta = fs::metadata(probe_dir).ok()?;
    if !dir_meta.is_dir() || dir_meta.dev() != expected_dev {
        return None;
    }
    let probe_path = probe_dir.join(format!("{CLOCK_PROBE_PREFIX}{}", new_uuidv4()));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&probe_path)
        .ok()?;
    struct ProbeGuard(PathBuf);
    impl Drop for ProbeGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _guard = ProbeGuard(probe_path);

    let meta = file.metadata().ok()?;
    if meta.dev() != expected_dev {
        return None;
    }
    let mtime_ns = meta
        .mtime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec());
    drop(file);
    Some(mtime_ns)
}

fn sample_verified_source_clock_ns(
    source_dev: u64,
    source_root: &Path,
    options: &SyncTreeOptions,
    clock_sampler: &mut Option<ClockSamplerHook<'_>>,
) -> Result<Option<i64>> {
    if let Some(sampler) = clock_sampler.as_mut() {
        return sampler(source_dev);
    }
    if let Some(probe_dir) = &options.probe_dir {
        return Ok(probe_directory_clock_ns(probe_dir, source_dev));
    }
    if options.probe_source_clock {
        return Ok(probe_directory_clock_ns(source_root, source_dev));
    }
    Ok(None)
}

#[derive(Debug, Clone)]
struct RawManifestRow {
    dev_blob: [u8; 8],
    ino_blob: [u8; 8],
    ctime_ns: i64,
    size_bytes: i64,
    mtime_ns: i64,
    racy: i64,
}

struct PendingIndexRecord {
    rel_path: String,
    identity: EncodedIdentity,
    content_sha256: String,
    racy: i64,
    data: Vec<u8>,
    indexed_at: String,
}

type DiscoveredSourceFile = (String, PathBuf, Metadata);

fn walk_source_tree(
    source_root: &Path,
    follow_symlinks: bool,
) -> Result<(Vec<DiscoveredSourceFile>, usize)> {
    let mut files = Vec::new();
    let mut skipped_symlinks = 0usize;
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();

    let root_meta = fs::metadata(source_root).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to stat source_root {}", source_root.display()),
        )
    })?;
    visited_dirs.insert((root_meta.dev(), root_meta.ino()));

    fn visit_dir(
        source_root: &Path,
        current_dir: &Path,
        follow_symlinks: bool,
        visited_dirs: &mut HashSet<(u64, u64)>,
        files: &mut Vec<DiscoveredSourceFile>,
        skipped_symlinks: &mut usize,
    ) -> Result<()> {
        let rd = fs::read_dir(current_dir).map_err(|err| {
            FsqliteError::from_io_error(err, format!("Failed to list {}", current_dir.display()))
        })?;
        let mut names = Vec::new();
        for item in rd {
            match item {
                Ok(ent) => names.push(ent.file_name().to_string_lossy().into_owned()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!(
                            "Failed reading directory entry in {}",
                            current_dir.display()
                        ),
                    ));
                }
            }
        }
        names.sort();

        for name in names {
            if name.starts_with(CLOCK_PROBE_PREFIX) {
                continue;
            }
            let entry_path = current_dir.join(&name);
            let lmeta = match fs::symlink_metadata(&entry_path) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to lstat {}", entry_path.display()),
                    ));
                }
            };

            let meta = if lmeta.file_type().is_symlink() {
                if !follow_symlinks {
                    *skipped_symlinks += 1;
                    continue;
                }
                let followed = match fs::metadata(&entry_path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(FsqliteError::from_io_error(
                            err,
                            format!("Failed to stat symlink {}", entry_path.display()),
                        ));
                    }
                };
                let target_real = fs::canonicalize(&entry_path).map_err(|err| {
                    FsqliteError::from_io_error(
                        err,
                        format!("Failed to resolve symlink {}", entry_path.display()),
                    )
                })?;
                if !target_real.starts_with(source_root) {
                    *skipped_symlinks += 1;
                    continue;
                }
                followed
            } else {
                lmeta
            };

            if meta.is_dir() {
                let dir_key = (meta.dev(), meta.ino());
                if visited_dirs.insert(dir_key) {
                    visit_dir(
                        source_root,
                        &entry_path,
                        follow_symlinks,
                        visited_dirs,
                        files,
                        skipped_symlinks,
                    )?;
                }
            } else if meta.is_file() {
                let rel_path = normalize_rel_path(source_root, &entry_path, follow_symlinks)?;
                files.push((rel_path, entry_path, meta));
            }
        }
        Ok(())
    }

    visit_dir(
        source_root,
        source_root,
        follow_symlinks,
        &mut visited_dirs,
        &mut files,
        &mut skipped_symlinks,
    )?;
    Ok((files, skipped_symlinks))
}

#[allow(clippy::too_many_arguments)]
fn read_stable_file(
    rel_path: &str,
    file_path: &Path,
    source_root: &Path,
    options: &SyncTreeOptions,
    initial_dev_clocks: &mut HashMap<u64, Option<i64>>,
    clock_sampler: &mut Option<ClockSamplerHook<'_>>,
    after_read_hook: &mut Option<AfterReadHook<'_>>,
) -> Result<(Option<PendingIndexRecord>, usize)> {
    let mut retries = 0usize;

    for attempt in 0..=options.max_retries {
        let st1_res = if options.follow_symlinks {
            fs::metadata(file_path)
        } else {
            fs::symlink_metadata(file_path)
        };
        let st1 = match st1_res {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((None, retries)),
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to stat {}", file_path.display()),
                ));
            }
        };

        if !options.follow_symlinks && st1.file_type().is_symlink() {
            return Err(FsqliteError::invalid_argument(format!(
                "Refusing to index symlink source file: {}",
                file_path.display()
            )));
        }
        if !st1.file_type().is_file() {
            return Err(FsqliteError::invalid_argument(format!(
                "Refusing to index non-regular source file: {}",
                file_path.display()
            )));
        }

        // Verified pre-read source-clock lower bound STRICTLY BEFORE reading (F7).
        let dev = st1.dev();
        let source_now_ns = if attempt == 0 && initial_dev_clocks.contains_key(&dev) {
            initial_dev_clocks[&dev]
        } else {
            let sampled =
                sample_verified_source_clock_ns(dev, source_root, options, clock_sampler)?;
            if attempt == 0 {
                initial_dev_clocks.insert(dev, sampled);
            }
            sampled
        };

        let tuple1 = stat_tuple_from_meta(&st1);

        let mut open_opts = OpenOptions::new();
        open_opts.read(true);
        if !options.follow_symlinks {
            open_opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match open_opts.open(file_path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if attempt < options.max_retries {
                    retries += 1;
                }
                continue;
            }
            Err(err)
                if !options.follow_symlinks
                    && matches!(err.raw_os_error(), Some(libc::ELOOP | libc::EISDIR)) =>
            {
                return Err(FsqliteError::invalid_argument(format!(
                    "Refusing to open symlink or directory source file: {}",
                    file_path.display()
                )));
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to open {}", file_path.display()),
                ));
            }
        };

        let fst1 = file.metadata().map_err(|err| {
            FsqliteError::from_io_error(err, format!("Failed to fstat {}", file_path.display()))
        })?;
        if !fst1.file_type().is_file() {
            return Err(FsqliteError::invalid_argument(format!(
                "Source file is not a regular file: {}",
                file_path.display()
            )));
        }
        if stat_tuple_from_meta(&fst1) != tuple1 {
            drop(file);
            if attempt < options.max_retries {
                retries += 1;
            }
            continue;
        }

        let mut data = Vec::with_capacity(usize::try_from(fst1.size()).unwrap_or(0));
        let mut hasher = Sha256::new();
        let mut buf = [0_u8; READ_CHUNK_BYTES];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    data.extend_from_slice(&buf[..n]);
                    hasher.update(&buf[..n]);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to read {}", file_path.display()),
                    ));
                }
            }
        }

        if let Some(hook) = after_read_hook.as_mut() {
            hook(rel_path, attempt);
        }

        let fst2 = file.metadata().map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!("Failed post-read fstat {}", file_path.display()),
            )
        })?;
        drop(file);

        let st2_res = if options.follow_symlinks {
            fs::metadata(file_path)
        } else {
            fs::symlink_metadata(file_path)
        };
        let st2 = match st2_res {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if attempt < options.max_retries {
                    retries += 1;
                }
                continue;
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed post-read stat {}", file_path.display()),
                ));
            }
        };

        if !options.follow_symlinks && st2.file_type().is_symlink() {
            return Err(FsqliteError::invalid_argument(format!(
                "Source file became symlink during read: {}",
                file_path.display()
            )));
        }

        let tuple_fst2 = stat_tuple_from_meta(&fst2);
        let tuple2 = stat_tuple_from_meta(&st2);
        if tuple1 == tuple_fst2 && tuple1 == tuple2 && (data.len() as u64) == st2.size() {
            let identity = encode_stat_identity(tuple2);
            let racy = if identity.lossless
                && let Some(now_ns) = source_now_ns
                && (i128::from(now_ns) - i128::from(identity.mtime_ns.max(identity.ctime_ns)))
                    > i128::from(options.clock_granularity_ns)
            {
                0
            } else {
                1
            };

            return Ok((
                Some(PendingIndexRecord {
                    rel_path: rel_path.to_owned(),
                    identity,
                    content_sha256: format_sha256_bytes(&hasher.finalize()),
                    racy,
                    data,
                    indexed_at: utc_now_iso(),
                }),
                retries,
            ));
        }

        if attempt < options.max_retries {
            retries += 1;
        }
    }

    Err(FsqliteError::write_conflict(format!(
        "Source file {rel_path:?} changed concurrently and remained unstable after {} retries.",
        options.max_retries
    ))
    .with_detail("rel_path", Value::String(rel_path.to_owned()))
    .with_detail("max_retries", Value::Number(options.max_retries.into())))
}

fn manifest_entry_from_row(row: &[SqlValue]) -> Result<ManifestEntry> {
    if row.len() < 9 {
        return Err(FsqliteError::corrupt_store(
            "fsqlite_source_manifest row has fewer than 9 columns.",
        ));
    }
    let SqlValue::Text(rel_path) = &row[0] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.rel_path.",
        ));
    };
    let SqlValue::Blob(dev_raw) = &row[1] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.dev (expected 8-byte BLOB).",
        ));
    };
    let SqlValue::Blob(ino_raw) = &row[2] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.ino (expected 8-byte BLOB).",
        ));
    };
    let SqlValue::Integer(ctime_ns) = row[3] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.ctime_ns.",
        ));
    };
    let SqlValue::Integer(size_bytes) = row[4] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.size_bytes.",
        ));
    };
    let SqlValue::Integer(mtime_ns) = row[5] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.mtime_ns.",
        ));
    };
    let SqlValue::Text(content_sha256) = &row[6] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.content_sha256.",
        ));
    };
    let SqlValue::Text(indexed_at) = &row[7] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.indexed_at.",
        ));
    };
    let SqlValue::Integer(racy) = row[8] else {
        return Err(FsqliteError::corrupt_store(
            "Invalid fsqlite_source_manifest.racy.",
        ));
    };

    Ok(ManifestEntry {
        rel_path: rel_path.clone(),
        dev: decode_u64_be(dev_raw)?,
        ino: decode_u64_be(ino_raw)?,
        ctime_ns,
        size_bytes,
        mtime_ns,
        content_sha256: content_sha256.clone(),
        indexed_at: indexed_at.clone(),
        racy,
    })
}

/// Derived-index manifest coordinator for `fsqlite_source_manifest`
/// (`A27`, `C16`, `E9`, `F7`, `F8`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ProjectionManifest;

impl ProjectionManifest {
    pub const SCHEMA_DDL: &'static str = FSQLITE_SOURCE_MANIFEST_DDL;

    #[must_use]
    pub const fn encode_u64_be(value: u64) -> [u8; 8] {
        encode_u64_be(value)
    }

    pub fn decode_u64_be(raw: &[u8]) -> Result<u64> {
        decode_u64_be(raw)
    }

    pub fn normalize_rel_path(
        source_root: &Path,
        file_path: &Path,
        follow_symlinks: bool,
    ) -> Result<String> {
        normalize_rel_path(source_root, file_path, follow_symlinks)
    }

    /// Create `fsqlite_source_manifest` table if it does not yet exist.
    pub fn ensure_schema(tx: &mut Tx<'_>) -> Result<()> {
        tx.execute(FSQLITE_SOURCE_MANIFEST_DDL, [])?;
        Ok(())
    }

    /// Insert or update a lossless [`ManifestEntry`] in `fsqlite_source_manifest`.
    pub fn upsert_entry(tx: &mut Tx<'_>, entry: &ManifestEntry) -> Result<()> {
        validate_sha256_hex(&entry.content_sha256)?;
        if entry.racy != 0 && entry.racy != 1 {
            return Err(FsqliteError::invalid_argument(format!(
                "racy must be 0 or 1, got {}.",
                entry.racy
            )));
        }
        if entry.size_bytes < 0 {
            return Err(FsqliteError::invalid_argument(format!(
                "size_bytes must be >= 0, got {}.",
                entry.size_bytes
            )));
        }
        let dev_blob = encode_u64_be(entry.dev);
        let ino_blob = encode_u64_be(entry.ino);
        tx.execute(FSQLITE_SOURCE_MANIFEST_DDL, [])?;
        tx.execute(
            "INSERT INTO fsqlite_source_manifest (\
             rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, content_sha256, indexed_at, racy\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
             ON CONFLICT(rel_path) DO UPDATE SET \
             dev = excluded.dev, \
             ino = excluded.ino, \
             ctime_ns = excluded.ctime_ns, \
             size_bytes = excluded.size_bytes, \
             mtime_ns = excluded.mtime_ns, \
             content_sha256 = excluded.content_sha256, \
             indexed_at = excluded.indexed_at, \
             racy = excluded.racy;",
            rusqlite::params![
                entry.rel_path.as_str(),
                dev_blob.as_slice(),
                ino_blob.as_slice(),
                entry.ctime_ns,
                entry.size_bytes,
                entry.mtime_ns,
                entry.content_sha256.as_str(),
                entry.indexed_at.as_str(),
                entry.racy,
            ],
        )?;
        Ok(())
    }

    /// Fetch a single lossless [`ManifestEntry`] via [`ReadTx`], or `None` if absent.
    pub fn get_entry_read(tx: &mut ReadTx<'_>, rel_path: &str) -> Result<Option<ManifestEntry>> {
        let Some(row) = tx.query_row(
            "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, \
             content_sha256, indexed_at, racy \
             FROM fsqlite_source_manifest WHERE rel_path = ?1;",
            [rel_path],
        )?
        else {
            return Ok(None);
        };
        Ok(Some(manifest_entry_from_row(&row)?))
    }

    /// Fetch a single lossless [`ManifestEntry`] via [`Tx`], or `None` if absent.
    pub fn get_entry_tx(tx: &mut Tx<'_>, rel_path: &str) -> Result<Option<ManifestEntry>> {
        let Some(row) = tx.query_row(
            "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, \
             content_sha256, indexed_at, racy \
             FROM fsqlite_source_manifest WHERE rel_path = ?1;",
            [rel_path],
        )?
        else {
            return Ok(None);
        };
        Ok(Some(manifest_entry_from_row(&row)?))
    }

    /// Return all lossless [`ManifestEntry`] rows ordered by `rel_path` via [`ReadTx`].
    pub fn list_entries_read(tx: &mut ReadTx<'_>) -> Result<Vec<ManifestEntry>> {
        let rows = tx.query_rows(
            "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, \
             content_sha256, indexed_at, racy \
             FROM fsqlite_source_manifest ORDER BY rel_path ASC;",
            [],
        )?;
        rows.iter().map(|r| manifest_entry_from_row(r)).collect()
    }

    /// Return all lossless [`ManifestEntry`] rows ordered by `rel_path` via [`Tx`].
    pub fn list_entries_tx(tx: &mut Tx<'_>) -> Result<Vec<ManifestEntry>> {
        let rows = tx.query_rows(
            "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, \
             content_sha256, indexed_at, racy \
             FROM fsqlite_source_manifest ORDER BY rel_path ASC;",
            [],
        )?;
        rows.iter().map(|r| manifest_entry_from_row(r)).collect()
    }

    /// Synchronize `source_root` into `store`'s `fsqlite_source_manifest` and derived tables.
    pub fn sync_tree<F>(
        store: &LocalStore,
        source_root: &Path,
        options: SyncTreeOptions,
        index_fn: F,
    ) -> Result<SyncStats>
    where
        F: FnMut(&mut Tx<'_>, &str, &[u8], &str) -> Result<()>,
    {
        Self::sync_tree_with_hooks(
            store,
            source_root,
            options,
            SyncTreeHooks::default(),
            index_fn,
        )
    }

    /// Synchronize `source_root` with optional delete handler, clock sampler, and stability hooks.
    pub fn sync_tree_with_hooks<F>(
        store: &LocalStore,
        source_root: &Path,
        options: SyncTreeOptions,
        mut hooks: SyncTreeHooks<'_>,
        mut index_fn: F,
    ) -> Result<SyncStats>
    where
        F: FnMut(&mut Tx<'_>, &str, &[u8], &str) -> Result<()>,
    {
        if options.clock_granularity_ns < 0 {
            return Err(FsqliteError::invalid_argument(format!(
                "clock_granularity_ns must be non-negative, got {}.",
                options.clock_granularity_ns
            )));
        }

        let root_meta = fs::metadata(source_root).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                FsqliteError::invalid_argument(format!(
                    "source_root does not exist: {}",
                    source_root.display()
                ))
            } else {
                FsqliteError::from_io_error(
                    err,
                    format!("Failed to stat source_root {}", source_root.display()),
                )
            }
        })?;
        if !root_meta.is_dir() {
            return Err(FsqliteError::invalid_argument(format!(
                "source_root is not a directory: {}",
                source_root.display()
            )));
        }
        let root_real = fs::canonicalize(source_root).map_err(|err| {
            FsqliteError::from_io_error(
                err,
                format!("Failed to resolve source_root {}", source_root.display()),
            )
        })?;

        // 1. Load existing manifest rows in a read transaction (outside write lock).
        let (table_exists, existing): (bool, HashMap<String, RawManifestRow>) =
            store.read(|rtx| {
                let tbl = rtx.query_row(
                    "SELECT name FROM sqlite_master \
                     WHERE type = 'table' AND name = 'fsqlite_source_manifest';",
                    [],
                )?;
                if tbl.is_none() {
                    return Ok((false, HashMap::new()));
                }
                let rows = rtx.query_rows(
                    "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, racy \
                     FROM fsqlite_source_manifest;",
                    [],
                )?;
                let mut map = HashMap::with_capacity(rows.len());
                for r in rows {
                    if r.len() >= 7
                        && let (
                            SqlValue::Text(rel),
                            SqlValue::Blob(dev_b),
                            SqlValue::Blob(ino_b),
                            SqlValue::Integer(ctime_ns),
                            SqlValue::Integer(size_bytes),
                            SqlValue::Integer(mtime_ns),
                            SqlValue::Integer(racy),
                        ) = (&r[0], &r[1], &r[2], &r[3], &r[4], &r[5], &r[6])
                        && dev_b.len() == 8
                        && ino_b.len() == 8
                    {
                        let mut dev_blob = [0_u8; 8];
                        dev_blob.copy_from_slice(dev_b);
                        let mut ino_blob = [0_u8; 8];
                        ino_blob.copy_from_slice(ino_b);
                        map.insert(
                            rel.clone(),
                            RawManifestRow {
                                dev_blob,
                                ino_blob,
                                ctime_ns: *ctime_ns,
                                size_bytes: *size_bytes,
                                mtime_ns: *mtime_ns,
                                racy: *racy,
                            },
                        );
                    }
                }
                Ok((true, map))
            })?;

        // 2. Deterministically walk source_root (no-follow symlinks by default).
        let (discovered, skipped_symlinks) = walk_source_tree(&root_real, options.follow_symlinks)?;

        // 3. Evaluate lossless 5-tuple + racy + verified pre-read source clock per device.
        let mut dev_clocks: HashMap<u64, Option<i64>> = HashMap::new();
        let mut present_rel_paths: HashSet<String> = HashSet::new();
        let mut pending_updates: Vec<PendingIndexRecord> = Vec::new();
        let mut skipped_count = 0usize;
        let mut total_retries = 0usize;
        let mut racy_count = 0usize;

        for (rel_path, entry_path, meta) in discovered {
            let dev = meta.dev();
            if let std::collections::hash_map::Entry::Vacant(e) = dev_clocks.entry(dev) {
                let sampled = sample_verified_source_clock_ns(
                    dev,
                    &root_real,
                    &options,
                    &mut hooks.clock_sampler,
                )?;
                e.insert(sampled);
            }
            let source_now_ns = dev_clocks[&dev];
            let identity = encode_stat_identity(stat_tuple_from_meta(&meta));
            let prev = existing.get(&rel_path);

            let can_skip = prev.is_some_and(|p| {
                p.racy == 0
                    && identity.lossless
                    && p.dev_blob == identity.dev_blob
                    && p.ino_blob == identity.ino_blob
                    && p.ctime_ns == identity.ctime_ns
                    && p.size_bytes == identity.size_bytes
                    && p.mtime_ns == identity.mtime_ns
                    && source_now_ns.is_some_and(|now_ns| {
                        (i128::from(now_ns) - i128::from(identity.mtime_ns.max(identity.ctime_ns)))
                            > i128::from(options.clock_granularity_ns)
                    })
            });
            if can_skip {
                present_rel_paths.insert(rel_path);
                skipped_count += 1;
                continue;
            }

            let (rec_opt, file_retries) = read_stable_file(
                &rel_path,
                &entry_path,
                &root_real,
                &options,
                &mut dev_clocks,
                &mut hooks.clock_sampler,
                &mut hooks.after_read_hook,
            )?;
            total_retries += file_retries;
            let Some(record) = rec_opt else {
                continue;
            };
            present_rel_paths.insert(rel_path);
            if record.racy == 1 {
                racy_count += 1;
            }
            pending_updates.push(record);
        }

        let mut deleted_rel_paths: Vec<String> = existing
            .keys()
            .filter(|k| !present_rel_paths.contains(*k))
            .cloned()
            .collect();
        deleted_rel_paths.sort();

        // 4. Atomically commit derived updates, manifest upserts, and deletions in ONE write tx.
        if !table_exists || !pending_updates.is_empty() || !deleted_rel_paths.is_empty() {
            let write_opts = WriteOptions {
                bump_revision: options.bump_revision,
                acquire_deadline_ms: None,
            };
            let mut on_delete = hooks.on_delete;
            store.write_with_options(write_opts, |tx| {
                tx.execute(FSQLITE_SOURCE_MANIFEST_DDL, [])?;
                for rec in &pending_updates {
                    index_fn(tx, &rec.rel_path, &rec.data, &rec.content_sha256)?;
                    tx.execute(
                        "INSERT INTO fsqlite_source_manifest (\
                         rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, \
                         content_sha256, indexed_at, racy\
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                         ON CONFLICT(rel_path) DO UPDATE SET \
                         dev = excluded.dev, \
                         ino = excluded.ino, \
                         ctime_ns = excluded.ctime_ns, \
                         size_bytes = excluded.size_bytes, \
                         mtime_ns = excluded.mtime_ns, \
                         content_sha256 = excluded.content_sha256, \
                         indexed_at = excluded.indexed_at, \
                         racy = excluded.racy;",
                        rusqlite::params![
                            rec.rel_path.as_str(),
                            rec.identity.dev_blob.as_slice(),
                            rec.identity.ino_blob.as_slice(),
                            rec.identity.ctime_ns,
                            rec.identity.size_bytes,
                            rec.identity.mtime_ns,
                            rec.content_sha256.as_str(),
                            rec.indexed_at.as_str(),
                            rec.racy,
                        ],
                    )?;
                }
                for rel in &deleted_rel_paths {
                    if let Some(cb) = on_delete.as_mut() {
                        cb(tx, rel)?;
                    }
                    tx.execute(
                        "DELETE FROM fsqlite_source_manifest WHERE rel_path = ?1;",
                        [rel.as_str()],
                    )?;
                }
                Ok(())
            })?;
        }

        Ok(SyncStats {
            scanned: present_rel_paths.len(),
            indexed: pending_updates.len(),
            skipped: skipped_count,
            deleted: deleted_rel_paths.len(),
            racy: racy_count,
            retries: total_retries,
            skipped_symlinks,
        })
    }
}
