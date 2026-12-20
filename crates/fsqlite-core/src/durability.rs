//! POSIX and Apple/Darwin durability barriers, `F9` create-only publication, and filesystem clock.
//!
//! Implements `docs/format-spec.md#durability-barriers-contract` and
//! `docs/format-spec.md#filesystem-clock-fs_now--fs_now_ms`.

use std::ffi::CString;
use std::fs;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::errors::{FsqliteError, Result};
use crate::json_strict::{is_safe_single_segment, new_uuidv4, stat_mtime_ns};

/// macOS `fcntl` command `F_FULLFSYNC` (`51`).
pub const DARWIN_F_FULLFSYNC: libc::c_int = 51;
/// macOS `fcntl` command `F_BARRIERFSYNC` (`85`).
pub const DARWIN_F_BARRIERFSYNC: libc::c_int = 85;

#[cfg(target_os = "macos")]
const _: () = assert!(DARWIN_F_FULLFSYNC == libc::F_FULLFSYNC);

/// The ONLY four Darwin errnos permitted to fall back down the durability ladder.
pub const DARWIN_FALLBACK_ERRNOS: [i32; 4] =
    [libc::ENOTSUP, libc::EOPNOTSUPP, libc::EINVAL, libc::ENOTTY];

/// Deterministic pre-publication `link(2)` rejection errnos where own temp cleanup is safe.
pub const LINK_UNSUPPORTED_ERRNOS: [i32; 4] =
    [libc::EOPNOTSUPP, libc::ENOTSUP, libc::ENOSYS, libc::EXDEV];

/// Platform selector for [`sync_fd_with_ops`] enabling cross-platform fault-injection tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityPlatform {
    Darwin,
    Posix,
}

impl DurabilityPlatform {
    /// Return the active compile-time durability platform.
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Darwin
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Posix
        }
    }
}

/// Return `true` iff `errno` is in the normative Darwin durability fallback set.
#[must_use]
pub fn is_darwin_fallback_errno(errno: i32) -> bool {
    DARWIN_FALLBACK_ERRNOS.contains(&errno)
}

/// Return `true` iff `errno` indicates deterministic pre-publication `link(2)` non-support.
#[must_use]
pub fn is_link_unsupported_errno(errno: i32) -> bool {
    LINK_UNSUPPORTED_ERRNOS.contains(&errno)
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        FsqliteError::invalid_argument(format!(
            "Path contains interior NUL byte: {}",
            path.display()
        ))
    })
}

fn os_fcntl(fd: RawFd, cmd: libc::c_int) -> std::io::Result<()> {
    loop {
        // SAFETY: `fd` is an open descriptor and `cmd` is a no-arg fcntl sync barrier.
        let rc = unsafe { libc::fcntl(fd, cmd) };
        if rc != -1 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn os_fsync(fd: RawFd) -> std::io::Result<()> {
    loop {
        // SAFETY: `fd` is an open descriptor.
        let rc = unsafe { libc::fsync(fd) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn close_checked(fd: RawFd, context: &str) -> Result<()> {
    // SAFETY: Caller transfers sole ownership of `fd` to `close_checked`.
    let rc = unsafe { libc::close(fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(FsqliteError::from_io_error(
            std::io::Error::last_os_error(),
            context,
        ))
    }
}

fn close_best_effort(fd: RawFd) {
    // SAFETY: Caller transfers sole ownership of `fd` on an error cleanup path.
    let _ = unsafe { libc::close(fd) };
}

/// Execute the normative durability barrier on `fd` using injectable `fcntl` and `fsync` ops.
///
/// On Darwin:
/// 1. `fcntl(fd, F_FULLFSYNC)` (`51`)
/// 2. Fall back ONLY on `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` to `fcntl(fd, F_BARRIERFSYNC)` (`85`)
/// 3. Fall back ONLY on `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` to `fsync(fd)`
/// 4. Immediately propagate `EIO`, `ENOSPC`, `EBADF`, `EACCES`, `EROFS`, or any other error as
///    `IoError` without falling back.
///
/// On Linux / non-macOS POSIX, executes `fsync(fd)` directly.
pub fn sync_fd_with_ops<Fcntl, Fsync>(
    fd: RawFd,
    platform: DurabilityPlatform,
    mut fcntl_op: Fcntl,
    mut fsync_op: Fsync,
) -> Result<()>
where
    Fcntl: FnMut(RawFd, libc::c_int) -> std::io::Result<()>,
    Fsync: FnMut(RawFd) -> std::io::Result<()>,
{
    if platform == DurabilityPlatform::Darwin {
        match fcntl_op(fd, DARWIN_F_FULLFSYNC) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if !err.raw_os_error().is_some_and(is_darwin_fallback_errno) {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Darwin F_FULLFSYNC failed on fd {fd}"),
                    ));
                }
            }
        }

        match fcntl_op(fd, DARWIN_F_BARRIERFSYNC) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if !err.raw_os_error().is_some_and(is_darwin_fallback_errno) {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Darwin F_BARRIERFSYNC failed on fd {fd}"),
                    ));
                }
            }
        }

        return fsync_op(fd).map_err(|err| {
            FsqliteError::from_io_error(err, format!("fsync fallback failed on fd {fd}"))
        });
    }

    fsync_op(fd).map_err(|err| FsqliteError::from_io_error(err, format!("fsync failed on fd {fd}")))
}

/// Execute the normative OS durability barrier on open file or directory descriptor `fd`.
pub fn sync_fd(fd: RawFd) -> Result<()> {
    sync_fd_with_ops(fd, DurabilityPlatform::current(), os_fcntl, os_fsync)
}

/// Open `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, execute [`sync_fd_with_ops`], and verify
/// `close(fd)`.
pub fn sync_file_with_ops<Fcntl, Fsync>(
    path: &Path,
    platform: DurabilityPlatform,
    fcntl_op: Fcntl,
    fsync_op: Fsync,
) -> Result<()>
where
    Fcntl: FnMut(RawFd, libc::c_int) -> std::io::Result<()>,
    Fsync: FnMut(RawFd) -> std::io::Result<()>,
{
    let cpath = path_to_cstring(path)?;
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = loop {
        // SAFETY: `cpath` is a valid NUL-terminated path string.
        let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
        if fd >= 0 {
            break fd;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(FsqliteError::from_io_error(
            err,
            format!("Failed to open file for sync {}", path.display()),
        ));
    };

    if let Err(err) = sync_fd_with_ops(fd, platform, fcntl_op, fsync_op) {
        close_best_effort(fd);
        return Err(err);
    }

    close_checked(
        fd,
        &format!("Failed to close synced file {}", path.display()),
    )
}

/// Open `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, execute [`sync_fd`], and verify `close`.
pub fn sync_file(path: &Path) -> Result<()> {
    sync_file_with_ops(path, DurabilityPlatform::current(), os_fcntl, os_fsync)
}

/// Open `dir_path` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`, execute [`sync_fd_with_ops`], and
/// verify `close(fd)`.
pub fn sync_dir_with_ops<Fcntl, Fsync>(
    dir_path: &Path,
    platform: DurabilityPlatform,
    fcntl_op: Fcntl,
    fsync_op: Fsync,
) -> Result<()>
where
    Fcntl: FnMut(RawFd, libc::c_int) -> std::io::Result<()>,
    Fsync: FnMut(RawFd) -> std::io::Result<()>,
{
    let cpath = path_to_cstring(dir_path)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let fd = loop {
        // SAFETY: `cpath` is a valid NUL-terminated path string.
        let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
        if fd >= 0 {
            break fd;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(FsqliteError::from_io_error(
            err,
            format!("Failed to open directory for sync {}", dir_path.display()),
        ));
    };

    if let Err(err) = sync_fd_with_ops(fd, platform, fcntl_op, fsync_op) {
        close_best_effort(fd);
        return Err(err);
    }

    close_checked(
        fd,
        &format!("Failed to close synced directory {}", dir_path.display()),
    )
}

/// Open `dir_path` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`, execute [`sync_fd`], and verify
/// `close`.
pub fn sync_dir(dir_path: &Path) -> Result<()> {
    sync_dir_with_ops(dir_path, DurabilityPlatform::current(), os_fcntl, os_fsync)
}

/// Ensure `dir_path` exists with mode `0700`, syncing its parent via `sync_dir_fn` if newly
/// created.
///
/// Returns `Ok(true)` if newly created, `Ok(false)` if it already existed.
pub fn ensure_dir_0700_with_sync<F>(
    dir_path: &Path,
    sync_parent: bool,
    mut sync_dir_fn: F,
) -> Result<bool>
where
    F: FnMut(&Path) -> Result<()>,
{
    let cpath = path_to_cstring(dir_path)?;
    // SAFETY: `cpath` is a valid NUL-terminated path string.
    let rc = unsafe { libc::mkdir(cpath.as_ptr(), 0o700) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            return Ok(false);
        }
        return Err(FsqliteError::from_io_error(
            err,
            format!("Failed to create directory {}", dir_path.display()),
        ));
    }

    if sync_parent && let Some(parent) = dir_path.parent() {
        let sync_target = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        sync_dir_fn(sync_target)?;
    }
    Ok(true)
}

/// Ensure `dir_path` exists with mode `0700`, syncing its parent directory if newly created.
pub fn ensure_dir_0700(dir_path: &Path, sync_parent: bool) -> Result<bool> {
    ensure_dir_0700_with_sync(dir_path, sync_parent, sync_dir)
}

/// Create `path` exclusively (`O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW`), write all bytes, run
/// `sync_fd_fn`, and verify `close(fd)`.
pub fn write_file_exclusive_and_sync_with<F>(
    path: &Path,
    data: &[u8],
    mode: u32,
    mut sync_fd_fn: F,
) -> Result<()>
where
    F: FnMut(RawFd) -> Result<()>,
{
    let cpath = path_to_cstring(path)?;
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = loop {
        // SAFETY: `cpath` is valid and `mode` is promoted to `libc::c_uint` for variadic `open`.
        let fd = unsafe { libc::open(cpath.as_ptr(), flags, mode as libc::c_uint) };
        if fd >= 0 {
            break fd;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(FsqliteError::from_io_error(
            err,
            format!("Failed to stage exclusive file {}", path.display()),
        ));
    };

    let mut written = 0usize;
    while written < data.len() {
        let slice = &data[written..];
        // SAFETY: `fd` is open and `slice` is valid readable memory.
        let n = unsafe { libc::write(fd, slice.as_ptr().cast::<libc::c_void>(), slice.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            close_best_effort(fd);
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed while writing {}", path.display()),
            ));
        }
        if n == 0 {
            close_best_effort(fd);
            return Err(FsqliteError::io_error(format!(
                "Short write (0 bytes) while writing {}.",
                path.display()
            )));
        }
        written += n as usize;
    }

    if let Err(err) = sync_fd_fn(fd) {
        close_best_effort(fd);
        return Err(err);
    }

    close_checked(
        fd,
        &format!("Failed to close staged file {}", path.display()),
    )
}

/// Create `path` exclusively (`O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW`), write all bytes,
/// execute [`sync_fd`], and verify `close(fd)`.
pub fn write_file_exclusive_and_sync(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    write_file_exclusive_and_sync_with(path, data, mode, sync_fd)
}

/// Options controlling `F9` canonical create-only publication via
/// [`canonical_publish_create_only_with_ops`].
#[derive(Debug, Clone)]
pub struct PublishOptions<'a> {
    pub temp_prefix: &'a str,
    pub tmp_name: Option<&'a str>,
    pub mode: u32,
    pub unlink_tmp_on_eexist: bool,
}

/// Execute the normative `F9` Canonical Create-Only Publication Sequence with injectable barriers:
///
/// 1. Stage `<parent_dir>/<tmp_name>` via `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW` (`mode`).
/// 2. Write complete bytes, execute `sync_fd_fn(fd)`, and verify `close(fd)`.
/// 3. Execute create-only `link_fn(tmp_path, target_path)` (NEVER `rename()`).
/// 4. On `link()` success: execute `sync_dir_fn(parent_dir)` STRICTLY FIRST; unlink `tmp_path`
///    ONLY AFTER `sync_dir_fn` succeeds (preserving `tmp_path` and `target_path` on failure).
/// 5. On `EEXIST`: preserve `tmp_path` unless `options.unlink_tmp_on_eexist` is `true`, and return
///    `Ok((false, tmp_path))`.
/// 6. On deterministic pre-publication rejection (`EOPNOTSUPP`, `ENOTSUP`, `ENOSYS`, `EXDEV`):
///    clean up `tmp_path` and return `Err(IoError)`.
/// 7. On ambiguous `link()` error (`EIO`, `ETIMEDOUT`, `ESTALE`, etc.): preserve `tmp_path` and
///    return `Err(IoError)`.
pub fn canonical_publish_create_only_with_ops<SyncFd, Link, SyncDir>(
    parent_dir: &Path,
    target_name: &str,
    data: &[u8],
    options: &PublishOptions<'_>,
    sync_fd_fn: SyncFd,
    mut link_fn: Link,
    mut sync_dir_fn: SyncDir,
) -> Result<(bool, PathBuf)>
where
    SyncFd: FnMut(RawFd) -> Result<()>,
    Link: FnMut(&Path, &Path) -> std::io::Result<()>,
    SyncDir: FnMut(&Path) -> Result<()>,
{
    if !is_safe_single_segment(target_name) {
        return Err(FsqliteError::invalid_argument(format!(
            "target_name must be a safe single path segment: {target_name:?}"
        )));
    }
    let staged_name = match options.tmp_name {
        Some(name) => name.to_owned(),
        None => format!("{}.{}", options.temp_prefix, new_uuidv4()),
    };
    if !is_safe_single_segment(&staged_name) {
        return Err(FsqliteError::invalid_argument(format!(
            "staged temp filename must be a safe single path segment: {staged_name:?}"
        )));
    }

    let tmp_path = parent_dir.join(&staged_name);
    let target_path = parent_dir.join(target_name);

    write_file_exclusive_and_sync_with(&tmp_path, data, options.mode, sync_fd_fn)?;

    match link_fn(&tmp_path, &target_path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            if options.unlink_tmp_on_eexist
                && let Err(unlink_err) = fs::remove_file(&tmp_path)
                && unlink_err.kind() != std::io::ErrorKind::NotFound
            {
                return Err(FsqliteError::from_io_error(
                    unlink_err,
                    format!(
                        "Failed to unlink staging file {} after EEXIST",
                        tmp_path.display()
                    ),
                ));
            }
            return Ok((false, tmp_path));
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

    // Step 4: sync_dir(parent_dir) STRICTLY BEFORE unlinking tmp_path!
    // If sync_dir fails, tmp_path and target_path are intentionally preserved as crash evidence.
    sync_dir_fn(parent_dir)?;

    if let Err(err) = fs::remove_file(&tmp_path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(FsqliteError::from_io_error(
            err,
            format!(
                "Failed to unlink staging file {} after durable publish",
                tmp_path.display()
            ),
        ));
    }

    Ok((true, tmp_path))
}

/// Execute the normative `F9` Canonical Create-Only Publication Sequence using live OS barriers.
pub fn canonical_publish_create_only(
    parent_dir: &Path,
    target_name: &str,
    data: &[u8],
    temp_prefix: &str,
    mode: u32,
) -> Result<(bool, PathBuf)> {
    let options = PublishOptions {
        temp_prefix,
        tmp_name: None,
        mode,
        unlink_tmp_on_eexist: false,
    };
    canonical_publish_create_only_with_ops(
        parent_dir,
        target_name,
        data,
        &options,
        sync_fd,
        |src, dst| fs::hard_link(src, dst),
        sync_dir,
    )
}

/// Measure the store filesystem's clock in nanoseconds via an ephemeral 0-byte `.clock-*` probe.
pub fn fs_now_ns(dir_path: &Path) -> Result<i64> {
    let probe_path = dir_path.join(format!(".clock-{}", new_uuidv4()));
    let cpath = path_to_cstring(&probe_path)?;
    let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;

    let fd = loop {
        // SAFETY: `cpath` is valid and `0o600` is passed as `libc::c_uint`.
        let fd = unsafe { libc::open(cpath.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd >= 0 {
            break fd;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(FsqliteError::from_io_error(
            err,
            format!(
                "Failed to create filesystem clock probe in {}",
                dir_path.display()
            ),
        ));
    };

    struct UnlinkGuard<'a>(&'a Path);
    impl Drop for UnlinkGuard<'_> {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0);
        }
    }
    let _guard = UnlinkGuard(&probe_path);

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `st` is valid writable memory for `fstat`.
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        close_best_effort(fd);
        return Err(FsqliteError::from_io_error(
            err,
            format!(
                "Failed to fstat filesystem clock probe {}",
                probe_path.display()
            ),
        ));
    }

    let mtime_ns = stat_mtime_ns(&st);
    close_checked(
        fd,
        &format!(
            "Failed to close filesystem clock probe {}",
            probe_path.display()
        ),
    )?;
    Ok(mtime_ns)
}

/// Measure the store filesystem's clock in integer milliseconds (`st_mtime_ns / 1_000_000`).
pub fn fs_now_ms(dir_path: &Path) -> Result<i64> {
    Ok(fs_now_ns(dir_path)?.div_euclid(1_000_000))
}
