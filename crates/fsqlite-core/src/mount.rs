//! Mount locality classification, native OS mount resolution, admission matrix, and cache
//! relocation.
//!
//! Implements `docs/format-spec.md#mount-locality-persistence-separation-and-cache-relocation`.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use serde_json::{Map, Value};

use crate::errors::{FsqliteError, Result};
use crate::json_strict::{new_uuidv4, sha256_hex};

/// Linux `statx(2)` 32-bit mount-ID mask matching `/proc/self/mountinfo` field 1 (`C12`).
pub const STATX_MNT_ID: u32 = 0x0000_1000;
/// Linux `statx(2)` 64-bit unique mount-ID mask for `statmount(2)` ONLY (`C12`).
pub const STATX_MNT_ID_UNIQUE: u32 = 0x0000_4000;

/// Normative CLI `mount.resolution_method` enum values (`E11`).
pub const VALID_RESOLUTION_METHODS: [&str; 6] = [
    "statfs",
    "sbin_mount",
    "statx_mountinfo",
    "statx_statmount",
    "mountinfo_tree",
    "unknown",
];

pub const LINUX_LOCAL_DISK_FSTYPES: [&str; 12] = [
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs", "apfs",
    "ufs",
];

pub const DARWIN_LOCAL_DISK_FSTYPES: [&str; 2] = ["apfs", "hfs"];
pub const VOLATILE_LOCAL_FSTYPES: [&str; 2] = ["tmpfs", "ramfs"];
pub const PERSISTENT_SHARED_FSTYPES: [&str; 7] =
    ["nfs", "nfs4", "smbfs", "cifs", "afpfs", "9p", "virtiofs"];
pub const EXPLICIT_UNKNOWN_FSTYPES: [&str; 13] = [
    "overlay",
    "overlayfs",
    "fuse",
    "fuseblk",
    "fusefs",
    "macfuse",
    "osxfuse",
    "webdav",
    "sshfs",
    "autofs",
    "devfs",
    "devtmpfs",
    "unknown",
];

/// Positive-allowlist filesystem locality and persistence classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MountClassification {
    LocalDisk,
    VolatileLocal,
    PersistentShared,
    Unknown,
}

impl MountClassification {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalDisk => "local-disk",
            Self::VolatileLocal => "volatile-local",
            Self::PersistentShared => "persistent-shared",
            Self::Unknown => "unknown",
        }
    }
}

/// Normative admission-matrix action for `(mount, engine, durability)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdmissionAction {
    Allow,
    Relocate,
    AllowQualified,
    Refuse,
    RefuseUnlessExplicit,
}

impl AdmissionAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Relocate => "relocate",
            Self::AllowQualified => "allow_qualified",
            Self::Refuse => "refuse",
            Self::RefuseUnlessExplicit => "refuse_unless_explicit",
        }
    }
}

/// Normative cache relocation sharing scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SharingScope {
    SharedLocal,
    ProcessPrivateDisk,
    ProcessMemory,
}

impl SharingScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SharedLocal => "shared-local",
            Self::ProcessPrivateDisk => "process-private-disk",
            Self::ProcessMemory => "process-memory",
        }
    }
}

/// Single parsed row from Linux `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub major_minor: String,
    pub root: String,
    pub mount_point: String,
    pub mount_options: String,
    pub optional_fields: Vec<String>,
    pub fstype: String,
    pub mount_source: String,
    pub super_options: String,
}

/// Resolved OS mount metadata and `f2.0` locality/persistence classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub fstype: String,
    pub mount_point: String,
    pub classification: MountClassification,
    pub local_locks: bool,
    pub persistent: bool,
    pub resolution_method: String,
    pub device_id: Option<u64>,
    pub mount_id: Option<u64>,
}

impl MountInfo {
    /// Serialize to the exact 5-key `mount` object in `conformance/schemas/cli-envelopes.json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(5);
        obj.insert("fstype".to_owned(), Value::String(self.fstype.clone()));
        obj.insert("local_locks".to_owned(), Value::Bool(self.local_locks));
        obj.insert("persistent".to_owned(), Value::Bool(self.persistent));
        obj.insert(
            "mount_point".to_owned(),
            Value::String(self.mount_point.clone()),
        );
        obj.insert(
            "resolution_method".to_owned(),
            Value::String(self.resolution_method.clone()),
        );
        Value::Object(obj)
    }
}

/// Resolved effective backing path and sharing scope for WAL cache relocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationInfo {
    pub relocated: bool,
    pub requested_path: String,
    pub effective_path: String,
    pub sharing_scope: SharingScope,
    pub reloc_hash: Option<String>,
    pub diagnostics: Vec<String>,
}

impl RelocationInfo {
    /// Serialize to the exact 4-key relocation object in the `fsinspect` CLI schema.
    #[must_use]
    pub fn to_fsinspect_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(4);
        obj.insert(
            "would_relocate_wal_cache".to_owned(),
            Value::Bool(self.relocated),
        );
        obj.insert(
            "effective_path".to_owned(),
            Value::String(self.effective_path.clone()),
        );
        obj.insert(
            "reloc_hash".to_owned(),
            match &self.reloc_hash {
                Some(hash) => Value::String(hash.clone()),
                None => Value::Null,
            },
        );
        obj.insert(
            "sharing_scope".to_owned(),
            Value::String(self.sharing_scope.as_str().to_owned()),
        );
        Value::Object(obj)
    }
}

/// Positive-allowlist classification into `(classification, local_locks, persistent)`.
///
/// Fails closed as `(Unknown, false, false)` for unrecognized filesystems, FUSE/overlay, or
/// Darwin mounts missing `MNT_LOCAL` (`is_local_flag == Some(true)`).
#[must_use]
pub fn classify_fstype(
    fstype: &str,
    is_local_flag: Option<bool>,
    platform: &str,
) -> (MountClassification, bool, bool) {
    let fs = fstype.trim().to_ascii_lowercase();
    if fs.is_empty() || fs.starts_with("fuse") || EXPLICIT_UNKNOWN_FSTYPES.contains(&fs.as_str()) {
        return (MountClassification::Unknown, false, false);
    }

    if PERSISTENT_SHARED_FSTYPES.contains(&fs.as_str()) {
        return (MountClassification::PersistentShared, false, true);
    }

    if VOLATILE_LOCAL_FSTYPES.contains(&fs.as_str()) {
        if is_local_flag == Some(false) {
            return (MountClassification::Unknown, false, false);
        }
        return (MountClassification::VolatileLocal, true, false);
    }

    if platform == "darwin" || platform == "macos" {
        if DARWIN_LOCAL_DISK_FSTYPES.contains(&fs.as_str()) && is_local_flag == Some(true) {
            return (MountClassification::LocalDisk, true, true);
        }
        return (MountClassification::Unknown, false, false);
    }

    if LINUX_LOCAL_DISK_FSTYPES.contains(&fs.as_str()) && is_local_flag != Some(false) {
        return (MountClassification::LocalDisk, true, true);
    }

    (MountClassification::Unknown, false, false)
}

/// Unescape Linux `/proc/self/mountinfo` octal escape sequences (`\040`, `\011`, `\134`).
pub fn unescape_mountinfo_field(raw: &str) -> std::result::Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    let mut run_start = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'\\' {
            out.push_str(&raw[run_start..i]);
            if i + 3 >= bytes.len() {
                return Err(format!(
                    "Invalid octal escape sequence in mountinfo field: {raw:?}"
                ));
            }
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if !(b'0'..=b'7').contains(&d0)
                || !(b'0'..=b'7').contains(&d1)
                || !(b'0'..=b'7').contains(&d2)
            {
                return Err(format!(
                    "Invalid octal escape sequence in mountinfo field: {raw:?}"
                ));
            }
            let code =
                (u32::from(d0 - b'0') << 6) | (u32::from(d1 - b'0') << 3) | u32::from(d2 - b'0');
            let ch = char::from_u32(code)
                .ok_or_else(|| format!("Invalid decoded character in mountinfo field: {raw:?}"))?;
            out.push(ch);
            i += 4;
            run_start = i;
        } else {
            i += 1;
        }
    }

    out.push_str(&raw[run_start..]);
    Ok(out)
}

fn is_valid_major_minor(s: &str) -> bool {
    let Some((major, minor)) = s.split_once(':') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}

/// Strictly parse Linux `/proc/self/mountinfo` text.
pub fn parse_mountinfo(text: &str) -> std::result::Result<Vec<MountEntry>, String> {
    let mut entries = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = raw_line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let Some(sep_idx) = raw_line.find(" - ") else {
            return Err(format!("mountinfo:{line_no}: missing ' - ' separator"));
        };
        let left_fields: Vec<&str> = raw_line[..sep_idx].trim().split(' ').collect();
        let right_fields: Vec<&str> = raw_line[sep_idx + 3..].trim().split(' ').collect();
        if left_fields.len() < 6 {
            return Err(format!(
                "mountinfo:{line_no}: expected >= 6 pre-separator fields, got {}",
                left_fields.len()
            ));
        }
        if right_fields.len() < 3 {
            return Err(format!(
                "mountinfo:{line_no}: expected >= 3 post-separator fields, got {}",
                right_fields.len()
            ));
        }
        let mount_id = left_fields[0]
            .parse::<u64>()
            .map_err(|_| format!("mountinfo:{line_no}: mount_id must be an integer"))?;
        let parent_id = left_fields[1]
            .parse::<u64>()
            .map_err(|_| format!("mountinfo:{line_no}: parent_id must be an integer"))?;
        let major_minor = left_fields[2];
        if !is_valid_major_minor(major_minor) {
            return Err(format!(
                "mountinfo:{line_no}: invalid major:minor {major_minor:?}"
            ));
        }
        let root = unescape_mountinfo_field(left_fields[3])?;
        let mount_point = unescape_mountinfo_field(left_fields[4])?;
        if !mount_point.starts_with('/') {
            return Err(format!(
                "mountinfo:{line_no}: mount_point must start with '/', got {mount_point:?}"
            ));
        }
        let mount_options = left_fields[5].to_owned();
        let optional_fields = left_fields[6..]
            .iter()
            .filter(|f| !f.is_empty())
            .map(|f| (*f).to_owned())
            .collect();
        let fstype = unescape_mountinfo_field(right_fields[0])?;
        let mount_source = unescape_mountinfo_field(right_fields[1])?;
        let super_options = right_fields[2..].join(" ");
        entries.push(MountEntry {
            mount_id,
            parent_id,
            major_minor: major_minor.to_owned(),
            root,
            mount_point,
            mount_options,
            optional_fields,
            fstype,
            mount_source,
            super_options,
        });
    }
    Ok(entries)
}

fn normalize_posix_path(path_str: &str) -> String {
    if path_str.is_empty() {
        return "/".to_owned();
    }
    let parts: Vec<&str> = path_str
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn is_path_prefix(mount_point: &str, target_path: &str) -> bool {
    let mp = normalize_posix_path(mount_point);
    let tp = normalize_posix_path(target_path);
    if mp == "/" {
        return true;
    }
    tp == mp || (tp.starts_with(&mp) && tp.as_bytes().get(mp.len()) == Some(&b'/'))
}

fn path_component_count(path_str: &str) -> usize {
    let norm = normalize_posix_path(path_str);
    if norm == "/" {
        0
    } else {
        norm.trim_matches('/').split('/').count()
    }
}

#[must_use]
fn unknown_mount_info(device_id: Option<u64>) -> MountInfo {
    MountInfo {
        fstype: "unknown".to_owned(),
        mount_point: "/".to_owned(),
        classification: MountClassification::Unknown,
        local_locks: false,
        persistent: false,
        resolution_method: "unknown".to_owned(),
        device_id,
        mount_id: None,
    }
}

/// Resolve the effective Linux mount via 32-bit `STATX_MNT_ID` lookup or visible parent-ID mount
/// tree traversal (`B8`, `C12`).
///
/// - When `mnt_id` is `Some(id)`: accepts ONLY 32-bit `STATX_MNT_ID` values (`<= 0xFFFF_FFFF`),
///   rejecting 64-bit `STATX_MNT_ID_UNIQUE` values as `Unknown` rather than joining against
///   field 1 of `/proc/self/mountinfo`.
/// - When `mnt_id` is `None`: reconstructs the visible mount tree from
///   `(mount_id, parent_id, mount_point)` and follows same-mountpoint child over-mounts (`B8`) to
///   the topmost stacked mount BEFORE descending to the shallowest visible child mount matching
///   `path`.
#[must_use]
pub fn resolve_mountinfo_topology(
    path: &str,
    entries: &[MountEntry],
    mnt_id: Option<u64>,
    device_id: Option<u64>,
) -> MountInfo {
    if entries.is_empty() {
        return unknown_mount_info(device_id);
    }

    if let Some(id) = mnt_id {
        // C12: Reject 64-bit STATX_MNT_ID_UNIQUE values rather than joining against field 1.
        if id > u64::from(u32::MAX) {
            return unknown_mount_info(device_id);
        }
        if let Some(entry) = entries.iter().find(|e| e.mount_id == id) {
            let (classification, local_locks, persistent) =
                classify_fstype(&entry.fstype, None, "linux");
            return MountInfo {
                fstype: entry.fstype.clone(),
                mount_point: entry.mount_point.clone(),
                classification,
                local_locks,
                persistent,
                resolution_method: "statx_mountinfo".to_owned(),
                device_id,
                mount_id: Some(entry.mount_id),
            };
        }
        return unknown_mount_info(device_id);
    }

    let target = normalize_posix_path(path);
    let by_id: HashSet<u64> = entries.iter().map(|e| e.mount_id).collect();
    let mut children: HashMap<u64, Vec<&MountEntry>> = HashMap::new();
    let mut roots: Vec<&MountEntry> = Vec::new();

    for entry in entries {
        if entry.parent_id == entry.mount_id || !by_id.contains(&entry.parent_id) {
            roots.push(entry);
        } else {
            children.entry(entry.parent_id).or_default().push(entry);
        }
    }

    let matching_roots: Vec<&MountEntry> = roots
        .into_iter()
        .filter(|r| is_path_prefix(&r.mount_point, &target))
        .collect();
    if matching_roots.is_empty() {
        return unknown_mount_info(device_id);
    }

    let min_root_depth = matching_roots
        .iter()
        .map(|r| path_component_count(&r.mount_point))
        .min()
        .unwrap_or(0);
    let mut current = *matching_roots
        .iter()
        .rfind(|r| path_component_count(&r.mount_point) == min_root_depth)
        .expect("matching_roots is non-empty");

    let mut visited: HashSet<u64> = HashSet::new();
    loop {
        // B8: Follow same-mountpoint child over-mounts FIRST to reach topmost stacked mount.
        loop {
            visited.insert(current.mount_id);
            let cur_mp = normalize_posix_path(&current.mount_point);
            let next_same = children.get(&current.mount_id).and_then(|kids| {
                kids.iter().copied().rfind(|child| {
                    normalize_posix_path(&child.mount_point) == cur_mp
                        && !visited.contains(&child.mount_id)
                })
            });
            match next_same {
                Some(child) => current = child,
                None => break,
            }
        }

        let cur_mp = normalize_posix_path(&current.mount_point);
        let deeper_children: Vec<&MountEntry> = children
            .get(&current.mount_id)
            .map(|kids| {
                kids.iter()
                    .copied()
                    .filter(|child| {
                        is_path_prefix(&child.mount_point, &target)
                            && normalize_posix_path(&child.mount_point) != cur_mp
                            && !visited.contains(&child.mount_id)
                    })
                    .collect()
            })
            .unwrap_or_default();

        if deeper_children.is_empty() {
            let (classification, local_locks, persistent) =
                classify_fstype(&current.fstype, None, "linux");
            return MountInfo {
                fstype: current.fstype.clone(),
                mount_point: current.mount_point.clone(),
                classification,
                local_locks,
                persistent,
                resolution_method: "mountinfo_tree".to_owned(),
                device_id,
                mount_id: Some(current.mount_id),
            };
        }

        let min_depth = deeper_children
            .iter()
            .map(|c| path_component_count(&c.mount_point))
            .min()
            .unwrap_or(0);
        current = *deeper_children
            .iter()
            .rfind(|c| path_component_count(&c.mount_point) == min_depth)
            .expect("deeper_children is non-empty");
    }
}

fn absolutize_lexical(path: &Path) -> Result<PathBuf> {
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

/// Walk upward from `path` via `stat()` to find its nearest existing ancestor (ZERO writes).
///
/// Returns `(realpath_of_ancestor, remaining_segments, path_exists)`. Propagates OS permission
/// and hardware errors (`EACCES`, `EPERM`, `EIO`) as `IoError`.
pub fn resolve_nearest_existing_ancestor(path: &Path) -> Result<(PathBuf, Vec<String>, bool)> {
    let abs_path = absolutize_lexical(path)?;
    let mut cur = abs_path;
    let mut tail_rev: Vec<String> = Vec::new();

    loop {
        match fs::metadata(&cur) {
            Ok(_) => break,
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                let Some(parent) = cur.parent() else {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("No existing ancestor found for path {}", path.display()),
                    ));
                };
                if parent == cur {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("No existing ancestor found for path {}", path.display()),
                    ));
                }
                if let Some(name) = cur.file_name() {
                    tail_rev.push(name.to_string_lossy().into_owned());
                }
                cur = parent.to_path_buf();
            }
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to inspect path {}", cur.display()),
                ));
            }
        }
    }

    let resolved = fs::canonicalize(&cur).map_err(|err| {
        FsqliteError::from_io_error(
            err,
            format!("Failed to resolve realpath for {}", cur.display()),
        )
    })?;
    tail_rev.reverse();
    let exists = tail_rev.is_empty();
    Ok((resolved, tail_rev, exists))
}

/// Compute canonical realpath-anchored path and 32-character lowercase hex SHA-256 relocation
/// hash.
pub fn canonical_relocation_hash(path: &Path) -> Result<(String, String)> {
    let (ancestor, tail, _) = resolve_nearest_existing_ancestor(path)?;
    let mut canonical = ancestor;
    for seg in tail {
        canonical.push(seg);
    }
    let mut canonical_str = canonical.to_string_lossy().into_owned();
    while canonical_str.len() > 1 && canonical_str.ends_with('/') {
        canonical_str.pop();
    }
    let full_hex = sha256_hex(canonical_str.as_bytes());
    let reloc_hash = full_hex[..32].to_owned();
    Ok((canonical_str, reloc_hash))
}

#[cfg(target_os = "macos")]
fn resolve_mount_macos(ancestor: &Path, device_id: u64) -> Result<MountInfo> {
    use std::ffi::CStr;

    let cpath = CString::new(ancestor.as_os_str().as_bytes()).map_err(|_| {
        FsqliteError::invalid_argument(format!(
            "Path contains interior NUL byte: {}",
            ancestor.display()
        ))
    })?;
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated path and `buf` is valid writable memory.
    let rc = unsafe { libc::statfs(cpath.as_ptr(), &mut buf) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::EACCES | libc::EPERM | libc::EIO | libc::EMFILE | libc::ENFILE)
        ) {
            return Err(FsqliteError::from_io_error(
                err,
                format!("statfs({}) failed", ancestor.display()),
            ));
        }
        return Ok(unknown_mount_info(Some(device_id)));
    }

    // SAFETY: Kernel fills `f_fstypename` and `f_mntonname` as NUL-terminated C strings.
    let fstype = unsafe { CStr::from_ptr(buf.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: Kernel fills `f_mntonname` as a NUL-terminated C string.
    let mount_point_raw = unsafe { CStr::from_ptr(buf.f_mntonname.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let mount_point = if mount_point_raw.is_empty() {
        "/".to_owned()
    } else {
        mount_point_raw
    };
    let is_local = (buf.f_flags & (libc::MNT_LOCAL as u32)) != 0;
    let (classification, local_locks, persistent) =
        classify_fstype(&fstype, Some(is_local), "darwin");

    Ok(MountInfo {
        fstype: if fstype.is_empty() {
            "unknown".to_owned()
        } else {
            fstype
        },
        mount_point,
        classification,
        local_locks,
        persistent,
        resolution_method: "statfs".to_owned(),
        device_id: Some(device_id),
        mount_id: None,
    })
}

#[cfg(target_os = "linux")]
fn linux_statx_mnt_id(ancestor: &Path) -> Option<u64> {
    let cpath = CString::new(ancestor.as_os_str().as_bytes()).ok()?;
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is a valid NUL-terminated path and `stx` is valid writable memory.
    let rc = unsafe { libc::statx(libc::AT_FDCWD, cpath.as_ptr(), 0, STATX_MNT_ID, &mut stx) };
    if rc != 0 {
        return None;
    }
    if (stx.stx_mask & STATX_MNT_ID) == 0 {
        return None;
    }
    let mnt_id: u64 = stx.stx_mnt_id;
    if mnt_id > u64::from(u32::MAX) {
        return None;
    }
    Some(mnt_id)
}

#[cfg(target_os = "linux")]
fn resolve_mount_linux(ancestor: &Path, device_id: u64) -> MountInfo {
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return unknown_mount_info(Some(device_id));
    };
    let Ok(entries) = parse_mountinfo(&text) else {
        return unknown_mount_info(Some(device_id));
    };

    let ancestor_str = ancestor.to_string_lossy();
    if let Some(mnt_id) = linux_statx_mnt_id(ancestor) {
        let info =
            resolve_mountinfo_topology(&ancestor_str, &entries, Some(mnt_id), Some(device_id));
        if info.resolution_method != "unknown" {
            return info;
        }
    }

    resolve_mountinfo_topology(&ancestor_str, &entries, None, Some(device_id))
}

/// Resolve and classify the OS mount for `path` with zero writes, zero `flock`, and zero
/// subprocesses.
pub fn resolve_mount(path: &Path) -> Result<MountInfo> {
    let (ancestor, _, _) = resolve_nearest_existing_ancestor(path)?;
    let meta = fs::metadata(&ancestor).map_err(|err| {
        FsqliteError::from_io_error(err, format!("Failed to stat {}", ancestor.display()))
    })?;
    let device_id = meta.dev();

    #[cfg(target_os = "macos")]
    {
        resolve_mount_macos(&ancestor, device_id)
    }
    #[cfg(target_os = "linux")]
    {
        Ok(resolve_mount_linux(&ancestor, device_id))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Ok(unknown_mount_info(Some(device_id)))
    }
}

/// Return the canonical `f2.0` admission matrix action for `(mount, engine, durability)`.
pub fn mount_admission_action(
    mount: &MountInfo,
    engine: &str,
    durability: &str,
) -> Result<AdmissionAction> {
    if !matches!(engine, "wal" | "snapshot") {
        return Err(FsqliteError::invalid_argument(format!(
            "Unsupported engine {engine:?}; expected 'wal' or 'snapshot'."
        )));
    }
    if !matches!(durability, "authoritative" | "cache") {
        return Err(FsqliteError::invalid_argument(format!(
            "Unsupported durability {durability:?}; expected 'authoritative' or 'cache'."
        )));
    }

    if mount.local_locks && mount.persistent {
        return Ok(AdmissionAction::Allow);
    }
    if mount.local_locks && !mount.persistent {
        return Ok(if durability == "cache" {
            AdmissionAction::Allow
        } else {
            AdmissionAction::Refuse
        });
    }
    if !mount.local_locks && mount.persistent {
        if engine == "wal" {
            return Ok(if durability == "cache" {
                AdmissionAction::Relocate
            } else {
                AdmissionAction::Refuse
            });
        }
        return Ok(AdmissionAction::AllowQualified);
    }
    // Unknown / unverified mount: fail closed.
    if engine == "wal" {
        Ok(if durability == "cache" {
            AdmissionAction::Relocate
        } else {
            AdmissionAction::Refuse
        })
    } else if durability == "cache" {
        Ok(AdmissionAction::RefuseUnlessExplicit)
    } else {
        Ok(AdmissionAction::Refuse)
    }
}

/// Return `Ok(true)` iff `mount` directly admits `(engine, durability)` in-place without
/// relocation.
pub fn admit_mount(
    mount: &MountInfo,
    engine: &str,
    durability: &str,
    allow_qualified_shared: bool,
    allow_unverified_snapshot_cache: bool,
) -> Result<bool> {
    let action = mount_admission_action(mount, engine, durability)?;
    Ok(match action {
        AdmissionAction::Allow => true,
        AdmissionAction::AllowQualified => allow_qualified_shared,
        AdmissionAction::RefuseUnlessExplicit => allow_unverified_snapshot_cache,
        AdmissionAction::Relocate | AdmissionAction::Refuse => false,
    })
}

/// Options controlling cache relocation resolution via [`resolve_relocation_with`].
#[derive(Debug, Clone)]
pub struct RelocationOptions<'a> {
    pub engine: &'a str,
    pub durability: &'a str,
    pub allow_private_fallback: bool,
    pub allow_memory_fallback: bool,
    pub create_dirs: bool,
}

fn candidate_local_cache_roots(env: &HashMap<String, String>, euid: u32) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(5);

    if let Some(explicit) = env.get("FSQLITE_LOCAL_CACHE_ROOT").map(|s| s.trim())
        && !explicit.is_empty()
    {
        candidates.push(PathBuf::from(explicit));
    }

    if let Some(xdg_runtime) = env.get("XDG_RUNTIME_DIR").map(|s| s.trim())
        && !xdg_runtime.is_empty()
    {
        candidates.push(PathBuf::from(xdg_runtime).join("fsqlite-cache"));
    }

    if let Some(xdg_cache) = env.get("XDG_CACHE_HOME").map(|s| s.trim())
        && !xdg_cache.is_empty()
    {
        candidates.push(PathBuf::from(xdg_cache).join("fsqlite-cache"));
    } else if let Some(home) = env.get("HOME").map(|s| s.trim())
        && !home.is_empty()
    {
        candidates.push(PathBuf::from(home).join(".cache").join("fsqlite-cache"));
    }

    if let Some(tmpdir) = env.get("TMPDIR").map(|s| s.trim())
        && !tmpdir.is_empty()
    {
        candidates.push(PathBuf::from(tmpdir).join(format!("fsqlite-cache-{euid}")));
    }

    candidates.push(PathBuf::from(format!("/tmp/fsqlite-cache-{euid}")));
    candidates
}

fn verify_existing_dir_0700(path: &Path, euid: u32) -> bool {
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `cpath` is a valid NUL-terminated path string.
    let raw_fd = unsafe { libc::open(cpath.as_ptr(), flags) };
    if raw_fd < 0 {
        return false;
    }
    // SAFETY: `raw_fd` was returned as an owned fd from `open`.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `owned_fd` is open and `st` is valid writable memory.
    if unsafe { libc::fstat(owned_fd.as_raw_fd(), &mut st) } != 0 {
        return false;
    }
    (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && st.st_uid == euid
        && (st.st_mode & 0o777) == 0o700
}

fn ensure_parents_exist(parent: &Path) -> bool {
    let mut missing = Vec::new();
    let mut cur = parent.to_path_buf();
    loop {
        match fs::metadata(&cur) {
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(next_parent) = cur.parent() else {
                    return false;
                };
                if next_parent == cur {
                    return false;
                }
                missing.push(cur.clone());
                cur = next_parent.to_path_buf();
            }
            Err(_) => return false,
        }
    }

    for dir in missing.into_iter().rev() {
        let Ok(cpath) = CString::new(dir.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `cpath` is a valid NUL-terminated path string.
        let rc = unsafe { libc::mkdir(cpath.as_ptr(), 0o700) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return false;
        }
    }
    true
}

fn ensure_and_verify_0700_dir(path: &Path, euid: u32) -> bool {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !ensure_parents_exist(parent)
    {
        return false;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `cpath` is a valid NUL-terminated path string.
    let rc = unsafe { libc::mkdir(cpath.as_ptr(), 0o700) };
    if rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
        return false;
    }
    verify_existing_dir_0700(path, euid)
}

fn find_verified_local_base_dir<F>(
    candidates: &[PathBuf],
    env: &HashMap<String, String>,
    resolve_fn: &mut F,
) -> Option<PathBuf>
where
    F: FnMut(&Path) -> Result<MountInfo>,
{
    let mut search_bases: Vec<PathBuf> = candidates
        .iter()
        .filter_map(|cand| cand.parent().map(Path::to_path_buf))
        .collect();
    if let Some(tmpdir) = env.get("TMPDIR").map(|s| s.trim())
        && !tmpdir.is_empty()
    {
        search_bases.push(PathBuf::from(tmpdir));
    }
    search_bases.push(PathBuf::from("/tmp"));

    let mut seen = HashSet::new();
    for base in search_bases {
        if !seen.insert(base.clone()) {
            continue;
        }
        if !base.is_dir() {
            continue;
        }
        if let Ok(m) = resolve_fn(&base)
            && m.local_locks
        {
            return Some(base);
        }
    }
    None
}

fn create_private_0700_dir(base: &Path, euid: u32) -> Option<PathBuf> {
    for _ in 0..8 {
        let candidate = base.join(format!("fsqlite-private-{}", new_uuidv4()));
        let Ok(cpath) = CString::new(candidate.as_os_str().as_bytes()) else {
            return None;
        };
        // SAFETY: `cpath` is a valid NUL-terminated path string.
        let rc = unsafe { libc::mkdir(cpath.as_ptr(), 0o700) };
        if rc == 0 {
            if verify_existing_dir_0700(&candidate, euid) {
                return Some(candidate);
            }
            let _ = fs::remove_dir(&candidate);
            return None;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return None;
        }
    }
    None
}

/// Resolve effective backing path and sharing scope per the `f2.0` cache relocation contract,
/// allowing custom environment map and mount resolver injection for deterministic testing.
pub fn resolve_relocation_with<F>(
    requested_path: &Path,
    mount: &MountInfo,
    options: &RelocationOptions<'_>,
    env: &HashMap<String, String>,
    mut mount_resolver: F,
) -> Result<RelocationInfo>
where
    F: FnMut(&Path) -> Result<MountInfo>,
{
    let (canonical_path, reloc_hash) = canonical_relocation_hash(requested_path)?;

    if !(options.engine == "wal" && options.durability == "cache" && !mount.local_locks) {
        return Ok(RelocationInfo {
            relocated: false,
            requested_path: requested_path.to_string_lossy().into_owned(),
            effective_path: canonical_path,
            sharing_scope: SharingScope::SharedLocal,
            reloc_hash: Some(reloc_hash),
            diagnostics: Vec::new(),
        });
    }

    // SAFETY: `geteuid` is always safe to call and cannot fail.
    let euid = unsafe { libc::geteuid() };
    let candidates = candidate_local_cache_roots(env, euid);

    for candidate_root in &candidates {
        let Ok(cand_mount) = mount_resolver(candidate_root) else {
            continue;
        };
        if !cand_mount.local_locks {
            continue;
        }

        let target_dir = candidate_root.join(&reloc_hash);
        if options.create_dirs {
            if !ensure_and_verify_0700_dir(candidate_root, euid) {
                continue;
            }
            let Ok(recheck_mount) = mount_resolver(candidate_root) else {
                continue;
            };
            if !recheck_mount.local_locks {
                continue;
            }
            if !ensure_and_verify_0700_dir(&target_dir, euid) {
                continue;
            }
            return Ok(RelocationInfo {
                relocated: true,
                requested_path: requested_path.to_string_lossy().into_owned(),
                effective_path: target_dir.to_string_lossy().into_owned(),
                sharing_scope: SharingScope::SharedLocal,
                reloc_hash: Some(reloc_hash),
                diagnostics: Vec::new(),
            });
        }

        // Read-only dry-run (used by `fsinspect`): zero writes, still reject pre-squatted dirs.
        let root_ok = match fs::symlink_metadata(candidate_root) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
            Ok(_) => verify_existing_dir_0700(candidate_root, euid),
        };
        if !root_ok {
            continue;
        }

        let target_ok = match fs::symlink_metadata(&target_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
            Ok(_) => verify_existing_dir_0700(&target_dir, euid),
        };
        if !target_ok {
            continue;
        }

        return Ok(RelocationInfo {
            relocated: true,
            requested_path: requested_path.to_string_lossy().into_owned(),
            effective_path: target_dir.to_string_lossy().into_owned(),
            sharing_scope: SharingScope::SharedLocal,
            reloc_hash: Some(reloc_hash),
            diagnostics: Vec::new(),
        });
    }

    // All shared candidate local roots failed verification.
    if options.allow_private_fallback
        && let Some(local_base) =
            find_verified_local_base_dir(&candidates, env, &mut mount_resolver)
    {
        if options.create_dirs {
            if let Some(priv_dir) = create_private_0700_dir(&local_base, euid) {
                return Ok(RelocationInfo {
                    relocated: true,
                    requested_path: requested_path.to_string_lossy().into_owned(),
                    effective_path: priv_dir.to_string_lossy().into_owned(),
                    sharing_scope: SharingScope::ProcessPrivateDisk,
                    reloc_hash: Some(reloc_hash),
                    diagnostics: vec![
                        "All shared local cache roots failed verification; degraded to process-private disk scope (no cross-process sharing).".to_owned(),
                    ],
                });
            }
        } else {
            return Ok(RelocationInfo {
                relocated: true,
                requested_path: requested_path.to_string_lossy().into_owned(),
                effective_path: local_base
                    .join(format!("fsqlite-private-{reloc_hash}"))
                    .to_string_lossy()
                    .into_owned(),
                sharing_scope: SharingScope::ProcessPrivateDisk,
                reloc_hash: Some(reloc_hash),
                diagnostics: vec![
                    "All shared local cache roots failed verification; would degrade to process-private disk scope (no cross-process sharing).".to_owned(),
                ],
            });
        }
    }

    if options.allow_memory_fallback {
        return Ok(RelocationInfo {
            relocated: true,
            requested_path: requested_path.to_string_lossy().into_owned(),
            effective_path: ":memory:".to_owned(),
            sharing_scope: SharingScope::ProcessMemory,
            reloc_hash: Some(reloc_hash),
            diagnostics: vec![
                "No verified local disk root available; degraded to process-private :memory: scope."
                    .to_owned(),
            ],
        });
    }

    Err(FsqliteError::non_local_mount(format!(
        "Cannot relocate WAL cache for {}: all shared candidate local roots failed locality or strict 0700 ownership verification.",
        requested_path.display()
    )))
}

/// Resolve effective backing path and sharing scope using live OS environment and [`resolve_mount`].
pub fn resolve_relocation(
    requested_path: &Path,
    mount: &MountInfo,
    options: &RelocationOptions<'_>,
) -> Result<RelocationInfo> {
    let env: HashMap<String, String> = std::env::vars().collect();
    resolve_relocation_with(requested_path, mount, options, &env, resolve_mount)
}
