//! Hardened flock-free advisory `DirLock` protocol and cross-language wire identity.
//!
//! Implements `docs/format-spec.md#directory-lock-contract` (`A4`, `A8`, `A9`, `A10`, `A18`, `B3`,
//! `B8`, `C10`) and validates against `conformance/fixtures/dirlock/cases.json`.

use std::ffi::CString;
use std::fmt;
use std::fs;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::durability::{
    ensure_dir_0700_with_sync, fs_now_ms as default_fs_now_ms, sync_dir as default_sync_dir,
    sync_fd as default_sync_fd, write_file_exclusive_and_sync_with,
};
use crate::errors::{FsqliteError, Result};
use crate::json_strict::{
    BoundedReadError, MAX_OWNER_BYTES, StrictJsonError, StrictJsonOptions, canonical_json_bytes,
    is_valid_rfc3339_utc, is_valid_uuid, is_valid_uuidv4, new_uuidv4, parse_json_strict_bytes,
    read_bounded_regular_file, stat_mtime_ns, utc_now_iso,
};

/// Minimum allowed DirLock lease TTL in milliseconds.
pub const MIN_TTL_MS: i64 = 1_000;
/// Recommended default DirLock lease TTL in milliseconds.
pub const DEFAULT_TTL_MS: i64 = 60_000;

/// Exact 10-key wire schema for `locks/<name>.lock/owner-<token>.json`.
pub const OWNER_REQUIRED_KEYS: [&str; 10] = [
    "host",
    "boot_id",
    "pid_namespace",
    "pid",
    "pid_start",
    "pid_start_unit",
    "token",
    "created_at",
    "heartbeat_at",
    "ttl_ms",
];

static JITTER_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Canonical process start-time unit identifier in `owner-<token>.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PidStartUnit {
    LinuxJiffies,
    DarwinEpochUs,
}

impl PidStartUnit {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxJiffies => "linux_jiffies",
            Self::DarwinEpochUs => "darwin_epoch_us",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "linux_jiffies" => Some(Self::LinuxJiffies),
            "darwin_epoch_us" => Some(Self::DarwinEpochUs),
            _ => None,
        }
    }
}

/// Platform discriminator for DirLock PID namespace and liveness semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockPlatform {
    Linux,
    Darwin,
    Other,
}

impl LockPlatform {
    #[must_use]
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::Darwin
        }
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            Self::Other
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Darwin => "darwin",
            Self::Other => "other",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if raw == "darwin" || raw == "macos" {
            Self::Darwin
        } else if raw.starts_with("linux") {
            Self::Linux
        } else {
            Self::Other
        }
    }
}

/// Host, boot session, namespace, and process start identity for DirLock liveness checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalIdentity {
    pub platform: LockPlatform,
    pub host: String,
    pub boot_id: Option<String>,
    pub pid_namespace: Option<String>,
    pub pid: i64,
    pub pid_start: Option<i64>,
    pub pid_start_unit: Option<PidStartUnit>,
}

/// Normative 10-field wire payload for `locks/<name>.lock/owner-<token>.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerMetadata {
    pub host: String,
    pub boot_id: Option<String>,
    pub pid_namespace: Option<String>,
    pub pid: i64,
    pub pid_start: Option<i64>,
    pub pid_start_unit: Option<PidStartUnit>,
    pub token: String,
    pub created_at: String,
    pub heartbeat_at: String,
    pub ttl_ms: i64,
}

impl OwnerMetadata {
    /// Serialize to the exact 10-key JSON object matching `conformance/fixtures/dirlock/cases.json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(10);
        obj.insert("host".to_owned(), Value::String(self.host.clone()));
        obj.insert(
            "boot_id".to_owned(),
            match &self.boot_id {
                Some(v) => Value::String(v.clone()),
                None => Value::Null,
            },
        );
        obj.insert(
            "pid_namespace".to_owned(),
            match &self.pid_namespace {
                Some(v) => Value::String(v.clone()),
                None => Value::Null,
            },
        );
        obj.insert("pid".to_owned(), Value::Number(self.pid.into()));
        obj.insert(
            "pid_start".to_owned(),
            match self.pid_start {
                Some(v) => Value::Number(v.into()),
                None => Value::Null,
            },
        );
        obj.insert(
            "pid_start_unit".to_owned(),
            match self.pid_start_unit {
                Some(u) => Value::String(u.as_str().to_owned()),
                None => Value::Null,
            },
        );
        obj.insert("token".to_owned(), Value::String(self.token.clone()));
        obj.insert(
            "created_at".to_owned(),
            Value::String(self.created_at.clone()),
        );
        obj.insert(
            "heartbeat_at".to_owned(),
            Value::String(self.heartbeat_at.clone()),
        );
        obj.insert("ttl_ms".to_owned(), Value::Number(self.ttl_ms.into()));
        Value::Object(obj)
    }
}

/// Subset of owner fields required for liveness evaluation (constructed from [`OwnerMetadata`] or
/// conformance test fixtures).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerLivenessInfo {
    pub host: String,
    pub boot_id: Option<String>,
    pub pid_namespace: Option<String>,
    pub pid: i64,
    pub pid_start: Option<i64>,
    pub pid_start_unit: Option<PidStartUnit>,
    pub ttl_ms: i64,
}

impl From<&OwnerMetadata> for OwnerLivenessInfo {
    fn from(owner: &OwnerMetadata) -> Self {
        Self {
            host: owner.host.clone(),
            boot_id: owner.boot_id.clone(),
            pid_namespace: owner.pid_namespace.clone(),
            pid: owner.pid,
            pid_start: owner.pid_start,
            pid_start_unit: owner.pid_start_unit,
            ttl_ms: owner.ttl_ms,
        }
    }
}

/// Outcome of probing a local PID with `kill(pid, 0)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kill0Result {
    Alive,
    Eperm,
    Esrch,
    NotApplicable,
    Error,
}

impl Kill0Result {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "0" => Some(Self::Alive),
            "EPERM" => Some(Self::Eperm),
            "ESRCH" => Some(Self::Esrch),
            "not_applicable" => Some(Self::NotApplicable),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// Result of probing a local PID via `kill(pid, 0)` and OS start-time lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidProbeResult {
    pub kill_0_result: Kill0Result,
    pub observed_pid_start: Option<i64>,
    pub observed_pid_start_unit: Option<PidStartUnit>,
}

/// Detailed DirLock stale-owner verdict separating instant proof vs. filesystem-clock TTL expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleEvaluation {
    pub stale: bool,
    pub allow_instant_reclaim: bool,
    pub reason: &'static str,
}

/// Read-only inspection summary for a single `locks/<name>.lock/` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedLock {
    pub name: String,
    pub stale: bool,
    pub token: Option<String>,
    pub host: Option<String>,
    pub pid: Option<i64>,
}

// ---------------------------------------------------------------------------
// Wire schema parsing and validation
// ---------------------------------------------------------------------------

/// Return `true` iff `name` matches `^[a-z0-9][a-z0-9._-]{0,63}$`.
#[must_use]
pub fn is_valid_lock_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    if !matches!(b[0], b'a'..=b'z' | b'0'..=b'9') {
        return false;
    }
    b[1..]
        .iter()
        .all(|&ch| matches!(ch, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Extract the UUIDv4 token from a valid `owner-<uuidv4>.json` filename.
#[must_use]
pub fn parse_owner_filename(filename: &str) -> Option<&str> {
    let rest = filename.strip_prefix("owner-")?;
    let token = rest.strip_suffix(".json")?;
    if is_valid_uuidv4(token) {
        Some(token)
    } else {
        None
    }
}

/// Validate a parsed JSON object against the exact 10-key `f2.0` DirLock owner wire schema.
pub fn validate_owner_value(
    value: &Value,
    expected_filename: Option<&str>,
) -> std::result::Result<OwnerMetadata, StrictJsonError> {
    let obj = value
        .as_object()
        .ok_or_else(|| StrictJsonError::new("DirLock owner metadata must be a JSON object."))?;

    for req in OWNER_REQUIRED_KEYS {
        if !obj.contains_key(req) {
            return Err(StrictJsonError::new(format!(
                "DirLock owner metadata missing required key: {req:?}."
            )));
        }
    }
    for key in obj.keys() {
        if !OWNER_REQUIRED_KEYS.contains(&key.as_str()) {
            return Err(StrictJsonError::new(format!(
                "DirLock owner metadata contains unknown key: {key:?}."
            )));
        }
    }

    let host = obj["host"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StrictJsonError::new("DirLock owner.host must be a non-empty string."))?;

    let boot_id = match &obj["boot_id"] {
        Value::Null => None,
        Value::String(s) if is_valid_uuid(s) => Some(s.clone()),
        _ => {
            return Err(StrictJsonError::new(
                "DirLock owner.boot_id must be a lowercase canonical UUID or null.",
            ));
        }
    };

    let pid_namespace = match &obj["pid_namespace"] {
        Value::Null => None,
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            Some(s.clone())
        }
        _ => {
            return Err(StrictJsonError::new(
                "DirLock owner.pid_namespace must be a decimal digit string or null.",
            ));
        }
    };

    let pid = obj["pid"]
        .as_i64()
        .filter(|&p| p >= 1)
        .ok_or_else(|| StrictJsonError::new("DirLock owner.pid must be an exact integer >= 1."))?;

    let pid_start = match &obj["pid_start"] {
        Value::Null => None,
        v => {
            let n = v.as_i64().filter(|&n| n >= 0).ok_or_else(|| {
                StrictJsonError::new(
                    "DirLock owner.pid_start must be an exact non-negative integer or null.",
                )
            })?;
            Some(n)
        }
    };

    let pid_start_unit = match &obj["pid_start_unit"] {
        Value::Null => None,
        Value::String(s) => Some(PidStartUnit::parse(s).ok_or_else(|| {
            StrictJsonError::new(format!(
                "DirLock owner.pid_start_unit must be 'linux_jiffies', 'darwin_epoch_us', or null, got {s:?}."
            ))
        })?),
        _ => {
            return Err(StrictJsonError::new(
                "DirLock owner.pid_start_unit must be a valid unit string or null.",
            ));
        }
    };

    if pid_start.is_some() != pid_start_unit.is_some() {
        return Err(StrictJsonError::new(
            "DirLock owner.pid_start and owner.pid_start_unit must be non-null together or both null.",
        ));
    }

    let token = obj["token"]
        .as_str()
        .filter(|s| is_valid_uuidv4(s))
        .ok_or_else(|| {
            StrictJsonError::new("DirLock owner.token must be a lowercase canonical UUIDv4.")
        })?;

    if let Some(fname) = expected_filename {
        let fname_token = parse_owner_filename(fname).ok_or_else(|| {
            StrictJsonError::new(format!("Invalid DirLock owner filename: {fname:?}."))
        })?;
        if fname_token != token {
            return Err(StrictJsonError::new(format!(
                "DirLock owner.token {token:?} disagrees with filename {fname:?}."
            )));
        }
    }

    let created_at = obj["created_at"]
        .as_str()
        .filter(|s| is_valid_rfc3339_utc(s))
        .ok_or_else(|| {
            StrictJsonError::new("DirLock owner.created_at must be a valid RFC 3339 UTC timestamp.")
        })?;

    let heartbeat_at = obj["heartbeat_at"]
        .as_str()
        .filter(|s| is_valid_rfc3339_utc(s))
        .ok_or_else(|| {
            StrictJsonError::new(
                "DirLock owner.heartbeat_at must be a valid RFC 3339 UTC timestamp.",
            )
        })?;

    let ttl_ms = obj["ttl_ms"]
        .as_i64()
        .filter(|&t| t >= MIN_TTL_MS)
        .ok_or_else(|| {
            StrictJsonError::new(format!(
                "DirLock owner.ttl_ms must be an exact integer >= {MIN_TTL_MS}."
            ))
        })?;

    Ok(OwnerMetadata {
        host: host.to_owned(),
        boot_id,
        pid_namespace,
        pid,
        pid_start,
        pid_start_unit,
        token: token.to_owned(),
        created_at: created_at.to_owned(),
        heartbeat_at: heartbeat_at.to_owned(),
        ttl_ms,
    })
}

/// Strictly parse raw `owner-<token>.json` bytes enforcing all `f2.0` rules.
pub fn parse_owner_metadata(
    raw: &[u8],
    expected_filename: Option<&str>,
) -> std::result::Result<OwnerMetadata, StrictJsonError> {
    let opts = StrictJsonOptions {
        max_bytes: Some(MAX_OWNER_BYTES),
        schema_int_keys: &["pid", "ttl_ms"],
        nullable_schema_int_keys: &["pid_start"],
        validate_payload_numbers: true,
    };
    let parsed = parse_json_strict_bytes(raw, &opts)?;
    validate_owner_value(&parsed, expected_filename)
}

// ---------------------------------------------------------------------------
// Cross-platform host & process identity helpers
// ---------------------------------------------------------------------------

/// Trim, lowercase, and validate a canonical boot-session UUID string.
#[must_use]
pub fn normalize_boot_id(raw: &str) -> Option<String> {
    let cleaned = raw.trim().to_ascii_lowercase();
    if is_valid_uuid(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

/// Parse decimal PID namespace inode string from `readlink("/proc/self/ns/pid")`.
#[must_use]
pub fn parse_linux_pid_namespace(raw_readlink: &str) -> Option<String> {
    let trimmed = raw_readlink.trim();
    let inner = trimmed.strip_prefix("pid:[")?.strip_suffix(']')?;
    if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
        Some(inner.to_owned())
    } else {
        None
    }
}

/// Parse Linux `/proc/<pid>/stat` strictly AFTER the last `')'`.
///
/// Handles process `comm` names containing spaces, digits, and nested/multiple parentheses.
/// Returns `(pid, comm, state, starttime_field_22)`.
pub fn parse_linux_proc_stat(
    raw_stat: &str,
) -> std::result::Result<(i64, String, String, i64), String> {
    let Some(lparen) = raw_stat.find('(') else {
        return Err(format!("Malformed /proc/<pid>/stat line: {raw_stat:?}"));
    };
    let Some(rparen) = raw_stat.rfind(')') else {
        return Err(format!("Malformed /proc/<pid>/stat line: {raw_stat:?}"));
    };
    if lparen == 0 || rparen <= lparen {
        return Err(format!("Malformed /proc/<pid>/stat line: {raw_stat:?}"));
    }

    let pid = raw_stat[..lparen]
        .trim()
        .parse::<i64>()
        .map_err(|_| format!("Invalid pid in /proc/<pid>/stat: {raw_stat:?}"))?;
    let comm = raw_stat[lparen + 1..rparen].to_owned();
    let after: Vec<&str> = raw_stat[rparen + 1..].split_whitespace().collect();
    // Field 3 (state) is after[0]; field 22 (starttime) is after[22 - 3] == after[19].
    if after.len() <= 19 {
        return Err(format!(
            "/proc/<pid>/stat has too few fields after last ')': expected >= 20, got {}",
            after.len()
        ));
    }
    let state = after[0].to_owned();
    let starttime = after[19]
        .parse::<i64>()
        .map_err(|_| format!("Invalid starttime field 22 in /proc/<pid>/stat: {raw_stat:?}"))?;
    if pid < 1 || starttime < 0 {
        return Err(format!(
            "Invalid pid/starttime in /proc/<pid>/stat: pid={pid}, start={starttime}"
        ));
    }
    Ok((pid, comm, state, starttime))
}

/// Encode Darwin `kp_proc.p_starttime` `struct timeval` as exact integer microseconds.
#[must_use]
pub const fn encode_darwin_pid_start(tv_sec: i64, tv_usec: i64) -> i64 {
    tv_sec * 1_000_000 + tv_usec
}

/// Read local OS boot session UUID (Linux `/proc/sys/kernel/random/boot_id`, macOS
/// `sysctlbyname("kern.bootsessionuuid")`).
#[must_use]
pub fn read_local_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        normalize_boot_id(&raw)
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = [0_u8; 64];
        let mut len: libc::size_t = buf.len();
        // SAFETY: `kern.bootsessionuuid` is a valid NUL-terminated sysctl name and `buf` is
        // writable for `len` bytes.
        let rc = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        let slice_len = len.min(buf.len());
        let nul_pos = buf[..slice_len]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(slice_len);
        let raw = std::str::from_utf8(&buf[..nul_pos]).ok()?;
        normalize_boot_id(raw)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Read local Linux PID namespace inode string via `readlink("/proc/self/ns/pid")`, or `None` on
/// macOS / non-Linux platforms.
#[must_use]
pub fn read_local_pid_namespace() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let target = fs::read_link("/proc/self/ns/pid").ok()?;
        parse_linux_pid_namespace(&target.to_string_lossy())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Read process start time and canonical unit for `pid` on Linux or macOS.
#[must_use]
pub fn read_process_start(pid: i64) -> (Option<i64>, Option<PidStartUnit>) {
    if pid < 1 {
        return (None, None);
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return (None, None);
        };
        match parse_linux_proc_stat(&raw) {
            Ok((_, _, _, starttime)) => (Some(starttime), Some(PidStartUnit::LinuxJiffies)),
            Err(_) => (None, None),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(pid_cint) = libc::c_int::try_from(pid) else {
            return (None, None);
        };

        // 64-bit Darwin struct kinfo_proc is 648 bytes with `kp_proc.p_starttime` (`struct timeval`)
        // located at byte offset 0 on both arm64 and x86_64.
        #[repr(C)]
        struct DarwinKinfoProc {
            p_starttime: libc::timeval,
            _rest: [u8; 648 - std::mem::size_of::<libc::timeval>()],
        }

        let mut mib: [libc::c_int; 4] = [
            libc::CTL_KERN,
            libc::KERN_PROC,
            libc::KERN_PROC_PID,
            pid_cint,
        ];
        let mut kp: DarwinKinfoProc = unsafe { std::mem::zeroed() };
        let mut size: libc::size_t = std::mem::size_of::<DarwinKinfoProc>();
        // SAFETY: `mib` has 4 elements and `kp` is writable for `size` bytes.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                4,
                (&mut kp as *mut DarwinKinfoProc).cast::<libc::c_void>(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size < std::mem::size_of::<libc::timeval>() {
            return (None, None);
        }
        let tv_sec: i64 = kp.p_starttime.tv_sec;
        let tv_usec = i64::from(kp.p_starttime.tv_usec);
        if tv_sec < 0 || tv_usec < 0 {
            return (None, None);
        }
        (
            Some(encode_darwin_pid_start(tv_sec, tv_usec)),
            Some(PidStartUnit::DarwinEpochUs),
        )
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (None, None)
    }
}

fn read_local_hostname() -> String {
    let mut buf = [0_u8; 256];
    // SAFETY: `buf` is valid writable memory of length `buf.len()`.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
    if rc == 0 {
        let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..nul_pos]).trim().to_owned();
        if !name.is_empty() {
            return name;
        }
    }
    "unknown".to_owned()
}

/// Capture the current process's canonical DirLock identity.
#[must_use]
pub fn get_local_identity() -> LocalIdentity {
    let platform = LockPlatform::current();
    let host = read_local_hostname();
    let pid = i64::from(std::process::id());
    let boot_id = read_local_boot_id();
    let pid_namespace = read_local_pid_namespace();
    let (pid_start, pid_start_unit) = read_process_start(pid);
    LocalIdentity {
        platform,
        host,
        boot_id,
        pid_namespace,
        pid,
        pid_start,
        pid_start_unit,
    }
}

/// Probe local `pid` via `kill(pid, 0)` and OS start-time lookup.
///
/// `EPERM` is treated as ALIVE (never proof of death), and start-time lookup is still attempted
/// for PID-reuse verification.
#[must_use]
pub fn probe_pid(pid: i64) -> PidProbeResult {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return PidProbeResult {
            kill_0_result: Kill0Result::Error,
            observed_pid_start: None,
            observed_pid_start_unit: None,
        };
    };
    // SAFETY: Signal 0 only checks process existence/permissions without delivering a signal.
    let rc = unsafe { libc::kill(pid_t, 0) };
    let kill_0_result = if rc == 0 {
        Kill0Result::Alive
    } else {
        match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ESRCH) => {
                return PidProbeResult {
                    kill_0_result: Kill0Result::Esrch,
                    observed_pid_start: None,
                    observed_pid_start_unit: None,
                };
            }
            Some(libc::EPERM) => Kill0Result::Eperm,
            _ => {
                return PidProbeResult {
                    kill_0_result: Kill0Result::Error,
                    observed_pid_start: None,
                    observed_pid_start_unit: None,
                };
            }
        }
    };

    let (observed_pid_start, observed_pid_start_unit) = read_process_start(pid);
    PidProbeResult {
        kill_0_result,
        observed_pid_start,
        observed_pid_start_unit,
    }
}

// ---------------------------------------------------------------------------
// Stale-owner decision logic (A9, A18, B3, B8)
// ---------------------------------------------------------------------------

/// Evaluate normative `f2.0` DirLock stale-owner rules returning full decision details.
#[must_use]
pub fn evaluate_owner_stale_detailed<F>(
    owner: &OwnerLivenessInfo,
    local_identity: &LocalIdentity,
    local_locks: bool,
    fs_now_ms: i64,
    owner_mtime_ms: i64,
    mut pid_probe_fn: F,
) -> StaleEvaluation
where
    F: FnMut(i64) -> PidProbeResult,
{
    let ttl_expired =
        (i128::from(fs_now_ms) - i128::from(owner_mtime_ms)) > i128::from(owner.ttl_ms);

    if owner.host == local_identity.host
        && let (Some(o_boot), Some(l_boot)) = (&owner.boot_id, &local_identity.boot_id)
    {
        if o_boot != l_boot {
            if local_locks {
                return StaleEvaluation {
                    stale: true,
                    allow_instant_reclaim: true,
                    reason: "same_host_reboot",
                };
            }
            return StaleEvaluation {
                stale: ttl_expired,
                allow_instant_reclaim: false,
                reason: if ttl_expired {
                    "ttl_expired"
                } else {
                    "inconclusive_shared_mount_boot_id_mismatch_within_ttl"
                },
            };
        }

        // Same host + same non-null boot_id: check platform PID namespace rule.
        let ns_ok = match local_identity.platform {
            LockPlatform::Linux => matches!(
                (&owner.pid_namespace, &local_identity.pid_namespace),
                (Some(a), Some(b)) if !a.is_empty() && a == b
            ),
            LockPlatform::Darwin => {
                owner.pid_namespace.is_none() && local_identity.pid_namespace.is_none()
            }
            LockPlatform::Other => false,
        };

        if ns_ok && owner.pid >= 1 {
            let probe = pid_probe_fn(owner.pid);
            match probe.kill_0_result {
                Kill0Result::Esrch => {
                    return StaleEvaluation {
                        stale: true,
                        allow_instant_reclaim: true,
                        reason: "same_host_pid_dead",
                    };
                }
                Kill0Result::Alive | Kill0Result::Eperm => {
                    let obs_unit = probe
                        .observed_pid_start_unit
                        .or(local_identity.pid_start_unit);
                    if let (Some(o_start), Some(obs_start), Some(o_unit), Some(obs_u)) = (
                        owner.pid_start,
                        probe.observed_pid_start,
                        owner.pid_start_unit,
                        obs_unit,
                    ) && o_unit == obs_u
                    {
                        if o_start != obs_start {
                            return StaleEvaluation {
                                stale: true,
                                allow_instant_reclaim: true,
                                reason: "same_host_pid_recycled",
                            };
                        }
                        return StaleEvaluation {
                            stale: false,
                            allow_instant_reclaim: false,
                            reason: if probe.kill_0_result == Kill0Result::Eperm {
                                "alive_eperm_matching_identity"
                            } else {
                                "alive_matching_identity"
                            },
                        };
                    }
                    // Missing or incomparable pid_start / unit -> fall back to fs_now_ms TTL.
                    return StaleEvaluation {
                        stale: ttl_expired,
                        allow_instant_reclaim: false,
                        reason: if ttl_expired {
                            "ttl_expired"
                        } else {
                            "within_ttl"
                        },
                    };
                }
                Kill0Result::NotApplicable | Kill0Result::Error => {}
            }
        }
    }

    StaleEvaluation {
        stale: ttl_expired,
        allow_instant_reclaim: false,
        reason: if ttl_expired {
            "ttl_expired"
        } else {
            "within_ttl"
        },
    }
}

/// Return `true` iff `owner` is proven dead or expired past `owner.ttl_ms` on the filesystem clock.
#[must_use]
pub fn evaluate_owner_stale<F>(
    owner: &OwnerLivenessInfo,
    local_identity: &LocalIdentity,
    local_locks: bool,
    fs_now_ms: i64,
    owner_mtime_ms: i64,
    pid_probe_fn: F,
) -> bool
where
    F: FnMut(i64) -> PidProbeResult,
{
    evaluate_owner_stale_detailed(
        owner,
        local_identity,
        local_locks,
        fs_now_ms,
        owner_mtime_ms,
        pid_probe_fn,
    )
    .stale
}

// ---------------------------------------------------------------------------
// Advisory DirLock implementation
// ---------------------------------------------------------------------------

/// Configuration options for [`DirLock`].
#[derive(Debug, Clone)]
pub struct DirLockOptions {
    pub local_locks: bool,
    pub ttl_ms: i64,
    pub timeout_ms: u64,
    pub max_attempts: Option<u32>,
    pub purpose: String,
    pub poll_min_ms: u64,
    pub poll_max_ms: u64,
    pub identity: Option<LocalIdentity>,
}

impl DirLockOptions {
    /// Construct default DirLock options for a mount with locality `local_locks`.
    #[must_use]
    pub fn new(local_locks: bool) -> Self {
        Self {
            local_locks,
            ttl_ms: DEFAULT_TTL_MS,
            timeout_ms: 10_000,
            max_attempts: None,
            purpose: "maintenance".to_owned(),
            poll_min_ms: 25,
            poll_max_ms: 250,
            identity: None,
        }
    }
}

type SyncFdHook = Box<dyn FnMut(RawFd) -> Result<()> + Send>;
type SyncDirHook = Box<dyn FnMut(&Path) -> Result<()> + Send>;
type FsNowMsHook = Box<dyn FnMut(&Path) -> Result<i64> + Send>;
type PidProbeHook = Box<dyn FnMut(i64) -> PidProbeResult + Send>;

/// Injectable OS hooks for fault-injection and deterministic testing of [`DirLock`].
#[derive(Default)]
pub struct DirLockHooks {
    pub sync_fd_fn: Option<SyncFdHook>,
    pub sync_dir_fn: Option<SyncDirHook>,
    pub fs_now_ms_fn: Option<FsNowMsHook>,
    pub pid_probe_fn: Option<PidProbeHook>,
}

impl fmt::Debug for DirLockHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirLockHooks")
            .field("sync_fd_fn", &self.sync_fd_fn.is_some())
            .field("sync_dir_fn", &self.sync_dir_fn.is_some())
            .field("fs_now_ms_fn", &self.fs_now_ms_fn.is_some())
            .field("pid_probe_fn", &self.pid_probe_fn.is_some())
            .finish()
    }
}

/// Flock-free advisory directory lock with atomic non-empty `rename()`, `C10`/`A8` crash-durable
/// post-rename reconciliation, `utimensat` heartbeats, and token-scoped release/reclaim.
pub struct DirLock {
    locks_dir: PathBuf,
    name: String,
    lock_dir: PathBuf,
    local_locks: bool,
    ttl_ms: i64,
    timeout_ms: u64,
    max_attempts: Option<u32>,
    purpose: String,
    poll_min_ms: u64,
    poll_max_ms: u64,
    identity: Option<LocalIdentity>,
    hooks: DirLockHooks,
    token: Option<String>,
    owner: Option<OwnerMetadata>,
    held: bool,
}

impl fmt::Debug for DirLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirLock")
            .field("locks_dir", &self.locks_dir)
            .field("name", &self.name)
            .field("lock_dir", &self.lock_dir)
            .field("local_locks", &self.local_locks)
            .field("ttl_ms", &self.ttl_ms)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_attempts", &self.max_attempts)
            .field("purpose", &self.purpose)
            .field("held", &self.held)
            .field("token", &self.token)
            .finish()
    }
}

impl DirLock {
    /// Construct a new [`DirLock`] using live OS durability and clock primitives.
    pub fn new(
        locks_dir: impl Into<PathBuf>,
        name: impl Into<String>,
        options: DirLockOptions,
    ) -> Result<Self> {
        Self::with_hooks(locks_dir, name, options, DirLockHooks::default())
    }

    /// Construct a new [`DirLock`] with optional injectable OS hooks.
    pub fn with_hooks(
        locks_dir: impl Into<PathBuf>,
        name: impl Into<String>,
        options: DirLockOptions,
        hooks: DirLockHooks,
    ) -> Result<Self> {
        let name = name.into();
        if !is_valid_lock_name(&name) {
            return Err(FsqliteError::invalid_argument(format!(
                "Invalid DirLock name {name:?}; must match ^[a-z0-9][a-z0-9._-]{{0,63}}$."
            )));
        }
        if options.ttl_ms < MIN_TTL_MS {
            return Err(FsqliteError::invalid_argument(format!(
                "DirLock ttl_ms must be >= {MIN_TTL_MS}, got {}.",
                options.ttl_ms
            )));
        }
        if let Some(max_attempts) = options.max_attempts
            && max_attempts < 1
        {
            return Err(FsqliteError::invalid_argument(format!(
                "DirLock max_attempts must be >= 1, got {max_attempts}."
            )));
        }
        if options.poll_max_ms < options.poll_min_ms {
            return Err(FsqliteError::invalid_argument(
                "Invalid DirLock poll interval bounds (poll_max_ms < poll_min_ms).",
            ));
        }

        let locks_dir = locks_dir.into();
        let lock_dir = locks_dir.join(format!("{name}.lock"));

        Ok(Self {
            locks_dir,
            name,
            lock_dir,
            local_locks: options.local_locks,
            ttl_ms: options.ttl_ms,
            timeout_ms: options.timeout_ms,
            max_attempts: options.max_attempts,
            purpose: options.purpose,
            poll_min_ms: options.poll_min_ms,
            poll_max_ms: options.poll_max_ms,
            identity: options.identity,
            hooks,
            token: None,
            owner: None,
            held: false,
        })
    }

    #[must_use]
    pub fn locks_dir(&self) -> &Path {
        &self.locks_dir
    }

    #[must_use]
    pub fn lock_dir(&self) -> &Path {
        &self.lock_dir
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    #[must_use]
    pub fn owner(&self) -> Option<&OwnerMetadata> {
        self.owner.as_ref()
    }

    #[must_use]
    pub const fn is_held(&self) -> bool {
        self.held
    }

    fn call_sync_dir(&mut self, dir: &Path) -> Result<()> {
        match &mut self.hooks.sync_dir_fn {
            Some(f) => f(dir),
            None => default_sync_dir(dir),
        }
    }

    fn call_fs_now_ms(&mut self, dir: &Path) -> Result<i64> {
        match &mut self.hooks.fs_now_ms_fn {
            Some(f) => f(dir),
            None => default_fs_now_ms(dir),
        }
    }

    fn cleanup_tmp_dir(tmp_dir: &Path, token: &str) {
        let _ = fs::remove_file(tmp_dir.join(format!("owner-{token}.json")));
        let _ = fs::remove_dir(tmp_dir);
    }

    /// Crash-durable token-scoped reconciliation after post-rename `sync_dir` or ambiguous
    /// `rename()` error (`C10`/`A8`).
    fn reconcile_own_lock(&mut self, tmp_dir: &Path, token: &str) {
        let unlinked_own =
            fs::remove_file(self.lock_dir.join(format!("owner-{token}.json"))).is_ok();
        let _ = fs::remove_dir(&self.lock_dir);
        if unlinked_own && self.lock_dir.is_dir() {
            let lock_dir = self.lock_dir.clone();
            let _ = self.call_sync_dir(&lock_dir);
        }
        Self::cleanup_tmp_dir(tmp_dir, token);
        if self.locks_dir.is_dir() {
            let locks_dir = self.locks_dir.clone();
            let _ = self.call_sync_dir(&locks_dir);
        }
    }

    /// Inspect `locks/<name>.lock/` and perform token-scoped compare-and-reclaim if stale.
    ///
    /// Returns `Ok(true)` if a stale owner was unlinked or the lock dir is gone/empty so the
    /// caller can retry `rename()` immediately.
    fn inspect_and_maybe_reclaim(&mut self, local_id: &LocalIdentity) -> Result<bool> {
        let read_dir = match fs::read_dir(&self.lock_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Err(err) => {
                return Err(FsqliteError::from_io_error(
                    err,
                    format!("Failed to list lock directory {}", self.lock_dir.display()),
                ));
            }
        };

        let mut entries = Vec::new();
        for item in read_dir {
            match item {
                Ok(ent) => entries.push(ent.file_name().to_string_lossy().into_owned()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to read entry in {}", self.lock_dir.display()),
                    ));
                }
            }
        }

        if entries.is_empty() {
            return Ok(true);
        }

        let mut owner_files: Vec<String> = entries
            .into_iter()
            .filter(|e| parse_owner_filename(e).is_some())
            .collect();
        owner_files.sort();
        if owner_files.is_empty() {
            // Unrecognized non-owner entries: never delete online (quiescent GC only).
            return Ok(false);
        }

        let fname = &owner_files[0];
        let stale_token = parse_owner_filename(fname)
            .expect("filtered by parse_owner_filename")
            .to_owned();
        let owner_path = self.lock_dir.join(fname);

        let (raw, st) = match read_bounded_regular_file(&owner_path, MAX_OWNER_BYTES) {
            Ok(pair) => pair,
            Err(BoundedReadError::NotFound(_)) => return Ok(true),
            Err(BoundedReadError::NonRegularFile(_) | BoundedReadError::TooLarge(_)) => {
                return Ok(false);
            }
            Err(BoundedReadError::Io(io_err)) => return Err(io_err),
        };

        let stale_owner = match parse_owner_metadata(&raw, Some(fname)) {
            Ok(meta) => meta,
            Err(_) => {
                // Malformed or mismatched owner file: never delete online; wait until timeout.
                return Ok(false);
            }
        };

        let owner_mtime_ms = stat_mtime_ns(&st).div_euclid(1_000_000);
        let locks_dir = self.locks_dir.clone();
        let now_ms = self.call_fs_now_ms(&locks_dir)?;
        let owner_view = OwnerLivenessInfo::from(&stale_owner);

        let is_stale = match &mut self.hooks.pid_probe_fn {
            Some(probe_fn) => evaluate_owner_stale(
                &owner_view,
                local_id,
                self.local_locks,
                now_ms,
                owner_mtime_ms,
                probe_fn,
            ),
            None => evaluate_owner_stale(
                &owner_view,
                local_id,
                self.local_locks,
                now_ms,
                owner_mtime_ms,
                probe_pid,
            ),
        };

        if !is_stale {
            return Ok(false);
        }

        // Hardened token-scoped compare-and-reclaim (A4): NEVER rename or rm -rf lock_dir!
        if let Err(err) = fs::remove_file(self.lock_dir.join(format!("owner-{stale_token}.json")))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to unlink stale lock owner {}", owner_path.display()),
            ));
        }

        if let Err(err) = fs::remove_dir(&self.lock_dir)
            && !matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTEMPTY | libc::EEXIST)
            )
        {
            return Err(FsqliteError::from_io_error(
                err,
                format!(
                    "Failed to rmdir reclaimed lock directory {}",
                    self.lock_dir.display()
                ),
            ));
        }

        Ok(true)
    }

    fn jitter_duration_ms(&self) -> u64 {
        if self.poll_max_ms <= self.poll_min_ms {
            return self.poll_min_ms;
        }
        let span = self.poll_max_ms - self.poll_min_ms + 1;
        let tick = JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mixed = tick
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.poll_min_ms + (mixed % span)
    }

    /// Acquire the advisory DirLock atomically, reclaiming proven-stale holders as needed.
    pub fn acquire(&mut self) -> Result<OwnerMetadata> {
        if self.held
            && let Some(owner) = &self.owner
        {
            return Ok(owner.clone());
        }

        let locks_dir = self.locks_dir.clone();
        ensure_dir_0700_with_sync(&locks_dir, true, |dir| self.call_sync_dir(dir))?;

        let local_id = self.identity.clone().unwrap_or_else(get_local_identity);
        let token = new_uuidv4();
        let now_iso = utc_now_iso();
        let owner_meta = OwnerMetadata {
            host: local_id.host.clone(),
            boot_id: local_id.boot_id.clone(),
            pid_namespace: local_id.pid_namespace.clone(),
            pid: local_id.pid,
            pid_start: local_id.pid_start,
            pid_start_unit: local_id.pid_start_unit,
            token: token.clone(),
            created_at: now_iso.clone(),
            heartbeat_at: now_iso,
            ttl_ms: self.ttl_ms,
        };

        let tmp_dir = self.locks_dir.join(format!(".tmp-{token}"));
        let tmp_owner = tmp_dir.join(format!("owner-{token}.json"));

        let c_tmp_dir = CString::new(tmp_dir.as_os_str().as_bytes()).map_err(|_| {
            FsqliteError::invalid_argument(format!(
                "DirLock path contains interior NUL byte: {}",
                tmp_dir.display()
            ))
        })?;
        // SAFETY: `c_tmp_dir` is a valid NUL-terminated path string.
        if unsafe { libc::mkdir(c_tmp_dir.as_ptr(), 0o700) } != 0 {
            return Err(FsqliteError::from_io_error(
                std::io::Error::last_os_error(),
                format!(
                    "Failed to create DirLock staging directory {}",
                    tmp_dir.display()
                ),
            ));
        }

        let stage_res: Result<()> = (|| {
            let owner_bytes = canonical_json_bytes(&owner_meta.to_json_value()).map_err(|err| {
                FsqliteError::invalid_argument(format!(
                    "Failed to serialize DirLock owner payload: {err}"
                ))
            })?;
            match &mut self.hooks.sync_fd_fn {
                Some(sync_fd_fn) => {
                    write_file_exclusive_and_sync_with(&tmp_owner, &owner_bytes, 0o600, |fd| {
                        sync_fd_fn(fd)
                    })?;
                }
                None => {
                    write_file_exclusive_and_sync_with(
                        &tmp_owner,
                        &owner_bytes,
                        0o600,
                        default_sync_fd,
                    )?;
                }
            }
            self.call_sync_dir(&tmp_dir)?;
            Ok(())
        })();

        if let Err(err) = stage_res {
            Self::cleanup_tmp_dir(&tmp_dir, &token);
            return Err(err);
        }

        let deadline = Instant::now() + Duration::from_millis(self.timeout_ms);
        let mut attempts: u32 = 0;

        loop {
            attempts = attempts.saturating_add(1);
            match fs::rename(&tmp_dir, &self.lock_dir) {
                Ok(()) => break,
                Err(err) if matches!(err.raw_os_error(), Some(libc::EEXIST | libc::ENOTEMPTY)) => {
                    let retry_immediately = match self.inspect_and_maybe_reclaim(&local_id) {
                        Ok(retry) => retry,
                        Err(inspect_err) => {
                            Self::cleanup_tmp_dir(&tmp_dir, &token);
                            return Err(inspect_err);
                        }
                    };

                    if let Some(max_attempts) = self.max_attempts
                        && attempts >= max_attempts
                    {
                        Self::cleanup_tmp_dir(&tmp_dir, &token);
                        return Err(FsqliteError::lock_timeout(format!(
                            "DirLock '{}' exceeded max_attempts={max_attempts}.",
                            self.name
                        )));
                    }

                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() && !(retry_immediately && attempts == 1) {
                        Self::cleanup_tmp_dir(&tmp_dir, &token);
                        return Err(FsqliteError::lock_timeout(format!(
                            "Timed out waiting {}ms for DirLock '{}'.",
                            self.timeout_ms, self.name
                        )));
                    }

                    if !retry_immediately && !remaining.is_zero() {
                        let jitter = Duration::from_millis(self.jitter_duration_ms());
                        let sleep_dur = remaining.min(jitter);
                        if !sleep_dur.is_zero() {
                            std::thread::sleep(sleep_dur);
                        }
                    }
                }
                Err(err) => {
                    // Ambiguous or unexpected rename error: reconcile own token before returning.
                    self.reconcile_own_lock(&tmp_dir, &token);
                    return Err(FsqliteError::from_io_error(
                        err,
                        format!("Failed to publish DirLock '{}' via rename", self.name),
                    ));
                }
            }
        }

        // rename() succeeded: sync_dir(locks/) is mandatory!
        // On failure, execute crash-durable token-scoped reconciliation (C10/A8).
        let locks_dir = self.locks_dir.clone();
        if let Err(err) = self.call_sync_dir(&locks_dir) {
            self.reconcile_own_lock(&tmp_dir, &token);
            return Err(err);
        }

        self.token = Some(token);
        self.owner = Some(owner_meta.clone());
        self.held = true;
        Ok(owner_meta)
    }

    /// Refresh `owner-<token>.json` mtime via `utimensat(..., UTIME_NOW, AT_SYMLINK_NOFOLLOW)`.
    ///
    /// Returns `Ok(true)` if refreshed, `Ok(false)` if the lock was already released or reclaimed.
    pub fn heartbeat(&mut self) -> Result<bool> {
        let Some(token) = &self.token else {
            return Ok(false);
        };
        if !self.held {
            return Ok(false);
        }

        let owner_path = self.lock_dir.join(format!("owner-{token}.json"));
        let cpath = CString::new(owner_path.as_os_str().as_bytes()).map_err(|_| {
            FsqliteError::invalid_argument(format!(
                "Owner path contains interior NUL byte: {}",
                owner_path.display()
            ))
        })?;
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_NOW,
            },
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_NOW,
            },
        ];

        // SAFETY: `cpath` is a valid NUL-terminated path and `times` points to 2 valid timespecs.
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                cpath.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            return Ok(true);
        }

        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            self.held = false;
            return Ok(false);
        }
        Err(FsqliteError::from_io_error(
            err,
            format!("Failed to refresh heartbeat for DirLock '{}'", self.name),
        ))
    }

    /// Atomically release this holder's lock via token-scoped compare-and-delete.
    pub fn release(&mut self) -> Result<()> {
        let Some(token) = self.token.take() else {
            return Ok(());
        };
        self.owner = None;
        self.held = false;

        if let Err(err) = fs::remove_file(self.lock_dir.join(format!("owner-{token}.json")))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to unlink DirLock owner file for '{}'", self.name),
            ));
        }

        if let Err(err) = fs::remove_dir(&self.lock_dir)
            && !matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ENOTEMPTY | libc::EEXIST)
            )
        {
            return Err(FsqliteError::from_io_error(
                err,
                format!("Failed to rmdir DirLock '{}'", self.name),
            ));
        }

        if self.locks_dir.is_dir() {
            let locks_dir = self.locks_dir.clone();
            self.call_sync_dir(&locks_dir)?;
        }
        Ok(())
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        if self.token.is_some() {
            let _ = self.release();
        }
    }
}

/// Read-only inspection of `locks/<name>.lock/` for `doctor` (ZERO clock probe writes).
#[must_use]
pub fn inspect_locks_readonly(
    locks_dir: &Path,
    local_locks: bool,
    local_identity: Option<&LocalIdentity>,
) -> Vec<InspectedLock> {
    if !locks_dir.is_dir() {
        return Vec::new();
    }
    let owned_local_id;
    let local_id = match local_identity {
        Some(id) => id,
        None => {
            owned_local_id = get_local_identity();
            &owned_local_id
        }
    };

    let Ok(rd) = fs::read_dir(locks_dir) else {
        return Vec::new();
    };
    let mut dir_entries: Vec<String> = rd
        .filter_map(std::result::Result::ok)
        .map(|ent| ent.file_name().to_string_lossy().into_owned())
        .collect();
    dir_entries.sort();

    let mut results = Vec::new();
    for entry in dir_entries {
        let Some(lock_name) = entry.strip_suffix(".lock") else {
            continue;
        };
        if !is_valid_lock_name(lock_name) {
            continue;
        }
        let lock_path = locks_dir.join(&entry);
        let Ok(sym_meta) = fs::symlink_metadata(&lock_path) else {
            continue;
        };
        if !sym_meta.file_type().is_dir() {
            continue;
        }

        let Ok(child_rd) = fs::read_dir(&lock_path) else {
            continue;
        };
        let mut owner_files: Vec<String> = child_rd
            .filter_map(std::result::Result::ok)
            .map(|ent| ent.file_name().to_string_lossy().into_owned())
            .filter(|name| parse_owner_filename(name).is_some())
            .collect();
        owner_files.sort();

        let Some(fname) = owner_files.first() else {
            results.push(InspectedLock {
                name: lock_name.to_owned(),
                stale: false,
                token: None,
                host: None,
                pid: None,
            });
            continue;
        };

        let Ok((raw, st)) = read_bounded_regular_file(&lock_path.join(fname), MAX_OWNER_BYTES)
        else {
            results.push(InspectedLock {
                name: lock_name.to_owned(),
                stale: false,
                token: None,
                host: None,
                pid: None,
            });
            continue;
        };
        let Ok(owner) = parse_owner_metadata(&raw, Some(fname)) else {
            results.push(InspectedLock {
                name: lock_name.to_owned(),
                stale: false,
                token: None,
                host: None,
                pid: None,
            });
            continue;
        };

        // Zero clock probes: pass owner_mtime_ms as fs_now_ms so only instant same-host proofs trigger!
        let owner_mtime_ms = stat_mtime_ns(&st).div_euclid(1_000_000);
        let owner_view = OwnerLivenessInfo::from(&owner);
        let verdict = evaluate_owner_stale_detailed(
            &owner_view,
            local_id,
            local_locks,
            owner_mtime_ms,
            owner_mtime_ms,
            probe_pid,
        );
        results.push(InspectedLock {
            name: lock_name.to_owned(),
            stale: verdict.stale,
            token: Some(owner.token),
            host: Some(owner.host),
            pid: Some(owner.pid),
        });
    }

    results
}
