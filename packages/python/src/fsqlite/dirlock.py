"""Hardened flock-free advisory DirLock protocol and cross-language wire identity.

Implements ``docs/format-spec.md#directory-lock-contract`` (A4, A8, A9, A10, A18, B3, B8, C10)
and validates against ``conformance/fixtures/dirlock/cases.json``.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import errno
import os
import random
import re
import socket
import struct
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Literal

from fsqlite.durability import (
    ensure_dir_0700,
    write_file_exclusive_and_sync,
)
from fsqlite.durability import fs_now_ms as default_fs_now_ms
from fsqlite.durability import sync_dir as default_sync_dir
from fsqlite.errors import InvalidArgumentError, IoError, LockTimeoutError
from fsqlite.json_strict import (
    MAX_OWNER_BYTES,
    StrictJsonError,
    canonical_json_bytes,
    is_exact_int,
    is_valid_rfc3339_utc,
    is_valid_uuid,
    is_valid_uuidv4,
    new_uuidv4,
    parse_json_strict_bytes,
    read_bounded_regular_file,
    utc_now_iso,
)

LOCK_NAME_RE: re.Pattern[str] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
OWNER_FILENAME_RE: re.Pattern[str] = re.compile(
    r"^owner-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.json$"
)
PID_NS_READLINK_RE: re.Pattern[str] = re.compile(r"^pid:\[(\d+)\]$")
PID_NS_DIGITS_RE: re.Pattern[str] = re.compile(r"^[0-9]+$")

MIN_TTL_MS: int = 1000
DEFAULT_TTL_MS: int = 60_000

PidStartUnit = Literal["linux_jiffies", "darwin_epoch_us"]
VALID_PID_START_UNITS: frozenset[str] = frozenset({"linux_jiffies", "darwin_epoch_us"})

OWNER_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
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
    }
)

# Darwin sysctl constants for KERN_PROC_PID -> struct kinfo_proc (648 bytes, p_starttime at offset 0).
_DARWIN_CTL_KERN: int = 1
_DARWIN_KERN_PROC: int = 14
_DARWIN_KERN_PROC_PID: int = 1
_DARWIN_KINFO_PROC_SIZE: int = 648


@dataclass(frozen=True, slots=True)
class LocalIdentity:
    """Host, boot session, namespace, and process start identity for DirLock liveness checks."""

    platform: Literal["linux", "darwin", "other"]
    host: str
    boot_id: str | None
    pid_namespace: str | None
    pid: int
    pid_start: int | None
    pid_start_unit: PidStartUnit | None


@dataclass(frozen=True, slots=True)
class OwnerMetadata:
    """Normative 10-field wire payload for ``locks/<name>.lock/owner-<token>.json``."""

    host: str
    boot_id: str | None
    pid_namespace: str | None
    pid: int
    pid_start: int | None
    pid_start_unit: PidStartUnit | None
    token: str
    created_at: str
    heartbeat_at: str
    ttl_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "boot_id": self.boot_id,
            "pid_namespace": self.pid_namespace,
            "pid": self.pid,
            "pid_start": self.pid_start,
            "pid_start_unit": self.pid_start_unit,
            "token": self.token,
            "created_at": self.created_at,
            "heartbeat_at": self.heartbeat_at,
            "ttl_ms": self.ttl_ms,
        }


@dataclass(frozen=True, slots=True)
class PidProbeResult:
    """Result of probing a local PID via ``kill(pid, 0)`` and OS start-time lookup."""

    kill_0_result: Literal["0", "EPERM", "ESRCH", "not_applicable", "error"]
    observed_pid_start: int | None = None
    observed_pid_start_unit: PidStartUnit | None = None


@dataclass(frozen=True, slots=True)
class StaleEvaluation:
    """Detailed DirLock stale-owner verdict separating instant proof vs. filesystem-clock TTL."""

    stale: bool
    allow_instant_reclaim: bool
    reason: str


# ---------------------------------------------------------------------------
# Wire schema parsing and validation
# ---------------------------------------------------------------------------


def validate_owner_dict(
    obj: Mapping[str, Any],
    *,
    expected_filename: str | None = None,
) -> OwnerMetadata:
    """Validate an ``owner-<token>.json`` mapping against the exact f2.0 wire schema."""
    if not isinstance(obj, Mapping):
        raise StrictJsonError("DirLock owner metadata must be a JSON object.")

    keys = set(obj.keys())
    missing = sorted(OWNER_REQUIRED_KEYS - keys)
    if missing:
        raise StrictJsonError(f"DirLock owner metadata missing required keys: {missing}.")
    extra = sorted(keys - OWNER_REQUIRED_KEYS)
    if extra:
        raise StrictJsonError(f"DirLock owner metadata contains unknown keys: {extra}.")

    host = obj["host"]
    if not isinstance(host, str) or not host:
        raise StrictJsonError(f"DirLock owner.host must be a non-empty string, got {host!r}.")

    boot_id = obj["boot_id"]
    if boot_id is not None and (not isinstance(boot_id, str) or not is_valid_uuid(boot_id)):
        raise StrictJsonError(
            f"DirLock owner.boot_id must be a lowercase canonical UUID or null, got {boot_id!r}."
        )

    pid_namespace = obj["pid_namespace"]
    if pid_namespace is not None and (
        not isinstance(pid_namespace, str) or PID_NS_DIGITS_RE.match(pid_namespace) is None
    ):
        raise StrictJsonError(
            f"DirLock owner.pid_namespace must be a decimal digit string or null, got {pid_namespace!r}."
        )

    pid = obj["pid"]
    if not is_exact_int(pid) or pid < 1:
        raise StrictJsonError(f"DirLock owner.pid must be an exact integer >= 1, got {pid!r}.")

    pid_start = obj["pid_start"]
    pid_start_unit = obj["pid_start_unit"]
    if (pid_start is None) != (pid_start_unit is None):
        raise StrictJsonError(
            "DirLock owner.pid_start and owner.pid_start_unit must be non-null together or both null."
        )
    if pid_start is not None and (not is_exact_int(pid_start) or pid_start < 0):
        raise StrictJsonError(
            f"DirLock owner.pid_start must be an exact non-negative integer or null, got {pid_start!r}."
        )
    if pid_start_unit is not None and (
        not isinstance(pid_start_unit, str) or pid_start_unit not in VALID_PID_START_UNITS
    ):
        raise StrictJsonError(
            f"DirLock owner.pid_start_unit must be in {sorted(VALID_PID_START_UNITS)} or null, got {pid_start_unit!r}."
        )

    token = obj["token"]
    if not isinstance(token, str) or not is_valid_uuidv4(token):
        raise StrictJsonError(
            f"DirLock owner.token must be a lowercase canonical UUIDv4, got {token!r}."
        )

    if expected_filename is not None:
        m = OWNER_FILENAME_RE.match(expected_filename)
        if m is None:
            raise StrictJsonError(f"Invalid DirLock owner filename: {expected_filename!r}.")
        if m.group(1) != token:
            raise StrictJsonError(
                f"DirLock owner.token {token!r} disagrees with filename {expected_filename!r}."
            )

    created_at = obj["created_at"]
    if not isinstance(created_at, str) or not is_valid_rfc3339_utc(created_at):
        raise StrictJsonError(
            f"DirLock owner.created_at must be a valid RFC 3339 UTC timestamp, got {created_at!r}."
        )

    heartbeat_at = obj["heartbeat_at"]
    if not isinstance(heartbeat_at, str) or not is_valid_rfc3339_utc(heartbeat_at):
        raise StrictJsonError(
            f"DirLock owner.heartbeat_at must be a valid RFC 3339 UTC timestamp, got {heartbeat_at!r}."
        )

    ttl_ms = obj["ttl_ms"]
    if not is_exact_int(ttl_ms) or ttl_ms < MIN_TTL_MS:
        raise StrictJsonError(
            f"DirLock owner.ttl_ms must be an exact integer >= {MIN_TTL_MS}, got {ttl_ms!r}."
        )

    return OwnerMetadata(
        host=host,
        boot_id=boot_id,
        pid_namespace=pid_namespace,
        pid=pid,
        pid_start=pid_start,
        pid_start_unit=pid_start_unit,  # type: ignore[arg-type]
        token=token,
        created_at=created_at,
        heartbeat_at=heartbeat_at,
        ttl_ms=ttl_ms,
    )


def parse_owner_metadata(
    raw: bytes,
    *,
    expected_filename: str | None = None,
) -> OwnerMetadata:
    """Strictly parse raw ``owner-<token>.json`` bytes enforcing all f2.0 rules."""
    parsed = parse_json_strict_bytes(
        raw,
        max_bytes=MAX_OWNER_BYTES,
        schema_int_keys=frozenset({"pid", "ttl_ms"}),
        nullable_schema_int_keys=frozenset({"pid_start"}),
        validate_payload_numbers=True,
    )
    if not isinstance(parsed, dict):
        raise StrictJsonError("DirLock owner metadata root must be a JSON object.")
    return validate_owner_dict(parsed, expected_filename=expected_filename)


# ---------------------------------------------------------------------------
# Cross-platform host & process identity helpers
# ---------------------------------------------------------------------------


def normalize_boot_id(raw: str | None) -> str | None:
    """Trim, lowercase, and validate a canonical boot-session UUID string."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip().lower()
    if not is_valid_uuid(cleaned):
        return None
    return cleaned


def parse_linux_pid_namespace(raw_readlink: str) -> str | None:
    """Parse decimal PID namespace inode string from ``readlink('/proc/self/ns/pid')``."""
    m = PID_NS_READLINK_RE.match(raw_readlink.strip())
    return m.group(1) if m is not None else None


def parse_linux_proc_stat(raw_stat: str) -> tuple[int, str, str, int]:
    """Parse Linux ``/proc/<pid>/stat`` strictly AFTER the last ``')'``.

    Handles process ``comm`` names containing spaces, digits, and nested/multiple parentheses.
    Returns ``(pid, comm, state, starttime_field_22)``.
    """
    lparen = raw_stat.find("(")
    rparen = raw_stat.rfind(")")
    if lparen <= 0 or rparen <= lparen:
        raise ValueError(f"Malformed /proc/<pid>/stat line: {raw_stat!r}")
    pid = int(raw_stat[:lparen].strip())
    comm = raw_stat[lparen + 1 : rparen]
    after = raw_stat[rparen + 1 :].split()
    # Field 3 (state) is after[0]; field 22 (starttime) is after[22 - 3] == after[19].
    if len(after) <= 19:
        raise ValueError(
            f"/proc/<pid>/stat has too few fields after last ')': expected >= 20, got {len(after)}"
        )
    state = after[0]
    starttime = int(after[19])
    if pid < 1 or starttime < 0:
        raise ValueError(f"Invalid pid/starttime in /proc/<pid>/stat: pid={pid}, start={starttime}")
    return (pid, comm, state, starttime)


def encode_darwin_pid_start(tv_sec: int, tv_usec: int) -> int:
    """Encode Darwin ``kp_proc.p_starttime`` ``struct timeval`` as exact integer microseconds."""
    return tv_sec * 1_000_000 + tv_usec


def _load_libc() -> ctypes.CDLL | None:
    lib_name = ctypes.util.find_library("c")
    if lib_name is None:
        return None
    try:
        return ctypes.CDLL(lib_name, use_errno=True)
    except OSError:
        return None


def read_local_boot_id(*, platform: str | None = None) -> str | None:
    """Read local OS boot session UUID (Linux ``/proc/.../boot_id``, macOS ``kern.bootsessionuuid``)."""
    plat = sys.platform if platform is None else platform
    if plat.startswith("linux"):
        try:
            raw = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii")
        except OSError:
            return None
        return normalize_boot_id(raw)

    if plat == "darwin":
        libc = _load_libc()
        if libc is None or not hasattr(libc, "sysctlbyname"):
            return None
        sysctlbyname = libc.sysctlbyname
        sysctlbyname.argtypes = [
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        sysctlbyname.restype = ctypes.c_int
        buf = ctypes.create_string_buffer(64)
        size = ctypes.c_size_t(64)
        rc = sysctlbyname(b"kern.bootsessionuuid", buf, ctypes.byref(size), None, 0)
        if rc != 0 or size.value == 0:
            return None
        raw = buf.value.decode("ascii", errors="replace")
        return normalize_boot_id(raw)

    return None


def read_local_pid_namespace(*, platform: str | None = None) -> str | None:
    """Read local Linux PID namespace inode string, or ``None`` on macOS/unavailable."""
    plat = sys.platform if platform is None else platform
    if not plat.startswith("linux"):
        return None
    try:
        link_target = os.readlink("/proc/self/ns/pid")
    except OSError:
        return None
    return parse_linux_pid_namespace(link_target)


def read_process_start(
    pid: int,
    *,
    platform: str | None = None,
) -> tuple[int | None, PidStartUnit | None]:
    """Read process start time and canonical unit for *pid* on Linux or Darwin."""
    if not is_exact_int(pid) or pid < 1:
        return (None, None)
    plat = sys.platform if platform is None else platform

    if plat.startswith("linux"):
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
            _, _, _, starttime = parse_linux_proc_stat(raw)
        except (OSError, ValueError):
            return (None, None)
        return (starttime, "linux_jiffies")

    if plat == "darwin":
        libc = _load_libc()
        if libc is None or not hasattr(libc, "sysctl"):
            return (None, None)
        sysctl_fn = libc.sysctl
        sysctl_fn.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        sysctl_fn.restype = ctypes.c_int
        mib = (ctypes.c_int * 4)(
            _DARWIN_CTL_KERN,
            _DARWIN_KERN_PROC,
            _DARWIN_KERN_PROC_PID,
            pid,
        )
        buf = ctypes.create_string_buffer(_DARWIN_KINFO_PROC_SIZE)
        size = ctypes.c_size_t(_DARWIN_KINFO_PROC_SIZE)
        rc = sysctl_fn(mib, 4, buf, ctypes.byref(size), None, 0)
        if rc != 0 or size.value < 16:
            return (None, None)
        tv_sec, tv_usec = struct.unpack_from("=qi", buf.raw, 0)
        if tv_sec < 0 or tv_usec < 0:
            return (None, None)
        return (encode_darwin_pid_start(tv_sec, tv_usec), "darwin_epoch_us")

    return (None, None)


def get_local_identity() -> LocalIdentity:
    """Capture current process's canonical DirLock identity."""
    plat: Literal["linux", "darwin", "other"]
    if sys.platform == "darwin":
        plat = "darwin"
    elif sys.platform.startswith("linux"):
        plat = "linux"
    else:
        plat = "other"

    host = socket.gethostname()
    if not host:
        host = os.uname().nodename
    pid = os.getpid()
    boot_id = read_local_boot_id(platform=plat)
    pid_ns = read_local_pid_namespace(platform=plat)
    pid_start, pid_start_unit = read_process_start(pid, platform=plat)
    return LocalIdentity(
        platform=plat,
        host=host,
        boot_id=boot_id,
        pid_namespace=pid_ns,
        pid=pid,
        pid_start=pid_start,
        pid_start_unit=pid_start_unit,
    )


def probe_pid(pid: int, *, platform: str | None = None) -> PidProbeResult:
    """Probe local *pid* using ``kill(pid, 0)`` and OS start-time lookup.

    ``EPERM`` is treated as ALIVE (never proof of death), and start-time lookup is still
    attempted for PID-reuse verification.
    """
    try:
        os.kill(pid, 0)
        kill_res: Literal["0", "EPERM", "ESRCH", "error"] = "0"
    except ProcessLookupError:
        return PidProbeResult(kill_0_result="ESRCH")
    except PermissionError:
        kill_res = "EPERM"
    except OSError:
        return PidProbeResult(kill_0_result="error")

    obs_start, obs_unit = read_process_start(pid, platform=platform)
    return PidProbeResult(
        kill_0_result=kill_res,
        observed_pid_start=obs_start,
        observed_pid_start_unit=obs_unit,
    )


# ---------------------------------------------------------------------------
# Stale-owner decision logic (A9, A18, B3, B8)
# ---------------------------------------------------------------------------


def _extract_field(obj: OwnerMetadata | LocalIdentity | Mapping[str, Any], key: str) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key)
    return getattr(obj, key, None)


def evaluate_owner_stale_detailed(
    owner: OwnerMetadata | Mapping[str, Any],
    *,
    local_identity: LocalIdentity | Mapping[str, Any],
    local_locks: bool,
    fs_now_ms: int,
    owner_mtime_ms: int,
    pid_probe_fn: Callable[[int], PidProbeResult] | None = None,
    platform: str | None = None,
) -> StaleEvaluation:
    """Evaluate normative f2.0 DirLock stale-owner rules returning full decision details.

    Enforces:
    - B3 reboot proof (``owner.boot_id != local.boot_id`` on same host) ONLY when
      ``local_locks is True``; on shared mounts (``local_locks is False``), falls back to
      ``(fs_now_ms - owner_mtime_ms) > owner.ttl_ms``.
    - Explicit platform PID namespace rules: Linux requires two equal non-null
      ``pid_namespace`` strings; Darwin accepts ``None`` on both sides.
    - ``EPERM`` from ``kill(pid, 0)`` is treated as alive, never instant proof of death.
    - Missing or incomparable ``pid_start`` / ``pid_start_unit`` is inconclusive and routes
      to strict filesystem-clock TTL expiry ``(fs_now_ms - owner_mtime_ms) > owner.ttl_ms``.
    """
    ttl_ms = _extract_field(owner, "ttl_ms")
    if not (is_exact_int(ttl_ms) and is_exact_int(fs_now_ms) and is_exact_int(owner_mtime_ms)):
        raise ValueError("ttl_ms, fs_now_ms, and owner_mtime_ms must be exact integers.")

    ttl_expired = (fs_now_ms - owner_mtime_ms) > ttl_ms

    eff_platform = platform if platform is not None else _extract_field(local_identity, "platform")
    if not isinstance(eff_platform, str):
        eff_platform = (
            "darwin"
            if sys.platform == "darwin"
            else "linux"
            if sys.platform.startswith("linux")
            else "other"
        )

    o_host = _extract_field(owner, "host")
    l_host = _extract_field(local_identity, "host")

    if isinstance(o_host, str) and isinstance(l_host, str) and o_host == l_host:
        o_boot = _extract_field(owner, "boot_id")
        l_boot = _extract_field(local_identity, "boot_id")
        if isinstance(o_boot, str) and isinstance(l_boot, str):
            if o_boot != l_boot:
                if local_locks:
                    return StaleEvaluation(
                        stale=True,
                        allow_instant_reclaim=True,
                        reason="same_host_reboot",
                    )
                return StaleEvaluation(
                    stale=ttl_expired,
                    allow_instant_reclaim=False,
                    reason=(
                        "ttl_expired"
                        if ttl_expired
                        else "inconclusive_shared_mount_boot_id_mismatch_within_ttl"
                    ),
                )

            # Same host + same non-null boot_id: check platform PID namespace rule.
            o_ns = _extract_field(owner, "pid_namespace")
            l_ns = _extract_field(local_identity, "pid_namespace")
            if eff_platform == "linux":
                ns_ok = (
                    isinstance(o_ns, str)
                    and len(o_ns) > 0
                    and isinstance(l_ns, str)
                    and len(l_ns) > 0
                    and o_ns == l_ns
                )
            elif eff_platform == "darwin":
                ns_ok = o_ns is None and l_ns is None
            else:
                ns_ok = False

            o_pid = _extract_field(owner, "pid")
            if ns_ok and is_exact_int(o_pid) and o_pid >= 1:
                probe = (
                    probe_pid(o_pid, platform=eff_platform)
                    if pid_probe_fn is None
                    else pid_probe_fn(o_pid)
                )
                if probe.kill_0_result == "ESRCH":
                    return StaleEvaluation(
                        stale=True,
                        allow_instant_reclaim=True,
                        reason="same_host_pid_dead",
                    )
                if probe.kill_0_result in ("0", "EPERM"):
                    o_start = _extract_field(owner, "pid_start")
                    o_unit = _extract_field(owner, "pid_start_unit")
                    obs_start = probe.observed_pid_start
                    obs_unit = (
                        probe.observed_pid_start_unit
                        if probe.observed_pid_start_unit is not None
                        else _extract_field(local_identity, "pid_start_unit")
                    )
                    if (
                        is_exact_int(o_start)
                        and is_exact_int(obs_start)
                        and isinstance(o_unit, str)
                        and isinstance(obs_unit, str)
                        and o_unit == obs_unit
                    ):
                        if o_start != obs_start:
                            return StaleEvaluation(
                                stale=True,
                                allow_instant_reclaim=True,
                                reason="same_host_pid_recycled",
                            )
                        return StaleEvaluation(
                            stale=False,
                            allow_instant_reclaim=False,
                            reason=(
                                "alive_eperm_matching_identity"
                                if probe.kill_0_result == "EPERM"
                                else "alive_matching_identity"
                            ),
                        )
                    # Missing or incomparable pid_start / unit -> fall back to fs_now_ms TTL.
                    return StaleEvaluation(
                        stale=ttl_expired,
                        allow_instant_reclaim=False,
                        reason="ttl_expired" if ttl_expired else "within_ttl",
                    )

    return StaleEvaluation(
        stale=ttl_expired,
        allow_instant_reclaim=False,
        reason="ttl_expired" if ttl_expired else "within_ttl",
    )


def evaluate_owner_stale(
    owner: OwnerMetadata | Mapping[str, Any],
    *,
    local_identity: LocalIdentity | Mapping[str, Any],
    local_locks: bool,
    fs_now_ms: int,
    owner_mtime_ms: int,
    pid_probe_fn: Callable[[int], PidProbeResult] | None = None,
    platform: str | None = None,
) -> bool:
    """Return True iff *owner* is proven dead or expired past ``owner.ttl_ms`` on the FS clock."""
    return evaluate_owner_stale_detailed(
        owner,
        local_identity=local_identity,
        local_locks=local_locks,
        fs_now_ms=fs_now_ms,
        owner_mtime_ms=owner_mtime_ms,
        pid_probe_fn=pid_probe_fn,
        platform=platform,
    ).stale


# ---------------------------------------------------------------------------
# Advisory DirLock implementation
# ---------------------------------------------------------------------------


class DirLock:
    """Flock-free advisory directory lock with atomic non-empty rename and token-scoped reclaim.

    Implements ``docs/format-spec.md#atomic-publication-heartbeat-compare-and-delete-release-and-reclaim``.
    """

    def __init__(
        self,
        locks_dir: Path | str,
        name: str,
        *,
        local_locks: bool,
        ttl_ms: int = DEFAULT_TTL_MS,
        timeout_ms: int = 10_000,
        max_attempts: int | None = None,
        purpose: str = "maintenance",
        poll_min_ms: int = 25,
        poll_max_ms: int = 250,
        identity: LocalIdentity | None = None,
        sync_fd_fn: Callable[[int], None] | None = None,
        sync_dir_fn: Callable[[Path], None] | None = None,
        fs_now_ms_fn: Callable[[Path], int] | None = None,
        pid_probe_fn: Callable[[int], PidProbeResult] | None = None,
    ) -> None:
        if not isinstance(name, str) or LOCK_NAME_RE.match(name) is None:
            raise InvalidArgumentError(
                f"Invalid DirLock name {name!r}; must match {LOCK_NAME_RE.pattern}."
            )
        if not is_exact_int(ttl_ms) or ttl_ms < MIN_TTL_MS:
            raise InvalidArgumentError(
                f"DirLock ttl_ms must be an exact integer >= {MIN_TTL_MS}, got {ttl_ms!r}."
            )
        if not is_exact_int(timeout_ms) or timeout_ms < 0:
            raise InvalidArgumentError(
                f"DirLock timeout_ms must be an exact integer >= 0, got {timeout_ms!r}."
            )
        if max_attempts is not None and (not is_exact_int(max_attempts) or max_attempts < 1):
            raise InvalidArgumentError(
                f"DirLock max_attempts must be an exact integer >= 1 or None, got {max_attempts!r}."
            )
        if (
            not is_exact_int(poll_min_ms)
            or not is_exact_int(poll_max_ms)
            or poll_min_ms < 0
            or poll_max_ms < poll_min_ms
        ):
            raise InvalidArgumentError("Invalid DirLock poll interval bounds.")

        self.locks_dir: Path = Path(locks_dir)
        self.name: str = name
        self.local_locks: bool = local_locks
        self.ttl_ms: int = ttl_ms
        self.timeout_ms: int = timeout_ms
        self.max_attempts: int | None = max_attempts
        self.purpose: str = purpose
        self._poll_min_ms: int = poll_min_ms
        self._poll_max_ms: int = poll_max_ms
        self._identity: LocalIdentity | None = identity
        self._sync_fd_fn: Callable[[int], None] | None = sync_fd_fn
        self._sync_dir_fn: Callable[[Path], None] = (
            default_sync_dir if sync_dir_fn is None else sync_dir_fn
        )
        self._fs_now_ms_fn: Callable[[Path], int] = (
            default_fs_now_ms if fs_now_ms_fn is None else fs_now_ms_fn
        )
        self._pid_probe_fn: Callable[[int], PidProbeResult] | None = pid_probe_fn

        self.lock_dir: Path = self.locks_dir / f"{name}.lock"
        self._token: str | None = None
        self._owner: OwnerMetadata | None = None
        self._held: bool = False

    @property
    def token(self) -> str | None:
        return self._token

    @property
    def owner(self) -> OwnerMetadata | None:
        return self._owner

    @property
    def held(self) -> bool:
        return self._held

    def _cleanup_tmp_dir(self, tmp_dir: Path, token: str) -> None:
        with contextlib.suppress(OSError):
            os.unlink(tmp_dir / f"owner-{token}.json")
        with contextlib.suppress(OSError):
            os.rmdir(tmp_dir)

    def _reconcile_own_lock(self, tmp_dir: Path, token: str) -> None:
        """Crash-durable token-scoped reconciliation after post-rename sync_dir or ambiguous rename error (C10/A8)."""
        unlinked_own = False
        try:
            os.unlink(self.lock_dir / f"owner-{token}.json")
            unlinked_own = True
        except OSError:
            pass
        with contextlib.suppress(OSError):
            os.rmdir(self.lock_dir)
        if unlinked_own and self.lock_dir.is_dir():
            with contextlib.suppress(IoError, OSError):
                self._sync_dir_fn(self.lock_dir)
        self._cleanup_tmp_dir(tmp_dir, token)
        if self.locks_dir.is_dir():
            with contextlib.suppress(IoError, OSError):
                self._sync_dir_fn(self.locks_dir)

    def _inspect_and_maybe_reclaim(self, local_id: LocalIdentity) -> bool:
        """Inspect ``locks/<name>.lock/`` and perform token-scoped compare-and-reclaim if stale.

        Returns ``True`` if a stale owner was unlinked or the lock dir is already gone/empty
        so caller can retry ``rename()`` immediately without sleeping.
        """
        try:
            entries = os.listdir(self.lock_dir)
        except FileNotFoundError:
            return True
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to list lock directory {self.lock_dir}: {exc}"
            ) from exc

        if not entries:
            return True

        owner_files = sorted(e for e in entries if OWNER_FILENAME_RE.match(e) is not None)
        if not owner_files:
            # Unrecognized non-owner entries: never delete online (quiescent GC only).
            return False

        fname = owner_files[0]
        match = OWNER_FILENAME_RE.match(fname)
        assert match is not None
        stale_token = match.group(1)
        owner_path = self.lock_dir / fname

        try:
            raw, st = read_bounded_regular_file(owner_path, max_bytes=MAX_OWNER_BYTES)
            stale_owner = parse_owner_metadata(raw, expected_filename=fname)
        except FileNotFoundError:
            return True
        except StrictJsonError:
            # Malformed or mismatched owner file: never delete online; wait until timeout.
            return False

        owner_mtime_ms = st.st_mtime_ns // 1_000_000
        now_ms = self._fs_now_ms_fn(self.locks_dir)
        is_stale = evaluate_owner_stale(
            stale_owner,
            local_identity=local_id,
            local_locks=self.local_locks,
            fs_now_ms=now_ms,
            owner_mtime_ms=owner_mtime_ms,
            pid_probe_fn=self._pid_probe_fn,
            platform=local_id.platform,
        )
        if not is_stale:
            return False

        # Hardened token-scoped compare-and-reclaim (A4): NEVER rename or rm -rf lock_dir!
        try:
            os.unlink(self.lock_dir / f"owner-{stale_token}.json")
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to unlink stale lock owner {owner_path}: {exc}"
            ) from exc

        try:
            os.rmdir(self.lock_dir)
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                raise IoError.from_os_error(
                    exc, f"Failed to rmdir reclaimed lock directory {self.lock_dir}: {exc}"
                ) from exc

        return True

    def acquire(self) -> OwnerMetadata:
        """Acquire the advisory DirLock atomically, reclaiming proven-stale holders as needed."""
        if self._held:
            assert self._owner is not None
            return self._owner

        ensure_dir_0700(self.locks_dir, sync_parent=True, sync_dir_fn=self._sync_dir_fn)

        local_id = self._identity if self._identity is not None else get_local_identity()
        token = new_uuidv4()
        now_iso = utc_now_iso()
        owner_meta = OwnerMetadata(
            host=local_id.host,
            boot_id=local_id.boot_id,
            pid_namespace=local_id.pid_namespace,
            pid=local_id.pid,
            pid_start=local_id.pid_start,
            pid_start_unit=local_id.pid_start_unit,
            token=token,
            created_at=now_iso,
            heartbeat_at=now_iso,
            ttl_ms=self.ttl_ms,
        )

        tmp_dir = self.locks_dir / f".tmp-{token}"
        tmp_owner = tmp_dir / f"owner-{token}.json"
        try:
            os.mkdir(tmp_dir, 0o700)
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to create DirLock staging directory {tmp_dir}: {exc}"
            ) from exc

        try:
            owner_bytes = canonical_json_bytes(owner_meta.to_dict())
            write_file_exclusive_and_sync(
                tmp_owner,
                owner_bytes,
                mode=0o600,
                sync_fd_fn=self._sync_fd_fn,
            )
            self._sync_dir_fn(tmp_dir)
        except Exception:
            self._cleanup_tmp_dir(tmp_dir, token)
            raise

        deadline = time.monotonic() + (self.timeout_ms / 1000.0)
        attempts = 0

        while True:
            attempts += 1
            try:
                os.rename(tmp_dir, self.lock_dir)
            except OSError as exc:
                if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                    try:
                        retry_immediately = self._inspect_and_maybe_reclaim(local_id)
                    except Exception:
                        self._cleanup_tmp_dir(tmp_dir, token)
                        raise

                    if self.max_attempts is not None and attempts >= self.max_attempts:
                        self._cleanup_tmp_dir(tmp_dir, token)
                        raise LockTimeoutError(
                            f"DirLock '{self.name}' exceeded max_attempts={self.max_attempts}."
                        ) from exc

                    remaining = deadline - time.monotonic()
                    if remaining <= 0 and not (retry_immediately and attempts == 1):
                        self._cleanup_tmp_dir(tmp_dir, token)
                        raise LockTimeoutError(
                            f"Timed out waiting {self.timeout_ms}ms for DirLock '{self.name}'."
                        ) from exc

                    if not retry_immediately and remaining > 0:
                        jitter_s = random.uniform(self._poll_min_ms, self._poll_max_ms) / 1000.0
                        sleep_s = min(remaining, jitter_s)
                        if sleep_s > 0:
                            time.sleep(sleep_s)
                    continue

                # Ambiguous or unexpected rename error: reconcile own token before raising IoError.
                self._reconcile_own_lock(tmp_dir, token)
                raise IoError.from_os_error(
                    exc, f"Failed to publish DirLock '{self.name}' via rename: {exc}"
                ) from exc

            # rename() succeeded: sync_dir(locks/) is mandatory!
            # On failure, execute crash-durable token-scoped reconciliation (C10/A8).
            try:
                self._sync_dir_fn(self.locks_dir)
            except IoError:
                self._reconcile_own_lock(tmp_dir, token)
                raise
            except OSError as exc:
                self._reconcile_own_lock(tmp_dir, token)
                raise IoError.from_os_error(
                    exc, f"Failed to sync locks directory after acquiring '{self.name}': {exc}"
                ) from exc

            self._token = token
            self._owner = owner_meta
            self._held = True
            return owner_meta

    def heartbeat(self) -> bool:
        """Refresh ``owner-<token>.json`` mtime via ``utimensat(..., AT_SYMLINK_NOFOLLOW)``.

        Returns ``True`` if refreshed, ``False`` if the lock was already released or reclaimed.
        """
        if not self._held or self._token is None:
            return False
        owner_path = self.lock_dir / f"owner-{self._token}.json"
        try:
            if os.utime in os.supports_follow_symlinks:
                os.utime(owner_path, None, follow_symlinks=False)
            else:
                os.utime(owner_path, None)
        except FileNotFoundError:
            self._held = False
            return False
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to refresh heartbeat for DirLock '{self.name}': {exc}"
            ) from exc
        return True

    def release(self) -> None:
        """Atomically release this holder's lock via token-scoped compare-and-delete."""
        if self._token is None:
            return
        token = self._token
        self._token = None
        self._owner = None
        self._held = False

        try:
            os.unlink(self.lock_dir / f"owner-{token}.json")
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to unlink DirLock owner file for '{self.name}': {exc}"
            ) from exc

        try:
            os.rmdir(self.lock_dir)
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                raise IoError.from_os_error(
                    exc, f"Failed to rmdir DirLock '{self.name}': {exc}"
                ) from exc

        if self.locks_dir.is_dir():
            self._sync_dir_fn(self.locks_dir)

    def __enter__(self) -> DirLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.release()


def inspect_locks_readonly(
    locks_dir: Path | str,
    *,
    local_locks: bool,
    local_identity: LocalIdentity | None = None,
) -> list[dict[str, Any]]:
    """Read-only inspection of ``locks/<name>.lock/`` for ``doctor`` (zero clock probe writes)."""
    root = Path(locks_dir)
    if not root.is_dir():
        return []
    local_id = local_identity if local_identity is not None else get_local_identity()
    results: list[dict[str, Any]] = []
    for entry in sorted(os.listdir(root)):
        if not entry.endswith(".lock"):
            continue
        lock_name = entry[:-5]
        if LOCK_NAME_RE.match(lock_name) is None:
            continue
        lock_path = root / entry
        if not lock_path.is_dir() or lock_path.is_symlink():
            continue
        try:
            children = sorted(os.listdir(lock_path))
        except OSError:
            continue
        owner_files = [c for c in children if OWNER_FILENAME_RE.match(c) is not None]
        if not owner_files:
            results.append(
                {"name": lock_name, "stale": False, "token": None, "host": None, "pid": None}
            )
            continue
        fname = owner_files[0]
        try:
            raw, st = read_bounded_regular_file(lock_path / fname, max_bytes=MAX_OWNER_BYTES)
            owner = parse_owner_metadata(raw, expected_filename=fname)
        except (OSError, StrictJsonError, IoError):
            results.append(
                {"name": lock_name, "stale": False, "token": None, "host": None, "pid": None}
            )
            continue
        # Zero clock probes: pass owner_mtime_ms as fs_now_ms so only instant same-host proofs trigger!
        owner_mtime_ms = st.st_mtime_ns // 1_000_000
        verdict = evaluate_owner_stale_detailed(
            owner,
            local_identity=local_id,
            local_locks=local_locks,
            fs_now_ms=owner_mtime_ms,
            owner_mtime_ms=owner_mtime_ms,
            platform=local_id.platform,
        )
        results.append(
            {
                "name": lock_name,
                "stale": verdict.stale,
                "token": owner.token,
                "host": owner.host,
                "pid": owner.pid,
            }
        )
    return results


__all__ = [
    "DEFAULT_TTL_MS",
    "LOCK_NAME_RE",
    "MIN_TTL_MS",
    "OWNER_FILENAME_RE",
    "OWNER_REQUIRED_KEYS",
    "PID_NS_READLINK_RE",
    "VALID_PID_START_UNITS",
    "DirLock",
    "LocalIdentity",
    "OwnerMetadata",
    "PidProbeResult",
    "PidStartUnit",
    "StaleEvaluation",
    "encode_darwin_pid_start",
    "evaluate_owner_stale",
    "evaluate_owner_stale_detailed",
    "get_local_identity",
    "inspect_locks_readonly",
    "normalize_boot_id",
    "parse_linux_pid_namespace",
    "parse_linux_proc_stat",
    "parse_owner_metadata",
    "probe_pid",
    "read_local_boot_id",
    "read_local_pid_namespace",
    "read_process_start",
    "validate_owner_dict",
]
