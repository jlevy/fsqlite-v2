"""Mount locality classification, OS mount resolution, admission matrix, and cache relocation.

Implements ``docs/format-spec.md#mount-locality-persistence-separation-and-cache-relocation``.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import errno
import hashlib
import os
import re
import stat
import struct
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from fsqlite.errors import InvalidArgumentError, IoError, NonLocalMountError

# Linux statx(2) mount-ID mask constants (C12).
AT_FDCWD: int = -100
STATX_MNT_ID: int = 0x00001000  # 32-bit mount ID matching /proc/self/mountinfo field 1
STATX_MNT_ID_UNIQUE: int = 0x00004000  # 64-bit unique mount ID for statmount(2) ONLY

# Darwin statfs(2) local filesystem flag & 64-bit struct statfs layout (arm64 + x86_64 INODE64).
DARWIN_MNT_LOCAL: int = 0x00001000
_DARWIN_STATFS_SIZE: int = 2168
_DARWIN_STATFS_FLAGS_OFFSET: int = 64
_DARWIN_STATFS_FSTYPENAME_OFFSET: int = 72
_DARWIN_STATFS_FSTYPENAME_LEN: int = 16
_DARWIN_STATFS_MNTONNAME_OFFSET: int = 88
_DARWIN_STATFS_MNTONNAME_LEN: int = 1024

# Linux struct statx layout (kernel UAPI <linux/stat.h>).
_LINUX_STATX_SIZE: int = 256
_LINUX_STATX_MASK_OFFSET: int = 0
_LINUX_STATX_MNT_ID_OFFSET: int = 144

VALID_RESOLUTION_METHODS: frozenset[str] = frozenset(
    {
        "statfs",
        "sbin_mount",
        "statx_mountinfo",
        "statx_statmount",
        "mountinfo_tree",
        "unknown",
    }
)

LINUX_LOCAL_DISK_FSTYPES: frozenset[str] = frozenset(
    {
        "ext2",
        "ext3",
        "ext4",
        "xfs",
        "btrfs",
        "zfs",
        "f2fs",
        "jfs",
        "reiserfs",
        "bcachefs",
        "apfs",
        "ufs",
    }
)

DARWIN_LOCAL_DISK_FSTYPES: frozenset[str] = frozenset({"apfs", "hfs"})

VOLATILE_LOCAL_FSTYPES: frozenset[str] = frozenset({"tmpfs", "ramfs"})

PERSISTENT_SHARED_FSTYPES: frozenset[str] = frozenset(
    {"nfs", "nfs4", "smbfs", "cifs", "afpfs", "9p", "virtiofs"}
)

EXPLICIT_UNKNOWN_FSTYPES: frozenset[str] = frozenset(
    {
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
    }
)

_MOUNTINFO_MAJOR_MINOR_RE: re.Pattern[str] = re.compile(r"^\d+:\d+$")
_MOUNTINFO_OCTAL_ESCAPE_RE: re.Pattern[str] = re.compile(r"\\([0-7]{3})")
_MOUNTINFO_BAD_ESCAPE_RE: re.Pattern[str] = re.compile(r"\\(?![0-7]{3})")

AdmissionAction = Literal[
    "allow",
    "relocate",
    "allow_qualified",
    "refuse",
    "refuse_unless_explicit",
]


@dataclass(frozen=True, slots=True)
class MountEntry:
    """Single parsed row from Linux ``/proc/self/mountinfo``."""

    mount_id: int
    parent_id: int
    major_minor: str
    root: str
    mount_point: str
    mount_options: str
    optional_fields: tuple[str, ...]
    fstype: str
    mount_source: str
    super_options: str


@dataclass(frozen=True, slots=True)
class MountInfo:
    """Resolved OS mount metadata and fsqlite f2.0 locality/persistence classification."""

    fstype: str
    mount_point: str
    classification: Literal["local-disk", "volatile-local", "persistent-shared", "unknown"]
    local_locks: bool
    persistent: bool
    resolution_method: str
    device_id: int | None = None
    mount_id: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to the exact 5-key mount object in ``cli-envelopes.json``."""
        return {
            "fstype": self.fstype,
            "local_locks": self.local_locks,
            "persistent": self.persistent,
            "mount_point": self.mount_point,
            "resolution_method": self.resolution_method,
        }


@dataclass(frozen=True, slots=True)
class RelocationInfo:
    """Resolved effective backing path and sharing scope for WAL cache relocation."""

    relocated: bool
    requested_path: str
    effective_path: str
    sharing_scope: Literal["shared-local", "process-private-disk", "process-memory"]
    reloc_hash: str | None = None
    diagnostics: tuple[str, ...] = ()

    def to_fsinspect_dict(self) -> dict[str, Any]:
        """Serialize to the exact 4-key relocation object in ``fsinspect`` schema."""
        return {
            "would_relocate_wal_cache": self.relocated,
            "effective_path": self.effective_path,
            "reloc_hash": self.reloc_hash,
            "sharing_scope": self.sharing_scope,
        }


def classify_fstype(
    fstype: str,
    *,
    is_local_flag: bool | None = None,
    platform: str = sys.platform,
) -> tuple[Literal["local-disk", "volatile-local", "persistent-shared", "unknown"], bool, bool]:
    """Classify filesystem type into ``(classification, local_locks, persistent)`` using positive allowlists.

    Fails closed as ``("unknown", False, False)`` for any unrecognized filesystem, FUSE/overlay,
    or Darwin filesystem missing ``MNT_LOCAL`` (``is_local_flag is True``).
    """
    fs = fstype.strip().lower()
    if not fs or fs.startswith("fuse") or fs in EXPLICIT_UNKNOWN_FSTYPES:
        return ("unknown", False, False)

    if fs in PERSISTENT_SHARED_FSTYPES:
        return ("persistent-shared", False, True)

    if fs in VOLATILE_LOCAL_FSTYPES:
        if is_local_flag is False:
            return ("unknown", False, False)
        return ("volatile-local", True, False)

    if platform == "darwin":
        if fs in DARWIN_LOCAL_DISK_FSTYPES and is_local_flag is True:
            return ("local-disk", True, True)
        return ("unknown", False, False)

    if fs in LINUX_LOCAL_DISK_FSTYPES and is_local_flag is not False:
        return ("local-disk", True, True)

    return ("unknown", False, False)


def unescape_mountinfo_field(raw: str) -> str:
    """Unescape Linux ``/proc/self/mountinfo`` octal escape sequences (``\\040``, ``\\011``, ``\\134``)."""
    if _MOUNTINFO_BAD_ESCAPE_RE.search(raw):
        raise ValueError(f"Invalid octal escape sequence in mountinfo field: {raw!r}")
    return _MOUNTINFO_OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def parse_mountinfo(text: str) -> list[MountEntry]:
    """Parse Linux ``/proc/self/mountinfo`` text strictly."""
    entries: list[MountEntry] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        sep_idx = raw_line.find(" - ")
        if sep_idx == -1:
            raise ValueError(f"mountinfo:{line_no}: missing ' - ' separator")
        left_fields = raw_line[:sep_idx].strip().split(" ")
        right_fields = raw_line[sep_idx + 3 :].strip().split(" ")
        if len(left_fields) < 6:
            raise ValueError(
                f"mountinfo:{line_no}: expected >= 6 pre-separator fields, got {len(left_fields)}"
            )
        if len(right_fields) < 3:
            raise ValueError(
                f"mountinfo:{line_no}: expected >= 3 post-separator fields, got {len(right_fields)}"
            )
        try:
            mount_id = int(left_fields[0])
            parent_id = int(left_fields[1])
        except ValueError as exc:
            raise ValueError(f"mountinfo:{line_no}: mount_id/parent_id must be integers") from exc

        major_minor = left_fields[2]
        if not _MOUNTINFO_MAJOR_MINOR_RE.match(major_minor):
            raise ValueError(f"mountinfo:{line_no}: invalid major:minor {major_minor!r}")

        root_field = unescape_mountinfo_field(left_fields[3])
        mount_point = unescape_mountinfo_field(left_fields[4])
        if not mount_point.startswith("/"):
            raise ValueError(
                f"mountinfo:{line_no}: mount_point must start with '/', got {mount_point!r}"
            )
        mount_options = left_fields[5]
        optional_fields = tuple(f for f in left_fields[6:] if f)
        fstype = unescape_mountinfo_field(right_fields[0])
        mount_source = unescape_mountinfo_field(right_fields[1])
        super_options = " ".join(right_fields[2:])
        entries.append(
            MountEntry(
                mount_id=mount_id,
                parent_id=parent_id,
                major_minor=major_minor,
                root=root_field,
                mount_point=mount_point,
                mount_options=mount_options,
                optional_fields=optional_fields,
                fstype=fstype,
                mount_source=mount_source,
                super_options=super_options,
            )
        )
    return entries


def _normalize_posix_path(path_str: str) -> str:
    if not path_str:
        return "/"
    parts = [p for p in path_str.split("/") if p and p != "."]
    return "/" + "/".join(parts)


def _is_path_prefix(mount_point: str, target_path: str) -> bool:
    mp = _normalize_posix_path(mount_point)
    tp = _normalize_posix_path(target_path)
    if mp == "/":
        return True
    return tp == mp or tp.startswith(mp + "/")


def _path_component_count(path_str: str) -> int:
    norm = _normalize_posix_path(path_str)
    if norm == "/":
        return 0
    return len(norm.strip("/").split("/"))


def _unknown_mount_info(*, device_id: int | None = None) -> MountInfo:
    return MountInfo(
        fstype="unknown",
        mount_point="/",
        classification="unknown",
        local_locks=False,
        persistent=False,
        resolution_method="unknown",
        device_id=device_id,
        mount_id=None,
    )


def resolve_mountinfo_topology(
    path: str,
    entries: Sequence[MountEntry],
    *,
    mnt_id: int | None = None,
    device_id: int | None = None,
) -> MountInfo:
    """Resolve effective Linux mount via ``STATX_MNT_ID`` lookup or visible parent-ID mount tree.

    When *mnt_id* is provided, matches ONLY 32-bit ``STATX_MNT_ID`` (``0..0xFFFFFFFF``)
    against field 1 of ``mountinfo`` (never joining 64-bit ``STATX_MNT_ID_UNIQUE``).

    When *mnt_id* is ``None``, reconstructs the visible mount tree from
    ``(mount_id, parent_id, mount_point)`` and walks downward from root, ALWAYS following
    same-mount-point child over-mounts (``B8``) to the topmost stacked mount BEFORE
    descending to the shallowest visible child mount matching *path*.
    """
    if not entries:
        return _unknown_mount_info(device_id=device_id)

    if mnt_id is not None:
        # C12: Reject 64-bit STATX_MNT_ID_UNIQUE values rather than joining them against field 1.
        if type(mnt_id) is not int or not (0 <= mnt_id <= 0xFFFFFFFF):
            return _unknown_mount_info(device_id=device_id)
        for entry in entries:
            if entry.mount_id == mnt_id:
                classification, local_locks, persistent = classify_fstype(
                    entry.fstype, platform="linux"
                )
                return MountInfo(
                    fstype=entry.fstype,
                    mount_point=entry.mount_point,
                    classification=classification,
                    local_locks=local_locks,
                    persistent=persistent,
                    resolution_method="statx_mountinfo",
                    device_id=device_id,
                    mount_id=entry.mount_id,
                )
        return _unknown_mount_info(device_id=device_id)

    target = _normalize_posix_path(path)
    by_id: dict[int, MountEntry] = {entry.mount_id: entry for entry in entries}
    children: dict[int, list[MountEntry]] = {}
    roots: list[MountEntry] = []
    for entry in entries:
        if entry.parent_id == entry.mount_id or entry.parent_id not in by_id:
            roots.append(entry)
        else:
            children.setdefault(entry.parent_id, []).append(entry)

    matching_roots = [r for r in roots if _is_path_prefix(r.mount_point, target)]
    if not matching_roots:
        return _unknown_mount_info(device_id=device_id)

    min_root_depth = min(_path_component_count(r.mount_point) for r in matching_roots)
    current = [r for r in matching_roots if _path_component_count(r.mount_point) == min_root_depth][
        -1
    ]

    visited: set[int] = set()
    while True:
        # B8: Follow same-mount-point child over-mounts FIRST to reach topmost stacked mount.
        while True:
            visited.add(current.mount_id)
            cur_mp = _normalize_posix_path(current.mount_point)
            same_mp_children = [
                child
                for child in children.get(current.mount_id, [])
                if _normalize_posix_path(child.mount_point) == cur_mp
                and child.mount_id not in visited
            ]
            if not same_mp_children:
                break
            current = same_mp_children[-1]

        cur_mp = _normalize_posix_path(current.mount_point)
        deeper_children = [
            child
            for child in children.get(current.mount_id, [])
            if _is_path_prefix(child.mount_point, target)
            and _normalize_posix_path(child.mount_point) != cur_mp
            and child.mount_id not in visited
        ]
        if not deeper_children:
            classification, local_locks, persistent = classify_fstype(
                current.fstype, platform="linux"
            )
            return MountInfo(
                fstype=current.fstype,
                mount_point=current.mount_point,
                classification=classification,
                local_locks=local_locks,
                persistent=persistent,
                resolution_method="mountinfo_tree",
                device_id=device_id,
                mount_id=current.mount_id,
            )

        min_depth = min(_path_component_count(c.mount_point) for c in deeper_children)
        shallowest = [
            c for c in deeper_children if _path_component_count(c.mount_point) == min_depth
        ]
        current = shallowest[-1]


def resolve_nearest_existing_ancestor(path: Path | str) -> tuple[Path, tuple[str, ...], bool]:
    """Walk upward from *path* via ``stat()`` to find its nearest existing ancestor.

    Performs ZERO writes. Returns ``(realpath_of_ancestor, remaining_segments, path_exists)``.
    Propagates OS permission and hardware errors (``EACCES``, ``EPERM``, ``EIO``) as ``IoError``.
    """
    abs_path = Path(os.path.abspath(os.fspath(path)))
    cur = abs_path
    tail_rev: list[str] = []

    while True:
        try:
            os.stat(cur)
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                parent = cur.parent
                if parent == cur:
                    raise IoError.from_os_error(
                        exc, f"No existing ancestor found for path {path}: {exc}"
                    ) from exc
                tail_rev.append(cur.name)
                cur = parent
                continue
            raise IoError.from_os_error(exc, f"Failed to inspect path {cur}: {exc}") from exc

        try:
            resolved = Path(os.path.realpath(cur))
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to resolve realpath for {cur}: {exc}"
            ) from exc
        return (resolved, tuple(reversed(tail_rev)), len(tail_rev) == 0)


def canonical_relocation_hash(path: Path | str) -> tuple[str, str]:
    """Compute canonical path and 32-char lowercase hex SHA-256 relocation hash.

    Resolves nearest existing ancestor via ``realpath()`` and appends normalized remaining
    segments so symlinked parents (e.g. ``/var`` vs ``/private/var``) produce identical hashes
    before and after directory creation.
    """
    ancestor, tail, _ = resolve_nearest_existing_ancestor(path)
    canonical = ancestor.joinpath(*tail) if tail else ancestor
    canonical_str = str(canonical)
    if len(canonical_str) > 1:
        canonical_str = canonical_str.rstrip("/")
    reloc_hash = hashlib.sha256(canonical_str.encode("utf-8")).hexdigest()[:32]
    return (canonical_str, reloc_hash)


def _load_libc() -> ctypes.CDLL | None:
    lib_name = ctypes.util.find_library("c")
    if lib_name is None:
        return None
    try:
        return ctypes.CDLL(lib_name, use_errno=True)
    except OSError:
        return None


def _resolve_mount_darwin(ancestor: Path, device_id: int) -> MountInfo:
    libc = _load_libc()
    if libc is None:
        return _unknown_mount_info(device_id=device_id)

    statfs_fn = getattr(libc, "statfs$INODE64", None) or getattr(libc, "statfs", None)
    if statfs_fn is None:
        return _unknown_mount_info(device_id=device_id)

    statfs_fn.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
    statfs_fn.restype = ctypes.c_int

    buf = ctypes.create_string_buffer(_DARWIN_STATFS_SIZE)
    ctypes.set_errno(0)
    rc = statfs_fn(os.fsencode(ancestor), ctypes.byref(buf))
    if rc != 0:
        err = ctypes.get_errno()
        if err in (errno.EACCES, errno.EPERM, errno.EIO, errno.EMFILE, errno.ENFILE):
            raise IoError(
                f"statfs({ancestor}) failed: {os.strerror(err)}",
                details={"errno": err},
            )
        return _unknown_mount_info(device_id=device_id)

    raw = buf.raw
    (f_flags,) = struct.unpack_from("=I", raw, _DARWIN_STATFS_FLAGS_OFFSET)
    fstype_bytes = raw[
        _DARWIN_STATFS_FSTYPENAME_OFFSET : _DARWIN_STATFS_FSTYPENAME_OFFSET
        + _DARWIN_STATFS_FSTYPENAME_LEN
    ]
    mnton_bytes = raw[
        _DARWIN_STATFS_MNTONNAME_OFFSET : _DARWIN_STATFS_MNTONNAME_OFFSET
        + _DARWIN_STATFS_MNTONNAME_LEN
    ]
    fstype = fstype_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    mount_point = mnton_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace") or "/"
    is_local = bool(f_flags & DARWIN_MNT_LOCAL)
    classification, local_locks, persistent = classify_fstype(
        fstype, is_local_flag=is_local, platform="darwin"
    )
    return MountInfo(
        fstype=fstype or "unknown",
        mount_point=mount_point,
        classification=classification,
        local_locks=local_locks,
        persistent=persistent,
        resolution_method="statfs",
        device_id=device_id,
        mount_id=None,
    )


def _linux_statx_mnt_id(ancestor: Path) -> int | None:
    libc = _load_libc()
    if libc is None:
        return None
    statx_fn = getattr(libc, "statx", None)
    if statx_fn is None:
        return None

    statx_fn.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint,
        ctypes.c_void_p,
    ]
    statx_fn.restype = ctypes.c_int

    buf = ctypes.create_string_buffer(_LINUX_STATX_SIZE)
    ctypes.set_errno(0)
    rc = statx_fn(AT_FDCWD, os.fsencode(ancestor), 0, STATX_MNT_ID, ctypes.byref(buf))
    if rc != 0:
        return None
    raw = buf.raw
    (stx_mask,) = struct.unpack_from("=I", raw, _LINUX_STATX_MASK_OFFSET)
    if (stx_mask & STATX_MNT_ID) == 0:
        return None
    (stx_mnt_id,) = struct.unpack_from("=Q", raw, _LINUX_STATX_MNT_ID_OFFSET)
    if not (0 <= stx_mnt_id <= 0xFFFFFFFF):
        return None
    return int(stx_mnt_id)


def _resolve_mount_linux(ancestor: Path, device_id: int) -> MountInfo:
    try:
        text = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="strict")
        entries = parse_mountinfo(text)
    except (OSError, ValueError):
        return _unknown_mount_info(device_id=device_id)

    mnt_id = _linux_statx_mnt_id(ancestor)
    if mnt_id is not None:
        info = resolve_mountinfo_topology(
            str(ancestor), entries, mnt_id=mnt_id, device_id=device_id
        )
        if info.resolution_method != "unknown":
            return info

    return resolve_mountinfo_topology(str(ancestor), entries, mnt_id=None, device_id=device_id)


def resolve_mount(path: Path | str) -> MountInfo:
    """Resolve and classify the OS mount for *path* with zero writes, zero flock, zero subprocesses."""
    ancestor, _, _ = resolve_nearest_existing_ancestor(path)
    try:
        device_id = os.stat(ancestor).st_dev
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stat {ancestor}: {exc}") from exc

    if sys.platform == "darwin":
        return _resolve_mount_darwin(ancestor, device_id)
    if sys.platform.startswith("linux"):
        return _resolve_mount_linux(ancestor, device_id)
    return _unknown_mount_info(device_id=device_id)


def mount_admission_action(
    mount: MountInfo,
    *,
    engine: str,
    durability: str,
) -> AdmissionAction:
    """Return canonical f2.0 admission matrix action for *(mount, engine, durability)*."""
    if engine not in ("wal", "snapshot"):
        raise InvalidArgumentError(f"Unsupported engine {engine!r}; expected 'wal' or 'snapshot'.")
    if durability not in ("authoritative", "cache"):
        raise InvalidArgumentError(
            f"Unsupported durability {durability!r}; expected 'authoritative' or 'cache'."
        )

    if mount.local_locks and mount.persistent:
        return "allow"
    if mount.local_locks and not mount.persistent:
        return "allow" if durability == "cache" else "refuse"
    if (not mount.local_locks) and mount.persistent:
        if engine == "wal":
            return "relocate" if durability == "cache" else "refuse"
        return "allow_qualified"
    # Unknown / unverified mount: fail closed.
    if engine == "wal":
        return "relocate" if durability == "cache" else "refuse"
    return "refuse_unless_explicit" if durability == "cache" else "refuse"


def admit_mount(
    mount: MountInfo,
    *,
    engine: str,
    durability: str,
    allow_qualified_shared: bool = False,
    allow_unverified_snapshot_cache: bool = False,
) -> bool:
    """Return True iff *mount* directly admits *(engine, durability)* in-place without relocation."""
    action = mount_admission_action(mount, engine=engine, durability=durability)
    if action == "allow":
        return True
    if action == "allow_qualified":
        return allow_qualified_shared
    if action == "refuse_unless_explicit":
        return allow_unverified_snapshot_cache
    return False


def _candidate_local_cache_roots(env: Mapping[str, str], euid: int) -> list[Path]:
    """Return normative cache relocation candidate roots in exact priority order."""
    candidates: list[Path] = []

    explicit = env.get("FSQLITE_LOCAL_CACHE_ROOT", "").strip()
    if explicit:
        candidates.append(Path(explicit))

    xdg_runtime = env.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        candidates.append(Path(xdg_runtime) / "fsqlite-cache")

    xdg_cache = env.get("XDG_CACHE_HOME", "").strip()
    if xdg_cache:
        candidates.append(Path(xdg_cache) / "fsqlite-cache")
    else:
        home = env.get("HOME", "").strip()
        if home:
            candidates.append(Path(home) / ".cache" / "fsqlite-cache")

    tmpdir = env.get("TMPDIR", "").strip()
    if tmpdir:
        candidates.append(Path(tmpdir) / f"fsqlite-cache-{euid}")

    candidates.append(Path(f"/tmp/fsqlite-cache-{euid}"))
    return candidates


def _verify_existing_dir_0700(path: Path, euid: int) -> bool:
    """Open *path* with ``O_RDONLY | O_NOFOLLOW | O_DIRECTORY`` and verify ``0700`` + ``euid``."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        return stat.S_ISDIR(st.st_mode) and st.st_uid == euid and (st.st_mode & 0o777) == 0o700
    except OSError:
        return False
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _ensure_parents_exist(parent: Path) -> bool:
    """Create missing intermediate parent directories with mode ``0700`` without altering existing ones."""
    missing: list[Path] = []
    cur = parent
    while True:
        try:
            os.stat(cur)
            break
        except FileNotFoundError:
            if cur.parent == cur:
                return False
            missing.append(cur)
            cur = cur.parent
        except OSError:
            return False

    for directory in reversed(missing):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        except OSError:
            return False
    return True


def _ensure_and_verify_0700_dir(path: Path, euid: int) -> bool:
    """Create *path* with mode ``0700`` if absent, then strictly verify via ``O_NOFOLLOW | O_DIRECTORY`` + ``fstat``."""
    if not _ensure_parents_exist(path.parent):
        return False
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError:
        return False
    return _verify_existing_dir_0700(path, euid)


def _find_verified_local_base_dir(
    candidates: Sequence[Path],
    env: Mapping[str, str],
    resolve_fn: Callable[[Path], MountInfo],
) -> Path | None:
    search_bases: list[Path] = []
    for cand in candidates:
        search_bases.append(cand.parent)
    tmpdir = env.get("TMPDIR", "").strip()
    if tmpdir:
        search_bases.append(Path(tmpdir))
    search_bases.append(Path("/tmp"))

    seen: set[str] = set()
    for base in search_bases:
        key = os.fspath(base)
        if key in seen:
            continue
        seen.add(key)
        try:
            if not base.is_dir():
                continue
            m = resolve_fn(base)
        except (OSError, IoError):
            continue
        if m.local_locks:
            return base
    return None


def resolve_relocation(
    requested_path: Path | str,
    mount: MountInfo,
    *,
    engine: str,
    durability: str,
    allow_private_fallback: bool = False,
    allow_memory_fallback: bool = False,
    env: Mapping[str, str] | None = None,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    create_dirs: bool = True,
) -> RelocationInfo:
    """Resolve effective backing path and sharing scope per the f2.0 cache relocation contract.

    Relocates ONLY when ``engine == "wal"``, ``durability == "cache"``, and
    ``mount.local_locks is False``. Fails closed with ``NonLocalMountError`` when all
    shared candidate roots fail verification unless ``allow_private_fallback=True``
    (``"process-private-disk"``) or ``allow_memory_fallback=True`` (``"process-memory"``).
    """
    req_path = Path(requested_path)
    canonical_path, reloc_hash = canonical_relocation_hash(req_path)

    if not (engine == "wal" and durability == "cache" and not mount.local_locks):
        return RelocationInfo(
            relocated=False,
            requested_path=str(req_path),
            effective_path=canonical_path,
            sharing_scope="shared-local",
            reloc_hash=reloc_hash,
        )

    active_env: Mapping[str, str] = os.environ if env is None else env
    resolve_fn: Callable[[Path], MountInfo] = (
        resolve_mount if mount_resolver is None else mount_resolver
    )
    euid = os.geteuid()
    candidates = _candidate_local_cache_roots(active_env, euid)

    for candidate_root in candidates:
        try:
            cand_mount = resolve_fn(candidate_root)
        except (OSError, IoError):
            continue
        if not cand_mount.local_locks:
            continue

        target_dir = candidate_root / reloc_hash
        if create_dirs:
            if not _ensure_and_verify_0700_dir(candidate_root, euid):
                continue
            try:
                if not resolve_fn(candidate_root).local_locks:
                    continue
            except (OSError, IoError):
                continue
            if not _ensure_and_verify_0700_dir(target_dir, euid):
                continue
            return RelocationInfo(
                relocated=True,
                requested_path=str(req_path),
                effective_path=str(target_dir),
                sharing_scope="shared-local",
                reloc_hash=reloc_hash,
            )

        # Read-only dry-run (used by fsinspect): zero writes, but reject pre-squatted dirs!
        root_ok = True
        try:
            os.lstat(candidate_root)
        except FileNotFoundError:
            pass
        except OSError:
            root_ok = False
        else:
            root_ok = _verify_existing_dir_0700(candidate_root, euid)
        if not root_ok:
            continue

        target_ok = True
        try:
            os.lstat(target_dir)
        except FileNotFoundError:
            pass
        except OSError:
            target_ok = False
        else:
            target_ok = _verify_existing_dir_0700(target_dir, euid)
        if not target_ok:
            continue

        return RelocationInfo(
            relocated=True,
            requested_path=str(req_path),
            effective_path=str(target_dir),
            sharing_scope="shared-local",
            reloc_hash=reloc_hash,
        )

    # All shared candidate local roots failed verification.
    if allow_private_fallback:
        local_base = _find_verified_local_base_dir(candidates, active_env, resolve_fn)
        if local_base is not None:
            if create_dirs:
                try:
                    priv_dir = Path(tempfile.mkdtemp(prefix="fsqlite-private-", dir=local_base))
                except OSError:
                    priv_dir = None
                if priv_dir is not None and _verify_existing_dir_0700(priv_dir, euid):
                    return RelocationInfo(
                        relocated=True,
                        requested_path=str(req_path),
                        effective_path=str(priv_dir),
                        sharing_scope="process-private-disk",
                        reloc_hash=reloc_hash,
                        diagnostics=(
                            "All shared local cache roots failed verification; degraded to process-private disk scope (no cross-process sharing).",
                        ),
                    )
            else:
                return RelocationInfo(
                    relocated=True,
                    requested_path=str(req_path),
                    effective_path=str(local_base / f"fsqlite-private-{reloc_hash}"),
                    sharing_scope="process-private-disk",
                    reloc_hash=reloc_hash,
                    diagnostics=(
                        "All shared local cache roots failed verification; would degrade to process-private disk scope (no cross-process sharing).",
                    ),
                )

    if allow_memory_fallback:
        return RelocationInfo(
            relocated=True,
            requested_path=str(req_path),
            effective_path=":memory:",
            sharing_scope="process-memory",
            reloc_hash=reloc_hash,
            diagnostics=(
                "No verified local disk root available; degraded to process-private :memory: scope.",
            ),
        )

    raise NonLocalMountError(
        f"Cannot relocate WAL cache for {req_path}: all shared candidate local roots failed locality or strict 0700 ownership verification."
    )


__all__ = [
    "AT_FDCWD",
    "DARWIN_LOCAL_DISK_FSTYPES",
    "DARWIN_MNT_LOCAL",
    "EXPLICIT_UNKNOWN_FSTYPES",
    "LINUX_LOCAL_DISK_FSTYPES",
    "PERSISTENT_SHARED_FSTYPES",
    "STATX_MNT_ID",
    "STATX_MNT_ID_UNIQUE",
    "VALID_RESOLUTION_METHODS",
    "VOLATILE_LOCAL_FSTYPES",
    "AdmissionAction",
    "MountEntry",
    "MountInfo",
    "RelocationInfo",
    "admit_mount",
    "canonical_relocation_hash",
    "classify_fstype",
    "mount_admission_action",
    "parse_mountinfo",
    "resolve_mount",
    "resolve_mountinfo_topology",
    "resolve_nearest_existing_ancestor",
    "resolve_relocation",
    "unescape_mountinfo_field",
]
