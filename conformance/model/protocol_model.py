"""Executable state-machine protocol model for fsqlite f2.0.

Models five hardened f2.0 protocols over an explicit crash-consistent virtual
POSIX filesystem (``CrashableFS``) that separates visibility, durability, and
acknowledgement:

1. Store initialization, immutable ``init.intent.json``, and Gen-1 CAS
   (``A11``, ``B2``, ``C4``, ``D1``, ``D2``, ``E1``, ``E3``, ``E8``, ``E12``).
2. ``snapshot`` irrevocable ``link(2)`` CAS commits (``A1``, ``A2``, ``A7``, ``C5``).
3. ``inbox/`` coalescing, fast-path receipt-verified unlink, and durable pruning
   (``C1``, ``E5``).
4. Advisory ``DirLock`` atomic publication, token-scoped release/reclaim,
   post-rename sync reconciliation, and ``local_locks`` rules (``A4``, ``B3``,
   ``C10``, ``D5``, ``E1``).
5. ``CasBlobs`` dual-path durability and unified 4-phase quiescent GC
   (``A5``, ``A6``, ``C2``, ``C5``, ``E4``, ``E6``, ``E7``, ``E8``).

Pure Python standard library only (Python >= 3.11).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal

FORMAT_VERSION = "f2.0"
APP_ID = 1179865420  # 0x4653514C ("FSQL")
COMMIT_RE = re.compile(r"^([0-9]{12})\.json$")
OWNER_RE = re.compile(r"^owner-([A-Za-z0-9._-]+)\.json$")
ATTEMPT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SNAP_RE = re.compile(r"^([0-9]{12})-([A-Za-z0-9._-]+)\.sqlite$")
SHARD_RE = re.compile(r"^[0-9a-f]{2}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
RECEIPT_KEYS = frozenset(
    {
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
    }
)


# ---------------------------------------------------------------------------
# Typed errors (matching docs/format-spec.md error taxonomy)
# ---------------------------------------------------------------------------


class ModelError(Exception):
    code: str = "MODEL_ERROR"


class StoreAlreadyExistsError(ModelError):
    code = "STORE_ALREADY_EXISTS"


class StoreConfigConflictError(ModelError):
    code = "STORE_CONFIG_CONFLICT"


class NewerSchemaError(ModelError):
    code = "NEWER_SCHEMA"


class WriteConflictError(ModelError):
    code = "WRITE_CONFLICT"


class CommitOutcomeUnknownError(ModelError):
    code = "COMMIT_OUTCOME_UNKNOWN"

    def __init__(self, attempt_id: str, version: int, message: str = "") -> None:
        self.attempt_id = attempt_id
        self.version = version
        super().__init__(
            message or f"Indeterminate commit outcome for version {version} ({attempt_id})"
        )


class CorruptStoreError(ModelError):
    code = "CORRUPT_STORE"


class QuiescenceRequiredError(ModelError):
    code = "QUIESCENCE_REQUIRED"


class LockTimeoutError(ModelError):
    code = "LOCK_TIMEOUT"


class InvalidArgumentError(ModelError):
    code = "INVALID_ARGUMENT"


class NonLocalMountError(ModelError):
    code = "NON_LOCAL_MOUNT"


class IoError(ModelError):
    code = "IO_ERROR"

    def __init__(self, errno: str, message: str = "") -> None:
        self.errno = errno
        super().__init__(message or f"I/O error ({errno})")


class FSError(OSError):
    """Low-level POSIX error raised by CrashableFS."""

    def __init__(self, code: str, path: str = "") -> None:
        self.code = code
        self.path = path
        super().__init__(f"{code}: {path}" if path else code)


# ---------------------------------------------------------------------------
# Explicit Outcomes & Protocol Events (Visibility / Durability / Ack)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Ack:
    version: int | None = None
    value: Any = None


@dataclass(frozen=True)
class OutcomeUnknown:
    attempt_id: str
    version: int
    reason: str = ""
    error_code: str = "COMMIT_OUTCOME_UNKNOWN"

    @property
    def target_version(self) -> int:
        return self.version

    def to_exception(self) -> CommitOutcomeUnknownError:
        return CommitOutcomeUnknownError(self.attempt_id, self.version, self.reason)


@dataclass(frozen=True)
class Conflict:
    reason: str
    error_code: str = "WRITE_CONFLICT"


@dataclass(frozen=True)
class ErrorOutcome:
    error_code: str
    error_type: str
    message: str


Outcome = Ack | OutcomeUnknown | Conflict | ErrorOutcome


@dataclass(frozen=True)
class VisibilityEvent:
    op: str
    path: str
    actor: str = ""
    detail: str = ""


@dataclass(frozen=True)
class DurabilityEvent:
    op: str
    path: str
    actor: str = ""


@dataclass(frozen=True)
class AckEvent:
    actor: str
    protocol: str
    outcome: Outcome


ProtocolEvent = VisibilityEvent | DurabilityEvent | AckEvent


# ---------------------------------------------------------------------------
# Crash-Consistent Virtual POSIX Filesystem (CrashableFS)
# ---------------------------------------------------------------------------


def norm_path(path: str) -> str:
    if not path or path == "/":
        return "/"
    parts = [p for p in path.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise FSError("EINVAL", path)
    return "/" + "/".join(parts)


def split_path(path: str) -> tuple[str, str]:
    p = norm_path(path)
    if p == "/":
        raise FSError("EINVAL", path)
    idx = p.rfind("/")
    parent = "/" if idx == 0 else p[:idx]
    return parent, p[idx + 1 :]


@dataclass
class FileState:
    ino: int
    data: bytes
    mtime_ms: int

    def copy(self) -> FileState:
        return FileState(self.ino, self.data, self.mtime_ms)


@dataclass
class DirState:
    ino: int
    entries: dict[str, int] = field(default_factory=dict)
    mtime_ms: int = 0

    def copy(self) -> DirState:
        return DirState(self.ino, dict(self.entries), self.mtime_ms)


@dataclass
class FSState:
    files: dict[int, FileState] = field(default_factory=dict)
    dirs: dict[int, DirState] = field(default_factory=lambda: {1: DirState(1, {}, 1_000_000)})
    root_ino: int = 1
    clock_ms: int = 1_000_000

    def copy(self) -> FSState:
        return FSState(
            files={k: v.copy() for k, v in self.files.items()},
            dirs={k: v.copy() for k, v in self.dirs.items()},
            root_ino=self.root_ino,
            clock_ms=self.clock_ms,
        )

    def prune_unreachable(self) -> None:
        reachable_dirs: set[int] = set()
        reachable_files: set[int] = set()
        stack = [self.root_ino]
        while stack:
            d_ino = stack.pop()
            if d_ino in reachable_dirs or d_ino not in self.dirs:
                continue
            reachable_dirs.add(d_ino)
            for child_ino in self.dirs[d_ino].entries.values():
                if child_ino in self.dirs:
                    stack.append(child_ino)
                elif child_ino in self.files:
                    reachable_files.add(child_ino)
        self.dirs = {k: v for k, v in self.dirs.items() if k in reachable_dirs}
        self.files = {k: v for k, v in self.files.items() if k in reachable_files}

    def canonical_key(self) -> tuple[Any, ...]:
        """Hashable canonical representation of the reachable tree including observable mtimes."""
        out: list[tuple[str, str, bytes | None, int]] = []

        def walk(d_ino: int, prefix: str) -> None:
            d = self.dirs[d_ino]
            for name in sorted(d.entries):
                child_ino = d.entries[name]
                full = f"{prefix}/{name}" if prefix else f"/{name}"
                if child_ino in self.dirs:
                    out.append((full, "D", None, self.dirs[child_ino].mtime_ms))
                    walk(child_ino, full)
                elif child_ino in self.files:
                    f = self.files[child_ino]
                    out.append((full, "F", f.data, f.mtime_ms))

        walk(self.root_ino, "")
        return tuple(out)


@dataclass
class WriteFileOp:
    op_id: int
    ino: int
    data: bytes
    mtime_ms: int
    durable: bool = False

    def copy(self) -> WriteFileOp:
        return WriteFileOp(self.op_id, self.ino, self.data, self.mtime_ms, self.durable)

    def is_fully_durable(self) -> bool:
        return self.durable


@dataclass
class TouchFileOp:
    op_id: int
    ino: int
    mtime_ms: int
    durable: bool = False

    def copy(self) -> TouchFileOp:
        return TouchFileOp(self.op_id, self.ino, self.mtime_ms, self.durable)

    def is_fully_durable(self) -> bool:
        return self.durable


@dataclass
class AddDirEntryOp:
    op_id: int
    dir_ino: int
    name: str
    target_ino: int
    is_dir: bool
    mtime_ms: int
    durable: bool = False

    def copy(self) -> AddDirEntryOp:
        return AddDirEntryOp(
            self.op_id,
            self.dir_ino,
            self.name,
            self.target_ino,
            self.is_dir,
            self.mtime_ms,
            self.durable,
        )

    def is_fully_durable(self) -> bool:
        return self.durable


@dataclass
class RemoveDirEntryOp:
    op_id: int
    dir_ino: int
    name: str
    expected_ino: int
    is_dir: bool
    mtime_ms: int = 0
    durable: bool = False

    def copy(self) -> RemoveDirEntryOp:
        return RemoveDirEntryOp(
            self.op_id,
            self.dir_ino,
            self.name,
            self.expected_ino,
            self.is_dir,
            self.mtime_ms,
            self.durable,
        )

    def is_fully_durable(self) -> bool:
        return self.durable


@dataclass
class RenameSameDirOp:
    op_id: int
    dir_ino: int
    old_name: str
    new_name: str
    target_ino: int
    mtime_ms: int = 0
    durable: bool = False

    def copy(self) -> RenameSameDirOp:
        return RenameSameDirOp(
            self.op_id,
            self.dir_ino,
            self.old_name,
            self.new_name,
            self.target_ino,
            self.mtime_ms,
            self.durable,
        )

    def is_fully_durable(self) -> bool:
        return self.durable


@dataclass
class RenameCrossDirOp:
    op_id: int
    src_dir_ino: int
    src_name: str
    dst_dir_ino: int
    dst_name: str
    target_ino: int
    is_dir: bool
    mtime_ms: int
    src_durable: bool = False
    dst_durable: bool = False

    def copy(self) -> RenameCrossDirOp:
        return RenameCrossDirOp(
            self.op_id,
            self.src_dir_ino,
            self.src_name,
            self.dst_dir_ino,
            self.dst_name,
            self.target_ino,
            self.is_dir,
            self.mtime_ms,
            self.src_durable,
            self.dst_durable,
        )

    def is_fully_durable(self) -> bool:
        return self.src_durable and self.dst_durable


PendingOp = (
    WriteFileOp
    | TouchFileOp
    | AddDirEntryOp
    | RemoveDirEntryOp
    | RenameSameDirOp
    | RenameCrossDirOp
)


@dataclass
class FaultRule:
    """One-shot or repeatable fault injection rule on CrashableFS."""

    op: Literal[
        "link",
        "rename",
        "sync_dir",
        "sync_file",
        "read_file",
        "unlink",
    ]
    path_contains: str
    kind: Literal[
        "io_error",
        "lost_reply_io",
        "lost_reply_eexist",
        "eopnotsupp",
    ] = "io_error"
    errno: str = "EIO"
    remaining: int = 1
    skip: int = 0

    def matches(self, op: str, path: str) -> bool:
        if self.op != op or self.remaining <= 0:
            return False
        if self.path_contains and self.path_contains not in path:
            return False
        if self.skip > 0:
            self.skip -= 1
            return False
        self.remaining -= 1
        return True


def _apply_op(state: FSState, op: PendingOp, *, apply_src: bool = True, apply_dst: bool = True) -> None:
    if isinstance(op, WriteFileOp):
        state.files[op.ino] = FileState(op.ino, op.data, op.mtime_ms)
    elif isinstance(op, TouchFileOp):
        if op.ino in state.files:
            state.files[op.ino].mtime_ms = op.mtime_ms
    elif isinstance(op, AddDirEntryOp):
        parent = state.dirs.get(op.dir_ino)
        if parent is None:
            return
        if op.is_dir:
            state.dirs.setdefault(op.target_ino, DirState(op.target_ino, {}, op.mtime_ms))
        else:
            state.files.setdefault(op.target_ino, FileState(op.target_ino, b"", op.mtime_ms))
        parent.entries[op.name] = op.target_ino
        parent.mtime_ms = op.mtime_ms
    elif isinstance(op, RemoveDirEntryOp):
        parent = state.dirs.get(op.dir_ino)
        if parent is None:
            return
        if parent.entries.get(op.name) != op.expected_ino:
            return
        if op.is_dir:
            child = state.dirs.get(op.expected_ino)
            if child is not None and child.entries:
                return
        del parent.entries[op.name]
        parent.mtime_ms = op.mtime_ms
    elif isinstance(op, RenameSameDirOp):
        parent = state.dirs.get(op.dir_ino)
        if parent is None:
            return
        if parent.entries.get(op.old_name) != op.target_ino:
            return
        existing = parent.entries.get(op.new_name)
        if existing is not None and existing in state.dirs and state.dirs[existing].entries:
            return
        del parent.entries[op.old_name]
        parent.entries[op.new_name] = op.target_ino
        parent.mtime_ms = op.mtime_ms
    elif isinstance(op, RenameCrossDirOp):
        src_parent = state.dirs.get(op.src_dir_ino)
        dst_parent = state.dirs.get(op.dst_dir_ino)
        src_present = src_parent is not None and src_parent.entries.get(op.src_name) == op.target_ino
        if apply_dst and dst_parent is not None and src_present:
            if op.is_dir:
                state.dirs.setdefault(op.target_ino, DirState(op.target_ino, {}, op.mtime_ms))
            else:
                state.files.setdefault(op.target_ino, FileState(op.target_ino, b"", op.mtime_ms))
            dst_parent.entries[op.dst_name] = op.target_ino
            dst_parent.mtime_ms = op.mtime_ms
        if apply_src and src_parent is not None and src_present:
            del src_parent.entries[op.src_name]
            src_parent.mtime_ms = op.mtime_ms


class CrashableFS:
    """Virtual POSIX filesystem separating live visibility from synced durability.

    Mutations immediately update ``_live`` and append a ``PendingOp``.
    ``sync_file`` and ``sync_dir`` mark matching ops durable.
    ``crash_variants()`` explores power-loss states where any subset of
    unsynced ops is independently retained or dropped.
    """

    def __init__(
        self,
        *,
        local_locks: bool = True,
        coherent_mount_profile: bool = True,
        clock_ms: int = 1_000_000,
    ) -> None:
        self.local_locks = local_locks
        self.coherent_mount_profile = coherent_mount_profile
        self._base = FSState(clock_ms=clock_ms)
        self._live = self._base.copy()
        self._next_ino = 2
        self._next_op_id = 1
        self._ops: list[PendingOp] = []
        self.faults: list[FaultRule] = []
        self.events: list[ProtocolEvent] = []
        # Optional shared-mount stale cache fault injection (E6 / A7):
        self._stale_commits_readdir_max: int | None = None
        self._stale_negative_commit_versions: set[int] = set()
        self._uncertain_lookup_versions: set[int] = set()
        self._stale_listdir_views: dict[str, list[str]] = {}

    def set_stale_listdir(self, path: str, entries: Iterable[str]) -> None:
        """Inject an independent stale readdir snapshot for ``path`` without affecting direct stat/open."""
        self._stale_listdir_views[norm_path(path)] = sorted(entries)

    def clear_stale_listdir(self, path: str | None = None) -> None:
        if path is None:
            self._stale_listdir_views.clear()
        else:
            self._stale_listdir_views.pop(norm_path(path), None)

    def inject_stale_commits_cache(
        self,
        *,
        visible_max_version: int,
        stale_negative_versions: Iterable[int] = (),
        uncertain_lookup_versions: Iterable[int] = (),
    ) -> None:
        """Simulate stale shared-mount commits/ readdir and/or negative lookup caches (E6)."""
        self._stale_commits_readdir_max = visible_max_version
        self._stale_negative_commit_versions = set(stale_negative_versions)
        self._uncertain_lookup_versions = set(uncertain_lookup_versions)

    def clear_stale_commits_cache(self) -> None:
        self._stale_commits_readdir_max = None
        self._stale_negative_commit_versions.clear()
        self._uncertain_lookup_versions.clear()

    def clone(self) -> CrashableFS:
        fs = CrashableFS(
            local_locks=self.local_locks,
            coherent_mount_profile=self.coherent_mount_profile,
            clock_ms=self._live.clock_ms,
        )
        fs._base = self._base.copy()
        fs._live = self._live.copy()
        fs._next_ino = self._next_ino
        fs._next_op_id = self._next_op_id
        fs._ops = [op.copy() for op in self._ops]
        fs.faults = [
            FaultRule(r.op, r.path_contains, r.kind, r.errno, r.remaining, r.skip)
            for r in self.faults
        ]
        fs.events = list(self.events)
        fs._stale_commits_readdir_max = self._stale_commits_readdir_max
        fs._stale_negative_commit_versions = set(self._stale_negative_commit_versions)
        fs._uncertain_lookup_versions = set(self._uncertain_lookup_versions)
        fs._stale_listdir_views = {k: list(v) for k, v in self._stale_listdir_views.items()}
        return fs

    @classmethod
    def _from_crashed_state(
        cls,
        state: FSState,
        *,
        local_locks: bool,
        coherent_mount_profile: bool = True,
    ) -> CrashableFS:
        state.prune_unreachable()
        fs = cls(
            local_locks=local_locks,
            coherent_mount_profile=coherent_mount_profile,
            clock_ms=state.clock_ms,
        )
        fs._base = state.copy()
        fs._live = state.copy()
        max_ino = max(
            [1, *state.files.keys(), *state.dirs.keys()],
        )
        fs._next_ino = max_ino + 1
        return fs

    def add_fault(self, rule: FaultRule) -> None:
        self.faults.append(rule)

    def _match_fault(self, op: str, path: str) -> FaultRule | None:
        for rule in self.faults:
            if rule.matches(op, path):
                return rule
        return None

    def _alloc_ino(self) -> int:
        ino = self._next_ino
        self._next_ino += 1
        return ino

    def _alloc_op_id(self) -> int:
        oid = self._next_op_id
        self._next_op_id += 1
        return oid

    def _compact_durable_prefix(self) -> None:
        idx = 0
        while idx < len(self._ops) and self._ops[idx].is_fully_durable():
            _apply_op(self._base, self._ops[idx])
            idx += 1
        if idx > 0:
            self._ops = self._ops[idx:]

    def record_ack(self, actor: str, protocol: str, outcome: Outcome) -> None:
        self.events.append(AckEvent(actor=actor, protocol=protocol, outcome=outcome))

    # --- Clock ---

    def fs_now_ms(self) -> int:
        return self._live.clock_ms

    def advance_clock(self, delta_ms: int) -> None:
        self._live.clock_ms += delta_ms
        self._base.clock_ms = self._live.clock_ms

    # --- Lookup helpers ---

    def _resolve_ino(self, path: str) -> int | None:
        p = norm_path(path)
        if p == "/":
            return self._live.root_ino
        cur = self._live.root_ino
        for part in p[1:].split("/"):
            d = self._live.dirs.get(cur)
            if d is None:
                return None
            nxt = d.entries.get(part)
            if nxt is None:
                return None
            cur = nxt
        return cur

    def exists(self, path: str) -> bool:
        return self._resolve_ino(path) is not None

    def is_file(self, path: str) -> bool:
        ino = self._resolve_ino(path)
        return ino is not None and ino in self._live.files

    def is_dir(self, path: str) -> bool:
        ino = self._resolve_ino(path)
        return ino is not None and ino in self._live.dirs

    def listdir(self, path: str) -> list[str]:
        p = norm_path(path)
        ino = self._resolve_ino(p)
        if ino is None:
            raise FSError("ENOENT", path)
        d = self._live.dirs.get(ino)
        if d is None:
            raise FSError("ENOTDIR", path)
        if p in self._stale_listdir_views:
            return list(self._stale_listdir_views[p])
        return sorted(d.entries.keys())

    def stat_mtime_ms(self, path: str) -> int:
        ino = self._resolve_ino(path)
        if ino is None:
            raise FSError("ENOENT", path)
        f = self._live.files.get(ino)
        if f is None:
            raise FSError("EISDIR", path)
        return f.mtime_ms

    def read_file(self, path: str) -> bytes:
        p = norm_path(path)
        fault = self._match_fault("read_file", p)
        if fault is not None:
            raise IoError(fault.errno, f"Injected read error on {p}")
        ino = self._resolve_ino(p)
        if ino is None:
            raise FSError("ENOENT", p)
        f = self._live.files.get(ino)
        if f is None:
            raise FSError("EISDIR", p)
        return f.data

    def read_json(self, path: str) -> dict[str, Any]:
        raw = self.read_file(path)
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise CorruptStoreError(f"Malformed JSON in {path}: {exc}") from exc
        if not isinstance(obj, dict):
            raise CorruptStoreError(f"JSON root not object in {path}")
        return obj

    # --- Visible Mutations ---

    def mkdir(self, path: str, *, actor: str = "") -> None:
        p = norm_path(path)
        parent_path, name = split_path(p)
        parent_ino = self._resolve_ino(parent_path)
        if parent_ino is None or parent_ino not in self._live.dirs:
            raise FSError("ENOENT", parent_path)
        parent = self._live.dirs[parent_ino]
        if name in parent.entries:
            raise FSError("EEXIST", p)
        child_ino = self._alloc_ino()
        op = AddDirEntryOp(
            self._alloc_op_id(),
            parent_ino,
            name,
            child_ino,
            is_dir=True,
            mtime_ms=self._live.clock_ms,
        )
        _apply_op(self._live, op)
        self._ops.append(op)
        self.events.append(VisibilityEvent("mkdir", p, actor))

    def ensure_dir(self, path: str, *, actor: str = "", sync_parent: bool = True) -> bool:
        """Create directory if absent; returns True if created."""
        p = norm_path(path)
        if self.is_dir(p):
            return False
        self.mkdir(p, actor=actor)
        if sync_parent:
            parent_path, _ = split_path(p)
            self.sync_dir(parent_path, actor=actor)
        return True

    def write_file(
        self,
        path: str,
        data: bytes,
        *,
        excl: bool = False,
        actor: str = "",
    ) -> None:
        p = norm_path(path)
        parent_path, name = split_path(p)
        parent_ino = self._resolve_ino(parent_path)
        if parent_ino is None or parent_ino not in self._live.dirs:
            raise FSError("ENOENT", parent_path)
        parent = self._live.dirs[parent_ino]
        if name in parent.entries:
            if excl:
                raise FSError("EEXIST", p)
            existing_ino = parent.entries[name]
            if existing_ino in self._live.dirs:
                raise FSError("EISDIR", p)
            w_op = WriteFileOp(self._alloc_op_id(), existing_ino, data, self._live.clock_ms)
            _apply_op(self._live, w_op)
            self._ops.append(w_op)
        else:
            ino = self._alloc_ino()
            w_op = WriteFileOp(self._alloc_op_id(), ino, data, self._live.clock_ms)
            a_op = AddDirEntryOp(
                self._alloc_op_id(),
                parent_ino,
                name,
                ino,
                is_dir=False,
                mtime_ms=self._live.clock_ms,
            )
            _apply_op(self._live, w_op)
            _apply_op(self._live, a_op)
            self._ops.append(w_op)
            self._ops.append(a_op)
        self.events.append(VisibilityEvent("write", p, actor))

    def write_json(self, path: str, obj: dict[str, Any], *, excl: bool = False, actor: str = "") -> None:
        raw = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.write_file(path, raw, excl=excl, actor=actor)

    def touch(self, path: str, *, actor: str = "") -> None:
        p = norm_path(path)
        ino = self._resolve_ino(p)
        if ino is None:
            raise FSError("ENOENT", p)
        if ino not in self._live.files:
            raise FSError("EISDIR", p)
        op = TouchFileOp(self._alloc_op_id(), ino, self._live.clock_ms)
        _apply_op(self._live, op)
        self._ops.append(op)
        self.events.append(VisibilityEvent("touch", p, actor))

    def link(self, src: str, dst: str, *, actor: str = "") -> None:
        sp = norm_path(src)
        dp = norm_path(dst)
        fault = self._match_fault("link", dp)
        if fault is not None and fault.kind in ("io_error", "eopnotsupp"):
            errno = "EOPNOTSUPP" if fault.kind == "eopnotsupp" else fault.errno
            raise IoError(errno, f"Injected link error on {dp}")
        src_ino = self._resolve_ino(sp)
        if src_ino is None:
            raise FSError("ENOENT", sp)
        if src_ino not in self._live.files:
            raise FSError("EPERM", sp)
        dst_parent_path, dst_name = split_path(dp)
        dst_parent_ino = self._resolve_ino(dst_parent_path)
        if dst_parent_ino is None or dst_parent_ino not in self._live.dirs:
            raise FSError("ENOENT", dst_parent_path)
        dst_parent = self._live.dirs[dst_parent_ino]
        if dst_name in dst_parent.entries:
            raise FSError("EEXIST", dp)
        op = AddDirEntryOp(
            self._alloc_op_id(),
            dst_parent_ino,
            dst_name,
            src_ino,
            is_dir=False,
            mtime_ms=self._live.files[src_ino].mtime_ms,
        )
        _apply_op(self._live, op)
        self._ops.append(op)
        self.events.append(VisibilityEvent("link", dp, actor, detail=f"from={sp}"))
        if fault is not None and fault.kind == "lost_reply_io":
            raise IoError(fault.errno, f"Lost link reply ({fault.errno}) after linking {dp}")
        if fault is not None and fault.kind == "lost_reply_eexist":
            raise FSError("EEXIST", dp)

    def rename(self, src: str, dst: str, *, actor: str = "") -> None:
        sp = norm_path(src)
        dp = norm_path(dst)
        fault = self._match_fault("rename", dp)
        if fault is not None and fault.kind == "io_error":
            raise IoError(fault.errno, f"Injected rename error on {dp}")
        src_parent_path, src_name = split_path(sp)
        dst_parent_path, dst_name = split_path(dp)
        src_parent_ino = self._resolve_ino(src_parent_path)
        dst_parent_ino = self._resolve_ino(dst_parent_path)
        if src_parent_ino is None or src_parent_ino not in self._live.dirs:
            raise FSError("ENOENT", src_parent_path)
        if dst_parent_ino is None or dst_parent_ino not in self._live.dirs:
            raise FSError("ENOENT", dst_parent_path)
        src_parent = self._live.dirs[src_parent_ino]
        dst_parent = self._live.dirs[dst_parent_ino]
        target_ino = src_parent.entries.get(src_name)
        if target_ino is None:
            raise FSError("ENOENT", sp)
        is_dir = target_ino in self._live.dirs
        existing_ino = dst_parent.entries.get(dst_name)
        if existing_ino is not None:
            if is_dir:
                if existing_ino not in self._live.dirs:
                    raise FSError("ENOTDIR", dp)
                if self._live.dirs[existing_ino].entries:
                    raise FSError("ENOTEMPTY", dp)
            else:
                if existing_ino in self._live.dirs:
                    raise FSError("EISDIR", dp)
        if src_parent_ino == dst_parent_ino:
            op: PendingOp = RenameSameDirOp(
                self._alloc_op_id(),
                src_parent_ino,
                src_name,
                dst_name,
                target_ino,
                mtime_ms=self._live.clock_ms,
            )
        else:
            mtime = self._live.files[target_ino].mtime_ms if not is_dir else self._live.clock_ms
            op = RenameCrossDirOp(
                self._alloc_op_id(),
                src_parent_ino,
                src_name,
                dst_parent_ino,
                dst_name,
                target_ino,
                is_dir=is_dir,
                mtime_ms=mtime,
            )
        _apply_op(self._live, op)
        self._ops.append(op)
        self.events.append(VisibilityEvent("rename", dp, actor, detail=f"from={sp}"))
        if fault is not None and fault.kind == "lost_reply_io":
            raise IoError(fault.errno, f"Lost rename reply ({fault.errno}) after renaming to {dp}")

    def unlink(self, path: str, *, actor: str = "") -> None:
        p = norm_path(path)
        fault = self._match_fault("unlink", p)
        if fault is not None and fault.kind == "io_error":
            raise IoError(fault.errno, f"Injected unlink error on {p}")
        parent_path, name = split_path(p)
        parent_ino = self._resolve_ino(parent_path)
        if parent_ino is None or parent_ino not in self._live.dirs:
            raise FSError("ENOENT", parent_path)
        parent = self._live.dirs[parent_ino]
        target_ino = parent.entries.get(name)
        if target_ino is None:
            raise FSError("ENOENT", p)
        if target_ino in self._live.dirs:
            raise FSError("EISDIR", p)
        op = RemoveDirEntryOp(
            self._alloc_op_id(),
            parent_ino,
            name,
            target_ino,
            is_dir=False,
            mtime_ms=self._live.clock_ms,
        )
        _apply_op(self._live, op)
        self._ops.append(op)
        self.events.append(VisibilityEvent("unlink", p, actor))

    def rmdir(self, path: str, *, actor: str = "") -> None:
        p = norm_path(path)
        parent_path, name = split_path(p)
        parent_ino = self._resolve_ino(parent_path)
        if parent_ino is None or parent_ino not in self._live.dirs:
            raise FSError("ENOENT", parent_path)
        parent = self._live.dirs[parent_ino]
        target_ino = parent.entries.get(name)
        if target_ino is None:
            raise FSError("ENOENT", p)
        if target_ino not in self._live.dirs:
            raise FSError("ENOTDIR", p)
        if self._live.dirs[target_ino].entries:
            raise FSError("ENOTEMPTY", p)
        op = RemoveDirEntryOp(
            self._alloc_op_id(),
            parent_ino,
            name,
            target_ino,
            is_dir=True,
            mtime_ms=self._live.clock_ms,
        )
        _apply_op(self._live, op)
        self._ops.append(op)
        self.events.append(VisibilityEvent("rmdir", p, actor))

    # --- Durability Barriers ---

    def sync_file(self, path: str, *, actor: str = "") -> None:
        p = norm_path(path)
        fault = self._match_fault("sync_file", p)
        if fault is not None:
            raise IoError(fault.errno, f"Injected sync_file error on {p}")
        ino = self._resolve_ino(p)
        if ino is None:
            raise FSError("ENOENT", p)
        if ino not in self._live.files:
            raise FSError("EISDIR", p)
        for op in self._ops:
            if isinstance(op, (WriteFileOp, TouchFileOp)) and op.ino == ino:
                op.durable = True
        self._compact_durable_prefix()
        self.events.append(DurabilityEvent("sync_file", p, actor))

    def sync_dir(self, path: str, *, actor: str = "") -> None:
        p = norm_path(path)
        fault = self._match_fault("sync_dir", p)
        if fault is not None:
            raise IoError(fault.errno, f"Injected sync_dir error on {p}")
        dir_ino = self._resolve_ino(p)
        if dir_ino is None:
            raise FSError("ENOENT", p)
        if dir_ino not in self._live.dirs:
            raise FSError("ENOTDIR", p)
        removed_dir_inos: set[int] = set()
        for op in self._ops:
            if isinstance(op, (AddDirEntryOp, RemoveDirEntryOp, RenameSameDirOp)):
                if op.dir_ino == dir_ino:
                    op.durable = True
                    if isinstance(op, RemoveDirEntryOp) and op.is_dir:
                        removed_dir_inos.add(op.expected_ino)
            elif isinstance(op, RenameCrossDirOp):
                if op.src_dir_ino == dir_ino:
                    op.src_durable = True
                if op.dst_dir_ino == dir_ino:
                    op.dst_durable = True
        while removed_dir_inos:
            newly_removed: set[int] = set()
            for op in self._ops:
                if (
                    isinstance(op, RemoveDirEntryOp)
                    and not op.durable
                    and op.dir_ino in removed_dir_inos
                ):
                    op.durable = True
                    if op.is_dir:
                        newly_removed.add(op.expected_ino)
            removed_dir_inos = newly_removed
        self._compact_durable_prefix()
        self.events.append(DurabilityEvent("sync_dir", p, actor))

    # --- Power-Loss Crash Exploration ---

    def pending_unsynced_count(self) -> int:
        count = 0
        for op in self._ops:
            if isinstance(op, RenameCrossDirOp):
                if not op.src_durable:
                    count += 1
                if not op.dst_durable:
                    count += 1
            elif not op.is_fully_durable():
                count += 1
        return count

    def crash_drop_all_unsynced(self) -> CrashableFS:
        """Worst-case crash dropping every pending unsynced operation."""
        state = self._base.copy()
        for op in self._ops:
            if isinstance(op, RenameCrossDirOp):
                if op.src_durable or op.dst_durable:
                    _apply_op(state, op, apply_src=op.src_durable, apply_dst=op.dst_durable)
            elif op.is_fully_durable():
                _apply_op(state, op)
        return CrashableFS._from_crashed_state(
            state,
            local_locks=self.local_locks,
            coherent_mount_profile=self.coherent_mount_profile,
        )

    def crash_variants(self, *, max_exhaustive_bits: int = 12) -> list[CrashableFS]:
        """Generate deduplicated post-crash FS states across subsets of unsynced ops.

        For ``k <= max_exhaustive_bits`` unsynced decision bits, enumerates ALL
        ``2**k`` subsets exhaustively. For larger ``k``, explores extremal cuts
        (all-dropped, all-retained, every prefix cut, single-bit drops, and
        single-bit retains) so exploration remains bounded and fast.
        """
        # Identify decision slots: (op_index, slot_kind) where slot_kind in {"op", "src", "dst"}.
        slots: list[tuple[int, str]] = []
        for idx, op in enumerate(self._ops):
            if isinstance(op, RenameCrossDirOp):
                if not op.src_durable:
                    slots.append((idx, "src"))
                if not op.dst_durable:
                    slots.append((idx, "dst"))
            elif not op.is_fully_durable():
                slots.append((idx, "op"))

        k = len(slots)
        if k == 0:
            return [self.crash_drop_all_unsynced()]

        if k <= max_exhaustive_bits:
            masks = range(1 << k)
        else:
            mask_set: set[int] = {0, (1 << k) - 1}
            for i in range(k):
                mask_set.add(1 << i)
                mask_set.add(((1 << k) - 1) ^ (1 << i))
                mask_set.add((1 << (i + 1)) - 1)
                mask_set.add(((1 << k) - 1) ^ ((1 << (i + 1)) - 1))
            masks = sorted(mask_set)

        seen: set[tuple[Any, ...]] = set()
        variants: list[CrashableFS] = []
        for mask in masks:
            chosen: set[tuple[int, str]] = {
                slots[bit] for bit in range(k) if (mask >> bit) & 1
            }
            state = self._base.copy()
            for idx, op in enumerate(self._ops):
                if isinstance(op, RenameCrossDirOp):
                    apply_src = op.src_durable or ((idx, "src") in chosen)
                    apply_dst = op.dst_durable or ((idx, "dst") in chosen)
                    if apply_src or apply_dst:
                        _apply_op(state, op, apply_src=apply_src, apply_dst=apply_dst)
                elif op.is_fully_durable() or ((idx, "op") in chosen):
                    _apply_op(state, op)
            state.prune_unreachable()
            key = state.canonical_key()
            if key not in seen:
                seen.add(key)
                variants.append(
                    CrashableFS._from_crashed_state(
                        state,
                        local_locks=self.local_locks,
                        coherent_mount_profile=self.coherent_mount_profile,
                    )
                )
        return variants


# ---------------------------------------------------------------------------
# Shared Helpers (Generations, Checksums, Simulated SQLite State)
# ---------------------------------------------------------------------------


def gen_str(version: int) -> str:
    return f"{version:012d}"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encode_db(db: dict[str, Any]) -> bytes:
    return json.dumps(db, sort_keys=True, separators=(",", ":")).encode("utf-8")


def decode_db(raw: bytes) -> dict[str, Any]:
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise CorruptStoreError(f"Corrupt database bytes: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("app_id") != APP_ID:
        raise CorruptStoreError("Invalid SQLite application_id or structure")
    if not obj.get("quick_check_ok", True):
        raise CorruptStoreError("PRAGMA quick_check failed")
    return obj


def make_db_payload(
    *,
    store_id: str,
    engine: str,
    blobs_mode: str,
    schema_version: int = 0,
    counter: int = 0,
    applied_events: list[str] | None = None,
    inbox_applied: dict[str, int] | list[str] | None = None,
    blob_refs_valid: bool = True,
    blob_refs: dict[str, Any] | None = None,
    blob_pointers: list[str] | None = None,
    tables: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if isinstance(inbox_applied, dict):
        applied_map = {str(k): int(v) for k, v in sorted(inbox_applied.items())}
    else:
        applied_map = {str(eid): 0 for eid in sorted(set(inbox_applied or []))}

    if tables is not None:
        modeled_tables = json.loads(json.dumps(tables))
    elif blobs_mode == "cas":
        modeled_tables = {
            "docs": {
                "columns": ["id", "blob_sha256"],
                "rows": [
                    {"id": idx, "blob_sha256": h}
                    for idx, h in enumerate(blob_pointers or [], start=1)
                ],
            }
        }
    else:
        modeled_tables = {"docs": {"columns": ["id"], "rows": []}}

    if blob_refs is not None:
        modeled_blob_refs: dict[str, Any] | None = json.loads(json.dumps(blob_refs))
    elif blobs_mode == "cas":
        modeled_blob_refs = (
            {"registry_version": 1, "columns": [["docs", "blob_sha256"]]}
            if blob_refs_valid
            else {"registry_version": 99, "columns": []}
        )
    else:
        modeled_blob_refs = None

    return {
        "app_id": APP_ID,
        "quick_check_ok": True,
        "user_version": schema_version,
        "fsqlite_meta": {
            "format": FORMAT_VERSION,
            "store_id": store_id,
            "engine": engine,
            "blobs_mode": blobs_mode,
        },
        "counter": counter,
        "applied_events": list(applied_events or []),
        "fsqlite_inbox_applied": applied_map,
        "fsqlite_blob_refs": modeled_blob_refs,
        "tables": modeled_tables,
    }


def _get_inbox_applied_map(db: dict[str, Any]) -> dict[str, int]:
    """Return a mutable copy of ``fsqlite_inbox_applied`` mapping envelope_id -> applied_at_ms."""
    raw = db.get("fsqlite_inbox_applied")
    if isinstance(raw, dict):
        out: dict[str, int] = {}
        for k, v in raw.items():
            if not isinstance(k, str) or type(v) is not int:
                raise CorruptStoreError(f"Invalid fsqlite_inbox_applied entry: {k!r}: {v!r}")
            out[k] = v
        return out
    if isinstance(raw, list):
        return {str(eid): 0 for eid in raw}
    raise CorruptStoreError("Missing or malformed fsqlite_inbox_applied table")


def validate_blob_refs_registry(db: dict[str, Any]) -> list[tuple[str, str]]:
    """Validate fsqlite_blob_refs schema AND verify every (table, column) target exists in db."""
    reg = db.get("fsqlite_blob_refs")
    if not isinstance(reg, dict):
        raise CorruptStoreError("Missing or invalid fsqlite_blob_refs registry")
    if type(reg.get("registry_version")) is not int or reg.get("registry_version") != 1:
        raise CorruptStoreError(
            f"Unsupported fsqlite_blob_refs registry_version: {reg.get('registry_version')!r}"
        )
    cols = reg.get("columns")
    if not isinstance(cols, list) or len(cols) == 0:
        raise CorruptStoreError("Missing or empty fsqlite_blob_refs.columns")
    tables = db.get("tables")
    if not isinstance(tables, dict):
        raise CorruptStoreError("Missing modeled database tables for fsqlite_blob_refs validation")

    validated: list[tuple[str, str]] = []
    for entry in cols:
        if (
            not isinstance(entry, (list, tuple))
            or len(entry) != 2
            or not isinstance(entry[0], str)
            or not isinstance(entry[1], str)
            or not entry[0]
            or not entry[1]
        ):
            raise CorruptStoreError(f"Malformed fsqlite_blob_refs target entry: {entry!r}")
        table_name, col_name = entry[0], entry[1]
        tdef = tables.get(table_name)
        if not isinstance(tdef, dict):
            raise CorruptStoreError(
                f"fsqlite_blob_refs references nonexistent table {table_name!r}"
            )
        tcols = tdef.get("columns")
        trows = tdef.get("rows")
        if not isinstance(tcols, list) or not isinstance(trows, list):
            raise CorruptStoreError(f"Malformed table definition for {table_name!r}")
        if col_name not in tcols:
            raise CorruptStoreError(
                f"fsqlite_blob_refs references nonexistent column {table_name}.{col_name}"
            )
        validated.append((table_name, col_name))
    return validated


def extract_live_blob_refs(db: dict[str, Any]) -> set[str]:
    """Extract live 64-hex CAS hashes directly from validated (table, column) cells in db."""
    targets = validate_blob_refs_registry(db)
    tables = db["tables"]
    live_hashes: set[str] = set()
    for table_name, col_name in targets:
        for row in tables[table_name]["rows"]:
            if not isinstance(row, dict):
                raise CorruptStoreError(f"Malformed row in table {table_name!r}")
            val = row.get(col_name)
            if val is None:
                continue
            if not isinstance(val, str) or not HEX64_RE.match(val):
                raise CorruptStoreError(
                    f"Invalid CAS hash value in {table_name}.{col_name}: {val!r}"
                )
            live_hashes.add(val)
    return live_hashes


def validate_commit_receipt(
    manifest: Any,
    *,
    expected_version: int,
    expected_store_id: str | None = None,
    expected_parent_snapshot: str | None = None,
    check_parent_snapshot: bool = False,
) -> dict[str, Any]:
    """Strictly validate a commits/<12-digit>.json receipt including exact derived snapshot binding."""
    if not isinstance(manifest, dict):
        raise CorruptStoreError("Commit receipt is not a JSON object")
    if set(manifest.keys()) != RECEIPT_KEYS:
        raise CorruptStoreError(
            f"Commit receipt schema keys mismatch: got {sorted(manifest.keys())}"
        )

    ver = manifest["version"]
    if type(ver) is not int or ver != expected_version or not (1 <= ver <= 999_999_999_999):
        raise CorruptStoreError(
            f"Commit receipt version mismatch: {ver!r} != {expected_version}"
        )

    att = manifest["attempt_id"]
    if not isinstance(att, str) or not ATTEMPT_ID_RE.match(att):
        raise CorruptStoreError(f"Invalid commit receipt attempt_id: {att!r}")

    snap_name = manifest["snapshot"]
    expected_snap = f"{gen_str(expected_version)}-{att}.sqlite"
    if not isinstance(snap_name, str) or not SNAP_RE.match(snap_name) or snap_name != expected_snap:
        raise CorruptStoreError(
            f"Commit receipt snapshot mismatch: {snap_name!r} != expected {expected_snap!r}"
        )

    parent_snap = manifest["parent_snapshot"]
    if expected_version == 1:
        if parent_snap is not None:
            raise CorruptStoreError("Gen-1 commit receipt parent_snapshot must be null")
    else:
        if not isinstance(parent_snap, str):
            raise CorruptStoreError(
                f"Gen-{expected_version} commit receipt parent_snapshot must be a string"
            )
        pm_match = SNAP_RE.match(parent_snap)
        if not pm_match or int(pm_match.group(1)) >= expected_version:
            raise CorruptStoreError(
                f"Invalid parent_snapshot {parent_snap!r} for generation {expected_version}"
            )
        if check_parent_snapshot and parent_snap != expected_parent_snapshot:
            raise CorruptStoreError(
                f"Broken parent_snapshot chain at gen {expected_version}: "
                f"{parent_snap!r} != {expected_parent_snapshot!r}"
            )

    sid = manifest["store_id"]
    if not isinstance(sid, str) or not sid:
        raise CorruptStoreError("Invalid commit receipt store_id")
    if expected_store_id is not None and sid != expected_store_id:
        raise CorruptStoreError(
            f"Commit receipt store_id mismatch: {sid!r} != {expected_store_id!r}"
        )

    sv = manifest["schema_version"]
    if type(sv) is not int or not (-(1 << 31) <= sv < (1 << 31)):
        raise CorruptStoreError(f"Invalid commit receipt schema_version: {sv!r}")

    digest = manifest["sha256"]
    if not isinstance(digest, str) or not HEX64_RE.match(digest):
        raise CorruptStoreError(f"Invalid commit receipt sha256: {digest!r}")

    nbytes = manifest["bytes"]
    if type(nbytes) is not int or nbytes <= 0:
        raise CorruptStoreError(f"Invalid commit receipt bytes: {nbytes!r}")

    created_at = manifest["created_at"]
    if not isinstance(created_at, str) or not created_at:
        raise CorruptStoreError("Invalid commit receipt created_at")

    writer_id = manifest["writer_id"]
    if not isinstance(writer_id, str) or not writer_id:
        raise CorruptStoreError("Invalid commit receipt writer_id")

    return manifest


def resolve_head(
    fs: CrashableFS,
    store_dir: str = "/store",
    *,
    freshness: Literal["cached", "read_latest"] = "cached",
) -> tuple[int, dict[str, Any] | None]:
    """Resolve committed head generation H per format-spec.md (including forward probing, E6).

    When ``freshness == "read_latest"``, forward ``H + 1`` negative probes revalidate
    past stale directory caches on coherent mounts and fail closed with ``IoError``
    if lookup revalidation is uncertain.
    """
    commits_dir = f"{store_dir}/commits"
    if not fs.is_dir(commits_dir):
        return 0, None

    def _probe_commit_exists(ver: int) -> bool:
        if ver in fs._uncertain_lookup_versions:
            if freshness == "read_latest":
                raise IoError(
                    "ESTALE",
                    f"Uncertain lookup revalidation for {commits_dir}/{gen_str(ver)}.json",
                )
            return False
        if ver in fs._stale_negative_commit_versions:
            if freshness == "read_latest" and fs.coherent_mount_profile:
                return fs.is_file(f"{commits_dir}/{gen_str(ver)}.json")
            return False
        return fs.is_file(f"{commits_dir}/{gen_str(ver)}.json")

    head = 0
    for name in fs.listdir(commits_dir):
        m = COMMIT_RE.match(name)
        if m:
            ver = int(m.group(1))
            if (
                fs._stale_commits_readdir_max is not None
                and ver > fs._stale_commits_readdir_max
            ):
                continue
            head = max(head, ver)

    if head == 0 and _probe_commit_exists(1):
        head = 1
    while head >= 1 and _probe_commit_exists(head + 1):
        head += 1
    if head == 0:
        return 0, None
    manifest = fs.read_json(f"{commits_dir}/{gen_str(head)}.json")
    return head, manifest


def verify_snapshot_entry(
    fs: CrashableFS,
    store_dir: str,
    version: int,
    expected_store_id: str | None = None,
    expected_blobs_mode: str | None = None,
    expected_schema_version: int | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Strictly verify commits/<version>.json and its referenced snapshot payload."""
    manifest_path = f"{store_dir}/commits/{gen_str(version)}.json"
    if not fs.is_file(manifest_path):
        raise CorruptStoreError(f"Missing commit manifest {manifest_path}")
    manifest = validate_commit_receipt(
        fs.read_json(manifest_path),
        expected_version=version,
        expected_store_id=expected_store_id,
    )
    snap_name = manifest["snapshot"]
    snap_path = f"{store_dir}/snapshots/{snap_name}"
    if not fs.is_file(snap_path):
        raise CorruptStoreError(f"Missing snapshot payload {snap_path}")
    raw = fs.read_file(snap_path)
    if len(raw) != manifest["bytes"] or sha256_hex(raw) != manifest["sha256"]:
        raise CorruptStoreError(f"Snapshot checksum/size mismatch for {snap_path}")
    db = decode_db(raw)
    meta = db.get("fsqlite_meta", {})
    if meta.get("format") != FORMAT_VERSION or meta.get("engine") != "snapshot":
        raise CorruptStoreError("Invalid fsqlite_meta in snapshot")
    if meta.get("store_id") != manifest["store_id"]:
        raise CorruptStoreError("Snapshot fsqlite_meta.store_id mismatch")
    if expected_blobs_mode is not None and meta.get("blobs_mode") != expected_blobs_mode:
        raise CorruptStoreError("Snapshot blobs_mode mismatch")
    if db.get("user_version") != manifest["schema_version"]:
        raise CorruptStoreError("Snapshot user_version != manifest.schema_version")
    if expected_schema_version is not None and db.get("user_version") != expected_schema_version:
        raise CorruptStoreError("Snapshot schema_version mismatch")
    return manifest, db


# ---------------------------------------------------------------------------
# Shared Steppable Receipt Publication & Reconciliation Protocol (A1, A3)
# ---------------------------------------------------------------------------


class ReceiptPublisher:
    """One shared steppable receipt publication & reconciliation state machine.

    Used by ALL ``snapshot`` receipt publishers: ``InitSession`` (Gen 1),
    ``SnapshotCounterWriter``, ``InboxDrainerSession``, ``InboxPrunerSession``,
    and ``CasBlobWriterSession``.

    Steps:
    1. ``sync_parent_commits_dir`` (for ``target_version > 1``): predecessor
       durability barrier ``sync_dir(commits/)`` strictly BEFORE ``link()``.
    2. ``link_commit``: irrevocable create-only ``link(tmp_manifest, commits/<V>.json)``.
    3. ``reconcile_eexist_or_ambiguous`` (on EEXIST / ambiguous I/O error):
       strict schema + exact ``<12-digit-V>-<attempt_id>.sqlite`` reconciliation.
    4. ``sync_commit_dir``: post-link durability barrier ``sync_dir(commits/)``.
    5. ``cleanup_temp_or_loser``: remove ONLY own ``.tmp`` (on win) or own
       ``.tmp`` + own ``snapshots/<V>-<attempt_id>.sqlite`` (ONLY on proven
       schema-valid foreign win with distinct ``attempt_id`` AND ``snapshot``).
    """

    def __init__(
        self,
        fs: CrashableFS,
        *,
        store_dir: str,
        actor: str,
        target_version: int,
        attempt_id: str,
        store_id: str,
        snap_name: str,
        tmp_manifest_path: str,
        parent_version: int | None = None,
        parent_snapshot: str | None = None,
        skip_parent_commits_sync: bool = False,
        skip_post_link_sync_dir: bool = False,
        unlink_own_snapshot_on_eexist_blindly: bool = False,
        naive_unlink_and_retry_if_head_advanced: bool = False,
    ) -> None:
        self.fs = fs
        self.store_dir = store_dir
        self.actor = actor
        self.target_version = target_version
        self.attempt_id = attempt_id
        self.store_id = store_id
        self.snap_name = snap_name
        self.tmp_manifest_path = tmp_manifest_path
        self.parent_version = parent_version
        self.parent_snapshot = parent_snapshot
        self.skip_parent_commits_sync = skip_parent_commits_sync
        self.skip_post_link_sync_dir = skip_post_link_sync_dir
        self.unlink_own_snapshot_on_eexist_blindly = unlink_own_snapshot_on_eexist_blindly
        self.naive_unlink_and_retry_if_head_advanced = naive_unlink_and_retry_if_head_advanced

        self.dest_path = f"{store_dir}/commits/{gen_str(target_version)}.json"
        self.snap_path = f"{store_dir}/snapshots/{snap_name}"
        self.commits_dir = f"{store_dir}/commits"

        if target_version > 1 and not skip_parent_commits_sync:
            self.next_step_name = "sync_parent_commits_dir"
        else:
            self.next_step_name = "link_commit"

        self.result: Literal[
            "committed",
            "foreign_win",
            "unknown",
            "io_error",
            "blind_eexist_bug",
            "naive_rollback_bug",
        ] | None = None
        self.outcome: Outcome | None = None
        self.winning_manifest: dict[str, Any] | None = None
        self.won_via_reconcile: bool = False
        self._resolution: Literal["own_win", "foreign_win"] | None = None

    @property
    def done(self) -> bool:
        return self.result is not None

    def _cleanup_own_unlinked_staging(self) -> None:
        try:
            self.fs.unlink(self.tmp_manifest_path, actor=self.actor)
        except FSError:
            pass
        try:
            self.fs.unlink(self.snap_path, actor=self.actor)
        except FSError:
            pass

    def _finish(
        self,
        result: Literal[
            "committed",
            "foreign_win",
            "unknown",
            "io_error",
            "blind_eexist_bug",
            "naive_rollback_bug",
        ],
        outcome: Outcome,
    ) -> None:
        self.result = result
        self.outcome = outcome
        self.next_step_name = "done"

    def step(self) -> bool:
        if self.done:
            return False

        if self.next_step_name == "sync_parent_commits_dir":
            try:
                self.fs.sync_dir(self.commits_dir, actor=self.actor)
            except (IoError, FSError) as err:
                # Failed predecessor barrier aborts strictly BEFORE link(), leaving ZERO child receipt.
                self._cleanup_own_unlinked_staging()
                self._finish("io_error", ErrorOutcome("IO_ERROR", "IoError", str(err)))
                return False
            self.next_step_name = "link_commit"
            return True

        if self.next_step_name == "link_commit":
            try:
                self.fs.link(self.tmp_manifest_path, self.dest_path, actor=self.actor)
            except FSError as err:
                if err.code == "EEXIST":
                    self.next_step_name = "reconcile_eexist_or_ambiguous"
                    return True
                self._cleanup_own_unlinked_staging()
                self._finish("io_error", ErrorOutcome("IO_ERROR", "IoError", str(err)))
                return False
            except IoError as err:
                if err.errno in ("EOPNOTSUPP", "ENOSYS", "EXDEV"):
                    self._cleanup_own_unlinked_staging()
                    self._finish("io_error", ErrorOutcome("IO_ERROR", "IoError", str(err)))
                    return False
                if err.errno in ("ETIMEDOUT", "EIO", "ESTALE"):
                    self.next_step_name = "reconcile_eexist_or_ambiguous"
                    return True
                # Preserve ALL artifacts on unrecognized ambiguous I/O error!
                self._finish(
                    "unknown",
                    OutcomeUnknown(self.attempt_id, self.target_version, str(err)),
                )
                return False

            if self.skip_post_link_sync_dir:
                self._resolution = "own_win"
                self.next_step_name = "cleanup_temp_or_loser"
            else:
                self.next_step_name = "sync_commit_dir"
            return True

        if self.next_step_name == "reconcile_eexist_or_ambiguous":
            if self.unlink_own_snapshot_on_eexist_blindly:
                # BUGGY negative counterexample: deletes own snapshot BEFORE inspecting receipt!
                try:
                    self.fs.unlink(self.snap_path, actor=self.actor)
                    self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor)
                except FSError:
                    pass
                self._finish(
                    "blind_eexist_bug",
                    Ack(version=self.target_version, value=self.attempt_id),
                )
                return False

            try:
                if not self.fs.is_file(self.dest_path):
                    raise CorruptStoreError(
                        f"Target commit receipt {self.dest_path} missing after ambiguous link error"
                    )
                raw_manifest = self.fs.read_json(self.dest_path)
                manifest = validate_commit_receipt(
                    raw_manifest,
                    expected_version=self.target_version,
                    expected_store_id=self.store_id,
                    expected_parent_snapshot=self.parent_snapshot,
                    check_parent_snapshot=(
                        self.target_version > 1 and self.parent_snapshot is not None
                    ),
                )
            except (CorruptStoreError, IoError, FSError) as err:
                # Indeterminate outcome -> preserve ALL files & inputs, prohibit replay!
                self._finish(
                    "unknown",
                    OutcomeUnknown(self.attempt_id, self.target_version, str(err)),
                )
                return False

            # Own attempt won (lost link reply / own EEXIST)!
            if (
                manifest["attempt_id"] == self.attempt_id
                and manifest["snapshot"] == self.snap_name
                and manifest["store_id"] == self.store_id
            ):
                self.winning_manifest = manifest
                self.won_via_reconcile = True
                if self.skip_post_link_sync_dir:
                    self._resolution = "own_win"
                    self.next_step_name = "cleanup_temp_or_loser"
                else:
                    self.next_step_name = "sync_commit_dir"
                return True

            # Proven foreign win ONLY when receipt is schema-valid AND BOTH attempt_id AND derived
            # snapshot filename are strictly distinct from this attempt!
            if (
                manifest["attempt_id"] != self.attempt_id
                and manifest["snapshot"] != self.snap_name
            ):
                self.winning_manifest = manifest
                self._resolution = "foreign_win"
                self.next_step_name = "cleanup_temp_or_loser"
                return True

            # Any other inconsistency -> preserve ALL files & inputs, prohibit replay!
            self._finish(
                "unknown",
                OutcomeUnknown(
                    self.attempt_id,
                    self.target_version,
                    "Inconsistent receipt identity",
                ),
            )
            return False

        if self.next_step_name == "sync_commit_dir":
            if self.naive_unlink_and_retry_if_head_advanced:
                # BUGGY (A1 counterexample): unlinks own published slot if head advanced!
                head, _ = resolve_head(self.fs, self.store_dir)
                if head > self.target_version:
                    try:
                        self.fs.unlink(self.dest_path, actor=self.actor)
                    except FSError:
                        pass
                    self._cleanup_own_unlinked_staging()
                    self._finish("naive_rollback_bug", Conflict("Naive rollback bug"))
                    return False

            try:
                self.fs.sync_dir(self.commits_dir, actor=self.actor)
            except IoError as err:
                # Preserve ALL files (receipt + snapshot + tmp + caller inputs) and report OutcomeUnknown!
                self._finish(
                    "unknown",
                    OutcomeUnknown(self.attempt_id, self.target_version, str(err)),
                )
                return False

            self._resolution = "own_win"
            self.next_step_name = "cleanup_temp_or_loser"
            return True

        if self.next_step_name == "cleanup_temp_or_loser":
            if self._resolution == "own_win":
                try:
                    self.fs.unlink(self.tmp_manifest_path, actor=self.actor)
                except FSError:
                    pass
                self._finish(
                    "committed",
                    Ack(version=self.target_version, value=self.attempt_id),
                )
                return False
            if self._resolution == "foreign_win":
                self._cleanup_own_unlinked_staging()
                self._finish("foreign_win", Conflict("CAS race lost"))
                return False
            raise AssertionError(f"Unexpected resolution in cleanup_temp_or_loser: {self._resolution!r}")

        raise AssertionError(f"Unknown ReceiptPublisher step: {self.next_step_name}")


# ---------------------------------------------------------------------------
# Model 4 — Advisory DirLock (A4, B3, C10, D5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProcessIdentity:
    host: str
    boot_id: str | None
    pid_namespace: str | None
    pid: int
    pid_start: int | None
    pid_start_unit: str | None = "linux_jiffies"
    platform: Literal["linux", "darwin"] = "linux"


class ProcessTable:
    """Tracks live processes across platforms/hosts/boots/namespaces for DirLock stale proof."""

    def __init__(self) -> None:
        # key: (platform, host, boot_id, pid_namespace) -> {pid: (pid_start, pid_start_unit, eperm)}
        self._alive: dict[
            tuple[str, str, str | None, str | None],
            dict[int, tuple[int | None, str | None, bool]],
        ] = {}

    def register(self, proc: ProcessIdentity, *, eperm: bool = False) -> None:
        bucket = self._alive.setdefault(
            (proc.platform, proc.host, proc.boot_id, proc.pid_namespace), {}
        )
        bucket[proc.pid] = (proc.pid_start, proc.pid_start_unit, eperm)

    def kill(self, proc: ProcessIdentity) -> None:
        bucket = self._alive.get((proc.platform, proc.host, proc.boot_id, proc.pid_namespace))
        if bucket is not None:
            bucket.pop(proc.pid, None)

    def probe(
        self, local: ProcessIdentity, pid: int
    ) -> tuple[bool, int | None, str | None]:
        """Return (is_alive, observed_pid_start, observed_unit) on local's platform/host/boot/ns.

        Processes registered with ``eperm=True`` still report ``is_alive=True`` because
        ``kill(pid, 0) == EPERM`` proves the PID exists and is alive.
        """
        bucket = self._alive.get(
            (local.platform, local.host, local.boot_id, local.pid_namespace), {}
        )
        entry = bucket.get(pid)
        if entry is None:
            return False, None, None
        return True, entry[0], entry[1]


@dataclass(frozen=True)
class DirLockFaultMode:
    """Negative-test bug flags to demonstrate invariant violations when guards are omitted."""

    path_based_rename_reclaim: bool = False
    skip_post_rename_sync_reconcile: bool = False
    skip_reconcile_sync_dir: bool = False
    trust_boot_id_on_shared_mount: bool = False
    skip_tmp_dir_sync: bool = False


def _pid_namespace_comparable(local: ProcessIdentity, owner: dict[str, Any]) -> bool:
    """Check whether owner and local share a comparable same-platform PID namespace."""
    o_platform = owner.get("platform")
    if o_platform is not None and o_platform != local.platform:
        return False
    o_ns = owner.get("pid_namespace")
    if local.platform == "linux":
        return (
            isinstance(o_ns, str)
            and len(o_ns) > 0
            and isinstance(local.pid_namespace, str)
            and len(local.pid_namespace) > 0
            and o_ns == local.pid_namespace
        )
    if local.platform == "darwin":
        return o_ns is None and local.pid_namespace is None
    return False


def is_lock_owner_stale(
    fs: CrashableFS,
    procs: ProcessTable,
    local: ProcessIdentity,
    owner: dict[str, Any],
    owner_path: str,
    *,
    bug_mode: DirLockFaultMode | None = None,
) -> bool:
    """Evaluate normative DirLock stale rules separating proven vs. inconclusive identity."""
    mode = bug_mode or DirLockFaultMode()
    o_host = owner.get("host")
    o_boot = owner.get("boot_id")
    o_pid = owner.get("pid")
    o_start = owner.get("pid_start")
    o_unit = owner.get("pid_start_unit")
    o_ttl = owner.get("ttl_ms")

    if o_host == local.host:
        # 1. Reboot proof: valid ONLY when local_locks == True!
        if o_boot is not None and local.boot_id is not None and o_boot != local.boot_id:
            if fs.local_locks or mode.trust_boot_id_on_shared_mount:
                return True
            # On local_locks == False, different boot_id is inconclusive -> fall through to TTL.
        # 2. Same-boot PID proof: requires explicit platform/namespace compatibility.
        elif (
            o_boot is not None
            and local.boot_id is not None
            and o_boot == local.boot_id
            and _pid_namespace_comparable(local, owner)
            and type(o_pid) is int
            and o_pid >= 1
        ):
            alive, obs_start, obs_unit = procs.probe(local, o_pid)
            if not alive:
                # ESRCH within proven same host/boot/platform/namespace -> proven dead.
                return True
            # Live PID (kill(0) == 0 or EPERM): compare start time ONLY when both starts
            # and units are non-null and equal!
            if (
                o_start is not None
                and obs_start is not None
                and o_unit is not None
                and obs_unit is not None
                and o_unit == obs_unit
            ):
                if o_start != obs_start:
                    return True  # PID recycled -> proven dead.
                return False  # Proven same live process identity.
            # Missing pid_start or incomparable pid_start_unit -> inconclusive!
            # Route straight to filesystem-clock TTL expiry below.

    # Cross-host or inconclusive same-host -> strict fs_now_ms TTL expiry.
    mtime_ms = fs.stat_mtime_ms(owner_path)
    return (fs.fs_now_ms() - mtime_ms) > int(o_ttl)


class DirLockSession:
    """Steppable state machine for Advisory DirLock acquire / reclaim / release."""

    def __init__(
        self,
        fs: CrashableFS,
        procs: ProcessTable,
        identity: ProcessIdentity,
        token: str,
        *,
        store_dir: str = "/store",
        lock_name: str = "gc",
        ttl_ms: int = 60_000,
        max_attempts: int = 4,
        bug_mode: DirLockFaultMode | None = None,
    ) -> None:
        self.fs = fs
        self.procs = procs
        self.identity = identity
        self.token = token
        self.store_dir = store_dir
        self.lock_name = lock_name
        self.ttl_ms = ttl_ms
        self.max_attempts = max_attempts
        self.bug_mode = bug_mode or DirLockFaultMode()

        self.locks_dir = f"{store_dir}/locks"
        self.tmp_dir = f"{self.locks_dir}/.tmp-{token}"
        self.tmp_owner = f"{self.tmp_dir}/owner-{token}.json"
        self.lock_dir = f"{self.locks_dir}/{lock_name}.lock"
        self.lock_owner = f"{self.lock_dir}/owner-{token}.json"

        self.next_step_name: str = "stage"
        self.held: bool = False
        self.outcome: Outcome | None = None
        self._attempts = 0
        self._observed_stale_token: str | None = None
        self._pending_io_error: IoError | None = None

    @property
    def done(self) -> bool:
        return self.outcome is not None

    def _cleanup_tmp(self) -> None:
        try:
            self.fs.unlink(self.tmp_owner, actor=self.token)
        except FSError:
            pass
        try:
            self.fs.rmdir(self.tmp_dir, actor=self.token)
        except FSError:
            pass

    def _reconcile_own_lock(self) -> None:
        """Token-scoped crash-durable cleanup after failed sync_dir or ambiguous rename error."""
        unlinked_own = False
        try:
            self.fs.unlink(self.lock_owner, actor=self.token)
            unlinked_own = True
        except FSError:
            pass
        try:
            self.fs.rmdir(self.lock_dir, actor=self.token)
        except FSError:
            pass
        if unlinked_own and self.fs.is_dir(self.lock_dir):
            try:
                self.fs.sync_dir(self.lock_dir, actor=self.token)
            except (IoError, FSError):
                pass
        self._cleanup_tmp()
        if not self.bug_mode.skip_reconcile_sync_dir and self.fs.is_dir(self.locks_dir):
            try:
                self.fs.sync_dir(self.locks_dir, actor=self.token)
            except IoError:
                pass

    def _retry_or_timeout(self, reason: str) -> bool:
        if self._attempts >= self.max_attempts:
            self._cleanup_tmp()
            self._finish(ErrorOutcome("LOCK_TIMEOUT", "LockTimeoutError", reason))
            return False
        self.next_step_name = "publish_rename"
        return True

    def step(self) -> bool:
        if self.done:
            return False

        if self.next_step_name == "stage":
            if self.max_attempts < 1:
                self._finish(
                    ErrorOutcome("INVALID_ARGUMENT", "InvalidArgumentError", "max_attempts must be >= 1")
                )
                return False
            self.fs.ensure_dir(self.store_dir, actor=self.token)
            self.fs.ensure_dir(self.locks_dir, actor=self.token)
            self.fs.mkdir(self.tmp_dir, actor=self.token)
            owner_doc = {
                "platform": self.identity.platform,
                "host": self.identity.host,
                "boot_id": self.identity.boot_id,
                "pid_namespace": self.identity.pid_namespace,
                "pid": self.identity.pid,
                "pid_start": self.identity.pid_start,
                "pid_start_unit": self.identity.pid_start_unit,
                "token": self.token,
                "created_at": "2026-12-20T00:00:00.000Z",
                "heartbeat_at": "2026-12-20T00:00:00.000Z",
                "ttl_ms": self.ttl_ms,
            }
            self.fs.write_json(self.tmp_owner, owner_doc, excl=True, actor=self.token)
            self.fs.sync_file(self.tmp_owner, actor=self.token)
            if not self.bug_mode.skip_tmp_dir_sync:
                self.fs.sync_dir(self.tmp_dir, actor=self.token)
            self.next_step_name = "publish_rename"
            return True

        if self.next_step_name == "publish_rename":
            self._attempts += 1
            try:
                self.fs.rename(self.tmp_dir, self.lock_dir, actor=self.token)
                self.next_step_name = "sync_locks_dir"
                return True
            except FSError as err:
                if err.code in ("ENOTEMPTY", "EEXIST"):
                    self.next_step_name = "inspect_stale"
                    return True
                self._cleanup_tmp()
                self._finish(ErrorOutcome("IO_ERROR", "IoError", str(err)))
                return False
            except IoError as err:
                if self.bug_mode.skip_post_rename_sync_reconcile:
                    self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                    return False
                self._pending_io_error = err
                self.next_step_name = "reconcile_failed_acquire"
                return True

        if self.next_step_name == "sync_locks_dir":
            try:
                self.fs.sync_dir(self.locks_dir, actor=self.token)
            except IoError as err:
                if self.bug_mode.skip_post_rename_sync_reconcile:
                    self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                    return False
                self._pending_io_error = err
                self.next_step_name = "reconcile_failed_acquire"
                return True
            self.held = True
            self._finish(Ack(value=self.token))
            return False

        if self.next_step_name == "reconcile_failed_acquire":
            assert self._pending_io_error is not None
            err = self._pending_io_error
            self._pending_io_error = None
            self._reconcile_own_lock()
            self._finish(ErrorOutcome(err.code, "IoError", str(err)))
            return False

        if self.next_step_name == "inspect_stale":
            self._observed_stale_token = None
            try:
                entries = self.fs.listdir(self.lock_dir)
            except FSError:
                # Lock disappeared between rename and inspect; retry within attempt budget.
                return self._retry_or_timeout("Lock directory disappeared during acquisition")
            if not entries:
                # Empty leftover directory; POSIX rename replaces an empty dir on retry.
                return self._retry_or_timeout("Empty leftover lock directory persisted across retries")
            owner_files = [e for e in entries if OWNER_RE.match(e)]
            if not owner_files:
                # Unrecognized non-owner contents inside locks/<name>.lock/; do NOT delete online,
                # and strictly bound retries against max_attempts!
                return self._retry_or_timeout(
                    f"Lock directory contains unrecognized non-owner entries: {entries}"
                )
            fname = owner_files[0]
            m = OWNER_RE.match(fname)
            assert m is not None
            stale_tok = m.group(1)
            owner_path = f"{self.lock_dir}/{fname}"
            try:
                owner_doc = self.fs.read_json(owner_path)
                if owner_doc.get("token") != stale_tok:
                    return self._retry_or_timeout("Owner token mismatch in lock directory")
                stale = is_lock_owner_stale(
                    self.fs,
                    self.procs,
                    self.identity,
                    owner_doc,
                    owner_path,
                    bug_mode=self.bug_mode,
                )
            except FSError:
                return self._retry_or_timeout("Lock owner disappeared during stale inspection")
            except (CorruptStoreError, IoError):
                return self._retry_or_timeout("Malformed or unreadable owner file in lock directory")
            if stale:
                self._observed_stale_token = stale_tok
                self.next_step_name = "reclaim"
                return True
            return self._retry_or_timeout("Lock held by active owner")

        if self.next_step_name == "reclaim":
            stale_tok = self._observed_stale_token
            assert stale_tok is not None
            if self.bug_mode.path_based_rename_reclaim:
                # BUGGY: path-based rename steals/breaks whoever currently owns lock_dir!
                trash_dir = f"{self.locks_dir}/.reclaimed-{self.token}-{self._attempts}"
                try:
                    self.fs.rename(self.lock_dir, trash_dir, actor=self.token)
                except FSError:
                    pass
                return self._retry_or_timeout("Lock reclaim exhausted retry budget")
            # Hardened token-scoped compare-and-reclaim:
            try:
                self.fs.unlink(f"{self.lock_dir}/owner-{stale_tok}.json", actor=self.token)
            except FSError:
                pass
            try:
                self.fs.rmdir(self.lock_dir, actor=self.token)
            except FSError:
                pass
            return self._retry_or_timeout("Lock reclaim exhausted retry budget")

        raise AssertionError(f"Unknown DirLock step: {self.next_step_name}")

    def heartbeat(self) -> bool:
        try:
            self.fs.touch(self.lock_owner, actor=self.token)
            return True
        except FSError:
            return False

    def release(self) -> None:
        try:
            self.fs.unlink(self.lock_owner, actor=self.token)
        except FSError:
            pass
        try:
            self.fs.rmdir(self.lock_dir, actor=self.token)
        except FSError:
            pass
        if self.fs.is_dir(self.locks_dir):
            self.fs.sync_dir(self.locks_dir, actor=self.token)
        self.held = False

    def run(self) -> Outcome:
        while not self.done:
            self.step()
        assert self.outcome is not None
        return self.outcome

    def _finish(self, outcome: Outcome) -> None:
        self.outcome = outcome
        self.next_step_name = "done"
        self.fs.record_ack(self.token, "DirLock", outcome)


def current_lock_owner_token(
    fs: CrashableFS, store_dir: str = "/store", lock_name: str = "gc"
) -> str | None:
    lock_dir = f"{store_dir}/locks/{lock_name}.lock"
    if not fs.is_dir(lock_dir):
        return None
    for name in fs.listdir(lock_dir):
        m = OWNER_RE.match(name)
        if m:
            return m.group(1)
    return None


def assert_dirlock_invariants(
    fs: CrashableFS,
    store_dir: str = "/store",
    lock_name: str = "gc",
    *,
    require_non_empty_if_present: bool = True,
) -> None:
    lock_dir = f"{store_dir}/locks/{lock_name}.lock"
    if fs.is_dir(lock_dir):
        entries = fs.listdir(lock_dir)
        owners = [e for e in entries if OWNER_RE.match(e)]
        if require_non_empty_if_present and not owners:
            raise AssertionError(f"DirLock invariant violated: {lock_dir} is empty")
        if len(owners) > 1:
            raise AssertionError(f"DirLock invariant violated: multiple owners in {lock_dir}: {owners}")
        if owners:
            doc = fs.read_json(f"{lock_dir}/{owners[0]}")
            m = OWNER_RE.match(owners[0])
            assert m is not None
            if doc.get("token") != m.group(1):
                raise AssertionError("Owner token filename mismatch")


# ---------------------------------------------------------------------------
# Model 1 — init() + init.intent.json + Gen-1 CAS (A11, B2, C4, D1, D2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StoreOptions:
    engine: Literal["wal", "snapshot"] = "snapshot"
    durability: Literal["authoritative", "cache"] = "authoritative"
    blobs_mode: Literal["none", "cache", "cas", "projection"] = "none"
    schema_version: int | None = 1
    app_id: int = APP_ID

    def conflicts_with_descriptor(self, desc: dict[str, Any]) -> bool:
        return (
            desc.get("engine") != self.engine
            or desc.get("durability") != self.durability
            or desc.get("blobs_mode") != self.blobs_mode
            or desc.get("app_id") != self.app_id
        )

    def conflicts_with_intent(self, intent: dict[str, Any]) -> bool:
        return (
            self.conflicts_with_descriptor(intent)
            or intent.get("schema_version") != self.schema_version
        )


@dataclass(frozen=True)
class InitFaultMode:
    """Negative-test bug flags for Model 1."""

    omit_init_intent: bool = False
    skip_adoption_sync_barriers: bool = False
    unlink_gen1_snapshot_on_eexist_blindly: bool = False
    unlink_intent_before_descriptor_sync: bool = False
    delete_other_unlinked_gen1_in_branch_b: bool = False
    direct_o_creat_excl_on_intent: bool = False
    skip_adopt_intent_sync_dir: bool = False


class InitSession:
    """Steppable state machine for strict init() and idempotent open_or_create()."""

    def __init__(
        self,
        fs: CrashableFS,
        procs: ProcessTable,
        identity: ProcessIdentity,
        actor_id: str,
        options: StoreOptions,
        *,
        mode: Literal["init", "open_or_create"] = "open_or_create",
        store_dir: str = "/store",
        generated_store_id: str | None = None,
        generated_attempt_id: str | None = None,
        bug_mode: InitFaultMode | None = None,
    ) -> None:
        self.fs = fs
        self.procs = procs
        self.identity = identity
        self.actor_id = actor_id
        self.options = options
        self.mode = mode
        self.store_dir = store_dir
        self.generated_store_id = generated_store_id or f"store-{actor_id}"
        self.generated_attempt_id = generated_attempt_id or f"att-{actor_id}"
        self.bug_mode = bug_mode or InitFaultMode()

        self.next_step_name = "pre_check"
        self.outcome: Outcome | None = None
        self._lock: DirLockSession | None = None
        self._intent: dict[str, Any] | None = None
        self._intent_tmp: str | None = None
        self._intent_bytes: bytes = b""
        self._gen1_snap: str | None = None
        self._gen1_tmp_manifest: str | None = None
        self._publisher: ReceiptPublisher | None = None

    @property
    def done(self) -> bool:
        return self.outcome is not None

    def _release_lock(self) -> None:
        if self._lock is not None and self._lock.held:
            self._lock.release()
        self._lock = None

    def _finish(self, outcome: Outcome) -> None:
        self.outcome = outcome
        self.next_step_name = "done"
        self.fs.record_ack(self.actor_id, f"Init({self.mode})", outcome)

    def _adopt_existing_store(self) -> Outcome:
        desc_path = f"{self.store_dir}/fsqlite.json"
        if self.mode == "init":
            return ErrorOutcome(
                "STORE_ALREADY_EXISTS",
                "StoreAlreadyExistsError",
                "Store already exists",
            )
        try:
            desc = self.fs.read_json(desc_path)
        except CorruptStoreError as err:
            return ErrorOutcome(err.code, "CorruptStoreError", str(err))
        except IoError as err:
            return ErrorOutcome(err.code, "IoError", str(err))
        if desc.get("format") != FORMAT_VERSION:
            return ErrorOutcome("UNSUPPORTED_FORMAT", "UnsupportedFormatError", "Unsupported format")
        if self.options.conflicts_with_descriptor(desc):
            return ErrorOutcome(
                "STORE_CONFIG_CONFLICT",
                "StoreConfigConflictError",
                "Requested options conflict with fsqlite.json",
            )
        try:
            if desc["engine"] == "wal":
                data_path = f"{self.store_dir}/data.sqlite"
                if not self.fs.is_file(data_path):
                    raise CorruptStoreError("Missing data.sqlite")
                db = decode_db(self.fs.read_file(data_path))
                if db["fsqlite_meta"]["store_id"] != desc["store_id"]:
                    raise CorruptStoreError("data.sqlite store_id mismatch")
                db_schema_version = db.get("user_version")
                if type(db_schema_version) is not int:
                    raise CorruptStoreError("Invalid data.sqlite user_version")
                if (
                    self.options.schema_version is not None
                    and db_schema_version > self.options.schema_version
                ):
                    raise NewerSchemaError(
                        f"Store schema_version {db_schema_version} exceeds caller ceiling {self.options.schema_version}"
                    )
                if not self.bug_mode.skip_adoption_sync_barriers:
                    self.fs.sync_file(data_path, actor=self.actor_id)
                    self.fs.sync_dir(self.store_dir, actor=self.actor_id)
            else:
                head, _ = resolve_head(self.fs, self.store_dir)
                if head < 1:
                    raise CorruptStoreError("Missing committed generation")
                manifest, db = verify_snapshot_entry(
                    self.fs,
                    self.store_dir,
                    head,
                    expected_store_id=desc["store_id"],
                    expected_blobs_mode=desc["blobs_mode"],
                )
                db_schema_version = db.get("user_version")
                if type(db_schema_version) is not int:
                    raise CorruptStoreError("Invalid snapshot user_version")
                if (
                    self.options.schema_version is not None
                    and db_schema_version > self.options.schema_version
                ):
                    raise NewerSchemaError(
                        f"Store schema_version {db_schema_version} exceeds caller ceiling {self.options.schema_version}"
                    )
                if not self.bug_mode.skip_adoption_sync_barriers:
                    self.fs.sync_file(
                        f"{self.store_dir}/snapshots/{manifest['snapshot']}",
                        actor=self.actor_id,
                    )
                    self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor_id)
                    self.fs.sync_dir(f"{self.store_dir}/commits", actor=self.actor_id)
                    self.fs.sync_dir(self.store_dir, actor=self.actor_id)
        except NewerSchemaError as err:
            return ErrorOutcome(err.code, "NewerSchemaError", str(err))
        except CorruptStoreError as err:
            return ErrorOutcome(err.code, "CorruptStoreError", str(err))
        except IoError as err:
            return ErrorOutcome(err.code, "IoError", str(err))
        return Ack(version=1, value={"store_id": desc["store_id"], "adopted": True})

    def _has_orphaned_baseline(self) -> bool:
        if self.fs.is_file(f"{self.store_dir}/data.sqlite"):
            return True
        if self.fs.is_file(f"{self.store_dir}/commits/{gen_str(1)}.json"):
            return True
        if self.fs.is_dir(f"{self.store_dir}/commits") and self.fs.listdir(f"{self.store_dir}/commits"):
            return True
        if self.fs.is_dir(f"{self.store_dir}/snapshots") and self.fs.listdir(f"{self.store_dir}/snapshots"):
            return True
        return False

    def step(self) -> bool:
        if self.done:
            return False

        desc_path = f"{self.store_dir}/fsqlite.json"
        intent_path = f"{self.store_dir}/init.intent.json"

        if self.next_step_name == "pre_check":
            # Pre-step option validation (E12): durability="cache" + blobs_mode="cas" is forbidden.
            if self.options.durability == "cache" and self.options.blobs_mode == "cas":
                self._finish(
                    ErrorOutcome(
                        "INVALID_ARGUMENT",
                        "InvalidArgumentError",
                        'durability="cache" cannot be paired with blobs_mode="cas" in f2.0',
                    )
                )
                return False
            if self.fs.is_file(desc_path):
                self._finish(self._adopt_existing_store())
                return False
            self.next_step_name = "acquire_lock"
            return True

        if self.next_step_name == "acquire_lock":
            if self._lock is None:
                self.fs.ensure_dir(self.store_dir, actor=self.actor_id)
                self.fs.ensure_dir(f"{self.store_dir}/locks", actor=self.actor_id)
                self._lock = DirLockSession(
                    self.fs,
                    self.procs,
                    self.identity,
                    token=f"init-{self.actor_id}",
                    store_dir=self.store_dir,
                    lock_name="init",
                    max_attempts=6,
                )
            if not self._lock.done:
                self._lock.step()
                if not self._lock.done:
                    return True
            if isinstance(self._lock.outcome, Ack):
                self.next_step_name = "post_lock_intent"
                return True
            # Lock failed/timed out; re-check fsqlite.json per Step 3.
            if self.fs.is_file(desc_path):
                self._finish(self._adopt_existing_store())
                return False
            assert self._lock.outcome is not None
            self._finish(self._lock.outcome)
            return False

        if self.next_step_name == "post_lock_intent":
            if self.fs.is_file(desc_path):
                self._release_lock()
                self._finish(self._adopt_existing_store())
                return False
            if self.fs.is_file(intent_path):
                if self.mode == "init":
                    self._release_lock()
                    self._finish(
                        ErrorOutcome(
                            "STORE_ALREADY_EXISTS",
                            "StoreAlreadyExistsError",
                            "Initialization already in progress",
                        )
                    )
                    return False
                try:
                    intent = self.fs.read_json(intent_path)
                    if intent.get("durability") == "cache" and intent.get("blobs_mode") == "cas":
                        raise CorruptStoreError(
                            'Invalid init.intent.json combining durability="cache" with blobs_mode="cas"'
                        )
                except (CorruptStoreError, IoError) as err:
                    self._release_lock()
                    self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                    return False
                if self.options.conflicts_with_intent(intent):
                    self._release_lock()
                    self._finish(
                        ErrorOutcome(
                            "STORE_CONFIG_CONFLICT",
                            "StoreConfigConflictError",
                            "Requested options conflict with init.intent.json",
                        )
                    )
                    return False
                # E3: Adopting an existing init.intent.json MUST execute sync_dir(<store_dir>)
                # immediately BEFORE creating or modifying any shared payload path.
                if not self.bug_mode.skip_adopt_intent_sync_dir:
                    try:
                        self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                    except IoError as err:
                        self._release_lock()
                        self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                        return False
                self._intent = intent
                self.next_step_name = "prepare_baseline"
                return True

            # No init.intent.json present.
            if not self.bug_mode.omit_init_intent and self._has_orphaned_baseline():
                self._release_lock()
                if self.mode == "init":
                    self._finish(
                        ErrorOutcome(
                            "STORE_ALREADY_EXISTS",
                            "StoreAlreadyExistsError",
                            "Orphaned baseline exists",
                        )
                    )
                else:
                    self._finish(
                        ErrorOutcome(
                            "CORRUPT_STORE",
                            "CorruptStoreError",
                            "Orphaned baseline without init.intent.json",
                        )
                    )
                return False

            intent = {
                "format": FORMAT_VERSION,
                "store_id": self.generated_store_id,
                "engine": self.options.engine,
                "durability": self.options.durability,
                "blobs_mode": self.options.blobs_mode,
                "app_id": self.options.app_id,
                "schema_version": self.options.schema_version,
                "attempt_id": self.generated_attempt_id,
                "created_at": "2026-12-20T00:00:00.000Z",
            }
            self._intent = intent
            if self.bug_mode.omit_init_intent:
                self.next_step_name = "prepare_baseline"
                return True

            self._intent_bytes = json.dumps(
                intent, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            if self.bug_mode.direct_o_creat_excl_on_intent:
                # BUGGY (E3 counterexample): direct O_CREAT|O_EXCL on init.intent.json
                # leaves a 0-byte file at the final path if the process crashes before write!
                self.fs.write_file(intent_path, b"", excl=True, actor=self.actor_id)
                self.next_step_name = "write_direct_intent"
                return True

            # Hardened E3: O_CREAT|O_EXCL strictly on init.intent.json.tmp.<uuid>
            # -> write -> sync_file -> link(tmp, init.intent.json) -> sync_dir(<store_dir>) -> unlink(tmp).
            self._intent_tmp = f"{self.store_dir}/init.intent.json.tmp.{self.actor_id}"
            self.fs.write_file(self._intent_tmp, b"", excl=True, actor=self.actor_id)
            self.next_step_name = "write_intent_partial"
            return True

        if self.next_step_name == "write_direct_intent":
            self.fs.write_file(intent_path, self._intent_bytes, excl=False, actor=self.actor_id)
            self.fs.sync_file(intent_path, actor=self.actor_id)
            self.fs.sync_dir(self.store_dir, actor=self.actor_id)
            self.next_step_name = "prepare_baseline"
            return True

        if self.next_step_name == "write_intent_partial":
            assert self._intent_tmp is not None
            mid = max(1, len(self._intent_bytes) // 2)
            self.fs.write_file(
                self._intent_tmp, self._intent_bytes[:mid], excl=False, actor=self.actor_id
            )
            self.next_step_name = "finish_intent_tmp"
            return True

        if self.next_step_name == "finish_intent_tmp":
            assert self._intent_tmp is not None
            self.fs.write_file(
                self._intent_tmp, self._intent_bytes, excl=False, actor=self.actor_id
            )
            self.fs.sync_file(self._intent_tmp, actor=self.actor_id)
            self.next_step_name = "link_intent"
            return True

        if self.next_step_name == "link_intent":
            assert self._intent_tmp is not None
            try:
                self.fs.link(self._intent_tmp, intent_path, actor=self.actor_id)
            except FSError as err:
                if err.code == "EEXIST":
                    try:
                        self.fs.unlink(self._intent_tmp, actor=self.actor_id)
                    except FSError:
                        pass
                    # Re-run existing-intent adoption branch (including mandatory sync_dir).
                    self.next_step_name = "post_lock_intent"
                    return True
                self._release_lock()
                self._finish(ErrorOutcome("IO_ERROR", "IoError", str(err)))
                return False
            except IoError as err:
                self._release_lock()
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            self.next_step_name = "sync_intent_dir"
            return True

        if self.next_step_name == "sync_intent_dir":
            assert self._intent_tmp is not None
            try:
                # E3: sync_dir(<store_dir>) MUST complete BEFORE unlinking temp or writing payloads!
                self.fs.sync_dir(self.store_dir, actor=self.actor_id)
            except IoError as err:
                self._release_lock()
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            try:
                self.fs.unlink(self._intent_tmp, actor=self.actor_id)
            except FSError:
                pass
            self.next_step_name = "prepare_baseline"
            return True

        if self.next_step_name == "prepare_baseline":
            assert self._intent is not None
            intent = self._intent
            if intent["blobs_mode"] in ("cas", "cache"):
                self.fs.ensure_dir(f"{self.store_dir}/blobs", actor=self.actor_id)
                self.fs.ensure_dir(f"{self.store_dir}/blobs/.trash", actor=self.actor_id)
                sub = "cas" if intent["blobs_mode"] == "cas" else "cache"
                self.fs.ensure_dir(f"{self.store_dir}/blobs/{sub}", actor=self.actor_id)

            if intent["engine"] == "wal":
                data_path = f"{self.store_dir}/data.sqlite"
                if self.fs.is_file(data_path):
                    try:
                        db = decode_db(self.fs.read_file(data_path))
                        meta = db["fsqlite_meta"]
                        if (
                            meta["store_id"] != intent["store_id"]
                            or meta["engine"] != "wal"
                            or meta["blobs_mode"] != intent["blobs_mode"]
                        ):
                            raise CorruptStoreError("Existing data.sqlite mismatches intent")
                        self.fs.sync_file(data_path, actor=self.actor_id)
                        self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                    except (CorruptStoreError, IoError) as err:
                        self._release_lock()
                        self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                        return False
                else:
                    tmp_db = f"{self.store_dir}/data.sqlite.tmp.{self.actor_id}"
                    payload = encode_db(
                        make_db_payload(
                            store_id=intent["store_id"],
                            engine="wal",
                            blobs_mode=intent["blobs_mode"],
                            schema_version=intent["schema_version"] or 0,
                        )
                    )
                    self.fs.write_file(tmp_db, payload, excl=True, actor=self.actor_id)
                    self.fs.sync_file(tmp_db, actor=self.actor_id)
                    try:
                        self.fs.link(tmp_db, data_path, actor=self.actor_id)
                    except FSError as err:
                        try:
                            self.fs.unlink(tmp_db, actor=self.actor_id)
                        except FSError:
                            pass
                        if err.code == "EEXIST":
                            if self.fs.is_file(desc_path):
                                self._release_lock()
                                self._finish(self._adopt_existing_store())
                                return False
                            if self.mode == "init":
                                self._release_lock()
                                self._finish(
                                    ErrorOutcome(
                                        "STORE_ALREADY_EXISTS",
                                        "StoreAlreadyExistsError",
                                        "data.sqlite already exists",
                                    )
                                )
                                return False
                            self.fs.sync_file(data_path, actor=self.actor_id)
                            self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                        else:
                            self._release_lock()
                            self._finish(ErrorOutcome("IO_ERROR", "IoError", str(err)))
                            return False
                    else:
                        self.fs.unlink(tmp_db, actor=self.actor_id)
                        try:
                            self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                        except IoError as err:
                            self._release_lock()
                            self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                            return False
                self.next_step_name = "publish_descriptor"
                return True

            # engine == "snapshot"
            self.fs.ensure_dir(f"{self.store_dir}/commits", actor=self.actor_id)
            self.fs.ensure_dir(f"{self.store_dir}/snapshots", actor=self.actor_id)
            gen1_manifest = f"{self.store_dir}/commits/{gen_str(1)}.json"
            if self.fs.is_file(gen1_manifest):
                # Branch A: adopt existing gen-1 baseline with mandatory sync barriers.
                try:
                    manifest, _ = verify_snapshot_entry(
                        self.fs,
                        self.store_dir,
                        1,
                        expected_store_id=intent["store_id"],
                        expected_blobs_mode=intent["blobs_mode"],
                        expected_schema_version=intent["schema_version"],
                    )
                    if manifest.get("parent_snapshot") is not None:
                        raise CorruptStoreError("Gen-1 parent_snapshot must be null")
                    self.fs.sync_file(
                        f"{self.store_dir}/snapshots/{manifest['snapshot']}",
                        actor=self.actor_id,
                    )
                    self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor_id)
                    self.fs.sync_dir(f"{self.store_dir}/commits", actor=self.actor_id)
                except (CorruptStoreError, IoError) as err:
                    self._release_lock()
                    self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                    return False
                self.next_step_name = "publish_descriptor"
                return True

            # Branch B (E1): NEVER delete pre-existing unlinked snapshots or staging files
            # from other attempts; always build generation 1 with a fresh unique attempt UUID.
            if self.bug_mode.delete_other_unlinked_gen1_in_branch_b:
                # BUGGY (E1 counterexample): deleting another attempt's unlinked gen-1 snapshot
                # destroys the winning payload if that paused attempt completes link()!
                for entry in list(self.fs.listdir(f"{self.store_dir}/snapshots")):
                    if entry.startswith(f"{gen_str(1)}-") and entry.endswith(".sqlite"):
                        try:
                            self.fs.unlink(f"{self.store_dir}/snapshots/{entry}", actor=self.actor_id)
                        except FSError:
                            pass
                self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor_id)

            snap_name = f"{gen_str(1)}-{self.generated_attempt_id}.sqlite"
            tmp_snap = f"{self.store_dir}/snapshots/.tmp-{self.generated_attempt_id}.sqlite"
            final_snap = f"{self.store_dir}/snapshots/{snap_name}"
            payload = encode_db(
                make_db_payload(
                    store_id=intent["store_id"],
                    engine="snapshot",
                    blobs_mode=intent["blobs_mode"],
                    schema_version=intent["schema_version"] or 0,
                )
            )
            self.fs.write_file(tmp_snap, payload, excl=True, actor=self.actor_id)
            self.fs.sync_file(tmp_snap, actor=self.actor_id)
            self.fs.rename(tmp_snap, final_snap, actor=self.actor_id)
            self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor_id)

            manifest_doc = {
                "version": 1,
                "attempt_id": self.generated_attempt_id,
                "snapshot": snap_name,
                "parent_snapshot": None,
                "store_id": intent["store_id"],
                "schema_version": intent["schema_version"] or 0,
                "sha256": sha256_hex(payload),
                "bytes": len(payload),
                "created_at": "2026-12-20T00:00:00.000Z",
                "writer_id": self.actor_id,
            }
            tmp_manifest = f"{self.store_dir}/commits/.tmp-{self.generated_attempt_id}.json"
            self.fs.write_json(tmp_manifest, manifest_doc, excl=True, actor=self.actor_id)
            self.fs.sync_file(tmp_manifest, actor=self.actor_id)

            self._gen1_snap = snap_name
            self._gen1_tmp_manifest = tmp_manifest
            self._publisher = ReceiptPublisher(
                self.fs,
                store_dir=self.store_dir,
                actor=self.actor_id,
                target_version=1,
                attempt_id=self.generated_attempt_id,
                store_id=intent["store_id"],
                snap_name=snap_name,
                tmp_manifest_path=tmp_manifest,
                parent_version=None,
                parent_snapshot=None,
                unlink_own_snapshot_on_eexist_blindly=self.bug_mode.unlink_gen1_snapshot_on_eexist_blindly,
            )
            self.next_step_name = self._publisher.next_step_name
            return True

        if self._publisher is not None:
            assert self._intent is not None
            self._publisher.step()
            if not self._publisher.done:
                self.next_step_name = self._publisher.next_step_name
                return True
            pub = self._publisher
            self._publisher = None
            if pub.result == "committed":
                if pub.won_via_reconcile:
                    try:
                        verify_snapshot_entry(
                            self.fs,
                            self.store_dir,
                            1,
                            expected_store_id=self._intent["store_id"],
                            expected_blobs_mode=self._intent["blobs_mode"],
                        )
                        self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor_id)
                    except (CorruptStoreError, IoError) as err:
                        self._release_lock()
                        self._finish(
                            OutcomeUnknown(
                                attempt_id=self.generated_attempt_id,
                                version=1,
                                reason=str(err),
                            )
                        )
                        return False
                self.next_step_name = "publish_descriptor"
                return True
            if pub.result == "blind_eexist_bug":
                self.next_step_name = "publish_descriptor"
                return True
            if pub.result == "foreign_win":
                if self.fs.is_file(desc_path):
                    self._release_lock()
                    self._finish(self._adopt_existing_store())
                    return False
                if self.mode == "init":
                    self._release_lock()
                    self._finish(
                        ErrorOutcome(
                            "STORE_ALREADY_EXISTS",
                            "StoreAlreadyExistsError",
                            "Gen-1 already committed by another initializer",
                        )
                    )
                    return False
                try:
                    win_manifest, _ = verify_snapshot_entry(
                        self.fs,
                        self.store_dir,
                        1,
                        expected_store_id=self._intent["store_id"],
                        expected_blobs_mode=self._intent["blobs_mode"],
                        expected_schema_version=self._intent["schema_version"],
                    )
                    self.fs.sync_file(
                        f"{self.store_dir}/snapshots/{win_manifest['snapshot']}",
                        actor=self.actor_id,
                    )
                    self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor_id)
                    self.fs.sync_dir(f"{self.store_dir}/commits", actor=self.actor_id)
                except (CorruptStoreError, IoError) as err:
                    self._release_lock()
                    self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                    return False
                self.next_step_name = "publish_descriptor"
                return True
            assert pub.outcome is not None
            self._release_lock()
            self._finish(pub.outcome)
            return False

        if self.next_step_name == "publish_descriptor":
            assert self._intent is not None
            intent = self._intent
            desc = {
                "format": FORMAT_VERSION,
                "store_id": intent["store_id"],
                "engine": intent["engine"],
                "durability": intent["durability"],
                "blobs_mode": intent["blobs_mode"],
                "app_id": intent["app_id"],
                "created_at": intent["created_at"],
            }
            tmp_desc = f"{self.store_dir}/fsqlite.json.tmp.{self.actor_id}"
            self.fs.write_json(tmp_desc, desc, excl=True, actor=self.actor_id)
            self.fs.sync_file(tmp_desc, actor=self.actor_id)
            try:
                self.fs.link(tmp_desc, desc_path, actor=self.actor_id)
            except FSError as err:
                try:
                    self.fs.unlink(tmp_desc, actor=self.actor_id)
                except FSError:
                    pass
                if err.code == "EEXIST":
                    try:
                        self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                        existing_desc = self.fs.read_json(desc_path)
                        if existing_desc.get("format") == FORMAT_VERSION and self.fs.is_file(intent_path):
                            self.fs.unlink(intent_path, actor=self.actor_id)
                            self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                    except (CorruptStoreError, IoError):
                        pass
                    self._release_lock()
                    self._finish(self._adopt_existing_store())
                    return False
                self._release_lock()
                self._finish(ErrorOutcome("IO_ERROR", "IoError", str(err)))
                return False
            except IoError as err:
                try:
                    self.fs.unlink(tmp_desc, actor=self.actor_id)
                except FSError:
                    pass
                self._release_lock()
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            self.fs.unlink(tmp_desc, actor=self.actor_id)
            self.next_step_name = "sync_descriptor_and_cleanup"
            return True

        if self.next_step_name == "sync_descriptor_and_cleanup":
            assert self._intent is not None
            try:
                if self.bug_mode.unlink_intent_before_descriptor_sync:
                    if self.fs.is_file(intent_path):
                        self.fs.unlink(intent_path, actor=self.actor_id)
                    self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                else:
                    self.fs.sync_dir(self.store_dir, actor=self.actor_id)
                    if self.fs.is_file(intent_path):
                        self.fs.unlink(intent_path, actor=self.actor_id)
                        self.fs.sync_dir(self.store_dir, actor=self.actor_id)
            except IoError as err:
                self._release_lock()
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            self._release_lock()
            self._finish(Ack(version=1, value={"store_id": self._intent["store_id"], "adopted": False}))
            return False

        raise AssertionError(f"Unknown Init step: {self.next_step_name}")

    def run(self) -> Outcome:
        while not self.done:
            self.step()
        assert self.outcome is not None
        return self.outcome


def assert_initialized_store_durable(
    fs: CrashableFS,
    expected_options: StoreOptions,
    expected_store_id: str | None = None,
    store_dir: str = "/store",
) -> str:
    """Assert that after ANY crash, an acknowledged initialized store is fully intact."""
    for variant in fs.crash_variants():
        desc_path = f"{store_dir}/fsqlite.json"
        if not variant.is_file(desc_path):
            raise AssertionError("Init durability violated: fsqlite.json lost after crash")
        desc = variant.read_json(desc_path)
        if expected_options.conflicts_with_descriptor(desc):
            raise AssertionError(f"Init options mismatch after crash: {desc}")
        sid = desc["store_id"]
        if expected_store_id is not None and sid != expected_store_id:
            raise AssertionError(f"store_id changed across crash: {sid} != {expected_store_id}")
        if desc["engine"] == "wal":
            db_path = f"{store_dir}/data.sqlite"
            if not variant.is_file(db_path):
                raise AssertionError("Init durability violated: data.sqlite lost after crash")
            db = decode_db(variant.read_file(db_path))
            if db["fsqlite_meta"]["store_id"] != sid:
                raise AssertionError("data.sqlite store_id mismatch after crash")
        else:
            head, _ = resolve_head(variant, store_dir)
            if head < 1:
                raise CorruptStoreError("Init durability violated: missing committed generation")
            manifest, _ = verify_snapshot_entry(
                variant,
                store_dir,
                head,
                expected_store_id=sid,
                expected_blobs_mode=desc["blobs_mode"],
            )
            if head == 1 and manifest.get("parent_snapshot") is not None:
                raise AssertionError("Gen-1 parent_snapshot must be null")
    return fs.read_json(f"{store_dir}/fsqlite.json")["store_id"]


# ---------------------------------------------------------------------------
# Model 2 — snapshot Irrevocable link(2) CAS (A1, A2, A7, C5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SnapshotFaultMode:
    """Negative-test bug flags for Model 2."""

    naive_unlink_and_retry_if_head_advanced: bool = False
    skip_predecessor_sync_dir: bool = False


def bootstrap_snapshot_store(
    fs: CrashableFS,
    *,
    store_dir: str = "/store",
    store_id: str = "store-0001",
    blobs_mode: Literal["none", "cache", "cas", "projection"] = "none",
    schema_version: int = 1,
    initial_counter: int = 0,
) -> None:
    """Durably initialize a clean f2.0 snapshot store at generation 1."""
    fs.ensure_dir(store_dir)
    fs.ensure_dir(f"{store_dir}/locks")
    fs.ensure_dir(f"{store_dir}/commits")
    fs.ensure_dir(f"{store_dir}/snapshots")
    fs.ensure_dir(f"{store_dir}/inbox")
    if blobs_mode in ("cas", "cache"):
        fs.ensure_dir(f"{store_dir}/blobs")
        fs.ensure_dir(f"{store_dir}/blobs/.trash")
        fs.ensure_dir(f"{store_dir}/blobs/{'cas' if blobs_mode == 'cas' else 'cache'}")
    snap_name = f"{gen_str(1)}-init.sqlite"
    payload = encode_db(
        make_db_payload(
            store_id=store_id,
            engine="snapshot",
            blobs_mode=blobs_mode,
            schema_version=schema_version,
            counter=initial_counter,
        )
    )
    snap_path = f"{store_dir}/snapshots/{snap_name}"
    fs.write_file(snap_path, payload, excl=True)
    fs.sync_file(snap_path)
    fs.sync_dir(f"{store_dir}/snapshots")
    manifest = {
        "version": 1,
        "attempt_id": "init",
        "snapshot": snap_name,
        "parent_snapshot": None,
        "store_id": store_id,
        "schema_version": schema_version,
        "sha256": sha256_hex(payload),
        "bytes": len(payload),
        "created_at": "2026-12-20T00:00:00.000Z",
        "writer_id": "bootstrap",
    }
    mpath = f"{store_dir}/commits/{gen_str(1)}.json"
    fs.write_json(mpath, manifest, excl=True)
    fs.sync_file(mpath)
    fs.sync_dir(f"{store_dir}/commits")
    desc = {
        "format": FORMAT_VERSION,
        "store_id": store_id,
        "engine": "snapshot",
        "durability": "authoritative",
        "blobs_mode": blobs_mode,
        "app_id": APP_ID,
        "created_at": "2026-12-20T00:00:00.000Z",
    }
    dpath = f"{store_dir}/fsqlite.json"
    fs.write_json(dpath, desc, excl=True)
    fs.sync_file(dpath)
    fs.sync_dir(store_dir)


class SnapshotCounterWriter:
    """Steppable snapshot CAS writer incrementing ``counter`` by ``delta``."""

    def __init__(
        self,
        fs: CrashableFS,
        writer_id: str,
        *,
        delta: int = 1,
        retryable: bool = True,
        max_retries: int = 6,
        store_dir: str = "/store",
        bug_mode: SnapshotFaultMode | None = None,
    ) -> None:
        self.fs = fs
        self.writer_id = writer_id
        self.delta = delta
        self.retryable = retryable
        self.max_retries = max_retries
        self.store_dir = store_dir
        self.bug_mode = bug_mode or SnapshotFaultMode()

        self.next_step_name = "resolve_base"
        self.outcome: Outcome | None = None
        self.callbacks_invoked = 0
        self._attempt_seq = 0
        self._attempt_id = ""
        self._target_version = 0
        self._base_manifest: dict[str, Any] = {}
        self._base_db: dict[str, Any] = {}
        self._snap_name = ""
        self._tmp_manifest = ""
        self._store_id = ""
        self._publisher: ReceiptPublisher | None = None

    @property
    def done(self) -> bool:
        return self.outcome is not None

    def _finish(self, outcome: Outcome) -> None:
        self.outcome = outcome
        self.next_step_name = "done"
        self.fs.record_ack(self.writer_id, "SnapshotCAS", outcome)

    def step(self) -> bool:
        if self.done:
            return False

        if self._publisher is not None:
            self._publisher.step()
            if not self._publisher.done:
                self.next_step_name = self._publisher.next_step_name
                return True
            pub = self._publisher
            self._publisher = None
            if pub.result == "committed":
                self._finish(Ack(version=self._target_version, value=self._attempt_id))
                return False
            if pub.result == "naive_rollback_bug":
                self.next_step_name = "resolve_base"
                return True
            if pub.result == "foreign_win":
                if self.retryable and self._attempt_seq <= self.max_retries:
                    self.next_step_name = "resolve_base"
                    return True
                self._finish(Conflict("CAS race lost"))
                return False
            assert pub.outcome is not None
            self._finish(pub.outcome)
            return False

        if self.next_step_name == "resolve_base":
            try:
                desc = self.fs.read_json(f"{self.store_dir}/fsqlite.json")
                self._store_id = desc["store_id"]
                head, _ = resolve_head(self.fs, self.store_dir)
                if head < 1:
                    raise CorruptStoreError("No committed generation")
                # Mandatory unmodified base checksum verification (C5) BEFORE callback.
                manifest, db = verify_snapshot_entry(
                    self.fs,
                    self.store_dir,
                    head,
                    expected_store_id=self._store_id,
                    expected_blobs_mode=desc["blobs_mode"],
                )
            except (CorruptStoreError, IoError) as err:
                self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                return False

            self._base_manifest = manifest
            self._base_db = db
            self._target_version = head + 1
            self._attempt_seq += 1
            self._attempt_id = f"{self.writer_id}-a{self._attempt_seq}"
            self.next_step_name = "stage_snapshot"
            return True

        if self.next_step_name == "stage_snapshot":
            self.callbacks_invoked += 1
            new_db = json.loads(json.dumps(self._base_db))
            new_db["counter"] = int(new_db["counter"]) + self.delta
            payload = encode_db(new_db)

            self._snap_name = f"{gen_str(self._target_version)}-{self._attempt_id}.sqlite"
            tmp_snap = f"{self.store_dir}/snapshots/.tmp-{self._attempt_id}.sqlite"
            final_snap = f"{self.store_dir}/snapshots/{self._snap_name}"
            self.fs.write_file(tmp_snap, payload, excl=True, actor=self.writer_id)
            self.fs.sync_file(tmp_snap, actor=self.writer_id)
            self.fs.rename(tmp_snap, final_snap, actor=self.writer_id)
            self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.writer_id)

            manifest_doc = {
                "version": self._target_version,
                "attempt_id": self._attempt_id,
                "snapshot": self._snap_name,
                "parent_snapshot": self._base_manifest["snapshot"],
                "store_id": self._store_id,
                "schema_version": new_db["user_version"],
                "sha256": sha256_hex(payload),
                "bytes": len(payload),
                "created_at": "2026-12-20T00:00:00.000Z",
                "writer_id": self.writer_id,
            }
            self._tmp_manifest = f"{self.store_dir}/commits/.tmp-{self._attempt_id}.json"
            self.fs.write_json(self._tmp_manifest, manifest_doc, excl=True, actor=self.writer_id)
            self.fs.sync_file(self._tmp_manifest, actor=self.writer_id)
            self._publisher = ReceiptPublisher(
                self.fs,
                store_dir=self.store_dir,
                actor=self.writer_id,
                target_version=self._target_version,
                attempt_id=self._attempt_id,
                store_id=self._store_id,
                snap_name=self._snap_name,
                tmp_manifest_path=self._tmp_manifest,
                parent_version=self._base_manifest["version"],
                parent_snapshot=self._base_manifest["snapshot"],
                skip_parent_commits_sync=self.bug_mode.skip_predecessor_sync_dir,
                naive_unlink_and_retry_if_head_advanced=self.bug_mode.naive_unlink_and_retry_if_head_advanced,
            )
            self.next_step_name = self._publisher.next_step_name
            return True

        raise AssertionError(f"Unknown SnapshotCounterWriter step: {self.next_step_name}")

    def run(self) -> Outcome:
        while not self.done:
            self.step()
        assert self.outcome is not None
        return self.outcome


def assert_snapshot_store_invariants(
    fs: CrashableFS,
    *,
    store_dir: str = "/store",
    acked_versions: set[int] | None = None,
    acked_attempts: dict[int, str] | None = None,
    allow_reclaimed_historical: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Verify gap-free commits/1..H, strict receipt schema, checksums, parent chains, and acked identities."""
    desc = fs.read_json(f"{store_dir}/fsqlite.json")
    sid = desc["store_id"]
    head, _ = resolve_head(fs, store_dir)
    if head < 1:
        raise AssertionError("Snapshot store has no head generation")
    if acked_versions:
        for v in acked_versions:
            if v > head:
                raise AssertionError(f"Acknowledged version {v} vanished (head={head})")
    if acked_attempts:
        for v in acked_attempts:
            if v > head:
                raise AssertionError(f"Acknowledged version {v} vanished (head={head})")
    prev_snap: str | None = None
    head_db: dict[str, Any] = {}
    for v in range(1, head + 1):
        mpath = f"{store_dir}/commits/{gen_str(v)}.json"
        if not fs.is_file(mpath):
            raise AssertionError(f"Gap-free receipt invariant violated: missing {mpath}")
        manifest = validate_commit_receipt(
            fs.read_json(mpath),
            expected_version=v,
            expected_store_id=sid,
            expected_parent_snapshot=prev_snap,
            check_parent_snapshot=True,
        )
        if acked_attempts and v in acked_attempts:
            expected_att = acked_attempts[v]
            if manifest["attempt_id"] != expected_att:
                raise AssertionError(
                    f"Acknowledged attempt mismatch at gen {v}: "
                    f"{manifest['attempt_id']!r} != {expected_att!r}"
                )
        snap_path = f"{store_dir}/snapshots/{manifest['snapshot']}"
        if v == head or not allow_reclaimed_historical or fs.is_file(snap_path):
            _, db = verify_snapshot_entry(
                fs,
                store_dir,
                v,
                expected_store_id=sid,
                expected_blobs_mode=desc["blobs_mode"],
            )
            if v == head:
                head_db = db
        prev_snap = manifest["snapshot"]
    return head, head_db


# ---------------------------------------------------------------------------
# Model 3 — inbox/ Coalescing & Durable Cleanup (C1)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InboxFaultMode:
    """Negative-test bug flags for Model 3."""

    skip_sync_commits_before_fast_unlink: bool = False
    skip_sync_commits_before_post_unlink: bool = False
    skip_sync_inbox_before_prune: bool = False
    skip_fast_path_snapshot_checksum_verify: bool = False


def produce_inbox_envelope(
    fs: CrashableFS,
    envelope_id: str,
    *,
    payload: dict[str, Any] | None = None,
    store_dir: str = "/store",
    actor: str = "producer",
) -> str:
    """Durably publish an immutable envelope to inbox/<id>.json."""
    inbox_dir = f"{store_dir}/inbox"
    fs.ensure_dir(inbox_dir, actor=actor)
    tmp = f"{inbox_dir}/.tmp-{envelope_id}.json"
    dest = f"{inbox_dir}/{envelope_id}.json"
    doc = {
        "id": envelope_id,
        "created_at": "2026-12-20T00:00:00.000Z",
        "producer": actor,
        "kind": "event.apply",
        "payload": payload if payload is not None else {"event": envelope_id},
    }
    fs.write_json(tmp, doc, excl=True, actor=actor)
    fs.sync_file(tmp, actor=actor)
    fs.rename(tmp, dest, actor=actor)
    fs.sync_dir(inbox_dir, actor=actor)
    fs.record_ack(actor, "InboxProduce", Ack(value=envelope_id))
    return dest


def list_pending_envelopes(fs: CrashableFS, store_dir: str = "/store") -> list[str]:
    inbox_dir = f"{store_dir}/inbox"
    if not fs.is_dir(inbox_dir):
        return []
    out: list[str] = []
    for name in fs.listdir(inbox_dir):
        if name.startswith(".") or not name.endswith(".json"):
            continue
        out.append(name[:-5])
    return sorted(out)


class InboxDrainerSession:
    """Steppable inbox coalescer supporting normal commit, fast-path unlink, and safe pruning."""

    def __init__(
        self,
        fs: CrashableFS,
        drainer_id: str,
        *,
        max_batch: int = 1000,
        retryable: bool = True,
        max_retries: int = 6,
        store_dir: str = "/store",
        bug_mode: InboxFaultMode | None = None,
    ) -> None:
        self.fs = fs
        self.drainer_id = drainer_id
        self.max_batch = max_batch
        self.retryable = retryable
        self.max_retries = max_retries
        self.store_dir = store_dir
        self.bug_mode = bug_mode or InboxFaultMode()

        self.next_step_name = "scan"
        self.outcome: Outcome | None = None
        self._attempt_seq = 0
        self._attempt_id = ""
        self._store_id = ""
        self._base_manifest: dict[str, Any] = {}
        self._base_db: dict[str, Any] = {}
        self._target_version = 0
        self._batch_ids: list[str] = []
        self._new_ids: list[str] = []
        self._snap_name = ""
        self._tmp_manifest = ""
        self._publisher: ReceiptPublisher | None = None

    @property
    def done(self) -> bool:
        return self.outcome is not None

    def _finish(self, outcome: Outcome) -> None:
        self.outcome = outcome
        self.next_step_name = "done"
        self.fs.record_ack(self.drainer_id, "InboxDrain", outcome)

    def step(self) -> bool:
        if self.done:
            return False

        if self._publisher is not None:
            self._publisher.step()
            if not self._publisher.done:
                self.next_step_name = self._publisher.next_step_name
                return True
            pub = self._publisher
            self._publisher = None
            if pub.result == "committed":
                self.next_step_name = "post_unlink_inbox"
                return True
            if pub.result == "foreign_win":
                # Proven loser: ALL inbox/ files remain intact!
                if self.retryable and self._attempt_seq <= self.max_retries:
                    self.next_step_name = "scan"
                    return True
                self._finish(Conflict("CAS race lost"))
                return False
            # Indeterminate or I/O error: preserve ALL inbox/ files & staging artifacts!
            assert pub.outcome is not None
            self._finish(pub.outcome)
            return False

        if self.next_step_name == "scan":
            pending = list_pending_envelopes(self.fs, self.store_dir)[: self.max_batch]
            if not pending:
                self._finish(Ack(value={"applied": [], "cleaned": []}))
                return False
            try:
                desc = self.fs.read_json(f"{self.store_dir}/fsqlite.json")
                self._store_id = desc["store_id"]
                head, raw_manifest = resolve_head(
                    self.fs, self.store_dir, freshness="read_latest"
                )
                if head < 1 or raw_manifest is None:
                    raise CorruptStoreError("Missing HEAD commit manifest")
                manifest = validate_commit_receipt(
                    raw_manifest,
                    expected_version=head,
                    expected_store_id=self._store_id,
                )
                snap_name = manifest["snapshot"]
                snap_path = f"{self.store_dir}/snapshots/{snap_name}"
                if not self.fs.is_file(snap_path):
                    raise CorruptStoreError(f"Missing snapshot payload {snap_path}")
                # E5: Read exact observed snapshot once and verify byte length + SHA-256
                # against THIS SAME commits/<H>.json receipt before trusting fsqlite_inbox_applied!
                raw = self.fs.read_file(snap_path)
                if len(raw) != manifest["bytes"]:
                    raise CorruptStoreError(
                        f"Snapshot byte length mismatch for {snap_path}: "
                        f"{len(raw)} != {manifest['bytes']}"
                    )
                sha_matches = sha256_hex(raw) == manifest["sha256"]
                db = decode_db(raw)
                meta = db.get("fsqlite_meta", {})
                if (
                    meta.get("format") != FORMAT_VERSION
                    or meta.get("engine") != "snapshot"
                    or meta.get("store_id") != self._store_id
                    or meta.get("blobs_mode") != desc["blobs_mode"]
                    or db.get("user_version") != manifest["schema_version"]
                ):
                    raise CorruptStoreError("Snapshot fsqlite_meta or schema_version mismatch")
                applied_map = _get_inbox_applied_map(db)
            except (CorruptStoreError, IoError) as err:
                # Preserve ALL inbox/ files on any verification or I/O error!
                self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                return False

            self._base_manifest = manifest
            self._base_db = db
            self._batch_ids = pending
            self._new_ids = [eid for eid in pending if eid not in applied_map]
            if not self._new_ids:
                # E5: Fast-path idempotent unlink MUST verify observed snapshot SHA-256
                # against the same commits/<H>.json receipt before trusting fsqlite_inbox_applied!
                if not sha_matches and not self.bug_mode.skip_fast_path_snapshot_checksum_verify:
                    self._finish(
                        ErrorOutcome(
                            "CORRUPT_STORE",
                            "CorruptStoreError",
                            f"Fast-path snapshot SHA-256 mismatch against commits/{gen_str(head)}.json",
                        )
                    )
                    return False
                self.next_step_name = (
                    "fast_unlink_inbox"
                    if self.bug_mode.skip_sync_commits_before_fast_unlink
                    else "fast_sync_commits"
                )
                return True
            if not sha_matches:
                # C5: Base-copy SHA-256 mismatch aborts before staging!
                self._finish(
                    ErrorOutcome(
                        "CORRUPT_STORE",
                        "CorruptStoreError",
                        f"Base snapshot SHA-256 mismatch against commits/{gen_str(head)}.json",
                    )
                )
                return False
            self._target_version = head + 1
            self._attempt_seq += 1
            self._attempt_id = f"{self.drainer_id}-a{self._attempt_seq}"
            self.next_step_name = "stage_commit"
            return True

        if self.next_step_name == "fast_sync_commits":
            try:
                self.fs.sync_dir(f"{self.store_dir}/commits", actor=self.drainer_id)
            except IoError as err:
                # Preserve ALL inbox files!
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            self.next_step_name = "fast_unlink_inbox"
            return True

        if self.next_step_name == "fast_unlink_inbox":
            for eid in self._batch_ids:
                try:
                    self.fs.unlink(f"{self.store_dir}/inbox/{eid}.json", actor=self.drainer_id)
                except FSError:
                    pass
            self.next_step_name = "fast_sync_inbox"
            return True

        if self.next_step_name == "fast_sync_inbox":
            try:
                self.fs.sync_dir(f"{self.store_dir}/inbox", actor=self.drainer_id)
            except IoError as err:
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            self._finish(Ack(version=self._base_manifest["version"], value={"applied": [], "cleaned": list(self._batch_ids)}))
            return False

        if self.next_step_name == "stage_commit":
            new_db = json.loads(json.dumps(self._base_db))
            applied_map = _get_inbox_applied_map(new_db)
            now_ms = self.fs.fs_now_ms()
            for eid in self._new_ids:
                if eid not in applied_map:
                    new_db["applied_events"].append(eid)
                    applied_map[eid] = now_ms
            new_db["fsqlite_inbox_applied"] = dict(sorted(applied_map.items()))
            payload = encode_db(new_db)

            self._snap_name = f"{gen_str(self._target_version)}-{self._attempt_id}.sqlite"
            tmp_snap = f"{self.store_dir}/snapshots/.tmp-{self._attempt_id}.sqlite"
            final_snap = f"{self.store_dir}/snapshots/{self._snap_name}"
            self.fs.write_file(tmp_snap, payload, excl=True, actor=self.drainer_id)
            self.fs.sync_file(tmp_snap, actor=self.drainer_id)
            self.fs.rename(tmp_snap, final_snap, actor=self.drainer_id)
            self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.drainer_id)

            manifest_doc = {
                "version": self._target_version,
                "attempt_id": self._attempt_id,
                "snapshot": self._snap_name,
                "parent_snapshot": self._base_manifest["snapshot"],
                "store_id": self._store_id,
                "schema_version": new_db["user_version"],
                "sha256": sha256_hex(payload),
                "bytes": len(payload),
                "created_at": "2026-12-20T00:00:00.000Z",
                "writer_id": self.drainer_id,
            }
            self._tmp_manifest = f"{self.store_dir}/commits/.tmp-{self._attempt_id}.json"
            self.fs.write_json(self._tmp_manifest, manifest_doc, excl=True, actor=self.drainer_id)
            self.fs.sync_file(self._tmp_manifest, actor=self.drainer_id)
            self._publisher = ReceiptPublisher(
                self.fs,
                store_dir=self.store_dir,
                actor=self.drainer_id,
                target_version=self._target_version,
                attempt_id=self._attempt_id,
                store_id=self._store_id,
                snap_name=self._snap_name,
                tmp_manifest_path=self._tmp_manifest,
                parent_version=self._base_manifest["version"],
                parent_snapshot=self._base_manifest["snapshot"],
                skip_post_link_sync_dir=self.bug_mode.skip_sync_commits_before_post_unlink,
            )
            self.next_step_name = self._publisher.next_step_name
            return True

        if self.next_step_name == "post_unlink_inbox":
            for eid in self._batch_ids:
                try:
                    self.fs.unlink(f"{self.store_dir}/inbox/{eid}.json", actor=self.drainer_id)
                except FSError:
                    pass
            self.next_step_name = "post_sync_inbox"
            return True

        if self.next_step_name == "post_sync_inbox":
            try:
                self.fs.sync_dir(f"{self.store_dir}/inbox", actor=self.drainer_id)
            except IoError as err:
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            self._finish(
                Ack(
                    version=self._target_version,
                    value={"applied": list(self._new_ids), "cleaned": list(self._batch_ids)},
                )
            )
            return False

        raise AssertionError(f"Unknown InboxDrainer step: {self.next_step_name}")

    def run(self) -> Outcome:
        while not self.done:
            self.step()
        assert self.outcome is not None
        return self.outcome


class InboxPrunerSession:
    """Steppable pruner for fsqlite_inbox_applied (C1 third crash cut & A5 replay window).

    By default ``replay_window_ms=None`` retains all applied IDs indefinitely (unbounded
    replay safety). When an explicit ``replay_window_ms >= 0`` is configured, an applied
    ID may be pruned ONLY after BOTH durable ``inbox/`` absence (``sync_dir("inbox")``)
    AND ``now_ms - applied_at_ms >= replay_window_ms``.
    """

    def __init__(
        self,
        fs: CrashableFS,
        pruner_id: str,
        prune_ids: list[str],
        *,
        replay_window_ms: int | None = None,
        retryable: bool = True,
        max_retries: int = 6,
        store_dir: str = "/store",
        bug_mode: InboxFaultMode | None = None,
    ) -> None:
        self.fs = fs
        self.pruner_id = pruner_id
        self.prune_ids = list(prune_ids)
        self.replay_window_ms = replay_window_ms
        self.retryable = retryable
        self.max_retries = max_retries
        self.store_dir = store_dir
        self.bug_mode = bug_mode or InboxFaultMode()

        self.next_step_name = "check_absence"
        self.outcome: Outcome | None = None
        self._eligible: list[str] = []
        self._pruned_ids: list[str] = []
        self._attempt_seq = 0
        self._attempt_id = ""
        self._target_version = 0
        self._snap_name = ""
        self._tmp_manifest = ""
        self._publisher: ReceiptPublisher | None = None

    @property
    def done(self) -> bool:
        return self.outcome is not None

    def _finish(self, outcome: Outcome) -> None:
        self.outcome = outcome
        self.next_step_name = "done"
        self.fs.record_ack(self.pruner_id, "InboxPrune", outcome)

    def step(self) -> bool:
        if self.done:
            return False

        if self._publisher is not None:
            self._publisher.step()
            if not self._publisher.done:
                self.next_step_name = self._publisher.next_step_name
                return True
            pub = self._publisher
            self._publisher = None
            if pub.result == "committed":
                self._finish(Ack(version=self._target_version, value={"pruned": list(self._pruned_ids)}))
                return False
            if pub.result == "foreign_win":
                if self.retryable and self._attempt_seq <= self.max_retries:
                    self.next_step_name = "check_absence"
                    return True
                self._finish(Conflict("CAS race lost"))
                return False
            assert pub.outcome is not None
            self._finish(pub.outcome)
            return False

        if self.next_step_name == "check_absence":
            if self.replay_window_ms is None:
                # Default: unbounded retention (never prune without an explicit replay window).
                self._finish(Ack(value={"pruned": []}))
                return False
            if self.replay_window_ms < 0:
                self._finish(
                    ErrorOutcome(
                        "INVALID_ARGUMENT",
                        "InvalidArgumentError",
                        "replay_window_ms must be >= 0",
                    )
                )
                return False
            try:
                desc = self.fs.read_json(f"{self.store_dir}/fsqlite.json")
                head, _ = resolve_head(self.fs, self.store_dir)
                if head < 1:
                    raise CorruptStoreError("Missing HEAD generation")
                _, db = verify_snapshot_entry(
                    self.fs,
                    self.store_dir,
                    head,
                    expected_store_id=desc["store_id"],
                    expected_blobs_mode=desc["blobs_mode"],
                )
                applied_map = _get_inbox_applied_map(db)
            except (CorruptStoreError, IoError) as err:
                self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                return False

            now_ms = self.fs.fs_now_ms()
            self._eligible = [
                eid
                for eid in self.prune_ids
                if eid in applied_map
                and (now_ms - applied_map[eid]) >= self.replay_window_ms
                and not self.fs.is_file(f"{self.store_dir}/inbox/{eid}.json")
            ]
            if not self._eligible:
                self._finish(Ack(value={"pruned": []}))
                return False
            self.next_step_name = (
                "stage_prune"
                if self.bug_mode.skip_sync_inbox_before_prune
                else "sync_inbox_absence"
            )
            return True

        if self.next_step_name == "sync_inbox_absence":
            try:
                self.fs.sync_dir(f"{self.store_dir}/inbox", actor=self.pruner_id)
            except IoError as err:
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            self.next_step_name = "stage_prune"
            return True

        if self.next_step_name == "stage_prune":
            assert self.replay_window_ms is not None
            try:
                desc = self.fs.read_json(f"{self.store_dir}/fsqlite.json")
                head, _ = resolve_head(self.fs, self.store_dir)
                if head < 1:
                    raise CorruptStoreError("Missing HEAD generation")
                manifest, db = verify_snapshot_entry(
                    self.fs,
                    self.store_dir,
                    head,
                    expected_store_id=desc["store_id"],
                    expected_blobs_mode=desc["blobs_mode"],
                )
                applied_map = _get_inbox_applied_map(db)
            except (CorruptStoreError, IoError) as err:
                self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                return False

            now_ms = self.fs.fs_now_ms()
            to_prune = [
                eid
                for eid in self._eligible
                if eid in applied_map
                and (now_ms - applied_map[eid]) >= self.replay_window_ms
                and not self.fs.is_file(f"{self.store_dir}/inbox/{eid}.json")
            ]
            if not to_prune:
                self._finish(Ack(value={"pruned": []}))
                return False

            new_db = json.loads(json.dumps(db))
            for eid in to_prune:
                applied_map.pop(eid, None)
            new_db["fsqlite_inbox_applied"] = dict(sorted(applied_map.items()))
            payload = encode_db(new_db)
            self._target_version = head + 1
            self._attempt_seq += 1
            self._attempt_id = f"{self.pruner_id}-prune-a{self._attempt_seq}"
            self._pruned_ids = to_prune
            self._snap_name = f"{gen_str(self._target_version)}-{self._attempt_id}.sqlite"
            tmp_snap = f"{self.store_dir}/snapshots/.tmp-{self._attempt_id}.sqlite"
            final_snap = f"{self.store_dir}/snapshots/{self._snap_name}"
            self.fs.write_file(tmp_snap, payload, excl=True, actor=self.pruner_id)
            self.fs.sync_file(tmp_snap, actor=self.pruner_id)
            self.fs.rename(tmp_snap, final_snap, actor=self.pruner_id)
            self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.pruner_id)

            mdoc = {
                "version": self._target_version,
                "attempt_id": self._attempt_id,
                "snapshot": self._snap_name,
                "parent_snapshot": manifest["snapshot"],
                "store_id": desc["store_id"],
                "schema_version": new_db["user_version"],
                "sha256": sha256_hex(payload),
                "bytes": len(payload),
                "created_at": "2026-12-20T00:00:00.000Z",
                "writer_id": self.pruner_id,
            }
            self._tmp_manifest = f"{self.store_dir}/commits/.tmp-{self._attempt_id}.json"
            self.fs.write_json(self._tmp_manifest, mdoc, excl=True, actor=self.pruner_id)
            self.fs.sync_file(self._tmp_manifest, actor=self.pruner_id)
            self._publisher = ReceiptPublisher(
                self.fs,
                store_dir=self.store_dir,
                actor=self.pruner_id,
                target_version=self._target_version,
                attempt_id=self._attempt_id,
                store_id=desc["store_id"],
                snap_name=self._snap_name,
                tmp_manifest_path=self._tmp_manifest,
                parent_version=manifest["version"],
                parent_snapshot=manifest["snapshot"],
            )
            self.next_step_name = self._publisher.next_step_name
            return True

        raise AssertionError(f"Unknown InboxPruner step: {self.next_step_name}")

    def run(self) -> Outcome:
        while not self.done:
            self.step()
        assert self.outcome is not None
        return self.outcome


def drain_to_quiescence(fs: CrashableFS, *, store_dir: str = "/store", actor: str = "recovery") -> dict[str, Any]:
    """Run clean crash-recovery drain until inbox/ is empty and return head DB."""
    for i in range(16):
        if not list_pending_envelopes(fs, store_dir):
            break
        out = InboxDrainerSession(fs, f"{actor}-{i}", store_dir=store_dir).run()
        if not isinstance(out, Ack):
            raise AssertionError(f"Recovery drain failed: {out}")
    _, head_db = assert_snapshot_store_invariants(fs, store_dir=store_dir)
    return head_db


def assert_inbox_exactly_once_across_crashes(
    fs: CrashableFS,
    expected_envelopes: set[str],
    *,
    store_dir: str = "/store",
) -> int:
    """Explore ALL crash variants, recover each, and verify exact-once semantics."""
    variants = fs.crash_variants()
    for variant in variants:
        head_db = drain_to_quiescence(variant, store_dir=store_dir)
        applied: list[str] = head_db["applied_events"]
        if len(applied) != len(set(applied)):
            raise AssertionError(f"Inbox double-applied event after crash: {applied}")
        if set(applied) != expected_envelopes:
            raise AssertionError(
                f"Inbox lost or unexpected event after crash: got {set(applied)}, expected {expected_envelopes}"
            )
    return len(variants)


# ---------------------------------------------------------------------------
# Model 5 — CasBlobs Dual-Path Durability & Quiescent GC (A5, A6, C2, C5)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CasBlobFaultMode:
    """Negative-test bug flags for Model 5 blob writes."""

    skip_eexist_sync_file: bool = False
    skip_eexist_sync_shard_dir: bool = False
    skip_eexist_sync_cas_dir: bool = False


@dataclass(frozen=True)
class GCFaultMode:
    """Negative-test bug flags for Model 5 unified 4-phase quiescent GC."""

    skip_protected_checksum_check: bool = False
    skip_head_sync_before_delete: bool = False
    sweep_blobs_before_retiring_snapshots: bool = False
    skip_read_latest_freshness_guard: bool = False
    require_all_window_snapshots_present: bool = False


class CasBlobWriterSession:
    """Steppable 3-step write-ahead CAS blob + pointer-last commit session."""

    def __init__(
        self,
        fs: CrashableFS,
        writer_id: str,
        blob_bytes: bytes,
        *,
        retryable: bool = True,
        max_retries: int = 6,
        store_dir: str = "/store",
        bug_mode: CasBlobFaultMode | None = None,
    ) -> None:
        self.fs = fs
        self.writer_id = writer_id
        self.blob_bytes = blob_bytes
        self.digest = sha256_hex(blob_bytes)
        self.shard = self.digest[:2]
        self.retryable = retryable
        self.max_retries = max_retries
        self.store_dir = store_dir
        self.bug_mode = bug_mode or CasBlobFaultMode()

        self.cas_dir = f"{store_dir}/blobs/cas"
        self.shard_dir = f"{self.cas_dir}/{self.shard}"
        self.blob_path = f"{self.shard_dir}/{self.digest}"
        self.tmp_blob = f"{store_dir}/blobs/.tmp-{writer_id}-{self.digest[:8]}"

        self.next_step_name = "stage_blob"
        self.outcome: Outcome | None = None
        self._dedup_hit = False
        self._attempt_seq = 0
        self._attempt_id = ""
        self._target_version = 0
        self._snap_name = ""
        self._tmp_manifest = ""
        self._publisher: ReceiptPublisher | None = None

    @property
    def done(self) -> bool:
        return self.outcome is not None

    def _finish(self, outcome: Outcome) -> None:
        self.outcome = outcome
        self.next_step_name = "done"
        self.fs.record_ack(self.writer_id, "CasBlobWrite", outcome)

    def step(self) -> bool:
        if self.done:
            return False

        if self._publisher is not None:
            self._publisher.step()
            if not self._publisher.done:
                self.next_step_name = self._publisher.next_step_name
                return True
            pub = self._publisher
            self._publisher = None
            if pub.result == "committed":
                # Retain blobs/.tmp until AFTER pointer commit succeeds!
                try:
                    self.fs.unlink(self.tmp_blob, actor=self.writer_id)
                except FSError:
                    pass
                self._finish(Ack(version=self._target_version, value=self.digest))
                return False
            if pub.result == "foreign_win":
                if self.retryable and self._attempt_seq <= self.max_retries:
                    self.next_step_name = "stage_pointer_commit"
                    return True
                try:
                    self.fs.unlink(self.tmp_blob, actor=self.writer_id)
                except FSError:
                    pass
                self._finish(Conflict("CAS race lost"))
                return False
            # Indeterminate or I/O error: preserve blobs/.tmp and all commit artifacts!
            assert pub.outcome is not None
            self._finish(pub.outcome)
            return False

        if self.next_step_name == "stage_blob":
            self.fs.write_file(self.tmp_blob, self.blob_bytes, excl=True, actor=self.writer_id)
            self.fs.sync_file(self.tmp_blob, actor=self.writer_id)
            self.next_step_name = "ensure_shard"
            return True

        if self.next_step_name == "ensure_shard":
            if not self.fs.is_dir(self.shard_dir):
                # Deliberately do NOT sync cas_dir yet so tests can pause between mkdir/link/syncs!
                self.fs.mkdir(self.shard_dir, actor=self.writer_id)
            self.next_step_name = "link_blob"
            return True

        if self.next_step_name == "link_blob":
            try:
                self.fs.link(self.tmp_blob, self.blob_path, actor=self.writer_id)
                self._dedup_hit = False
                self.next_step_name = "sync_shard_dir"
                return True
            except FSError as err:
                if err.code == "EEXIST":
                    self._dedup_hit = True
                    self.next_step_name = "eexist_verify_and_sync_file"
                    return True
                self._finish(ErrorOutcome("IO_ERROR", "IoError", str(err)))
                return False

        if self.next_step_name == "eexist_verify_and_sync_file":
            try:
                raw = self.fs.read_file(self.blob_path)
            except FSError as err:
                if err.code == "ENOENT":
                    self.next_step_name = "link_blob"
                    return True
                self._finish(ErrorOutcome("IO_ERROR", "IoError", str(err)))
                return False
            except IoError as err:
                self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                return False
            if len(raw) != len(self.blob_bytes) or sha256_hex(raw) != self.digest:
                self._finish(
                    ErrorOutcome("CORRUPT_STORE", "CorruptStoreError", "Existing CAS blob corrupt")
                )
                return False
            if not self.bug_mode.skip_eexist_sync_file:
                try:
                    self.fs.sync_file(self.blob_path, actor=self.writer_id)
                except IoError as err:
                    self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                    return False
            self.next_step_name = "sync_shard_dir"
            return True

        if self.next_step_name == "sync_shard_dir":
            if not (self._dedup_hit and self.bug_mode.skip_eexist_sync_shard_dir):
                try:
                    self.fs.sync_dir(self.shard_dir, actor=self.writer_id)
                except IoError as err:
                    self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                    return False
            self.next_step_name = "sync_cas_dir"
            return True

        if self.next_step_name == "sync_cas_dir":
            if not (self._dedup_hit and self.bug_mode.skip_eexist_sync_cas_dir):
                try:
                    self.fs.sync_dir(self.cas_dir, actor=self.writer_id)
                except IoError as err:
                    self._finish(ErrorOutcome(err.code, "IoError", str(err)))
                    return False
            self.next_step_name = "stage_pointer_commit"
            return True

        if self.next_step_name == "stage_pointer_commit":
            try:
                desc = self.fs.read_json(f"{self.store_dir}/fsqlite.json")
                head, _ = resolve_head(self.fs, self.store_dir)
                if head < 1:
                    raise CorruptStoreError("Missing HEAD generation")
                manifest, db = verify_snapshot_entry(
                    self.fs,
                    self.store_dir,
                    head,
                    expected_store_id=desc["store_id"],
                    expected_blobs_mode=desc["blobs_mode"],
                )
            except (CorruptStoreError, IoError) as err:
                self._finish(ErrorOutcome(err.code, type(err).__name__, str(err)))
                return False

            new_db = json.loads(json.dumps(db))
            docs_table = new_db.setdefault("tables", {}).setdefault(
                "docs", {"columns": ["id", "blob_sha256"], "rows": []}
            )
            docs_table["rows"].append({"id": len(docs_table["rows"]) + 1, "blob_sha256": self.digest})
            payload = encode_db(new_db)
            self._target_version = head + 1
            self._attempt_seq += 1
            self._attempt_id = f"{self.writer_id}-ptr-a{self._attempt_seq}"
            self._snap_name = f"{gen_str(self._target_version)}-{self._attempt_id}.sqlite"
            tmp_snap = f"{self.store_dir}/snapshots/.tmp-{self._attempt_id}.sqlite"
            final_snap = f"{self.store_dir}/snapshots/{self._snap_name}"
            self.fs.write_file(tmp_snap, payload, excl=True, actor=self.writer_id)
            self.fs.sync_file(tmp_snap, actor=self.writer_id)
            self.fs.rename(tmp_snap, final_snap, actor=self.writer_id)
            self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.writer_id)

            mdoc = {
                "version": self._target_version,
                "attempt_id": self._attempt_id,
                "snapshot": self._snap_name,
                "parent_snapshot": manifest["snapshot"],
                "store_id": desc["store_id"],
                "schema_version": new_db["user_version"],
                "sha256": sha256_hex(payload),
                "bytes": len(payload),
                "created_at": "2026-12-20T00:00:00.000Z",
                "writer_id": self.writer_id,
            }
            self._tmp_manifest = f"{self.store_dir}/commits/.tmp-{self._attempt_id}.json"
            self.fs.write_json(self._tmp_manifest, mdoc, excl=True, actor=self.writer_id)
            self.fs.sync_file(self._tmp_manifest, actor=self.writer_id)
            self._publisher = ReceiptPublisher(
                self.fs,
                store_dir=self.store_dir,
                actor=self.writer_id,
                target_version=self._target_version,
                attempt_id=self._attempt_id,
                store_id=desc["store_id"],
                snap_name=self._snap_name,
                tmp_manifest_path=self._tmp_manifest,
                parent_version=manifest["version"],
                parent_snapshot=manifest["snapshot"],
            )
            self.next_step_name = self._publisher.next_step_name
            return True

        raise AssertionError(f"Unknown CasBlobWriter step: {self.next_step_name}")

    def run(self) -> Outcome:
        while not self.done:
            self.step()
        assert self.outcome is not None
        return self.outcome


def resolve_cli_gc_flags(
    *,
    apply: bool = False,
    dry_run: bool = False,
    quiescent: bool = False,
    retain: int = 2,
) -> tuple[bool, bool, int]:
    """Translate unified CLI gc flags (E7) into effective ``(dry_run, quiescent, retain)``.

    Normative E7 matrix:
    - bare ``gc``, ``--dry-run``, ``--quiescent``, ``--dry-run --quiescent`` -> preview (``dry_run=True``)
    - ``--apply`` alone -> ``(dry_run=False, quiescent=False)`` -> ``QuiescenceRequiredError``
    - ``--apply --quiescent`` -> ``(dry_run=False, quiescent=True)`` -> deletes
    - ``--dry-run --apply`` (with or without ``--quiescent``) -> ``InvalidArgumentError``
    - ``retain < 1`` -> ``InvalidArgumentError``
    """
    if dry_run and apply:
        raise InvalidArgumentError("Cannot combine --dry-run and --apply")
    if retain < 1:
        raise InvalidArgumentError("retain must be >= 1")
    effective_dry_run = not apply
    return effective_dry_run, quiescent, retain


class QuiescentGCSession:
    """Steppable unified 4-phase quiescent GC under ONE ``locks/gc.lock/`` (E4, E6, E7, E8).

    Phases:
    1. ``phase1_preflight``: ``read_latest`` freshness discovery, complete gap-free
       ``commits/1..H`` strict receipt verification, ``sync_dir(commits/)`` +
       ``sync_dir(snapshots/)``, independent protected-snapshot derivation, and
       integrity + ``fsqlite_blob_refs`` table/column target validation across ALL
       retained databases (HEAD ``H`` mandatory + still-present retained historical
       snapshots; legally reclaimed absent ``< H`` snapshots allowed). ZERO deletions.
    2. ``phase2_compute_live_blobs``: compute union live CAS blob set directly from
       validated ``(table, column)`` rows across retained DBs, enumerate reclaimable
       candidates, and assert deletion candidates are STRICTLY DISJOINT from protected
       snapshots. ZERO deletions.
    3. ``phase3_retire_snapshots``: durably retire excluded historical snapshots and
       final-name orphans via ``snapshots/.trash/`` strictly BEFORE Phase 4 while
       preserving ALL permanent receipts ``commits/1..H``.
    4. ``phase4_sweep_blobs``: sweep unreferenced ``blobs/cas/`` via ``blobs/.trash/``,
       remove abandoned staging files and ``locks/.tmp-*`` dirs, and release lock.
    """

    def __init__(
        self,
        fs: CrashableFS,
        procs: ProcessTable,
        identity: ProcessIdentity,
        *,
        store_dir: str = "/store",
        dry_run: bool = True,
        quiescent: bool = False,
        retain: int = 2,
        retire_snapshots: bool = True,
        actor: str = "gc",
        bug_mode: GCFaultMode | None = None,
    ) -> None:
        self.fs = fs
        self.procs = procs
        self.identity = identity
        self.store_dir = store_dir
        self.dry_run = dry_run
        self.quiescent = quiescent
        self.retain = retain
        self.retire_snapshots = retire_snapshots
        self.actor = actor
        self.bug_mode = bug_mode or GCFaultMode()

        self.next_step_name = "acquire_lock"
        self.outcome: Outcome | None = None
        self._lock: DirLockSession | None = None
        self._head: int = 0
        self._blobs_mode: str = "none"
        self._retained_dbs: list[dict[str, Any]] = []
        self._receipts_by_gen: dict[int, dict[str, Any]] = {}
        self._referenced_snap_files: set[str] = set()
        self._protected_snap_files: set[str] = set()
        self._min_protected: int = 1
        self._reclaim_snaps: list[str] = []
        self._reclaim_orphans: list[str] = []
        self._reclaim_blobs: list[tuple[str, str]] = []
        self._abandoned_tmp_files: list[str] = []
        self._abandoned_lock_tmps: list[str] = []

    @property
    def done(self) -> bool:
        return self.outcome is not None

    def _release_lock(self) -> None:
        if self._lock is not None and self._lock.held:
            self._lock.release()
        self._lock = None

    def _finish(self, outcome: Outcome) -> None:
        self._release_lock()
        self.outcome = outcome
        self.next_step_name = "done"
        self.fs.record_ack(self.actor, "GC", outcome)

    def _retire_snapshot_file(self, sname: str) -> None:
        if sname in self._protected_snap_files:
            raise CorruptStoreError(f"Refusing to delete protected snapshot {sname}")
        src = f"{self.store_dir}/snapshots/{sname}"
        if not self.fs.is_file(src):
            return
        trashed = f"{self.store_dir}/snapshots/.trash/{sname}"
        self.fs.rename(src, trashed, actor=self.actor)
        self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor)
        self.fs.unlink(trashed, actor=self.actor)
        self.fs.sync_dir(f"{self.store_dir}/snapshots/.trash", actor=self.actor)

    def _enumerate_abandoned_tmp_files(self) -> list[str]:
        found: list[str] = []
        dir_specs: list[tuple[str, str, tuple[str, ...]]] = [
            (f"{self.store_dir}/commits", "commits/", (".tmp-",)),
            (f"{self.store_dir}/snapshots", "snapshots/", (".tmp-",)),
            (f"{self.store_dir}/inbox", "inbox/", (".tmp-",)),
            (f"{self.store_dir}/blobs", "blobs/", (".tmp-",)),
            (
                self.store_dir,
                "",
                ("init.intent.json.tmp.", "fsqlite.json.tmp.", "data.sqlite.tmp."),
            ),
        ]
        for sub_dir, rel_prefix, prefixes in dir_specs:
            if not self.fs.is_dir(sub_dir):
                continue
            for fname in self.fs.listdir(sub_dir):
                if any(fname.startswith(p) for p in prefixes) and self.fs.is_file(
                    f"{sub_dir}/{fname}"
                ):
                    found.append(f"{rel_prefix}{fname}")
        return sorted(found)

    def step(self) -> bool:
        if self.done:
            return False

        try:
            if self.next_step_name == "acquire_lock":
                if self.retain < 1:
                    self._finish(
                        ErrorOutcome("INVALID_ARGUMENT", "InvalidArgumentError", "retain must be >= 1")
                    )
                    return False
                if not self.dry_run and not self.quiescent:
                    self._finish(
                        ErrorOutcome(
                            "QUIESCENCE_REQUIRED",
                            "QuiescenceRequiredError",
                            "Destructive gc requires quiescent=True",
                        )
                    )
                    return False
                # E6: Shared-mount prerequisite for destructive GC.
                if (
                    not self.dry_run
                    and not self.fs.local_locks
                    and not self.fs.coherent_mount_profile
                    and not self.bug_mode.skip_read_latest_freshness_guard
                ):
                    self._finish(
                        ErrorOutcome(
                            "NON_LOCAL_MOUNT",
                            "NonLocalMountError",
                            "Destructive GC on shared mount requires a qualified coherent mount profile",
                        )
                    )
                    return False

                self._lock = DirLockSession(
                    self.fs,
                    self.procs,
                    self.identity,
                    token=f"gc-{self.actor}",
                    store_dir=self.store_dir,
                    lock_name="gc",
                )
                lock_out = self._lock.run()
                if not isinstance(lock_out, Ack):
                    self._lock = None
                    self._finish(lock_out)
                    return False
                self.next_step_name = "phase1_preflight"
                return True

            if self.next_step_name == "phase1_preflight":
                desc = self.fs.read_json(f"{self.store_dir}/fsqlite.json")
                sid = desc["store_id"]
                self._blobs_mode = desc["blobs_mode"]
                # E6: read_latest freshness discovery before inspecting 1..H receipts.
                freshness: Literal["cached", "read_latest"] = (
                    "cached" if self.bug_mode.skip_read_latest_freshness_guard else "read_latest"
                )
                head, _ = resolve_head(self.fs, self.store_dir, freshness=freshness)
                if head < 1:
                    raise CorruptStoreError("Missing HEAD generation")
                self._head = head

                # A2 & E6: Strictly validate EVERY receipt 1..H (schema, slot, exact derived
                # snapshot binding, parent_snapshot chain, store_id, and uniqueness) BEFORE mutation!
                self._receipts_by_gen = {}
                self._referenced_snap_files = set()
                prev_snap: str | None = None
                for g in range(1, head + 1):
                    mpath = f"{self.store_dir}/commits/{gen_str(g)}.json"
                    if not self.fs.is_file(mpath):
                        raise CorruptStoreError(
                            f"Gap in commits/1..{head} receipt inventory: missing {mpath}"
                        )
                    m = validate_commit_receipt(
                        self.fs.read_json(mpath),
                        expected_version=g,
                        expected_store_id=sid,
                        expected_parent_snapshot=prev_snap,
                        check_parent_snapshot=True,
                    )
                    sname = m["snapshot"]
                    if sname in self._referenced_snap_files:
                        raise CorruptStoreError(
                            f"Duplicate/aliased snapshot reference across receipts: {sname}"
                        )
                    self._receipts_by_gen[g] = m
                    self._referenced_snap_files.add(sname)
                    prev_snap = sname

                # Mandatory durable-receipt directory barrier before any deletion.
                if not self.bug_mode.skip_head_sync_before_delete:
                    self.fs.sync_dir(f"{self.store_dir}/commits", actor=self.actor)
                    self.fs.sync_dir(f"{self.store_dir}/snapshots", actor=self.actor)

                self._min_protected = max(1, head - self.retain + 1)
                # E4 standalone blob-sweep invariant: when NOT retiring excluded snapshots,
                # preflight and mark EVERY still-present committed snapshot in 1..H!
                retained_window = (
                    range(self._min_protected, head + 1)
                    if self.retire_snapshots
                    else range(1, head + 1)
                )

                # A2: Independently derive protected snapshot set (HEAD mandatory + still-present
                # historical snapshots in retained window).
                self._protected_snap_files = {self._receipts_by_gen[head]["snapshot"]}
                # A6, E4 & E8: Verify HEAD H (mandatory; missing H is ALWAYS corrupt) plus every
                # still-present historical snapshot in the retained window (treating absent < H
                # with intact receipt as legally reclaimed) AND validate fsqlite_blob_refs AND
                # every registered (table, column) target across ALL retained DBs BEFORE deleting!
                self._retained_dbs = []
                for g in retained_window:
                    snap_name = self._receipts_by_gen[g]["snapshot"]
                    snap_path = f"{self.store_dir}/snapshots/{snap_name}"
                    if (
                        g < head
                        and not self.fs.is_file(snap_path)
                        and not self.bug_mode.require_all_window_snapshots_present
                    ):
                        continue
                    self._protected_snap_files.add(snap_name)
                    if self.bug_mode.skip_protected_checksum_check:
                        raw = self.fs.read_file(snap_path)
                        try:
                            db = json.loads(raw.decode("utf-8"))
                        except Exception:
                            db = {
                                "fsqlite_blob_refs": {
                                    "registry_version": 1,
                                    "columns": [["docs", "blob_sha256"]],
                                },
                                "tables": {"docs": {"columns": ["id", "blob_sha256"], "rows": []}},
                            }
                    else:
                        _, db = verify_snapshot_entry(
                            self.fs,
                            self.store_dir,
                            g,
                            expected_store_id=sid,
                            expected_blobs_mode=self._blobs_mode,
                        )
                    if self._blobs_mode == "cas":
                        validate_blob_refs_registry(db)
                    self._retained_dbs.append(db)

                self.next_step_name = "phase2_compute_live_blobs"
                return True

            if self.next_step_name == "phase2_compute_live_blobs":
                # A6: Compute live CAS blob mark set directly from validated (table, column) rows!
                live_hashes: set[str] = set()
                if self._blobs_mode == "cas":
                    for db in self._retained_dbs:
                        live_hashes.update(extract_live_blob_refs(db))

                # Excluded historical snapshots < min_protected (only when retiring snapshots).
                self._reclaim_snaps = []
                if self.retire_snapshots:
                    for g in range(1, self._min_protected):
                        sname = self._receipts_by_gen[g]["snapshot"]
                        if self.fs.is_file(f"{self.store_dir}/snapshots/{sname}"):
                            self._reclaim_snaps.append(sname)

                # Final-name orphans not referenced by any receipt in verified 1..H.
                self._reclaim_orphans = []
                if self.retire_snapshots and self.fs.is_dir(f"{self.store_dir}/snapshots"):
                    for fname in self.fs.listdir(f"{self.store_dir}/snapshots"):
                        if SNAP_RE.match(fname) and fname not in self._referenced_snap_files:
                            self._reclaim_orphans.append(fname)

                # A2: Assert deletion candidates are STRICTLY DISJOINT from protected snapshots!
                candidate_deletions = set(self._reclaim_snaps) | set(self._reclaim_orphans)
                overlap = candidate_deletions & self._protected_snap_files
                if overlap:
                    raise CorruptStoreError(
                        f"GC deletion candidates overlap protected snapshots: {sorted(overlap)}"
                    )

                # Unreferenced CAS blobs.
                self._reclaim_blobs = []
                if self._blobs_mode == "cas" and self.fs.is_dir(f"{self.store_dir}/blobs/cas"):
                    for shard in self.fs.listdir(f"{self.store_dir}/blobs/cas"):
                        if not SHARD_RE.match(shard):
                            continue
                        shard_dir = f"{self.store_dir}/blobs/cas/{shard}"
                        if not self.fs.is_dir(shard_dir):
                            continue
                        for bname in self.fs.listdir(shard_dir):
                            if HEX64_RE.match(bname) and bname not in live_hashes:
                                self._reclaim_blobs.append((shard, bname))

                self._abandoned_tmp_files = self._enumerate_abandoned_tmp_files()
                self._abandoned_lock_tmps = [
                    e
                    for e in self.fs.listdir(f"{self.store_dir}/locks")
                    if e.startswith(".tmp-") and self.fs.is_dir(f"{self.store_dir}/locks/{e}")
                ]

                if self.dry_run:
                    self._finish(
                        Ack(
                            version=self._head,
                            value={
                                "dry_run": True,
                                "quiescent": self.quiescent,
                                "retain": self.retain,
                                "reclaim_snaps": list(self._reclaim_snaps),
                                "reclaim_orphans": list(self._reclaim_orphans),
                                "reclaim_blobs": [b for _, b in self._reclaim_blobs],
                                "abandoned_tmp_files": list(self._abandoned_tmp_files),
                                "abandoned_lock_tmps": list(self._abandoned_lock_tmps),
                            },
                        )
                    )
                    return False

                self.next_step_name = (
                    "phase4_sweep_blobs"
                    if self.bug_mode.sweep_blobs_before_retiring_snapshots
                    else "phase3_retire_snapshots"
                )
                return True

            if self.next_step_name == "phase3_retire_snapshots":
                # E4 Phase 3: Durably retire excluded snapshots and final-name orphans
                # strictly BEFORE Phase 4 sweeps blobs/cas/!
                if self._reclaim_snaps or self._reclaim_orphans:
                    self.fs.ensure_dir(f"{self.store_dir}/snapshots/.trash", actor=self.actor)
                    for sname in self._reclaim_snaps:
                        self._retire_snapshot_file(sname)
                    for oname in self._reclaim_orphans:
                        self._retire_snapshot_file(oname)

                if self.bug_mode.sweep_blobs_before_retiring_snapshots:
                    self._finish(
                        Ack(
                            version=self._head,
                            value={
                                "dry_run": False,
                                "quiescent": True,
                                "retain": self.retain,
                                "reclaimed_snaps": list(self._reclaim_snaps),
                                "reclaimed_orphans": list(self._reclaim_orphans),
                                "reclaimed_blobs": [b for _, b in self._reclaim_blobs],
                                "cleaned_tmp_files": list(self._abandoned_tmp_files),
                                "cleaned_lock_tmps": list(self._abandoned_lock_tmps),
                            },
                        )
                    )
                    return False

                self.next_step_name = "phase4_sweep_blobs"
                return True

            if self.next_step_name == "phase4_sweep_blobs":
                # E4 Phase 4: Sweep unreferenced blobs/cas/ and abandoned staging artifacts.
                if self._blobs_mode == "cas":
                    self.fs.ensure_dir(f"{self.store_dir}/blobs/.trash", actor=self.actor)
                    for shard, bname in self._reclaim_blobs:
                        src = f"{self.store_dir}/blobs/cas/{shard}/{bname}"
                        trashed = f"{self.store_dir}/blobs/.trash/{bname}-{self.actor}"
                        self.fs.rename(src, trashed, actor=self.actor)
                        self.fs.sync_dir(f"{self.store_dir}/blobs/cas/{shard}", actor=self.actor)
                        self.fs.unlink(trashed, actor=self.actor)
                        self.fs.sync_dir(f"{self.store_dir}/blobs/.trash", actor=self.actor)
                    for e in self.fs.listdir(f"{self.store_dir}/blobs"):
                        if e.startswith(".tmp-") and self.fs.is_file(f"{self.store_dir}/blobs/{e}"):
                            self.fs.unlink(f"{self.store_dir}/blobs/{e}", actor=self.actor)
                    self.fs.sync_dir(f"{self.store_dir}/blobs", actor=self.actor)

                # Clean abandoned *.tmp-* / *.tmp.* staging files across commits/, snapshots/, inbox/, and <store_dir>.
                for sub_dir, prefixes in (
                    (f"{self.store_dir}/commits", (".tmp-",)),
                    (f"{self.store_dir}/snapshots", (".tmp-",)),
                    (f"{self.store_dir}/inbox", (".tmp-",)),
                    (
                        self.store_dir,
                        ("init.intent.json.tmp.", "fsqlite.json.tmp.", "data.sqlite.tmp."),
                    ),
                ):
                    if not self.fs.is_dir(sub_dir):
                        continue
                    removed_any = False
                    for fname in self.fs.listdir(sub_dir):
                        if any(fname.startswith(p) for p in prefixes) and self.fs.is_file(
                            f"{sub_dir}/{fname}"
                        ):
                            self.fs.unlink(f"{sub_dir}/{fname}", actor=self.actor)
                            removed_any = True
                    if removed_any and not (
                        self.bug_mode.skip_head_sync_before_delete
                        and sub_dir.endswith("/commits")
                    ):
                        self.fs.sync_dir(sub_dir, actor=self.actor)

                # Clean abandoned locks/.tmp-<token>/ safely (unlink owner file + rmdir + sync_dir).
                for tmp_name in self._abandoned_lock_tmps:
                    tdir = f"{self.store_dir}/locks/{tmp_name}"
                    if self.fs.is_dir(tdir):
                        for child in self.fs.listdir(tdir):
                            self.fs.unlink(f"{tdir}/{child}", actor=self.actor)
                        self.fs.rmdir(tdir, actor=self.actor)
                if self._abandoned_lock_tmps:
                    self.fs.sync_dir(f"{self.store_dir}/locks", actor=self.actor)

                if self.bug_mode.sweep_blobs_before_retiring_snapshots:
                    self.next_step_name = "phase3_retire_snapshots"
                    return True

                self._finish(
                    Ack(
                        version=self._head,
                        value={
                            "dry_run": False,
                            "quiescent": True,
                            "retain": self.retain,
                            "reclaimed_snaps": list(self._reclaim_snaps),
                            "reclaimed_orphans": list(self._reclaim_orphans),
                            "reclaimed_blobs": [b for _, b in self._reclaim_blobs],
                            "cleaned_tmp_files": list(self._abandoned_tmp_files),
                            "cleaned_lock_tmps": list(self._abandoned_lock_tmps),
                        },
                    )
                )
                return False

            raise AssertionError(f"Unknown QuiescentGCSession step: {self.next_step_name}")
        except CorruptStoreError as err:
            self._finish(ErrorOutcome(err.code, "CorruptStoreError", str(err)))
            return False
        except IoError as err:
            self._finish(ErrorOutcome(err.code, "IoError", str(err)))
            return False

    def run(self) -> Outcome:
        while not self.done:
            self.step()
        assert self.outcome is not None
        return self.outcome


def run_quiescent_gc(
    fs: CrashableFS,
    procs: ProcessTable,
    identity: ProcessIdentity,
    *,
    store_dir: str = "/store",
    dry_run: bool = True,
    quiescent: bool = False,
    retain: int = 2,
    retire_snapshots: bool = True,
    actor: str = "gc",
    bug_mode: GCFaultMode | None = None,
) -> Outcome:
    """Execute f2.0 unified 4-phase quiescent snapshot + CasBlobs + lock-staging GC."""
    return QuiescentGCSession(
        fs,
        procs,
        identity,
        store_dir=store_dir,
        dry_run=dry_run,
        quiescent=quiescent,
        retain=retain,
        retire_snapshots=retire_snapshots,
        actor=actor,
        bug_mode=bug_mode,
    ).run()


def cli_gc_run(
    fs: CrashableFS,
    procs: ProcessTable,
    identity: ProcessIdentity,
    *,
    apply: bool = False,
    dry_run: bool = False,
    quiescent: bool = False,
    retain: int = 2,
    store_dir: str = "/store",
    actor: str = "gc-cli",
    bug_mode: GCFaultMode | None = None,
) -> Outcome:
    """Execute the unified CLI ``gc`` flag matrix (E7) against ``QuiescentGCSession``."""
    try:
        eff_dry_run, eff_quiescent, eff_retain = resolve_cli_gc_flags(
            apply=apply,
            dry_run=dry_run,
            quiescent=quiescent,
            retain=retain,
        )
    except InvalidArgumentError as err:
        out = ErrorOutcome(err.code, "InvalidArgumentError", str(err))
        fs.record_ack(actor, "GC", out)
        return out
    return run_quiescent_gc(
        fs,
        procs,
        identity,
        store_dir=store_dir,
        dry_run=eff_dry_run,
        quiescent=eff_quiescent,
        retain=eff_retain,
        actor=actor,
        bug_mode=bug_mode,
    )


def assert_cas_pointers_durable_across_crashes(
    fs: CrashableFS,
    *,
    store_dir: str = "/store",
    expected_blobs: dict[str, bytes] | None = None,
    allow_reclaimed_historical: bool = False,
) -> int:
    """Verify every committed SQLite blob pointer resolves to durable bytes matching H."""
    variants = fs.crash_variants()
    for variant in variants:
        head, _ = assert_snapshot_store_invariants(
            variant,
            store_dir=store_dir,
            allow_reclaimed_historical=allow_reclaimed_historical,
        )
        desc = variant.read_json(f"{store_dir}/fsqlite.json")
        # Check every present snapshot (including HEAD).
        for g in range(1, head + 1):
            m = variant.read_json(f"{store_dir}/commits/{gen_str(g)}.json")
            spath = f"{store_dir}/snapshots/{m['snapshot']}"
            if not variant.is_file(spath):
                continue
            db = decode_db(variant.read_file(spath))
            if desc["blobs_mode"] != "cas":
                continue
            for h in extract_live_blob_refs(db):
                bpath = f"{store_dir}/blobs/cas/{h[:2]}/{h}"
                if not variant.is_file(bpath):
                    raise AssertionError(
                        f"Dangling CAS blob pointer after crash: gen={g}, hash={h}"
                    )
                raw = variant.read_file(bpath)
                if sha256_hex(raw) != h:
                    raise AssertionError(
                        f"Corrupt CAS blob bytes after crash: gen={g}, hash={h}, got={sha256_hex(raw)}"
                    )
                if expected_blobs is not None and h in expected_blobs and raw != expected_blobs[h]:
                    raise AssertionError(f"CAS blob payload mismatch for {h}")
    return len(variants)
