#!/usr/bin/env python3
"""Universal black-box conformance corpus validator and CLI runner for fsqlite f2.0.

Pure Python standard library (>= 3.11), zero third-party dependencies.

CLI usage:
    python3 conformance/runner.py --self-check [--json]
    python3 conformance/runner.py --cli <cmd...> [--suite strict-json|recognition|fsinspect|cli|all]
                                  [--skip-permission-bits] [--json]

Importable API:
    load_manifest(conformance_dir=None)
    normalize_value(value, *, root_dir=None, store_dir=None, normalization_spec=None, ...)
    self_check(conformance_dir=None)
    run_cli_conformance(cli_cmd, *, suite="all", conformance_dir=None, skip_permission_bits=False)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Normative f2.0 constants (docs/format-spec.md)
# ---------------------------------------------------------------------------

DEFAULT_CONFORMANCE_DIR = Path(__file__).resolve().parent

FORMAT_VERSION = "f2.0"
APP_ID = 1179865420  # 0x4653514C ("FSQL")
DESCRIPTOR_MAX_BYTES = 65536  # 64 KiB
MANIFEST_MAX_BYTES = 16384  # 16 KiB
INBOX_MAX_BYTES = 1048576  # 1 MiB
SAFE_INT_MIN = -9007199254740991  # -(2^53 - 1) (E10)
SAFE_INT_MAX = 9007199254740991  # +(2^53 - 1) (E10)
REQUIRED_REVIEW_E_REFS: frozenset[str] = frozenset(f"E{i}" for i in range(1, 15))

REQUIRED_EXIT_CODES: frozenset[int] = frozenset({0, 1, 2, 3, 4})

RECOGNITION_STATE_EXIT_CODES: dict[str, int] = {
    "healthy": 0,
    "in-flight": 2,
    "corrupt": 3,
    "not-a-store": 4,
    "invalid": 4,
    "unsupported": 4,
}

# Normative Error Taxonomy (16 core typed errors + 4 recognition envelope errors).
NORMATIVE_CORE_ERRORS: dict[str, tuple[str, int]] = {
    "NON_LOCAL_MOUNT": ("NonLocalMountError", 1),
    "NEWER_SCHEMA": ("NewerSchemaError", 1),
    "STORE_ALREADY_EXISTS": ("StoreAlreadyExistsError", 1),
    "STORE_CONFIG_CONFLICT": ("StoreConfigConflictError", 1),
    "UNSUPPORTED_SQLITE_VERSION": ("UnsupportedSqliteVersionError", 1),
    "WRITE_CONFLICT": ("WriteConflictError", 1),
    "COMMIT_OUTCOME_UNKNOWN": ("CommitOutcomeUnknownError", 1),
    "TRANSACTION_ABORTED": ("TransactionAbortedError", 1),
    "READ_ONLY_TRANSACTION": ("ReadOnlyTransactionError", 1),
    "QUIESCENCE_REQUIRED": ("QuiescenceRequiredError", 1),
    "GUEST_READ_REQUIRES_EXPORT": ("GuestReadRequiresExportError", 1),
    "LOCK_TIMEOUT": ("LockTimeoutError", 1),
    "HANDLE_OWNERSHIP_VIOLATION": ("HandleOwnershipError", 1),
    "INVALID_ARGUMENT": ("InvalidArgumentError", 1),
    "IO_ERROR": ("IoError", 1),
    "CORRUPT_STORE": ("CorruptStoreError", 3),
}

NORMATIVE_RECOGNITION_ERRORS: dict[str, tuple[str, int]] = {
    "STORE_IN_FLIGHT": ("StoreInFlightError", 2),
    "NOT_A_STORE": ("NotAStoreError", 4),
    "INVALID_DESCRIPTOR": ("InvalidDescriptorError", 4),
    "UNSUPPORTED_FORMAT": ("UnsupportedFormatError", 4),
}

ALL_NORMATIVE_ERRORS: dict[str, tuple[str, int]] = {
    **NORMATIVE_CORE_ERRORS,
    **NORMATIVE_RECOGNITION_ERRORS,
}

STORE_ENVELOPE_REQUIRED_KEYS: tuple[str, ...] = (
    "ok",
    "state",
    "depth",
    "path",
    "effective_path",
    "relocated",
    "sharing_scope",
    "descriptor",
    "checks",
    "error",
)

CHECKS_REQUIRED_KEYS: tuple[str, ...] = (
    "verified_checksums",
    "verified_sqlite_integrity",
    "verified_blobs",
    "foreign_key_violations",
    "present_snapshots",
    "reclaimed_snapshots",
)

DESCRIPTOR_REQUIRED_KEYS: tuple[str, ...] = (
    "format",
    "store_id",
    "engine",
    "durability",
    "blobs_mode",
    "app_id",
    "created_at",
)

ERROR_OBJECT_REQUIRED_KEYS: tuple[str, ...] = (
    "code",
    "name",
    "message",
    "details",
)

FSINSPECT_REQUIRED_KEYS: tuple[str, ...] = (
    "ok",
    "path",
    "resolved_ancestor",
    "path_exists",
    "mount",
    "relocation",
    "store",
    "error",
)

MOUNT_REQUIRED_KEYS: tuple[str, ...] = (
    "fstype",
    "local_locks",
    "persistent",
    "mount_point",
    "resolution_method",
)

RELOCATION_REQUIRED_KEYS: tuple[str, ...] = (
    "would_relocate_wal_cache",
    "effective_path",
    "reloc_hash",
    "sharing_scope",
)

VALID_ENGINES: frozenset[str] = frozenset({"wal", "snapshot"})
VALID_DURABILITIES: frozenset[str] = frozenset({"authoritative", "cache"})
VALID_BLOBS_MODES: frozenset[str] = frozenset({"none", "cache", "cas", "projection"})
VALID_SHARING_SCOPES: frozenset[str] = frozenset(
    {"shared-local", "process-private-disk", "process-memory"}
)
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
VALID_PID_START_UNITS: frozenset[str] = frozenset({"linux_jiffies", "darwin_epoch_us"})
VALID_SUITES: tuple[str, ...] = ("strict-json", "recognition", "fsinspect", "cli", "all")

UUID4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
UUID4_EMBEDDED_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
)
UUID_ANY_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
TIMESTAMP_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$")
SQLITE_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+([-.+][0-9A-Za-z.-]+)?$")
RELOC_HASH_RE = re.compile(r"^[0-9a-f]{32}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DECIMAL_APP_ID_RE = re.compile(
    r'"app_id"\s*:\s*-?(?:0|[1-9][0-9]*)\.[0-9]+(?:\s*[,}])'
)
EXPONENT_APP_ID_RE = re.compile(
    r'"app_id"\s*:\s*-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?[eE][+-]?[0-9]+(?:\s*[,}])'
)
MOUNTINFO_MAJOR_MINOR_RE = re.compile(r"^\d+:\d+$")
MOUNTINFO_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
MOUNTINFO_BAD_ESCAPE_RE = re.compile(r"\\(?![0-7]{3})")

DEFAULT_NEVER_NORMALIZE_FIELDS: frozenset[str] = frozenset(
    {
        "exit_code",
        "ok",
        "state",
        "depth",
        "relocated",
        "sharing_scope",
        "descriptor.format",
        "descriptor.engine",
        "descriptor.durability",
        "descriptor.blobs_mode",
        "descriptor.app_id",
        "checks.verified_checksums",
        "checks.verified_sqlite_integrity",
        "checks.verified_blobs",
        "checks.foreign_key_violations",
        "checks.present_snapshots",
        "checks.reclaimed_snapshots",
        "error.code",
        "error.name",
        "error.details.format",
        "error.details.version",
        "mount.local_locks",
        "mount.persistent",
        "relocation.would_relocate_wal_cache",
        "compact.checkpoint_complete",
        "compact.vacuum_state",
        "gc.dry_run",
        "gc.quiescent",
        "gc.retain",
        "gc.deleted_snapshots",
        "gc.deleted_orphans",
        "gc.deleted_blobs",
        "gc.deleted_staging",
        "seal.export_scope",
        "seal.has_external_blobs",
        "pid_start_unit",
    }
)

DEFAULT_UUID_FIELDS: frozenset[str] = frozenset(
    {
        "descriptor.store_id",
        "revision.epoch",
        "error.details.attempt_id",
        "locks[].token",
        "store_id",
        "attempt_id",
        "epoch",
        "token",
    }
)

DEFAULT_TIMESTAMP_FIELDS: frozenset[str] = frozenset(
    {
        "descriptor.created_at",
        "created_at",
        "heartbeat_at",
        "applied_at",
        "indexed_at",
    }
)

DEFAULT_PATH_FIELDS: frozenset[str] = frozenset(
    {
        "path",
        "effective_path",
        "resolved_ancestor",
        "relocation.effective_path",
        "mount.mount_point",
        "seal.dest",
    }
)

NON_LOCAL_MOUNT_FSTYPES: frozenset[str] = frozenset(
    {
        "nfs",
        "nfs4",
        "smbfs",
        "cifs",
        "afpfs",
        "webdav",
        "fuse",
        "fuseblk",
        "macfuse",
        "osxfuse",
        "fusefs",
        "virtiofs",
        "9p",
        "sshfs",
        "autofs",
        "overlay",
        "unknown",
    }
)

VOLATILE_MOUNT_FSTYPES: frozenset[str] = frozenset(
    {"tmpfs", "ramfs", "devtmpfs", "devfs"}
)

LOCAL_PERSISTENT_MOUNT_FSTYPES: frozenset[str] = frozenset(
    {"ext2", "ext3", "ext4", "xfs", "btrfs", "apfs", "hfs", "zfs", "f2fs", "jfs", "ufs"}
)

PERSISTENT_SHARED_MOUNT_FSTYPES: frozenset[str] = frozenset(
    {"nfs", "nfs4", "smbfs", "cifs", "afpfs"}
)

# ---------------------------------------------------------------------------
# Exceptions & Data Classes
# ---------------------------------------------------------------------------


class ConformanceError(Exception):
    """Base error raised by the conformance runner."""


class StrictJsonError(ConformanceError):
    """Raised when a JSON artifact violates f2.0 strict JSON acceptance rules."""


class NormalizationError(ConformanceError):
    """Raised when a dynamic field fails structural validation before normalization."""


@dataclass(frozen=True)
class MountInfoEntry:
    """Parsed entry from a Linux /proc/self/mountinfo file."""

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
    line_number: int


@dataclass(frozen=True)
class SelfCheckResult:
    """Structured result from validating the conformance/ corpus on disk."""

    ok: bool
    conformance_dir: Path
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "conformance_dir": str(self.conformance_dir),
            "counts": dict(self.counts),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class CaseResult:
    """Outcome of executing one black-box CLI conformance vector."""

    suite: str
    case_id: str
    command: list[str]
    passed: bool
    skipped: bool = False
    skip_reason: str | None = None
    expected_exit_code: int | None = None
    actual_exit_code: int | None = None
    diffs: list[str] = field(default_factory=list)
    normalized_output: Any = None
    stderr: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.suite,
            "case_id": self.case_id,
            "command": list(self.command),
            "passed": self.passed,
            "skipped": self.skipped,
            "skip_reason": self.skip_reason,
            "expected_exit_code": self.expected_exit_code,
            "actual_exit_code": self.actual_exit_code,
            "diffs": list(self.diffs),
            "normalized_output": self.normalized_output,
            "stderr": self.stderr,
        }


@dataclass(frozen=True)
class ConformanceRunResult:
    """Aggregate result of running black-box CLI conformance suites."""

    ok: bool
    cli: list[str]
    suite: str
    passed: int
    failed: int
    skipped: int
    results: list[CaseResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "cli": list(self.cli),
            "suite": self.suite,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "results": [r.to_dict() for r in self.results],
        }


# ---------------------------------------------------------------------------
# Strict JSON Helpers
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise StrictJsonError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def parse_json_strict_text(text: str, *, source: str = "<input>") -> Any:
    """Parse JSON text strictly (no BOM, no duplicate object keys)."""
    if text.startswith("\ufeff"):
        raise StrictJsonError(f"{source}: unexpected UTF-8 BOM")
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except StrictJsonError as exc:
        raise StrictJsonError(f"{source}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise StrictJsonError(f"{source}: invalid JSON: {exc}") from exc


def load_json_strict(path: Path) -> Any:
    """Load a UTF-8 JSON file strictly (no BOM, valid UTF-8, no duplicate keys)."""
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise StrictJsonError(f"{path}: unexpected UTF-8 BOM")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJsonError(f"{path}: invalid UTF-8: {exc}") from exc
    return parse_json_strict_text(text, source=str(path))


def _resolve_conformance_dir(conformance_dir: Path | str | None) -> Path:
    if conformance_dir is None:
        return DEFAULT_CONFORMANCE_DIR
    return Path(conformance_dir).resolve()


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_within_dir(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _has_duplicate_key_in_raw_json(raw: bytes, target_key: str) -> bool:
    """Return True if raw JSON bytes contain any object with >=2 occurrences of target_key."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    found = False

    def _hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        nonlocal found
        seen = 0
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k == target_key:
                seen += 1
            out[k] = v
        if seen >= 2:
            found = True
        return out

    try:
        json.loads(text, object_pairs_hook=_hook)
    except json.JSONDecodeError:
        return False
    return found


# ---------------------------------------------------------------------------
# Public API #1: load_manifest
# ---------------------------------------------------------------------------


def load_manifest(conformance_dir: Path | str | None = None) -> dict[str, Any]:
    """Load and structurally validate conformance/manifest.json."""
    root = _resolve_conformance_dir(conformance_dir)
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing conformance manifest: {manifest_path}")
    data = load_json_strict(manifest_path)
    if not isinstance(data, dict):
        raise ConformanceError(f"{manifest_path}: root must be a JSON object")
    return data


# ---------------------------------------------------------------------------
# Linux /proc/self/mountinfo Parser & Visible Topology Resolver
# ---------------------------------------------------------------------------


def unescape_mountinfo_field(raw: str) -> str:
    """Unescape Linux mountinfo octal sequences (e.g., \\040, \\011, \\012, \\134)."""
    if MOUNTINFO_BAD_ESCAPE_RE.search(raw):
        raise ValueError(f"invalid escape sequence in mountinfo field: {raw!r}")
    return MOUNTINFO_OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def parse_mountinfo(text: str, *, source: str = "<mountinfo>") -> list[MountInfoEntry]:
    """Parse Linux /proc/self/mountinfo text strictly."""
    entries: list[MountInfoEntry] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        sep_idx = raw_line.find(" - ")
        if sep_idx == -1:
            raise ValueError(f"{source}:{line_no}: missing ' - ' separator")
        left_part = raw_line[:sep_idx].strip()
        right_part = raw_line[sep_idx + 3 :].strip()
        left_fields = left_part.split(" ")
        right_fields = right_part.split(" ")
        if len(left_fields) < 6:
            raise ValueError(
                f"{source}:{line_no}: expected >= 6 pre-separator fields, got {len(left_fields)}"
            )
        if len(right_fields) < 3:
            raise ValueError(
                f"{source}:{line_no}: expected >= 3 post-separator fields, got {len(right_fields)}"
            )
        try:
            mount_id = int(left_fields[0])
            parent_id = int(left_fields[1])
        except ValueError as exc:
            raise ValueError(
                f"{source}:{line_no}: mount_id/parent_id must be integers"
            ) from exc
        major_minor = left_fields[2]
        if not MOUNTINFO_MAJOR_MINOR_RE.match(major_minor):
            raise ValueError(
                f"{source}:{line_no}: invalid major:minor field {major_minor!r}"
            )
        root_field = unescape_mountinfo_field(left_fields[3])
        mount_point = unescape_mountinfo_field(left_fields[4])
        if not mount_point.startswith("/"):
            raise ValueError(
                f"{source}:{line_no}: mount_point must start with '/', got {mount_point!r}"
            )
        mount_options = left_fields[5]
        optional_fields = tuple(f for f in left_fields[6:] if f)
        fstype = unescape_mountinfo_field(right_fields[0])
        mount_source = unescape_mountinfo_field(right_fields[1])
        super_options = " ".join(right_fields[2:])
        entries.append(
            MountInfoEntry(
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
                line_number=line_no,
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


def resolve_mount_topology(
    entries: Sequence[MountInfoEntry],
    target_path: str,
) -> MountInfoEntry | None:
    """Resolve the effective visible mount for target_path from mountinfo parent-ID topology.

    Implements docs/format-spec.md visible mount-tree traversal:
    at every mount node, first follow same-mount-point child over-mounts to the
    topmost stacked mount (which shadows deeper submounts attached to shadowed
    mounts) before descending component-by-component into the shallowest visible
    child mount point matching target_path.
    """
    if not entries:
        return None
    target = _normalize_posix_path(target_path)
    by_id: dict[int, MountInfoEntry] = {e.mount_id: e for e in entries}
    children: dict[int, list[MountInfoEntry]] = {}
    roots: list[MountInfoEntry] = []
    for entry in entries:
        if entry.parent_id == entry.mount_id or entry.parent_id not in by_id:
            roots.append(entry)
        else:
            children.setdefault(entry.parent_id, []).append(entry)

    # Start from the root mount matching target (shallowest root, topmost if stacked).
    matching_roots = [r for r in roots if _is_path_prefix(r.mount_point, target)]
    if not matching_roots:
        return None
    min_root_depth = min(_path_component_count(r.mount_point) for r in matching_roots)
    current = [
        r for r in matching_roots if _path_component_count(r.mount_point) == min_root_depth
    ][-1]

    visited: set[int] = set()
    while True:
        # Advance across same-mount-point child over-mounts first.
        while True:
            visited.add(current.mount_id)
            cur_mp = _normalize_posix_path(current.mount_point)
            same_mp_children = [
                c
                for c in children.get(current.mount_id, [])
                if _normalize_posix_path(c.mount_point) == cur_mp
                and c.mount_id not in visited
            ]
            if not same_mp_children:
                break
            current = same_mp_children[-1]

        cur_mp = _normalize_posix_path(current.mount_point)
        deeper_children = [
            c
            for c in children.get(current.mount_id, [])
            if _is_path_prefix(c.mount_point, target)
            and _normalize_posix_path(c.mount_point) != cur_mp
            and c.mount_id not in visited
        ]
        if not deeper_children:
            return current
        # Walk path components downward: pick the shallowest matching child mount
        # (so an over-mount at /mnt shadows a deeper sibling mount /mnt/sub attached
        # to the same parent). If multiple mounts share that shallowest mountpoint,
        # choose the last (topmost) entry.
        min_depth = min(_path_component_count(c.mount_point) for c in deeper_children)
        shallowest = [
            c for c in deeper_children if _path_component_count(c.mount_point) == min_depth
        ]
        current = shallowest[-1]


def classify_linux_fstype(fstype: str) -> tuple[bool, bool]:
    """Classify a Linux mountinfo fstype into (local_locks, persistent)."""
    fs = fstype.lower()
    if fs in LOCAL_PERSISTENT_MOUNT_FSTYPES:
        return (True, True)
    if fs in VOLATILE_MOUNT_FSTYPES:
        return (True, False)
    if fs in PERSISTENT_SHARED_MOUNT_FSTYPES:
        return (False, True)
    if fs in NON_LOCAL_MOUNT_FSTYPES:
        return (False, False)
    return (False, False)


# ---------------------------------------------------------------------------
# Public API #2: normalize_value
# ---------------------------------------------------------------------------


def _extract_normalization_config(
    spec: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Extract regexes, placeholders, and field sets from normalization.json."""
    config: dict[str, Any] = {
        "never_normalize": set(DEFAULT_NEVER_NORMALIZE_FIELDS),
        "uuid_fields": set(DEFAULT_UUID_FIELDS),
        "uuid_regex": UUID4_RE,
        "uuid_placeholder": "<UUID>",
        "uuid_template": "<UUID_{n}>",
        "timestamp_fields": set(DEFAULT_TIMESTAMP_FIELDS),
        "timestamp_regex": TIMESTAMP_UTC_RE,
        "timestamp_placeholder": "<TIMESTAMP>",
        "path_fields": set(DEFAULT_PATH_FIELDS),
        "preserve_path_literals": {":memory:"},
        "sqlite_version_fields": {"sqlite_version"},
        "sqlite_version_regex": SQLITE_VERSION_RE,
        "sqlite_version_placeholder": "<SQLITE_VERSION>",
        "reloc_hash_fields": {"relocation.reloc_hash", "reloc_hash"},
        "reloc_hash_regex": RELOC_HASH_RE,
        "reloc_hash_placeholder": "<RELOC_HASH>",
        "error_message_fields": {"error.message"},
        "error_message_placeholder": "<ERROR_MESSAGE>",
        "resolution_method_fields": {"mount.resolution_method"},
        "resolution_method_allowed": set(VALID_RESOLUTION_METHODS),
        "resolution_method_placeholder": "<RESOLUTION_METHOD>",
        "host_process_fields": {
            "host": {"type": "string", "min_length": 1, "placeholder": "<HOST>"},
            "pid": {"type": "integer", "minimum": 1, "placeholder": "<PID>"},
            "boot_id": {
                "type": ["string", "null"],
                "regex": UUID_ANY_RE,
                "placeholder": "<BOOT_ID>",
                "preserve_null": True,
            },
            "pid_namespace": {
                "type": ["string", "null"],
                "regex": re.compile(r"^[0-9]+$"),
                "placeholder": "<PID_NS>",
                "preserve_null": True,
            },
            "pid_start": {
                "type": ["integer", "null"],
                "minimum": 0,
                "placeholder": "<PID_START>",
                "preserve_null": True,
            },
            "writer_id": {
                "type": "string",
                "min_length": 1,
                "placeholder": "<WRITER_ID>",
            },
        },
        "metric_fields": {
            "db_bytes": {"type": ["integer", "null"], "minimum": 0, "placeholder": "<BYTES>"},
            "wal_bytes": {"type": ["integer", "null"], "minimum": 0, "placeholder": "<BYTES>"},
            "bytes": {"type": ["integer", "null"], "minimum": 0, "placeholder": "<BYTES>"},
            "size_bytes": {"type": ["integer", "null"], "minimum": 0, "placeholder": "<BYTES>"},
            "page_count": {"type": ["integer", "null"], "minimum": 0, "placeholder": "<PAGES>"},
            "duration_ms": {
                "type": ["integer", "number", "null"],
                "minimum": 0,
                "placeholder": "<DURATION_MS>",
            },
            "elapsed_ms": {
                "type": ["integer", "number", "null"],
                "minimum": 0,
                "placeholder": "<DURATION_MS>",
            },
        },
    }
    if not spec:
        return config

    never = spec.get("never_normalize_fields")
    if isinstance(never, list):
        config["never_normalize"] = {str(x) for x in never}

    rules = spec.get("rules")
    if not isinstance(rules, list):
        return config

    for rule in rules:
        if not isinstance(rule, Mapping):
            continue
        rid = str(rule.get("id", ""))
        if rid == "uuid-v4":
            if isinstance(rule.get("target_fields"), list):
                config["uuid_fields"] = {str(x) for x in rule["target_fields"]}
            if isinstance(rule.get("validation_regex"), str):
                config["uuid_regex"] = re.compile(rule["validation_regex"])
            if isinstance(rule.get("placeholder"), str):
                config["uuid_placeholder"] = rule["placeholder"]
            if isinstance(rule.get("positional_placeholder_template"), str):
                config["uuid_template"] = rule["positional_placeholder_template"]
        elif rid == "timestamp-utc":
            if isinstance(rule.get("target_fields"), list):
                config["timestamp_fields"] = {str(x) for x in rule["target_fields"]}
            if isinstance(rule.get("validation_regex"), str):
                config["timestamp_regex"] = re.compile(rule["validation_regex"])
            if isinstance(rule.get("placeholder"), str):
                config["timestamp_placeholder"] = rule["placeholder"]
        elif rid == "store-paths":
            if isinstance(rule.get("target_fields"), list):
                config["path_fields"] = {str(x) for x in rule["target_fields"]}
            if isinstance(rule.get("preserve_literals"), list):
                config["preserve_path_literals"] = {
                    str(x) for x in rule["preserve_literals"]
                }
        elif rid == "sqlite-version":
            if isinstance(rule.get("target_fields"), list):
                config["sqlite_version_fields"] = {str(x) for x in rule["target_fields"]}
            if isinstance(rule.get("validation_regex"), str):
                config["sqlite_version_regex"] = re.compile(rule["validation_regex"])
            if isinstance(rule.get("placeholder"), str):
                config["sqlite_version_placeholder"] = rule["placeholder"]
        elif rid == "host-and-process-tokens":
            fields_map = rule.get("fields")
            if isinstance(fields_map, Mapping):
                parsed_fields: dict[str, dict[str, Any]] = {}
                for fname, fspec in fields_map.items():
                    if not isinstance(fspec, Mapping):
                        continue
                    entry = dict(fspec)
                    if isinstance(entry.get("validation_regex"), str):
                        entry["regex"] = re.compile(entry["validation_regex"])
                    parsed_fields[str(fname)] = entry
                config["host_process_fields"] = parsed_fields
        elif rid == "relocation-hash":
            if isinstance(rule.get("target_fields"), list):
                config["reloc_hash_fields"] = {str(x) for x in rule["target_fields"]}
            if isinstance(rule.get("validation_regex"), str):
                config["reloc_hash_regex"] = re.compile(rule["validation_regex"])
            if isinstance(rule.get("placeholder"), str):
                config["reloc_hash_placeholder"] = rule["placeholder"]
        elif rid == "variable-byte-and-duration-metrics":
            fields_map = rule.get("fields")
            if isinstance(fields_map, Mapping):
                config["metric_fields"] = {
                    str(k): dict(v)
                    for k, v in fields_map.items()
                    if isinstance(v, Mapping)
                }
        elif rid == "error-message-and-diagnostics":
            if isinstance(rule.get("target_fields"), list):
                config["error_message_fields"] = {str(x) for x in rule["target_fields"]}
            if isinstance(rule.get("placeholder"), str):
                config["error_message_placeholder"] = rule["placeholder"]
        elif rid == "mount-resolution-method":
            if isinstance(rule.get("target_fields"), list):
                config["resolution_method_fields"] = {
                    str(x) for x in rule["target_fields"]
                }
            if isinstance(rule.get("allowed_values"), list):
                config["resolution_method_allowed"] = {
                    str(x) for x in rule["allowed_values"]
                }
            if isinstance(rule.get("placeholder"), str):
                config["resolution_method_placeholder"] = rule["placeholder"]

    return config


def _build_path_replacements(
    root_dir: Path | str | None,
    store_dir: Path | str | None,
) -> list[tuple[str, str]]:
    """Build prefix replacement pairs sorted longest-first (including realpath aliases)."""
    pairs: dict[str, str] = {}

    def _add(p: Path | str | None, placeholder: str) -> None:
        if p is None:
            return
        raw = str(p).replace("\\", "/").rstrip("/")
        if raw:
            pairs.setdefault(raw, placeholder)
        try:
            resolved = os.path.realpath(str(p)).replace("\\", "/").rstrip("/")
            if resolved:
                pairs.setdefault(resolved, placeholder)
        except OSError:
            pass

    # Register store_dir first so <STORE_DIR> wins over <ROOT> if equal.
    _add(store_dir, "<STORE_DIR>")
    _add(root_dir, "<ROOT>")
    return sorted(pairs.items(), key=lambda kv: len(kv[0]), reverse=True)


def _path_matches(dotted_path: str, key: str, targets: set[str]) -> bool:
    if dotted_path in targets or key in targets:
        return True
    # Normalize array indices like locks[0].token -> locks[].token
    bracket_norm = re.sub(r"\[\d+\]", "[]", dotted_path)
    return bracket_norm in targets


def normalize_value(
    value: Any,
    *,
    root_dir: Path | str | None = None,
    store_dir: Path | str | None = None,
    normalization_spec: Mapping[str, Any] | None = None,
    uuid_map: dict[str, str] | None = None,
    positional_uuids: bool = True,
    normalize_reloc_hash: bool = False,
    normalize_metrics: bool = False,
    strict_validation: bool = True,
) -> Any:
    """Validate dynamic fields structurally and normalize nondeterministic values.

    Implements conformance/schemas/normalization.json and docs/format-spec.md:
    - Preserves explicit `null` (`None`) values everywhere (`C14`).
    - Traverses object keys in deterministic sorted order for positional UUID mapping
      (`<UUID_1>`, `<UUID_2>`, ...) preserving intra-fixture identity equality.
    - Never normalizes fields listed in `never_normalize_fields` (exit_code, ok, state,
      depth, error.code, error.name, descriptor enums, checks verdicts, pid_start_unit).
    """
    cfg = _extract_normalization_config(normalization_spec)
    prefix_replacements = _build_path_replacements(root_dir, store_dir)
    local_uuid_map: dict[str, str] = {} if uuid_map is None else uuid_map

    def _map_uuid(token: str) -> str:
        if not positional_uuids:
            return str(cfg["uuid_placeholder"])
        existing = local_uuid_map.get(token)
        if existing is not None:
            return existing
        placeholder = str(cfg["uuid_template"]).format(n=len(local_uuid_map) + 1)
        local_uuid_map[token] = placeholder
        return placeholder

    def _replace_paths(text: str) -> str:
        if text in cfg["preserve_path_literals"]:
            return text
        out = text.replace("\\", "/")
        for prefix, placeholder in prefix_replacements:
            if out == prefix:
                out = placeholder
            elif out.startswith(prefix + "/"):
                out = placeholder + out[len(prefix) :]
            elif prefix in out:
                out = out.replace(prefix, placeholder)
        return out

    def _replace_embedded_uuids(text: str) -> str:
        return UUID4_EMBEDDED_RE.sub(lambda m: _map_uuid(m.group(0)), text)

    def _check_type_and_bounds(
        val: Any, fspec: Mapping[str, Any], field_path: str
    ) -> None:
        if not strict_validation:
            return
        allowed = fspec.get("type")
        allowed_list = [allowed] if isinstance(allowed, str) else list(allowed or [])
        ok_type = False
        for t in allowed_list:
            if t == "null" and val is None:
                ok_type = True
            elif t == "string" and isinstance(val, str):
                ok_type = True
            elif t == "integer" and _is_exact_int(val):
                ok_type = True
            elif (
                t == "number"
                and isinstance(val, (int, float))
                and not isinstance(val, bool)
            ):
                ok_type = True
            elif t == "boolean" and isinstance(val, bool):
                ok_type = True
        if allowed_list and not ok_type:
            raise NormalizationError(
                f"{field_path}: expected type {allowed_list}, got {type(val).__name__}"
            )
        if isinstance(val, str):
            min_len = fspec.get("min_length")
            if isinstance(min_len, int) and len(val) < min_len:
                raise NormalizationError(
                    f"{field_path}: string shorter than min_length {min_len}"
                )
            regex = fspec.get("regex")
            if isinstance(regex, re.Pattern) and not regex.match(val):
                raise NormalizationError(
                    f"{field_path}: value {val!r} does not match {regex.pattern!r}"
                )
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            minimum = fspec.get("minimum")
            if isinstance(minimum, (int, float)) and val < minimum:
                raise NormalizationError(
                    f"{field_path}: value {val} is below minimum {minimum}"
                )

    def _walk(node: Any, dotted_path: str, key: str) -> Any:
        if isinstance(node, Mapping):
            # Canonical sorted key order ensures deterministic positional UUID numbering.
            out: dict[str, Any] = {}
            for k in sorted(node.keys()):
                child_path = f"{dotted_path}.{k}" if dotted_path else str(k)
                out[k] = _walk(node[k], child_path, str(k))
            return out
        if isinstance(node, list):
            return [
                _walk(item, f"{dotted_path}[{idx}]", key)
                for idx, item in enumerate(node)
            ]
        if node is None:
            return None

        # Never normalize protected control fields.
        if _path_matches(dotted_path, key, cfg["never_normalize"]):
            return node

        # Rule 8: error.message
        if _path_matches(dotted_path, key, cfg["error_message_fields"]):
            if strict_validation and (
                not isinstance(node, str) or len(node.strip()) == 0
            ):
                raise NormalizationError(
                    f"{dotted_path}: error.message must be a non-empty string"
                )
            return str(cfg["error_message_placeholder"])

        # Rule 1: UUIDv4 target fields
        if _path_matches(dotted_path, key, cfg["uuid_fields"]):
            if not isinstance(node, str) or not cfg["uuid_regex"].match(node):
                if strict_validation:
                    raise NormalizationError(
                        f"{dotted_path}: invalid UUIDv4 value {node!r}"
                    )
                return node
            return _map_uuid(node)

        # Rule 2: RFC 3339 UTC timestamp target fields
        if _path_matches(dotted_path, key, cfg["timestamp_fields"]):
            if not isinstance(node, str) or not cfg["timestamp_regex"].match(node):
                if strict_validation:
                    raise NormalizationError(
                        f"{dotted_path}: invalid UTC RFC 3339 timestamp {node!r}"
                    )
                return node
            return str(cfg["timestamp_placeholder"])

        # Rule 3: Filesystem paths
        if _path_matches(dotted_path, key, cfg["path_fields"]):
            if isinstance(node, str):
                replaced = _replace_paths(node)
                return _replace_embedded_uuids(replaced)
            return node

        # Rule 4: SQLite version
        if _path_matches(dotted_path, key, cfg["sqlite_version_fields"]):
            if not isinstance(node, str) or not cfg["sqlite_version_regex"].match(node):
                if strict_validation:
                    raise NormalizationError(
                        f"{dotted_path}: invalid SQLite version {node!r}"
                    )
                return node
            return str(cfg["sqlite_version_placeholder"])

        # Rule 5: Host & process tokens
        if key in cfg["host_process_fields"]:
            fspec = cfg["host_process_fields"][key]
            _check_type_and_bounds(node, fspec, dotted_path)
            return str(fspec["placeholder"])

        # Rule 6: Relocation hash (always validated; normalized conditionally)
        if _path_matches(dotted_path, key, cfg["reloc_hash_fields"]):
            if not isinstance(node, str) or not cfg["reloc_hash_regex"].match(node):
                if strict_validation:
                    raise NormalizationError(
                        f"{dotted_path}: invalid 32-hex reloc_hash {node!r}"
                    )
                return node
            return (
                str(cfg["reloc_hash_placeholder"])
                if normalize_reloc_hash
                else node
            )

        # Rule 7: Variable byte / page / duration metrics
        if key in cfg["metric_fields"]:
            fspec = cfg["metric_fields"][key]
            _check_type_and_bounds(node, fspec, dotted_path)
            if normalize_metrics:
                return str(fspec["placeholder"])
            return node

        # Rule 9: Mount resolution method (validate against normative enum before normalizing, E11)
        if _path_matches(dotted_path, key, cfg["resolution_method_fields"]):
            if not isinstance(node, str) or node not in cfg["resolution_method_allowed"]:
                if strict_validation:
                    raise NormalizationError(
                        f"{dotted_path}: invalid mount.resolution_method {node!r}; "
                        f"expected one of {sorted(cfg['resolution_method_allowed'])}"
                    )
                return node
            return str(cfg["resolution_method_placeholder"])

        # Fallback for generic string fields: normalize temp root prefixes & embedded UUIDs.
        if isinstance(node, str):
            replaced = _replace_paths(node)
            if UUID4_RE.match(replaced):
                return _map_uuid(replaced)
            if TIMESTAMP_UTC_RE.match(replaced):
                return str(cfg["timestamp_placeholder"])
            return _replace_embedded_uuids(replaced)

        return node

    return _walk(value, "", "")


# ---------------------------------------------------------------------------
# Public API #3: self_check (Corpus Validation)
# ---------------------------------------------------------------------------


def _extract_error_taxonomy_codes(
    taxonomy: Mapping[str, Any],
) -> dict[str, tuple[str | None, int | None]]:
    """Extract canonical error_code -> (library_error_name, exit_code) from error-taxonomy.json."""
    found: dict[str, tuple[str | None, int | None]] = {}

    def _ingest_entry(entry: Mapping[str, Any]) -> None:
        code = entry.get("json_code") or entry.get("code") or entry.get("error_code")
        if isinstance(code, str) and code:
            name = entry.get("library_error") or entry.get("name")
            exit_code = entry.get("exit_code")
            found[code] = (
                str(name) if isinstance(name, str) else None,
                exit_code if _is_exact_int(exit_code) else None,
            )

    for section_key in ("errors", "recognition_errors", "state_errors", "taxonomy"):
        section = taxonomy.get(section_key)
        if isinstance(section, list):
            for item in section:
                if isinstance(item, Mapping):
                    _ingest_entry(item)
        elif isinstance(section, Mapping):
            for k, item in section.items():
                if isinstance(item, Mapping):
                    merged = {"code": k, **item}
                    _ingest_entry(merged)

    rec_states = taxonomy.get("recognition_states")
    if isinstance(rec_states, list):
        for item in rec_states:
            if isinstance(item, Mapping) and item.get("error_code"):
                _ingest_entry(item)

    return found


def _collect_regex_strings(
    node: Any, path: str = ""
) -> list[tuple[str, str]]:
    """Recursively locate all regex pattern fields inside a JSON schema/config."""
    regex_keys = {
        "pattern",
        "regex",
        "validation_regex",
        "validation_pattern",
        "value_pattern",
        "match_regex",
    }
    results: list[tuple[str, str]] = []
    if isinstance(node, Mapping):
        for k, v in node.items():
            child_path = f"{path}.{k}" if path else str(k)
            if k in regex_keys and isinstance(v, str):
                results.append((child_path, v))
            else:
                results.extend(_collect_regex_strings(v, child_path))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            results.extend(_collect_regex_strings(item, f"{path}[{idx}]"))
    return results


def _collect_manifest_paths(manifest: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Extract (label, relative_path) entries from manifest.json schemas & fixtures."""
    refs: list[tuple[str, str]] = []
    for section_name in ("schemas", "fixtures"):
        section = manifest.get(section_name)
        if isinstance(section, Mapping):
            for key, entry in section.items():
                if isinstance(entry, str):
                    refs.append((f"{section_name}.{key}", entry))
                elif isinstance(entry, Mapping):
                    if isinstance(entry.get("path"), str):
                        refs.append((f"{section_name}.{key}", entry["path"]))
                    for multi_key in ("files", "paths"):
                        if isinstance(entry.get(multi_key), list):
                            for idx, p in enumerate(entry[multi_key]):
                                if isinstance(p, str):
                                    refs.append(
                                        (f"{section_name}.{key}.{multi_key}[{idx}]", p)
                                    )
        elif isinstance(section, list):
            for idx, entry in enumerate(section):
                if isinstance(entry, str):
                    refs.append((f"{section_name}[{idx}]", entry))
                elif isinstance(entry, Mapping) and isinstance(entry.get("path"), str):
                    refs.append((f"{section_name}[{idx}]", entry["path"]))
    return refs


def _extract_case_list(data: Any, *candidate_keys: str) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, Mapping):
        for key in candidate_keys:
            val = data.get(key)
            if isinstance(val, list):
                return [x for x in val if isinstance(x, dict)]
    return []


def _resolve_fixture_file(
    raw_ref: str, base_dir: Path, conformance_dir: Path
) -> Path:
    """Resolve a fixture file path relative to base_dir first, then conformance_dir."""
    p = Path(raw_ref)
    if p.is_absolute():
        return p
    cand_local = base_dir / p
    if cand_local.exists():
        return cand_local
    cand_root = conformance_dir / p
    if cand_root.exists():
        return cand_root
    return cand_local


def _validate_error_taxonomy(
    taxonomy_path: Path, errors: list[str]
) -> dict[str, tuple[str | None, int | None]]:
    """Validate conformance/schemas/error-taxonomy.json completeness."""
    if not taxonomy_path.is_file():
        errors.append(f"missing schema file: {taxonomy_path}")
        return {}
    try:
        taxonomy = load_json_strict(taxonomy_path)
    except ConformanceError as exc:
        errors.append(f"error-taxonomy.json: {exc}")
        return {}
    if not isinstance(taxonomy, dict):
        errors.append("error-taxonomy.json: root must be a JSON object")
        return {}

    # 1. Check required exit codes 0-4.
    exit_codes_raw = taxonomy.get("exit_codes")
    observed_exit_codes: set[int] = set()
    if isinstance(exit_codes_raw, Mapping):
        for k in exit_codes_raw:
            try:
                observed_exit_codes.add(int(str(k)))
            except ValueError:
                errors.append(f"error-taxonomy.json: non-integer exit_codes key {k!r}")
    elif isinstance(exit_codes_raw, list):
        for item in exit_codes_raw:
            if isinstance(item, Mapping) and _is_exact_int(item.get("code")):
                observed_exit_codes.add(item["code"])
            elif _is_exact_int(item):
                observed_exit_codes.add(item)
    missing_exits = sorted(REQUIRED_EXIT_CODES - observed_exit_codes)
    if missing_exits:
        errors.append(
            f"error-taxonomy.json: missing required exit codes {missing_exits}"
        )

    # 2. Check all 6 normative recognition states.
    rec_states = taxonomy.get("recognition_states")
    observed_states: dict[str, int] = {}
    if isinstance(rec_states, list):
        for item in rec_states:
            if isinstance(item, Mapping) and isinstance(item.get("state"), str):
                ec = item.get("exit_code")
                if _is_exact_int(ec):
                    observed_states[item["state"]] = ec
    elif isinstance(rec_states, Mapping):
        for st_name, item in rec_states.items():
            if isinstance(item, Mapping) and _is_exact_int(item.get("exit_code")):
                observed_states[str(st_name)] = item["exit_code"]
    for st_name, expected_ec in RECOGNITION_STATE_EXIT_CODES.items():
        if st_name not in observed_states:
            errors.append(
                f"error-taxonomy.json: missing recognition state {st_name!r}"
            )
        elif observed_states[st_name] != expected_ec:
            errors.append(
                f"error-taxonomy.json: recognition state {st_name!r} has exit_code "
                f"{observed_states[st_name]}, expected {expected_ec}"
            )

    # 3. Check all 20 normative error codes (16 core + 4 recognition envelope errors).
    codes = _extract_error_taxonomy_codes(taxonomy)
    for code, (expected_name, expected_ec) in ALL_NORMATIVE_ERRORS.items():
        if code not in codes:
            errors.append(f"error-taxonomy.json: missing normative error code {code!r}")
            continue
        obs_name, obs_ec = codes[code]
        if obs_name is not None and obs_name != expected_name:
            errors.append(
                f"error-taxonomy.json: error {code} has name {obs_name!r}, "
                f"expected {expected_name!r}"
            )
        if obs_ec is not None and obs_ec != expected_ec:
            errors.append(
                f"error-taxonomy.json: error {code} has exit_code {obs_ec}, "
                f"expected {expected_ec}"
            )

    # 4. Validate any regexes inside details_schema.
    for rpath, pattern in _collect_regex_strings(taxonomy, "error-taxonomy"):
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"error-taxonomy.json: invalid regex at {rpath}: {exc}")

    return codes


def _validate_cli_envelopes(
    envelopes_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> None:
    """Validate conformance/schemas/cli-envelopes.json structural completeness."""
    if not envelopes_path.is_file():
        errors.append(f"missing schema file: {envelopes_path}")
        return
    try:
        envelopes = load_json_strict(envelopes_path)
    except ConformanceError as exc:
        errors.append(f"cli-envelopes.json: {exc}")
        return
    if not isinstance(envelopes, dict):
        errors.append("cli-envelopes.json: root must be a JSON object")
        return

    # Validate store command base envelope required top-level keys.
    base = envelopes.get("store_command_base_envelope") or envelopes.get(
        "store_envelope"
    )
    if not isinstance(base, Mapping):
        errors.append("cli-envelopes.json: missing store_command_base_envelope object")
    else:
        req_keys = set(base.get("required_top_level_keys") or [])
        missing_store_keys = [
            k for k in STORE_ENVELOPE_REQUIRED_KEYS if k not in req_keys
        ]
        if missing_store_keys:
            errors.append(
                f"cli-envelopes.json: store envelope missing required keys {missing_store_keys}"
            )
        state_matrix = base.get("state_matrix")
        if isinstance(state_matrix, Mapping):
            observed_exits: set[int] = set()
            for st_name, st_spec in state_matrix.items():
                if not isinstance(st_spec, Mapping):
                    continue
                ec = st_spec.get("exit_code")
                if _is_exact_int(ec):
                    observed_exits.add(ec)
                err_spec = st_spec.get("error")
                if isinstance(err_spec, Mapping) and isinstance(
                    err_spec.get("code"), str
                ):
                    if err_spec["code"] not in taxonomy_codes:
                        errors.append(
                            f"cli-envelopes.json: state_matrix.{st_name} references "
                            f"unknown error code {err_spec['code']!r}"
                        )
            missing_exits = sorted(REQUIRED_EXIT_CODES - observed_exits)
            if missing_exits:
                errors.append(
                    f"cli-envelopes.json: state_matrix missing exit codes {missing_exits}"
                )
        else:
            errors.append("cli-envelopes.json: missing store_command_base_envelope.state_matrix")

    # Validate all 6 checks keys and mount.resolution_method enum (E11).
    shared = envelopes.get("shared_objects")
    checks_obj = shared.get("checks") if isinstance(shared, Mapping) else None
    checks_keys = set(
        (checks_obj.get("required_keys") if isinstance(checks_obj, Mapping) else None)
        or (
            envelopes.get("invariants", {}).get("checks_always_has_all_six_keys")
            if isinstance(envelopes.get("invariants"), Mapping)
            else None
        )
        or []
    )
    missing_checks = [k for k in CHECKS_REQUIRED_KEYS if k not in checks_keys]
    if missing_checks:
        errors.append(
            f"cli-envelopes.json: checks schema missing keys {missing_checks}"
        )
    mount_obj = shared.get("mount") if isinstance(shared, Mapping) else None
    res_field = (
        mount_obj.get("fields", {}).get("resolution_method")
        if isinstance(mount_obj, Mapping) and isinstance(mount_obj.get("fields"), Mapping)
        else None
    )
    res_enum = res_field.get("enum") if isinstance(res_field, Mapping) else None
    if not isinstance(res_enum, list) or set(res_enum) != set(VALID_RESOLUTION_METHODS):
        errors.append(
            "cli-envelopes.json: shared_objects.mount.fields.resolution_method.enum "
            f"must equal {sorted(VALID_RESOLUTION_METHODS)}, got {res_enum!r}"
        )

    # Validate commands section (info, validate, fsinspect, gc, etc.).
    commands = envelopes.get("commands")
    if not isinstance(commands, Mapping):
        errors.append("cli-envelopes.json: missing commands section")
    else:
        for req_cmd in ("info", "validate", "fsinspect", "gc"):
            if req_cmd not in commands:
                errors.append(f"cli-envelopes.json: missing command schema {req_cmd!r}")
        fsinspect_spec = commands.get("fsinspect")
        if isinstance(fsinspect_spec, Mapping):
            fs_keys = set(fsinspect_spec.get("required_top_level_keys") or [])
            missing_fs = [k for k in FSINSPECT_REQUIRED_KEYS if k not in fs_keys]
            if missing_fs:
                errors.append(
                    f"cli-envelopes.json: fsinspect missing required keys {missing_fs}"
                )
            fs_fields = fsinspect_spec.get("field_types")
            store_field = (
                fs_fields.get("store") if isinstance(fs_fields, Mapping) else None
            )
            if not (
                isinstance(store_field, Mapping)
                and store_field.get("type") == "null"
                and "const" in store_field
                and store_field.get("const") is None
            ):
                errors.append(
                    "cli-envelopes.json: fsinspect.field_types.store must enforce type='null', const=null (E11)"
                )
            fs_outcomes = fsinspect_spec.get("outcomes")
            if isinstance(fs_outcomes, Mapping):
                for oname, ospec in fs_outcomes.items():
                    if isinstance(ospec, Mapping) and ospec.get("store") is not None:
                        errors.append(
                            f"cli-envelopes.json: fsinspect.outcomes.{oname}.store must be null (E11 strictly mount-only)"
                        )
        validate_spec = commands.get("validate")
        if isinstance(validate_spec, Mapping):
            combos = validate_spec.get("flag_combinations")
            if not isinstance(combos, list) or len(combos) < 4:
                errors.append(
                    "cli-envelopes.json: validate must document all 4 (deep, blobs) flag combinations"
                )
        gc_spec = commands.get("gc")
        if isinstance(gc_spec, Mapping):
            flag_modes = gc_spec.get("flag_modes")
            if not isinstance(flag_modes, list):
                errors.append("cli-envelopes.json: gc.flag_modes must be a list")
            else:
                modes_by_flags = {
                    tuple(m.get("flags") or []): m
                    for m in flag_modes
                    if isinstance(m, Mapping)
                }
                for preview_flags in (
                    (),
                    ("--dry-run",),
                    ("--quiescent",),
                    ("--dry-run", "--quiescent"),
                ):
                    m = modes_by_flags.get(preview_flags)
                    if (
                        m is None
                        or m.get("effective_dry_run") is not True
                        or m.get("deletions_allowed") is not False
                        or m.get("expected_exit_code") != 0
                    ):
                        errors.append(
                            f"cli-envelopes.json: gc.flag_modes missing preview entry for flags {list(preview_flags)} (E7)"
                        )
                apply_only = modes_by_flags.get(("--apply",))
                if (
                    apply_only is None
                    or apply_only.get("deletions_allowed") is not False
                    or apply_only.get("expected_exit_code") != 1
                    or (apply_only.get("expected_error") or {}).get("code")
                    != "QUIESCENCE_REQUIRED"
                ):
                    errors.append(
                        "cli-envelopes.json: gc --apply alone must require QuiescenceRequiredError (E7)"
                    )
                apply_quiescent = modes_by_flags.get(("--apply", "--quiescent"))
                if (
                    apply_quiescent is None
                    or apply_quiescent.get("effective_dry_run") is not False
                    or apply_quiescent.get("effective_quiescent") is not True
                    or apply_quiescent.get("deletions_allowed") is not True
                ):
                    errors.append(
                        "cli-envelopes.json: gc --apply --quiescent must be the destructive deletion mode (E7)"
                    )
                dry_apply = modes_by_flags.get(("--dry-run", "--apply"))
                if (
                    dry_apply is None
                    or dry_apply.get("deletions_allowed") is not False
                    or dry_apply.get("expected_exit_code") != 1
                    or (dry_apply.get("expected_error") or {}).get("code")
                    != "INVALID_ARGUMENT"
                ):
                    errors.append(
                        "cli-envelopes.json: gc --dry-run --apply must fail with InvalidArgumentError (E7)"
                    )

    # Validate every embedded regex in cli-envelopes.json compiles cleanly.
    for rpath, pattern in _collect_regex_strings(envelopes, "cli-envelopes"):
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"cli-envelopes.json: invalid regex at {rpath}: {exc}")


def _validate_normalization_schema(
    norm_path: Path, errors: list[str]
) -> dict[str, Any] | None:
    """Validate conformance/schemas/normalization.json and compile all regexes."""
    if not norm_path.is_file():
        errors.append(f"missing schema file: {norm_path}")
        return None
    try:
        norm = load_json_strict(norm_path)
    except ConformanceError as exc:
        errors.append(f"normalization.json: {exc}")
        return None
    if not isinstance(norm, dict):
        errors.append("normalization.json: root must be a JSON object")
        return None

    regexes = _collect_regex_strings(norm, "normalization")
    if not regexes:
        errors.append("normalization.json: no validation regex patterns found")
    for rpath, pattern in regexes:
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"normalization.json: failed to compile regex at {rpath}: {exc}")

    rules = norm.get("rules")
    if not isinstance(rules, list) or len(rules) == 0:
        errors.append("normalization.json: rules must be a non-empty list")

    return norm


def _validate_strict_json_fixtures(
    conformance_dir: Path,
    cases_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> int:
    """Validate conformance/fixtures/strict-json/cases.json and forensic raw-byte properties."""
    if not cases_path.is_file():
        errors.append(f"missing strict-json cases file: {cases_path}")
        return 0
    try:
        data = load_json_strict(cases_path)
    except ConformanceError as exc:
        errors.append(f"strict-json/cases.json: {exc}")
        return 0

    cases = _extract_case_list(data, "cases", "vectors", "fixtures")
    if not cases:
        errors.append("strict-json/cases.json: contains no test cases")
        return 0

    base_dir = cases_path.parent
    files_by_basename: dict[str, Path] = {}
    seen_ids: set[str] = set()

    for idx, case in enumerate(cases):
        cid = str(case.get("id") or case.get("name") or f"case[{idx}]")
        if cid in seen_ids:
            errors.append(f"strict-json/cases.json: duplicate case id {cid!r}")
        seen_ids.add(cid)

        raw_ref = (
            case.get("file")
            or case.get("fixture")
            or case.get("fixture_file")
            or case.get("raw_file")
            or case.get("path")
        )
        if not isinstance(raw_ref, str) or not raw_ref:
            errors.append(f"strict-json case {cid!r}: missing fixture file reference")
        else:
            fpath = _resolve_fixture_file(raw_ref, base_dir, conformance_dir)
            if not _is_within_dir(fpath, conformance_dir):
                errors.append(
                    f"strict-json case {cid!r}: path escapes conformance dir: {raw_ref}"
                )
            elif not fpath.is_file():
                errors.append(
                    f"strict-json case {cid!r}: missing raw-byte fixture file {fpath}"
                )
            else:
                files_by_basename[fpath.name] = fpath

        expected_error_code = case.get("expected_error_code")
        if expected_error_code is None and "error_code" in case:
            expected_error_code = case.get("error_code")
        if expected_error_code is not None:
            if not isinstance(expected_error_code, str):
                errors.append(
                    f"strict-json case {cid!r}: expected_error_code must be string or null"
                )
            elif expected_error_code not in taxonomy_codes:
                errors.append(
                    f"strict-json case {cid!r}: expected_error_code "
                    f"{expected_error_code!r} not found in error-taxonomy.json"
                )

        ec = case.get("expected_exit_code")
        if ec is None and "exit_code" in case:
            ec = case.get("exit_code")
        if ec is not None and (not _is_exact_int(ec) or ec not in REQUIRED_EXIT_CODES):
            errors.append(
                f"strict-json case {cid!r}: invalid expected_exit_code {ec!r}"
            )

    def _find_named_fixture(basename: str) -> Path | None:
        if basename in files_by_basename:
            return files_by_basename[basename]
        direct = base_dir / basename
        if direct.is_file():
            return direct
        for candidate in base_dir.rglob(basename):
            if candidate.is_file():
                return candidate
        return None

    # Forensic Check 1: utf8-bom.json genuinely starts with \xef\xbb\xbf.
    bom_path = _find_named_fixture("utf8-bom.json")
    if bom_path is None:
        errors.append("strict-json: required fixture 'utf8-bom.json' not found")
    else:
        raw_bom = bom_path.read_bytes()
        if not raw_bom.startswith(b"\xef\xbb\xbf"):
            errors.append(
                f"strict-json: {bom_path.name} does not start with UTF-8 BOM (\\xef\\xbb\\xbf)"
            )

    # Forensic Check 2: oversized-65k.json is strictly > 65536 bytes.
    oversized_path = _find_named_fixture("oversized-65k.json")
    if oversized_path is None:
        errors.append("strict-json: required fixture 'oversized-65k.json' not found")
    else:
        size = oversized_path.stat().st_size
        if size <= DESCRIPTOR_MAX_BYTES:
            errors.append(
                f"strict-json: {oversized_path.name} is {size} bytes, must be strictly > {DESCRIPTOR_MAX_BYTES}"
            )

    # Forensic Check 3: duplicate-format-key.json genuinely has duplicate "format" keys.
    dup_path = _find_named_fixture("duplicate-format-key.json")
    if dup_path is None:
        errors.append(
            "strict-json: required fixture 'duplicate-format-key.json' not found"
        )
    else:
        if not _has_duplicate_key_in_raw_json(dup_path.read_bytes(), "format"):
            errors.append(
                f"strict-json: {dup_path.name} does not contain duplicate 'format' keys in a JSON object"
            )

    # Forensic Check 4: decimal-app-id.json genuinely contains a float/decimal app_id.
    dec_path = _find_named_fixture("decimal-app-id.json")
    if dec_path is None:
        errors.append("strict-json: required fixture 'decimal-app-id.json' not found")
    else:
        dec_text = dec_path.read_bytes().decode("utf-8", errors="replace")
        if not DECIMAL_APP_ID_RE.search(dec_text):
            errors.append(
                f"strict-json: {dec_path.name} does not contain a decimal/float numeric token for app_id"
            )

    # Forensic Check 5: exponent-app-id.json genuinely contains scientific-notation app_id.
    exp_path = _find_named_fixture("exponent-app-id.json")
    if exp_path is None:
        errors.append("strict-json: required fixture 'exponent-app-id.json' not found")
    else:
        exp_text = exp_path.read_bytes().decode("utf-8", errors="replace")
        if not EXPONENT_APP_ID_RE.search(exp_text):
            errors.append(
                f"strict-json: {exp_path.name} does not contain an exponent/scientific numeric token for app_id"
            )

    # Forensic Check 6 (E12): cache-with-cas.json pairs durability="cache" with blobs_mode="cas"
    # and expects invalid (exit 4, INVALID_DESCRIPTOR).
    cache_cas_path = _find_named_fixture("cache-with-cas.json")
    if cache_cas_path is None:
        errors.append("strict-json: required fixture 'cache-with-cas.json' not found (E12)")
    else:
        try:
            cache_cas_obj = load_json_strict(cache_cas_path)
            if not (
                isinstance(cache_cas_obj, dict)
                and cache_cas_obj.get("durability") == "cache"
                and cache_cas_obj.get("blobs_mode") == "cas"
            ):
                errors.append(
                    f"strict-json: {cache_cas_path.name} must set durability='cache' and blobs_mode='cas' (E12)"
                )
        except ConformanceError as exc:
            errors.append(f"strict-json: {cache_cas_path.name}: {exc}")
        matching_cases = [
            c for c in cases if str(c.get("file") or "") == "cache-with-cas.json"
        ]
        if not matching_cases:
            errors.append(
                "strict-json/cases.json: missing case referencing 'cache-with-cas.json' (E12)"
            )
        else:
            mc = matching_cases[0]
            if (
                mc.get("expected_state") != "invalid"
                or mc.get("expected_exit_code") != 4
                or mc.get("expected_error_code") != "INVALID_DESCRIPTOR"
            ):
                errors.append(
                    "strict-json/cases.json: cache-with-cas.json must expect invalid / exit 4 / INVALID_DESCRIPTOR (E12)"
                )

    return len(cases)


def _extract_recognition_expectations(
    case: Mapping[str, Any],
) -> list[tuple[str, Mapping[str, Any]]]:
    """Extract (mode_label, expectation_dict) pairs from a recognition case."""
    expectations: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(case.get("invocations"), list):
        for idx, inv in enumerate(case["invocations"]):
            if isinstance(inv, Mapping):
                label = str(inv.get("command") or f"inv[{idx}]")
                expectations.append((label, inv))
        return expectations

    exp = case.get("expected")
    if isinstance(exp, Mapping):
        # Support {"structural": {...}, "deep": {...}, "deep_blobs": {...}} shape.
        nested_modes = [
            (mode, exp[mode])
            for mode in ("structural", "deep", "deep_blobs")
            if isinstance(exp.get(mode), Mapping)
        ]
        if nested_modes:
            return nested_modes
        return [("structural", exp)]

    return [("structural", case)]


def _validate_recognition_fixtures(
    conformance_dir: Path,
    cases_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> int:
    """Validate conformance/fixtures/recognition/cases.json."""
    if not cases_path.is_file():
        errors.append(f"missing recognition cases file: {cases_path}")
        return 0
    try:
        data = load_json_strict(cases_path)
    except ConformanceError as exc:
        errors.append(f"recognition/cases.json: {exc}")
        return 0

    cases = _extract_case_list(data, "cases", "recipes", "vectors")
    if not cases:
        errors.append("recognition/cases.json: contains no recognition cases")
        return 0

    seen_ids: set[str] = set()
    covered_states: set[str] = set()
    covered_error_codes: set[str] = set()
    base_dir = cases_path.parent
    strict_json_dir = conformance_dir / "fixtures" / "strict-json"

    for idx, case in enumerate(cases):
        cid = str(case.get("id") or case.get("name") or f"case[{idx}]")
        if cid in seen_ids:
            errors.append(f"recognition/cases.json: duplicate case id {cid!r}")
        seen_ids.add(cid)

        for mode_label, exp in _extract_recognition_expectations(case):
            st = exp.get("expected_state") or exp.get("state")
            if isinstance(st, str):
                covered_states.add(st)
                if st not in RECOGNITION_STATE_EXIT_CODES and st != "error":
                    errors.append(
                        f"recognition case {cid!r} ({mode_label}): unknown expected state {st!r}"
                    )
            ec = exp.get("expected_exit_code")
            if ec is None and "exit_code" in exp:
                ec = exp.get("exit_code")
            if ec is not None and (not _is_exact_int(ec) or ec not in REQUIRED_EXIT_CODES):
                errors.append(
                    f"recognition case {cid!r} ({mode_label}): invalid exit_code {ec!r}"
                )
            err_code = exp.get("expected_error_code")
            if err_code is None and "error_code" in exp:
                err_code = exp.get("error_code")
            if err_code is not None:
                if not isinstance(err_code, str) or err_code not in taxonomy_codes:
                    errors.append(
                        f"recognition case {cid!r} ({mode_label}): unknown error_code {err_code!r}"
                    )
                else:
                    covered_error_codes.add(err_code)

        # Verify any referenced raw_fixture_copies, copy_fixtures, or fixture files exist.
        setup = case.get("setup")
        if isinstance(setup, Mapping):
            raw_copies = setup.get("raw_fixture_copies")
            if isinstance(raw_copies, Mapping):
                for dest_rel, src_rel in raw_copies.items():
                    if not isinstance(src_rel, str):
                        errors.append(
                            f"recognition case {cid!r}: invalid raw_fixture_copies source for {dest_rel!r}"
                        )
                        continue
                    fpath = _resolve_fixture_file(src_rel, strict_json_dir, conformance_dir)
                    if not fpath.is_file():
                        errors.append(
                            f"recognition case {cid!r}: missing raw_fixture_copies source {fpath}"
                        )
            copy_fixtures = setup.get("copy_fixtures")
            if isinstance(copy_fixtures, Mapping):
                for dest_rel, src_rel in copy_fixtures.items():
                    if not isinstance(src_rel, str):
                        errors.append(
                            f"recognition case {cid!r}: invalid copy_fixtures source for {dest_rel!r}"
                        )
                        continue
                    fpath = _resolve_fixture_file(src_rel, conformance_dir, conformance_dir)
                    if not fpath.is_file():
                        errors.append(
                            f"recognition case {cid!r}: missing copy_fixtures source {fpath}"
                        )

        for fkey in ("fixture", "file", "source_file"):
            ref = case.get(fkey)
            if isinstance(ref, str) and ref:
                fpath = _resolve_fixture_file(ref, base_dir, conformance_dir)
                if not fpath.exists():
                    errors.append(
                        f"recognition case {cid!r}: missing referenced file {fpath}"
                    )

    missing_states = sorted(set(RECOGNITION_STATE_EXIT_CODES.keys()) - covered_states)
    if missing_states:
        errors.append(
            f"recognition/cases.json: missing coverage for recognition states {missing_states}"
        )
    if "IO_ERROR" not in covered_error_codes:
        errors.append(
            "recognition/cases.json: missing coverage for IO_ERROR (e.g. mode-000 EACCES probe)"
        )

    return len(cases)


def _validate_mountinfo_fixtures(
    conformance_dir: Path,
    mountinfo_ref_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> int:
    """Validate conformance/fixtures/mountinfo/ cases and every .mountinfo file."""
    mountinfo_dir = (
        mountinfo_ref_path.parent if mountinfo_ref_path.is_file() else mountinfo_ref_path
    )
    if not mountinfo_dir.is_dir():
        errors.append(f"missing mountinfo fixture directory: {mountinfo_dir}")
        return 0

    parsed_files: dict[Path, list[MountInfoEntry]] = {}
    disk_files = sorted(mountinfo_dir.rglob("*.mountinfo"))
    if not disk_files:
        errors.append(f"mountinfo: no *.mountinfo files found in {mountinfo_dir}")

    for mf in disk_files:
        try:
            entries = parse_mountinfo(mf.read_text(encoding="utf-8"), source=str(mf))
            if not entries:
                errors.append(f"mountinfo: {mf.name} parsed 0 entries")
            parsed_files[mf.resolve()] = entries
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            errors.append(f"mountinfo: failed to parse {mf.name}: {exc}")

    cases_path = (
        mountinfo_ref_path
        if mountinfo_ref_path.is_file() and mountinfo_ref_path.suffix == ".json"
        else mountinfo_dir / "cases.json"
    )
    if cases_path.is_file():
        try:
            data = load_json_strict(cases_path)
        except ConformanceError as exc:
            errors.append(f"mountinfo/cases.json: {exc}")
            return len(disk_files)

        cases = _extract_case_list(data, "cases", "fixtures", "vectors")
        if not cases:
            errors.append("mountinfo/cases.json: contains no cases")
        for idx, case in enumerate(cases):
            cid = str(case.get("id") or case.get("name") or f"case[{idx}]")
            ref = (
                case.get("mountinfo_file")
                or case.get("file")
                or case.get("fixture")
                or case.get("path")
            )
            if isinstance(ref, str) and ref:
                fpath = _resolve_fixture_file(ref, mountinfo_dir, conformance_dir)
                if not fpath.is_file():
                    errors.append(
                        f"mountinfo case {cid!r}: referenced .mountinfo file missing: {fpath}"
                    )
                    continue
                if fpath.resolve() not in parsed_files:
                    try:
                        parsed_files[fpath.resolve()] = parse_mountinfo(
                            fpath.read_text(encoding="utf-8"), source=str(fpath)
                        )
                    except (OSError, UnicodeDecodeError, ValueError) as exc:
                        errors.append(
                            f"mountinfo case {cid!r}: failed to parse {fpath.name}: {exc}"
                        )
                        continue
                entries = parsed_files[fpath.resolve()]
                by_id = {e.mount_id: e for e in entries}
                exp_obj = (
                    case.get("expected")
                    if isinstance(case.get("expected"), Mapping)
                    else case
                )

                # Verify statx_mnt_id exists in field 1 when provided.
                statx_id = case.get("statx_mnt_id")
                if _is_exact_int(statx_id) and statx_id not in by_id:
                    errors.append(
                        f"mountinfo case {cid!r}: statx_mnt_id={statx_id} absent from {fpath.name}"
                    )
                # Verify STATX_MNT_ID_UNIQUE negative sample does NOT collide with field 1.
                statx_unique_neg = case.get("statx_mnt_id_unique_negative")
                if _is_exact_int(statx_unique_neg) and statx_unique_neg in by_id:
                    errors.append(
                        f"mountinfo case {cid!r}: statx_mnt_id_unique_negative unexpectedly matched field 1"
                    )

                # Cross-verify visible mount-tree topology resolution.
                target_path = case.get("target_path") or case.get("query_path")
                if isinstance(target_path, str):
                    resolved = resolve_mount_topology(entries, target_path)
                    exp_mnt_id = exp_obj.get("mount_id")
                    if exp_mnt_id is None:
                        exp_mnt_id = exp_obj.get("expected_mount_id")
                    if _is_exact_int(exp_mnt_id):
                        if resolved is None or resolved.mount_id != exp_mnt_id:
                            got = None if resolved is None else resolved.mount_id
                            errors.append(
                                f"mountinfo case {cid!r}: topology resolver got mount_id={got}, "
                                f"expected {exp_mnt_id} for {target_path!r}"
                            )
                    exp_mp = exp_obj.get("mount_point")
                    if isinstance(exp_mp, str) and resolved is not None:
                        if resolved.mount_point != exp_mp:
                            errors.append(
                                f"mountinfo case {cid!r}: topology resolver got mount_point={resolved.mount_point!r}, "
                                f"expected {exp_mp!r}"
                            )
                    if resolved is not None:
                        local_locks, persistent = classify_linux_fstype(resolved.fstype)
                        if isinstance(exp_obj.get("local_locks"), bool) and (
                            local_locks != exp_obj["local_locks"]
                        ):
                            errors.append(
                                f"mountinfo case {cid!r}: fstype {resolved.fstype!r} classified "
                                f"local_locks={local_locks}, expected {exp_obj['local_locks']}"
                            )
                        if isinstance(exp_obj.get("persistent"), bool) and (
                            persistent != exp_obj["persistent"]
                        ):
                            errors.append(
                                f"mountinfo case {cid!r}: fstype {resolved.fstype!r} classified "
                                f"persistent={persistent}, expected {exp_obj['persistent']}"
                            )

                # Verify admission error codes exist in error-taxonomy.json.
                admission = exp_obj.get("admission")
                if isinstance(admission, Mapping):
                    for mode_key, adm in admission.items():
                        if isinstance(adm, Mapping) and isinstance(
                            adm.get("error_code"), str
                        ):
                            if adm["error_code"] not in taxonomy_codes:
                                errors.append(
                                    f"mountinfo case {cid!r} admission.{mode_key}: "
                                    f"unknown error_code {adm['error_code']!r}"
                                )

    return len(parsed_files)


def _validate_dirlock_fixtures(
    cases_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> int:
    """Validate conformance/fixtures/dirlock/cases.json."""
    if not cases_path.is_file():
        errors.append(f"missing dirlock cases file: {cases_path}")
        return 0
    try:
        data = load_json_strict(cases_path)
    except ConformanceError as exc:
        errors.append(f"dirlock/cases.json: {exc}")
        return 0

    for rpath, pattern in _collect_regex_strings(data, "dirlock"):
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"dirlock/cases.json: invalid regex at {rpath}: {exc}")

    # Collect cases across all top-level arrays.
    all_items: list[dict[str, Any]] = []
    if isinstance(data, list):
        all_items.extend(x for x in data if isinstance(x, dict))
    elif isinstance(data, Mapping):
        for key in (
            "cases",
            "vectors",
            "wire_vectors",
            "owner_vectors",
            "owner_wire_vectors",
            "decision_cases",
            "reclaim_decision_cases",
            "stale_decisions",
            "proc_stat_cases",
            "linux_proc_stat_vectors",
        ):
            val = data.get(key)
            if isinstance(val, list):
                all_items.extend(x for x in val if isinstance(x, dict))

    if not all_items:
        errors.append("dirlock/cases.json: contains no test cases or wire vectors")
        return 0

    seen_ids: set[str] = set()
    for idx, item in enumerate(all_items):
        cid = str(item.get("id") or item.get("name") or f"dirlock[{idx}]")
        if cid in seen_ids:
            errors.append(f"dirlock/cases.json: duplicate case id {cid!r}")
        seen_ids.add(cid)

        # Validate valid owner wire objects (skip cases intentionally marked valid=false).
        is_invalid_case = bool(item.get("expect_invalid") or item.get("valid") is False)
        owner = item.get("owner") or item.get("owner_metadata")
        if isinstance(owner, Mapping) and not is_invalid_case:
            pid_start = owner.get("pid_start")
            pid_start_unit = owner.get("pid_start_unit")
            if (pid_start is None) != (pid_start_unit is None):
                errors.append(
                    f"dirlock case {cid!r}: pid_start and pid_start_unit must be null/non-null together"
                )
            if pid_start_unit is not None and pid_start_unit not in VALID_PID_START_UNITS:
                errors.append(
                    f"dirlock case {cid!r}: invalid pid_start_unit {pid_start_unit!r}"
                )
            token = owner.get("token")
            if isinstance(token, str) and not UUID4_RE.match(token):
                errors.append(
                    f"dirlock case {cid!r}: owner.token is not a valid UUIDv4: {token!r}"
                )
            # Cross-verify Darwin microsecond arithmetic if source_inputs provided.
            src = item.get("source_inputs")
            if (
                isinstance(src, Mapping)
                and _is_exact_int(src.get("kp_proc_p_starttime_tv_sec"))
                and _is_exact_int(src.get("kp_proc_p_starttime_tv_usec"))
                and _is_exact_int(pid_start)
            ):
                expected_us = (
                    src["kp_proc_p_starttime_tv_sec"] * 1_000_000
                    + src["kp_proc_p_starttime_tv_usec"]
                )
                if pid_start != expected_us:
                    errors.append(
                        f"dirlock case {cid!r}: darwin_epoch_us {pid_start} != {expected_us}"
                    )

        # Cross-verify Linux /proc/<pid>/stat parsing strictly after last ')'.
        raw_stat = item.get("raw_stat")
        if isinstance(raw_stat, str) and _is_exact_int(item.get("expected_pid_start")):
            try:
                last_rparen = raw_stat.rindex(")")
                fields_after = raw_stat[last_rparen + 1 :].strip().split()
                # Field 3 (state) is index 0; field 22 (starttime) is index 19.
                parsed_start = int(fields_after[19])
                if parsed_start != item["expected_pid_start"]:
                    errors.append(
                        f"dirlock case {cid!r}: /proc/stat parsed starttime={parsed_start}, "
                        f"expected {item['expected_pid_start']}"
                    )
            except (ValueError, IndexError) as exc:
                errors.append(
                    f"dirlock case {cid!r}: failed to parse raw_stat: {exc}"
                )

        err_code = item.get("expected_error_code") or item.get("error_code")
        if isinstance(err_code, str) and err_code not in taxonomy_codes:
            errors.append(
                f"dirlock case {cid!r}: unknown error code {err_code!r}"
            )

    return len(all_items)


def _validate_schedules_fixtures(
    schedules_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> int:
    """Validate conformance/fixtures/schedules/schedules.json."""
    if not schedules_path.is_file():
        errors.append(f"missing schedules file: {schedules_path}")
        return 0
    try:
        data = load_json_strict(schedules_path)
    except ConformanceError as exc:
        errors.append(f"schedules/schedules.json: {exc}")
        return 0

    schedules: list[dict[str, Any]] = []
    if isinstance(data, list):
        schedules.extend(x for x in data if isinstance(x, dict))
    elif isinstance(data, Mapping):
        if isinstance(data.get("schedules"), list):
            schedules.extend(x for x in data["schedules"] if isinstance(x, dict))
        if isinstance(data.get("categories"), list):
            for cat in data["categories"]:
                if isinstance(cat, Mapping) and isinstance(cat.get("schedules"), list):
                    schedules.extend(
                        x for x in cat["schedules"] if isinstance(x, dict)
                    )
            if not schedules:
                schedules.extend(x for x in data["categories"] if isinstance(x, dict))

    if not schedules:
        errors.append("schedules/schedules.json: contains no schedules")
        return 0

    categories_by_num: dict[int, str] = {}
    if isinstance(data, Mapping) and isinstance(data.get("categories"), list):
        for cat in data["categories"]:
            if isinstance(cat, Mapping) and _is_exact_int(cat.get("number")):
                categories_by_num[cat["number"]] = str(cat.get("name", ""))

    seen_ids: set[str] = set()
    observed_spec_refs: set[str] = set()
    for idx, sched in enumerate(schedules):
        sid = str(sched.get("id") or sched.get("schedule_id") or f"schedule[{idx}]")
        if sid in seen_ids:
            errors.append(f"schedules/schedules.json: duplicate schedule id {sid!r}")
        seen_ids.add(sid)

        spec_refs = sched.get("spec_refs")
        if isinstance(spec_refs, list):
            for ref in spec_refs:
                if isinstance(ref, str):
                    observed_spec_refs.add(ref)

        desc = (
            sched.get("scenario")
            or sched.get("description")
            or sched.get("summary")
            or sched.get("title")
        )
        if not isinstance(desc, str) or not desc.strip():
            errors.append(
                f"schedules/schedules.json: schedule {sid!r} missing scenario/description/title"
            )
        if "assertions" in sched:
            assertions = sched["assertions"]
            if not isinstance(assertions, list) or not assertions or not all(
                isinstance(a, str) and a.strip() for a in assertions
            ):
                errors.append(
                    f"schedules/schedules.json: schedule {sid!r} assertions must be a non-empty list of strings"
                )
        cat_num = sched.get("category_number")
        if categories_by_num and _is_exact_int(cat_num) and cat_num not in categories_by_num:
            errors.append(
                f"schedules/schedules.json: schedule {sid!r} references unknown category_number {cat_num}"
            )

        # Validate any referenced error codes exist in error-taxonomy.json.
        for ekey in ("expected_error_code", "error_code"):
            ec = sched.get(ekey)
            if isinstance(ec, str) and ec not in taxonomy_codes:
                errors.append(
                    f"schedules/schedules.json: schedule {sid!r} references unknown error {ec!r}"
                )
        for elist_key in ("expected_error_codes", "error_codes"):
            elist = sched.get(elist_key)
            if isinstance(elist, list):
                for ec in elist:
                    if isinstance(ec, str) and ec not in taxonomy_codes:
                        errors.append(
                            f"schedules/schedules.json: schedule {sid!r} references unknown error {ec!r}"
                        )

    # Validate Cross-Language JSON Numeric Profile metadata (E10) and Review E coverage (E1-E14).
    if isinstance(data, Mapping):
        num_prof = data.get("cross_language_numeric_profile")
        if not isinstance(num_prof, Mapping):
            errors.append(
                "schedules/schedules.json: missing cross_language_numeric_profile block (E10)"
            )
        else:
            if num_prof.get("min_safe_integer") != SAFE_INT_MIN or num_prof.get(
                "max_safe_integer"
            ) != SAFE_INT_MAX:
                errors.append(
                    "schedules/schedules.json: cross_language_numeric_profile safe integer bounds "
                    f"must be [{SAFE_INT_MIN}, {SAFE_INT_MAX}] (E10)"
                )
    missing_review_e = sorted(
        REQUIRED_REVIEW_E_REFS - observed_spec_refs, key=lambda r: int(r[1:])
    )
    if missing_review_e:
        errors.append(
            f"schedules/schedules.json: missing Review E spec_refs {missing_review_e}"
        )

    return len(schedules)


def self_check(conformance_dir: Path | str | None = None) -> SelfCheckResult:
    """Validate the entire conformance/ corpus on disk."""
    root = _resolve_conformance_dir(conformance_dir)
    errors: list[str] = []
    warnings: list[str] = []
    counts: dict[str, int] = {}

    # 1. Load manifest.json and verify every referenced schema and fixture file exists.
    try:
        manifest = load_manifest(root)
    except (FileNotFoundError, ConformanceError, OSError) as exc:
        return SelfCheckResult(
            ok=False,
            conformance_dir=root,
            errors=[f"manifest.json: {exc}"],
            warnings=warnings,
            counts=counts,
        )

    if manifest.get("format_version") != FORMAT_VERSION:
        errors.append(
            f"manifest.json: format_version is {manifest.get('format_version')!r}, "
            f"expected {FORMAT_VERSION!r}"
        )

    manifest_refs = _collect_manifest_paths(manifest)
    counts["manifest_references"] = len(manifest_refs)
    if not manifest_refs:
        errors.append("manifest.json: contains no schema or fixture path references")

    resolved_ref_map: dict[str, Path] = {}
    for label, rel_path in manifest_refs:
        full_path = (root / rel_path).resolve()
        if not _is_within_dir(full_path, root):
            errors.append(
                f"manifest.json: {label} escapes conformance directory: {rel_path}"
            )
            continue
        if not full_path.exists():
            errors.append(f"manifest.json: {label} does not exist: {rel_path}")
        else:
            resolved_ref_map[label] = full_path

    # 2. Validate schemas.
    taxonomy_path = root / "schemas" / "error-taxonomy.json"
    envelopes_path = root / "schemas" / "cli-envelopes.json"
    norm_path = root / "schemas" / "normalization.json"

    taxonomy_codes = _validate_error_taxonomy(taxonomy_path, errors)
    counts["taxonomy_error_codes"] = len(taxonomy_codes)
    _validate_cli_envelopes(envelopes_path, taxonomy_codes, errors)
    norm_spec = _validate_normalization_schema(norm_path, errors)
    counts["schemas_validated"] = 3

    # Verify normalize_value itself executes cleanly with loaded normalization.json.
    if norm_spec is not None:
        try:
            sample = {
                "descriptor": {
                    "format": "f2.0",
                    "store_id": "550e8400-e29b-41d4-a716-446655440000",
                    "created_at": "2026-12-15T23:00:00.000Z",
                    "app_id": APP_ID,
                },
                "mount": {
                    "fstype": "apfs",
                    "local_locks": True,
                    "persistent": True,
                    "mount_point": "/",
                    "resolution_method": "statfs",
                },
                "error": {
                    "code": "IO_ERROR",
                    "name": "IoError",
                    "message": "Permission denied",
                    "details": {},
                },
            }
            norm_sample = normalize_value(sample, normalization_spec=norm_spec)
            if norm_sample["descriptor"]["store_id"] != "<UUID_1>":
                errors.append("normalization self-test: UUID positional mapping failed")
            if norm_sample["descriptor"]["created_at"] != "<TIMESTAMP>":
                errors.append("normalization self-test: timestamp normalization failed")
            if norm_sample["mount"]["resolution_method"] != "<RESOLUTION_METHOD>":
                errors.append(
                    "normalization self-test: mount.resolution_method normalization failed (E11)"
                )
            if norm_sample["mount"]["local_locks"] is not True:
                errors.append(
                    "normalization self-test: mount.local_locks must never be normalized"
                )
            if norm_sample["error"]["code"] != "IO_ERROR":
                errors.append("normalization self-test: error.code must never be normalized")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"normalization self-test failed: {exc}")

    # 3. Validate fixtures.
    counts["strict_json_cases"] = _validate_strict_json_fixtures(
        root,
        root / "fixtures" / "strict-json" / "cases.json",
        taxonomy_codes,
        errors,
    )
    counts["recognition_cases"] = _validate_recognition_fixtures(
        root,
        root / "fixtures" / "recognition" / "cases.json",
        taxonomy_codes,
        errors,
    )
    counts["mountinfo_files"] = _validate_mountinfo_fixtures(
        root,
        root / "fixtures" / "mountinfo" / "cases.json",
        taxonomy_codes,
        errors,
    )
    counts["dirlock_cases"] = _validate_dirlock_fixtures(
        root / "fixtures" / "dirlock" / "cases.json",
        taxonomy_codes,
        errors,
    )
    counts["schedules"] = _validate_schedules_fixtures(
        root / "fixtures" / "schedules" / "schedules.json",
        taxonomy_codes,
        errors,
    )

    return SelfCheckResult(
        ok=len(errors) == 0,
        conformance_dir=root,
        errors=errors,
        warnings=warnings,
        counts=counts,
    )


# ---------------------------------------------------------------------------
# Store Fixture Materialization Helpers (stdlib sqlite3 + hashlib)
# ---------------------------------------------------------------------------


def check_permission_bits_enforced() -> bool:
    """Return True if a mode-000 file cannot be read by this process (non-root)."""
    if sys.platform.startswith(("win", "cygwin")):
        return False
    with tempfile.TemporaryDirectory(prefix="fsqlite-perm-") as tmp:
        probe = Path(tmp) / "probe"
        probe.write_bytes(b"secret")
        probe.chmod(0o000)
        try:
            probe.read_bytes()
            return False
        except PermissionError:
            return True
        finally:
            try:
                probe.chmod(0o600)
            except OSError:
                pass


def _restore_tree_permissions(root: Path) -> None:
    """Restore owner RWX/RW permissions so TemporaryDirectory cleanup never fails."""
    if not root.exists() and not root.is_symlink():
        return
    try:
        if not root.is_symlink() and root.is_dir():
            os.chmod(root, 0o700)
    except OSError:
        pass
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dp = Path(dirpath)
        try:
            os.chmod(dp, 0o700)
        except OSError:
            pass
        for name in dirnames:
            p = dp / name
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
        for name in filenames:
            p = dp / name
            if not p.is_symlink():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass


def _write_json_file(path: Path, obj: Mapping[str, Any], mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _create_sqlite_db(
    db_path: Path,
    *,
    store_id: str,
    engine: str,
    blobs_mode: str = "none",
    app_id: int = APP_ID,
    user_version: int = 0,
    journal_mode: str = "WAL",
    include_meta: bool = True,
    meta_store_id_override: str | None = None,
    include_revision: bool = True,
    include_blob_refs: bool = False,
    cas_blob_hashes: Sequence[str] = (),
) -> None:
    """Create a genuine f2.0 SQLite database file with stdlib sqlite3."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute(f"PRAGMA journal_mode = {journal_mode};")
        conn.execute(f"PRAGMA application_id = {app_id};")
        conn.execute(f"PRAGMA user_version = {user_version};")
        conn.execute("BEGIN IMMEDIATE;")
        if include_meta:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fsqlite_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            effective_sid = meta_store_id_override or store_id
            conn.executemany(
                "INSERT OR REPLACE INTO fsqlite_meta(key, value) VALUES (?, ?);",
                [
                    ("format", FORMAT_VERSION),
                    ("store_id", effective_sid),
                    ("engine", engine),
                    ("blobs_mode", blobs_mode),
                ],
            )
        if engine == "wal" and include_revision:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fsqlite_revision (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    epoch TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 0,
                    vacuum_state INTEGER NOT NULL DEFAULT 0 CHECK (vacuum_state IN (0, 1))
                );
                """
            )
            conn.execute(
                "INSERT OR REPLACE INTO fsqlite_revision(id, epoch, revision, vacuum_state) "
                "VALUES (1, ?, 0, 0);",
                (str(uuid.uuid4()),),
            )
        if include_blob_refs or blobs_mode == "cas":
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
                    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
                    table_name TEXT NOT NULL,
                    column_name TEXT NOT NULL,
                    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
                    PRIMARY KEY (table_name, column_name)
                );
                """
            )
            if cas_blob_hashes:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS items (
                        id INTEGER PRIMARY KEY,
                        blob_sha256 TEXT
                    );
                    """
                )
                conn.execute(
                    "INSERT OR REPLACE INTO fsqlite_blob_refs"
                    "(registry_version, table_name, column_name, nullable) "
                    "VALUES (1, 'items', 'blob_sha256', 1);"
                )
                for idx, digest in enumerate(cas_blob_hashes, start=1):
                    conn.execute(
                        "INSERT INTO items(id, blob_sha256) VALUES (?, ?);",
                        (idx, digest),
                    )
        conn.execute("COMMIT;")
        if journal_mode.upper() == "WAL":
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        conn.close()
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass


def materialize_wal_store(
    store_dir: Path,
    *,
    store_id: str | None = None,
    durability: str = "authoritative",
    blobs_mode: str = "none",
    app_id: int = APP_ID,
    user_version: int = 0,
    write_descriptor: bool = True,
    write_db: bool = True,
    meta_store_id_override: str | None = None,
    cas_payloads: Sequence[bytes] = (),
) -> dict[str, Any]:
    """Materialize a minimal valid (or fault-injected) f2.0 WAL store directory."""
    sid = store_id or str(uuid.uuid4())
    store_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(store_dir, 0o700)
    (store_dir / "locks").mkdir(mode=0o700, exist_ok=True)

    blob_hashes: list[str] = []
    if blobs_mode == "cas":
        (store_dir / "blobs" / "cas").mkdir(parents=True, exist_ok=True)
        (store_dir / "blobs" / ".trash").mkdir(parents=True, exist_ok=True)
        for payload in cas_payloads:
            digest = hashlib.sha256(payload).hexdigest()
            shard_dir = store_dir / "blobs" / "cas" / digest[:2]
            shard_dir.mkdir(parents=True, exist_ok=True)
            blob_file = shard_dir / digest
            blob_file.write_bytes(payload)
            os.chmod(blob_file, 0o600)
            blob_hashes.append(digest)
    elif blobs_mode == "cache":
        (store_dir / "blobs" / "cache").mkdir(parents=True, exist_ok=True)
        (store_dir / "blobs" / ".trash").mkdir(parents=True, exist_ok=True)

    descriptor = {
        "format": FORMAT_VERSION,
        "store_id": sid,
        "engine": "wal",
        "durability": durability,
        "blobs_mode": blobs_mode,
        "app_id": APP_ID,
        "created_at": "2026-12-15T23:00:00.000Z",
    }

    if write_db:
        _create_sqlite_db(
            store_dir / "data.sqlite",
            store_id=sid,
            engine="wal",
            blobs_mode=blobs_mode,
            app_id=app_id,
            user_version=user_version,
            journal_mode="WAL",
            meta_store_id_override=meta_store_id_override,
            include_blob_refs=(blobs_mode == "cas"),
            cas_blob_hashes=blob_hashes,
        )

    if write_descriptor:
        _write_json_file(store_dir / "fsqlite.json", descriptor)

    return descriptor


def materialize_snapshot_store(
    store_dir: Path,
    *,
    store_id: str | None = None,
    durability: str = "authoritative",
    blobs_mode: str = "none",
    generations: int = 1,
    reclaim_generations: Iterable[int] = (),
    drop_head_snapshot: bool = False,
    corrupt_head_sha256: bool = False,
    user_version: int = 0,
    write_descriptor: bool = True,
) -> dict[str, Any]:
    """Materialize a minimal valid (or fault-injected) f2.0 snapshot store directory."""
    sid = store_id or str(uuid.uuid4())
    store_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(store_dir, 0o700)
    commits_dir = store_dir / "commits"
    snapshots_dir = store_dir / "snapshots"
    locks_dir = store_dir / "locks"
    commits_dir.mkdir(mode=0o700, exist_ok=True)
    snapshots_dir.mkdir(mode=0o700, exist_ok=True)
    locks_dir.mkdir(mode=0o700, exist_ok=True)

    reclaim_set = set(reclaim_generations)
    prev_snapshot: str | None = None

    for gen in range(1, generations + 1):
        attempt_id = str(uuid.uuid4())
        snap_name = f"{gen:012d}-{attempt_id}.sqlite"
        snap_path = snapshots_dir / snap_name
        _create_sqlite_db(
            snap_path,
            store_id=sid,
            engine="snapshot",
            blobs_mode=blobs_mode,
            app_id=APP_ID,
            user_version=user_version,
            journal_mode="DELETE",
            include_revision=False,
            include_blob_refs=(blobs_mode == "cas"),
        )
        raw_bytes = snap_path.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        byte_len = len(raw_bytes)

        manifest = {
            "version": gen,
            "attempt_id": attempt_id,
            "snapshot": snap_name,
            "parent_snapshot": prev_snapshot,
            "store_id": sid,
            "schema_version": user_version,
            "sha256": digest,
            "bytes": byte_len,
            "created_at": "2026-12-15T23:00:00.000Z",
            "writer_id": f"conformance:1:{attempt_id[:8]}",
        }
        _write_json_file(commits_dir / f"{gen:012d}.json", manifest)

        if gen in reclaim_set and gen < generations:
            snap_path.unlink()
        if gen == generations:
            if drop_head_snapshot:
                snap_path.unlink()
            elif corrupt_head_sha256:
                # Flip one trailing byte keeping exact st_size == manifest.bytes
                # so structural size/header checks pass while deep SHA-256 fails.
                mutated = bytearray(raw_bytes)
                mutated[-1] ^= 0xFF
                snap_path.write_bytes(bytes(mutated))
                os.chmod(snap_path, 0o600)

        prev_snapshot = snap_name

    descriptor = {
        "format": FORMAT_VERSION,
        "store_id": sid,
        "engine": "snapshot",
        "durability": durability,
        "blobs_mode": blobs_mode,
        "app_id": APP_ID,
        "created_at": "2026-12-15T23:00:00.000Z",
    }
    if write_descriptor:
        _write_json_file(store_dir / "fsqlite.json", descriptor)
    return descriptor


def _materialize_baseline_for_valid_descriptor(
    store_dir: Path, raw_descriptor: bytes
) -> None:
    """If raw_descriptor is a valid f2.0 JSON object, create its matching engine baseline."""
    try:
        desc = parse_json_strict_text(raw_descriptor.decode("utf-8"))
    except (UnicodeDecodeError, StrictJsonError):
        return
    if not isinstance(desc, dict) or desc.get("format") != FORMAT_VERSION:
        return
    engine = desc.get("engine")
    store_id = desc.get("store_id")
    blobs_mode = desc.get("blobs_mode", "none")
    durability = desc.get("durability", "authoritative")
    if not isinstance(store_id, str) or not UUID4_RE.match(store_id):
        return
    if engine == "wal":
        materialize_wal_store(
            store_dir,
            store_id=store_id,
            durability=str(durability),
            blobs_mode=str(blobs_mode),
            write_descriptor=False,
        )
    elif engine == "snapshot":
        materialize_snapshot_store(
            store_dir,
            store_id=store_id,
            durability=str(durability),
            blobs_mode=str(blobs_mode),
            write_descriptor=False,
        )


def _create_sqlite_db_from_spec(db_path: Path, spec: Mapping[str, Any]) -> None:
    """Materialize a SQLite database from a declarative recognition/cases.json sqlite_dbs spec."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    journal_mode = str(spec.get("journal_mode", "WAL"))
    app_id = int(spec.get("application_id", APP_ID))
    user_version = int(spec.get("user_version", 0))

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute(f"PRAGMA journal_mode = {journal_mode};")
        conn.execute(f"PRAGMA application_id = {app_id};")
        conn.execute(f"PRAGMA user_version = {user_version};")
        conn.execute("BEGIN IMMEDIATE;")

        meta = spec.get("fsqlite_meta")
        if isinstance(meta, Mapping):
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fsqlite_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            conn.executemany(
                "INSERT OR REPLACE INTO fsqlite_meta(key, value) VALUES (?, ?);",
                [(str(k), str(v)) for k, v in meta.items()],
            )

        rev = spec.get("fsqlite_revision")
        if isinstance(rev, Mapping):
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fsqlite_revision (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    epoch TEXT NOT NULL,
                    revision INTEGER NOT NULL DEFAULT 0,
                    vacuum_state INTEGER NOT NULL DEFAULT 0 CHECK (vacuum_state IN (0, 1))
                );
                """
            )
            conn.execute(
                "INSERT OR REPLACE INTO fsqlite_revision(id, epoch, revision, vacuum_state) "
                "VALUES (1, ?, ?, ?);",
                (
                    str(rev.get("epoch", str(uuid.uuid4()))),
                    int(rev.get("revision", 0)),
                    int(rev.get("vacuum_state", 0)),
                ),
            )

        blob_refs = spec.get("fsqlite_blob_refs")
        if isinstance(blob_refs, list):
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
                    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
                    table_name TEXT NOT NULL,
                    column_name TEXT NOT NULL,
                    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
                    PRIMARY KEY (table_name, column_name)
                );
                """
            )
            for row in blob_refs:
                if isinstance(row, Mapping):
                    conn.execute(
                        "INSERT OR REPLACE INTO fsqlite_blob_refs"
                        "(registry_version, table_name, column_name, nullable) "
                        "VALUES (?, ?, ?, ?);",
                        (
                            int(row.get("registry_version", 1)),
                            str(row["table_name"]),
                            str(row["column_name"]),
                            int(row.get("nullable", 1)),
                        ),
                    )
        conn.execute("COMMIT;")

        # Run extra_sql outside an explicit transaction so statements such as
        # `PRAGMA foreign_keys = OFF;` take effect before DDL/DML inserts.
        extra_sql = spec.get("extra_sql")
        if isinstance(extra_sql, list):
            for stmt in extra_sql:
                if isinstance(stmt, str) and stmt.strip():
                    conn.execute(stmt)

        if journal_mode.upper() == "WAL":
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        conn.close()

    # Optional page corruption injection (after clean SQLite close).
    if spec.get("corrupt_last_page_bytes") or _is_exact_int(
        spec.get("corrupt_page_offset")
    ):
        raw = bytearray(db_path.read_bytes())
        if _is_exact_int(spec.get("corrupt_page_offset")):
            offset = int(spec["corrupt_page_offset"])
            end = min(len(raw), offset + 256)
            for pos in range(max(100, offset), end):
                raw[pos] ^= 0xFF
        elif len(raw) >= 100:
            page_size = int.from_bytes(raw[16:18], "big")
            if page_size == 1:
                page_size = 65536
            if page_size < 512:
                page_size = 4096
            # Corrupt the header bytes (including overflow next-page pointer / B-tree
            # header) at the start of the final SQLite page while leaving the 100-byte
            # database header and fsqlite_meta intact so PRAGMA quick_check fails cleanly.
            last_page_start = max(100, len(raw) - page_size)
            end = min(len(raw), last_page_start + 64)
            for pos in range(last_page_start, end):
                raw[pos] ^= 0xFF
        db_path.write_bytes(bytes(raw))

    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass


def _materialize_snapshot_generations_from_spec(
    store_dir: Path, generations_spec: Sequence[Mapping[str, Any]]
) -> None:
    """Materialize declarative snapshot_generations from recognition/cases.json."""
    commits_dir = store_dir / "commits"
    snapshots_dir = store_dir / "snapshots"
    commits_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    snapshots_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    prev_snap: str | None = None
    for gen_spec in generations_spec:
        version = int(gen_spec["version"])
        attempt_id = str(gen_spec.get("attempt_id") or uuid.uuid4())
        store_id = str(gen_spec["store_id"])
        blobs_mode = str(gen_spec.get("blobs_mode", "none"))
        schema_version = int(gen_spec.get("schema_version", 0))
        snap_name = f"{version:012d}-{attempt_id}.sqlite"
        snap_path = snapshots_dir / snap_name
        parent_snap = (
            gen_spec["parent_snapshot"]
            if "parent_snapshot" in gen_spec
            else (None if version == 1 else prev_snap)
        )

        db_spec: dict[str, Any] = {
            "application_id": int(gen_spec.get("application_id", APP_ID)),
            "user_version": schema_version,
            "journal_mode": "DELETE",
            "fsqlite_meta": {
                "format": FORMAT_VERSION,
                "store_id": store_id,
                "engine": "snapshot",
                "blobs_mode": blobs_mode,
            },
            "extra_sql": list(gen_spec.get("extra_sql") or []),
        }
        if blobs_mode == "cas":
            db_spec["fsqlite_blob_refs"] = list(gen_spec.get("fsqlite_blob_refs") or [])
        _create_sqlite_db_from_spec(snap_path, db_spec)

        raw_bytes = snap_path.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        byte_len = len(raw_bytes)

        if isinstance(gen_spec.get("mutate_manifest_sha256"), str):
            digest = gen_spec["mutate_manifest_sha256"]

        if not gen_spec.get("omit_commit_manifest"):
            manifest = {
                "version": version,
                "attempt_id": attempt_id,
                "snapshot": snap_name,
                "parent_snapshot": parent_snap,
                "store_id": store_id,
                "schema_version": schema_version,
                "sha256": digest,
                "bytes": byte_len,
                "created_at": "2026-12-15T23:00:00.000Z",
                "writer_id": f"conformance:1:{attempt_id[:8]}",
            }
            _write_json_file(commits_dir / f"{version:012d}.json", manifest)

        if gen_spec.get("omit_snapshot_file"):
            snap_path.unlink()

        prev_snap = snap_name


def _materialize_declarative_recipe(
    recipe: Mapping[str, Any],
    root_dir: Path,
    conformance_dir: Path,
) -> Path:
    """Materialize a recognition directory recipe into root_dir and return target path."""
    store_dir = root_dir / "store"
    strict_json_dir = conformance_dir / "fixtures" / "strict-json"
    recipe_id = str(
        recipe.get("recipe")
        or recipe.get("setup_kind")
        or recipe.get("id")
        or ""
    ).lower()
    setup = recipe.get("setup")

    # 1. Full declarative `setup` spec matching conformance/fixtures/recognition/cases.json.
    if isinstance(setup, Mapping):
        kind = setup.get("kind")
        if kind == "missing" or setup.get("missing_path"):
            return root_dir / "does-not-exist"
        if kind == "dangling_symlink":
            link = root_dir / "dangling-symlink"
            link.symlink_to(root_dir / "missing-target")
            return link
        if kind == "regular_file" or "regular_file_target" in setup:
            f = root_dir / "not-a-dir.txt"
            content = setup.get("regular_file_target")
            f.write_text(
                content if isinstance(content, str) else "plain file\n",
                encoding="utf-8",
            )
            return f
        if kind == "empty_dir":
            store_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(store_dir, 0o700)
            return store_dir
        if isinstance(setup.get("symlink_target"), str):
            link = root_dir / "target-symlink"
            link.symlink_to(root_dir / setup["symlink_target"])
            return link

        store_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(store_dir, 0o700)

        # Optional legacy `base_engine` / `engine` shortcuts.
        base_engine = setup.get("base_engine") or setup.get("engine")
        if base_engine == "wal":
            materialize_wal_store(
                store_dir,
                blobs_mode=str(setup.get("blobs_mode", "none")),
                durability=str(setup.get("durability", "authoritative")),
                app_id=int(setup.get("app_id", APP_ID)),
                write_descriptor=bool(setup.get("write_descriptor", True)),
                write_db=bool(setup.get("write_db", True)),
                meta_store_id_override=setup.get("meta_store_id_override"),
            )
        elif base_engine == "snapshot":
            materialize_snapshot_store(
                store_dir,
                blobs_mode=str(setup.get("blobs_mode", "none")),
                durability=str(setup.get("durability", "authoritative")),
                generations=int(setup.get("generations", 1)),
                reclaim_generations=setup.get("reclaim_generations", ()),
                drop_head_snapshot=bool(setup.get("drop_head_snapshot", False)),
                corrupt_head_sha256=bool(setup.get("corrupt_head_sha256", False)),
                write_descriptor=bool(setup.get("write_descriptor", True)),
            )

        for d in setup.get("dirs", []) or []:
            dp = store_dir / str(d)
            dp.mkdir(mode=0o700, parents=True, exist_ok=True)

        for rel, content in (setup.get("files") or {}).items():
            dest = store_dir / str(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, Mapping):
                _write_json_file(dest, content)
            elif isinstance(content, str):
                dest.write_text(content, encoding="utf-8")
                os.chmod(dest, 0o600)

        for rel, src in (setup.get("raw_fixture_copies") or {}).items():
            src_path = _resolve_fixture_file(str(src), strict_json_dir, conformance_dir)
            dest = store_dir / str(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(src_path.read_bytes())
            os.chmod(dest, 0o600)

        for rel, src in (setup.get("copy_fixtures") or {}).items():
            src_path = _resolve_fixture_file(str(src), conformance_dir, conformance_dir)
            dest = store_dir / str(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(src_path.read_bytes())
            os.chmod(dest, 0o600)

        for rel, db_spec in (setup.get("sqlite_dbs") or {}).items():
            if isinstance(db_spec, Mapping):
                _create_sqlite_db_from_spec(store_dir / str(rel), db_spec)

        snap_gens = setup.get("snapshot_generations")
        if isinstance(snap_gens, list) and snap_gens:
            _materialize_snapshot_generations_from_spec(store_dir, snap_gens)

        for rel, link_target in (setup.get("symlinks") or {}).items():
            dest = store_dir / str(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists() or dest.is_symlink():
                dest.unlink()
            dest.symlink_to(str(link_target))

        for rel in setup.get("remove", []) or []:
            p = store_dir / str(rel)
            if p.is_symlink() or p.is_file():
                p.unlink()
            elif p.is_dir():
                shutil.rmtree(p)

        # Apply chmod strictly LAST after all setup writes.
        for rel, mode_val in (setup.get("chmod") or {}).items():
            p = store_dir if str(rel) in {".", ""} else store_dir / str(rel)
            mode_int = int(mode_val, 8) if isinstance(mode_val, str) else int(mode_val)
            os.chmod(p, mode_int)

        if setup.get("symlink_target_is_valid_wal_store") or setup.get("symlink_store_dir"):
            alias = root_dir / "store-link"
            alias.symlink_to(store_dir)
            return alias
        target_rel = setup.get("target")
        if isinstance(target_rel, str):
            return root_dir / target_rel
        return store_dir

    # 2. Named built-in recognition recipes matching docs/format-spec.md.
    if "missing-path" in recipe_id or "missing_path" in recipe_id or "nonexistent" in recipe_id:
        return root_dir / "does-not-exist"
    if "regular-file" in recipe_id or "regular_file" in recipe_id or "not-a-dir" in recipe_id:
        f = root_dir / "plain-file"
        f.write_text("not a directory\n", encoding="utf-8")
        return f
    if "dangling-symlink" in recipe_id or "dangling_symlink" in recipe_id:
        link = root_dir / "dangling"
        link.symlink_to(root_dir / "missing-target")
        return link
    if "empty" in recipe_id:
        store_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(store_dir, 0o700)
        return store_dir
    if "symlink-dir" in recipe_id or "symlink_dir" in recipe_id or "symlink-to-store" in recipe_id:
        materialize_wal_store(store_dir)
        link = root_dir / "store-symlink"
        link.symlink_to(store_dir)
        return link
    if "leftover-init-intent" in recipe_id or "leftover_init_intent" in recipe_id:
        desc = materialize_wal_store(store_dir)
        _write_json_file(
            store_dir / "init.intent.json",
            {
                "format": FORMAT_VERSION,
                "store_id": desc["store_id"],
                "engine": "wal",
                "durability": "authoritative",
                "blobs_mode": "none",
                "app_id": APP_ID,
                "schema_version": None,
                "attempt_id": str(uuid.uuid4()),
                "created_at": "2026-12-15T23:00:00.000Z",
            },
        )
        return store_dir
    if "init-intent" in recipe_id or "init_intent" in recipe_id:
        store_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(store_dir, 0o700)
        _write_json_file(
            store_dir / "init.intent.json",
            {
                "format": FORMAT_VERSION,
                "store_id": str(uuid.uuid4()),
                "engine": "wal",
                "durability": "authoritative",
                "blobs_mode": "none",
                "app_id": APP_ID,
                "schema_version": None,
                "attempt_id": str(uuid.uuid4()),
                "created_at": "2026-12-15T23:00:00.000Z",
            },
        )
        return store_dir
    if "init-lock" in recipe_id or "init_lock" in recipe_id:
        lock_dir = store_dir / "locks" / "init.lock"
        lock_dir.mkdir(parents=True, exist_ok=True)
        tok = str(uuid.uuid4())
        _write_json_file(
            lock_dir / f"owner-{tok}.json",
            {
                "host": "conformance-host",
                "boot_id": None,
                "pid_namespace": None,
                "pid": 999999,
                "pid_start": None,
                "pid_start_unit": None,
                "token": tok,
                "created_at": "2026-12-15T23:00:00.000Z",
                "heartbeat_at": "2026-12-15T23:00:00.000Z",
                "ttl_ms": 60000,
            },
        )
        return store_dir
    if "symlink" in recipe_id and ("descriptor" in recipe_id or "fsqlite" in recipe_id):
        materialize_wal_store(store_dir, write_descriptor=False)
        outside = root_dir / "real-descriptor.json"
        _write_json_file(
            outside,
            {
                "format": FORMAT_VERSION,
                "store_id": str(uuid.uuid4()),
                "engine": "wal",
                "durability": "authoritative",
                "blobs_mode": "none",
                "app_id": APP_ID,
                "created_at": "2026-12-15T23:00:00.000Z",
            },
        )
        (store_dir / "fsqlite.json").symlink_to(outside)
        return store_dir
    if "orphan" in recipe_id and "data" in recipe_id:
        materialize_wal_store(store_dir, write_descriptor=False)
        return store_dir
    if "orphan" in recipe_id and ("commit" in recipe_id or "snapshot" in recipe_id):
        materialize_snapshot_store(store_dir, write_descriptor=False)
        return store_dir
    if "bad-app-id" in recipe_id or "bad_application_id" in recipe_id or "application-id" in recipe_id:
        materialize_wal_store(store_dir, app_id=0x12345678)
        return store_dir
    if "mismatch" in recipe_id and "store" in recipe_id:
        materialize_wal_store(store_dir, meta_store_id_override=str(uuid.uuid4()))
        return store_dir
    if "missing-head" in recipe_id or "missing_head" in recipe_id:
        materialize_snapshot_store(store_dir, generations=1, drop_head_snapshot=True)
        return store_dir
    if "bad-head-sha" in recipe_id or "bad_head_sha" in recipe_id or "sha256" in recipe_id:
        materialize_snapshot_store(store_dir, generations=1, corrupt_head_sha256=True)
        return store_dir
    if "reclaimed" in recipe_id:
        materialize_snapshot_store(store_dir, generations=2, reclaim_generations=(1,))
        return store_dir
    if "missing-data" in recipe_id or "missing_data" in recipe_id or "missing-baseline" in recipe_id:
        materialize_wal_store(store_dir, write_db=False)
        return store_dir
    if "eacces" in recipe_id or "mode-000" in recipe_id or "mode_000" in recipe_id or "permission" in recipe_id:
        materialize_wal_store(store_dir)
        if "dir" in recipe_id:
            os.chmod(store_dir, 0o000)
        else:
            os.chmod(store_dir / "fsqlite.json", 0o000)
        return store_dir
    if "unsupported" in recipe_id:
        store_dir.mkdir(parents=True, exist_ok=True)
        _write_json_file(store_dir / "fsqlite.json", {"format": "f9.9"})
        return store_dir
    if "snapshot" in recipe_id:
        materialize_snapshot_store(store_dir, generations=1)
        return store_dir
    # Default: healthy WAL store.
    materialize_wal_store(store_dir)
    return store_dir


# ---------------------------------------------------------------------------
# Envelope Assertion Helpers (C14, D6, D7)
# ---------------------------------------------------------------------------


def _assert_store_envelope(
    envelope: Any,
    *,
    expected_exit_code: int,
    expected_state: str | None,
    expected_error_code: str | None,
    expected_depth: str | None = None,
    expected_checks: Mapping[str, Any] | None = None,
    expected_error_details: Mapping[str, Any] | None = None,
    expected_descriptor_is_null: bool | None = None,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
) -> list[str]:
    """Assert f2.0 store command JSON envelope structural & semantic invariants."""
    diffs: list[str] = []
    if not isinstance(envelope, dict):
        return [f"stdout JSON root must be an object, got {type(envelope).__name__}"]

    # C14: Every top-level key MUST be present (explicit null for unavailable fields).
    for key in STORE_ENVELOPE_REQUIRED_KEYS:
        if key not in envelope:
            diffs.append(f"missing required top-level key {key!r} (C14 no-omitted-keys)")

    expected_ok = expected_exit_code == 0
    if envelope.get("ok") is not expected_ok:
        diffs.append(f"ok={envelope.get('ok')!r}, expected {expected_ok!r}")

    if expected_state is not None and envelope.get("state") != expected_state:
        diffs.append(f"state={envelope.get('state')!r}, expected {expected_state!r}")

    if expected_depth is not None and envelope.get("depth") != expected_depth:
        diffs.append(f"depth={envelope.get('depth')!r}, expected {expected_depth!r}")

    if not isinstance(envelope.get("path"), str) or not envelope["path"]:
        diffs.append(f"path must be non-empty string, got {envelope.get('path')!r}")

    # Checks object MUST always contain all 6 keys.
    checks = envelope.get("checks")
    if not isinstance(checks, dict):
        diffs.append(f"checks must be an object with 6 keys, got {type(checks).__name__}")
    else:
        for ck in CHECKS_REQUIRED_KEYS:
            if ck not in checks:
                diffs.append(f"checks missing required key {ck!r} (C14 explicit-null)")
        if expected_checks is not None:
            for ck, cval in expected_checks.items():
                if checks.get(ck) != cval:
                    diffs.append(
                        f"checks.{ck}={checks.get(ck)!r}, expected {cval!r}"
                    )
        elif expected_exit_code in (1, 2, 4):
            non_null = {k: v for k, v in checks.items() if v is not None}
            if non_null:
                diffs.append(
                    f"checks must have all 6 keys explicitly null for exit {expected_exit_code}, "
                    f"got non-null {non_null}"
                )

    # Descriptor assertions.
    desc = envelope.get("descriptor")
    if expected_descriptor_is_null is True and desc is not None:
        diffs.append(f"descriptor expected null, got {desc!r}")
    elif expected_descriptor_is_null is False and not isinstance(desc, dict):
        diffs.append(f"descriptor expected object, got {desc!r}")
    if expected_exit_code in (0, 3):
        if not isinstance(desc, dict):
            diffs.append(
                f"descriptor must be a valid f2.0 object for exit {expected_exit_code}, got {desc!r}"
            )
        else:
            for dk in DESCRIPTOR_REQUIRED_KEYS:
                if dk not in desc:
                    diffs.append(f"descriptor missing key {dk!r}")
            if desc.get("format") != FORMAT_VERSION:
                diffs.append(f"descriptor.format={desc.get('format')!r}, expected 'f2.0'")
            if not _is_exact_int(desc.get("app_id")) or desc.get("app_id") != APP_ID:
                diffs.append(
                    f"descriptor.app_id={desc.get('app_id')!r}, expected exact int {APP_ID}"
                )
    elif expected_exit_code in (2, 4):
        if desc is not None:
            diffs.append(
                f"descriptor must be null for exit {expected_exit_code}, got {desc!r}"
            )

    # Error object assertions.
    err_obj = envelope.get("error")
    if expected_exit_code == 0:
        if err_obj is not None:
            diffs.append(f"error must be null on exit 0, got {err_obj!r}")
    else:
        if not isinstance(err_obj, dict):
            diffs.append(f"error must be an object on exit {expected_exit_code}, got {err_obj!r}")
        else:
            for ek in ERROR_OBJECT_REQUIRED_KEYS:
                if ek not in err_obj:
                    diffs.append(f"error missing required key {ek!r}")
            if expected_error_code is not None and err_obj.get("code") != expected_error_code:
                diffs.append(
                    f"error.code={err_obj.get('code')!r}, expected {expected_error_code!r}"
                )
            obs_code = err_obj.get("code")
            if isinstance(obs_code, str) and obs_code in taxonomy_codes:
                exp_name, _ = taxonomy_codes[obs_code]
                if exp_name is not None and err_obj.get("name") != exp_name:
                    diffs.append(
                        f"error.name={err_obj.get('name')!r}, expected {exp_name!r}"
                    )
            msg = err_obj.get("message")
            if not isinstance(msg, str) or not msg.strip():
                diffs.append("error.message must be a non-empty string")
            details = err_obj.get("details")
            if not isinstance(details, dict):
                diffs.append(f"error.details must be an object, got {type(details).__name__}")
            else:
                if obs_code == "UNSUPPORTED_FORMAT" and not isinstance(
                    details.get("format"), str
                ):
                    diffs.append("UNSUPPORTED_FORMAT error.details must contain string 'format'")
                elif obs_code == "COMMIT_OUTCOME_UNKNOWN" and (
                    "attempt_id" not in details or "version" not in details
                ):
                    diffs.append(
                        "COMMIT_OUTCOME_UNKNOWN error.details must contain 'attempt_id' and 'version'"
                    )
                if expected_error_details:
                    for dk, dv in expected_error_details.items():
                        if details.get(dk) != dv:
                            diffs.append(
                                f"error.details.{dk}={details.get(dk)!r}, expected {dv!r}"
                            )

    return diffs


def _assert_fsinspect_envelope(
    envelope: Any,
    *,
    expected_exit_code: int,
    expected_path_exists: bool | None,
    expected_error_code: str | None = None,
) -> list[str]:
    """Assert f2.0 strictly mount-only fsinspect JSON envelope invariants (D7, E11).

    `fsinspect` MUST ALWAYS emit `store: null` (even on existing store directories)
    and a `mount.resolution_method` belonging to `VALID_RESOLUTION_METHODS`.
    """
    diffs: list[str] = []
    if not isinstance(envelope, dict):
        return [f"stdout JSON root must be an object, got {type(envelope).__name__}"]

    for key in FSINSPECT_REQUIRED_KEYS:
        if key not in envelope:
            diffs.append(f"fsinspect missing required top-level key {key!r} (D7)")

    expected_ok = expected_exit_code == 0
    if envelope.get("ok") is not expected_ok:
        diffs.append(f"ok={envelope.get('ok')!r}, expected {expected_ok!r}")

    if expected_exit_code == 0:
        if (
            expected_path_exists is not None
            and envelope.get("path_exists") is not expected_path_exists
        ):
            diffs.append(
                f"path_exists={envelope.get('path_exists')!r}, expected {expected_path_exists!r}"
            )
        if not isinstance(envelope.get("resolved_ancestor"), str):
            diffs.append("resolved_ancestor must be a string on exit 0")
        mount = envelope.get("mount")
        if not isinstance(mount, dict):
            diffs.append("mount must be an object on exit 0")
        else:
            for mk in MOUNT_REQUIRED_KEYS:
                if mk not in mount:
                    diffs.append(f"mount missing required key {mk!r}")
            if not isinstance(mount.get("local_locks"), bool):
                diffs.append("mount.local_locks must be a boolean")
            if not isinstance(mount.get("persistent"), bool):
                diffs.append("mount.persistent must be a boolean")
            if mount.get("resolution_method") not in VALID_RESOLUTION_METHODS:
                diffs.append(
                    f"mount.resolution_method invalid: {mount.get('resolution_method')!r}; "
                    f"expected one of {sorted(VALID_RESOLUTION_METHODS)} (E11)"
                )
        reloc = envelope.get("relocation")
        if not isinstance(reloc, dict):
            diffs.append("relocation must be an object on exit 0")
        else:
            for rk in RELOCATION_REQUIRED_KEYS:
                if rk not in reloc:
                    diffs.append(f"relocation missing required key {rk!r}")
            rhash = reloc.get("reloc_hash")
            if not isinstance(rhash, str) or not RELOC_HASH_RE.match(rhash):
                diffs.append(f"relocation.reloc_hash invalid: {rhash!r}")
            if reloc.get("sharing_scope") not in VALID_SHARING_SCOPES:
                diffs.append(
                    f"relocation.sharing_scope invalid: {reloc.get('sharing_scope')!r}"
                )
        if envelope.get("store") is not None:
            diffs.append(
                f"store must ALWAYS be null on strictly mount-only fsinspect (E11), got {envelope.get('store')!r}"
            )
        if envelope.get("error") is not None:
            diffs.append(f"error must be null on exit 0, got {envelope.get('error')!r}")
    else:
        for null_key in ("mount", "relocation", "store"):
            if envelope.get(null_key) is not None:
                diffs.append(f"{null_key} must be null on fsinspect error")
        err_obj = envelope.get("error")
        if not isinstance(err_obj, dict):
            diffs.append("error must be an object on fsinspect exit 1")
        elif expected_error_code and err_obj.get("code") != expected_error_code:
            diffs.append(
                f"error.code={err_obj.get('code')!r}, expected {expected_error_code!r}"
            )

    return diffs


def _invoke_cli(
    cli_cmd: Sequence[str],
    args: Sequence[str],
    *,
    timeout_seconds: float,
) -> tuple[int, str, str]:
    full_cmd = [*cli_cmd, *args]
    proc = subprocess.run(
        full_cmd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


# ---------------------------------------------------------------------------
# Public API #4: run_cli_conformance
# ---------------------------------------------------------------------------


def _run_store_invocation(
    *,
    suite: str,
    case_id: str,
    cli_cmd: Sequence[str],
    subcommand_args: Sequence[str],
    root_dir: Path,
    store_dir: Path,
    expected_exit_code: int,
    expected_state: str | None,
    expected_error_code: str | None,
    expected_depth: str | None,
    expected_checks: Mapping[str, Any] | None,
    expected_error_details: Mapping[str, Any] | None = None,
    expected_descriptor_is_null: bool | None = None,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    norm_spec: Mapping[str, Any] | None,
    timeout_seconds: float,
) -> CaseResult:
    full_cmd = [*cli_cmd, *subcommand_args]
    try:
        rc, stdout, stderr = _invoke_cli(
            cli_cmd, subcommand_args, timeout_seconds=timeout_seconds
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CaseResult(
            suite=suite,
            case_id=case_id,
            command=full_cmd,
            passed=False,
            expected_exit_code=expected_exit_code,
            actual_exit_code=None,
            diffs=[f"CLI invocation failed: {exc}"],
        )

    diffs: list[str] = []
    if rc != expected_exit_code:
        diffs.append(f"exit_code={rc}, expected {expected_exit_code}")

    normalized_out: Any = None
    try:
        parsed = parse_json_strict_text(stdout, source=f"{case_id} stdout")
    except StrictJsonError as exc:
        diffs.append(f"invalid stdout JSON: {exc}")
        return CaseResult(
            suite=suite,
            case_id=case_id,
            command=full_cmd,
            passed=False,
            expected_exit_code=expected_exit_code,
            actual_exit_code=rc,
            diffs=diffs,
            stderr=stderr.strip(),
        )

    diffs.extend(
        _assert_store_envelope(
            parsed,
            expected_exit_code=expected_exit_code,
            expected_state=expected_state,
            expected_error_code=expected_error_code,
            expected_depth=expected_depth,
            expected_checks=expected_checks,
            expected_error_details=expected_error_details,
            expected_descriptor_is_null=expected_descriptor_is_null,
            taxonomy_codes=taxonomy_codes,
        )
    )

    try:
        normalized_out = normalize_value(
            parsed,
            root_dir=root_dir,
            store_dir=store_dir,
            normalization_spec=norm_spec,
            strict_validation=True,
        )
    except NormalizationError as exc:
        diffs.append(f"normalization validation failed: {exc}")

    return CaseResult(
        suite=suite,
        case_id=case_id,
        command=full_cmd,
        passed=len(diffs) == 0,
        expected_exit_code=expected_exit_code,
        actual_exit_code=rc,
        diffs=diffs,
        normalized_output=normalized_out,
        stderr=stderr.strip(),
    )


def _run_strict_json_suite(
    cli_cmd: Sequence[str],
    conformance_dir: Path,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    norm_spec: Mapping[str, Any] | None,
    timeout_seconds: float,
) -> list[CaseResult]:
    cases_path = conformance_dir / "fixtures" / "strict-json" / "cases.json"
    data = load_json_strict(cases_path)
    cases = _extract_case_list(data, "cases", "vectors", "fixtures")
    base_dir = cases_path.parent
    results: list[CaseResult] = []

    for idx, case in enumerate(cases):
        cid = str(case.get("id") or case.get("name") or f"strict-json-{idx}")
        raw_ref = (
            case.get("file")
            or case.get("fixture")
            or case.get("fixture_file")
            or case.get("raw_file")
            or case.get("path")
        )
        assert isinstance(raw_ref, str)
        fpath = _resolve_fixture_file(raw_ref, base_dir, conformance_dir)
        raw_bytes = fpath.read_bytes()

        expected_state = case.get("expected_state") or case.get("state")
        expected_exit = case.get("expected_exit_code")
        if expected_exit is None:
            expected_exit = case.get("exit_code")
        if expected_exit is None and isinstance(expected_state, str):
            expected_exit = RECOGNITION_STATE_EXIT_CODES.get(expected_state, 4)
        assert _is_exact_int(expected_exit)
        expected_err = case.get("expected_error_code")
        if expected_err is None and "error_code" in case:
            expected_err = case.get("error_code")

        with tempfile.TemporaryDirectory(prefix="fsqlite-conf-sj-") as tmp:
            root = Path(tmp)
            store_dir = root / "store"
            store_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                if expected_exit == 0:
                    _materialize_baseline_for_valid_descriptor(store_dir, raw_bytes)
                # Copy exact raw bytes without re-serializing.
                desc_dest = store_dir / "fsqlite.json"
                desc_dest.write_bytes(raw_bytes)
                os.chmod(desc_dest, 0o600)

                exp_details = case.get("expected_error_details")
                for subcmd in ("info", "validate"):
                    results.append(
                        _run_store_invocation(
                            suite="strict-json",
                            case_id=f"{cid}:{subcmd}",
                            cli_cmd=cli_cmd,
                            subcommand_args=[subcmd, str(store_dir), "--json"],
                            root_dir=root,
                            store_dir=store_dir,
                            expected_exit_code=expected_exit,
                            expected_state=expected_state,
                            expected_error_code=expected_err,
                            expected_depth="structural",
                            expected_checks=None,
                            expected_error_details=(
                                exp_details if isinstance(exp_details, Mapping) else None
                            ),
                            taxonomy_codes=taxonomy_codes,
                            norm_spec=norm_spec,
                            timeout_seconds=timeout_seconds,
                        )
                    )
            finally:
                _restore_tree_permissions(root)

    return results


def _run_recognition_suite(
    cli_cmd: Sequence[str],
    conformance_dir: Path,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    norm_spec: Mapping[str, Any] | None,
    *,
    permission_bits_ok: bool,
    skip_permission_bits: bool,
    timeout_seconds: float,
) -> list[CaseResult]:
    cases_path = conformance_dir / "fixtures" / "recognition" / "cases.json"
    data = load_json_strict(cases_path)
    cases = _extract_case_list(data, "cases", "recipes", "vectors")
    results: list[CaseResult] = []

    for idx, case in enumerate(cases):
        cid = str(case.get("id") or case.get("name") or f"recognition-{idx}")
        needs_perm = bool(
            case.get("requires_permission_bits")
            or case.get("permission_bits_required")
            or "eacces" in cid.lower()
            or "mode-000" in cid.lower()
            or "mode_000" in cid.lower()
        )
        if needs_perm and skip_permission_bits:
            results.append(
                CaseResult(
                    suite="recognition",
                    case_id=cid,
                    command=[],
                    passed=True,
                    skipped=True,
                    skip_reason="skipped by --skip-permission-bits",
                )
            )
            continue
        if needs_perm and not permission_bits_ok:
            results.append(
                CaseResult(
                    suite="recognition",
                    case_id=cid,
                    command=[],
                    passed=False,
                    diffs=[
                        "permission bits are not enforced (running as root or CAP_DAC_OVERRIDE); "
                        "pass --skip-permission-bits or set FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS=1 to opt out"
                    ],
                )
            )
            continue

        # Build list of invocations from recognition/cases.json expected.{structural,deep,deep_blobs}.
        invocations: list[dict[str, Any]] = []
        for mode_label, exp_obj in _extract_recognition_expectations(case):
            exp_state = exp_obj.get("expected_state") or exp_obj.get("state")
            exp_exit = exp_obj.get("expected_exit_code")
            if exp_exit is None:
                exp_exit = exp_obj.get("exit_code")
            exp_err = (
                exp_obj.get("expected_error_code")
                if "expected_error_code" in exp_obj
                else exp_obj.get("error_code")
            )
            exp_depth = exp_obj.get("expected_depth") or exp_obj.get("depth")
            exp_checks = exp_obj.get("expected_checks") or exp_obj.get("checks")
            exp_details = exp_obj.get("expected_error_details") or exp_obj.get(
                "error_details"
            )
            exp_desc_null = exp_obj.get("descriptor_is_null")

            if mode_label == "structural":
                for subcmd in ("info", "validate"):
                    invocations.append(
                        {
                            "label": f"{cid}:{subcmd}",
                            "command": subcmd,
                            "flags": [],
                            "expected_state": exp_state,
                            "expected_exit_code": exp_exit,
                            "expected_error_code": exp_err,
                            "expected_depth": exp_depth,
                            "expected_checks": exp_checks,
                            "expected_error_details": exp_details,
                            "expected_descriptor_is_null": exp_desc_null,
                        }
                    )
            elif mode_label == "deep":
                invocations.append(
                    {
                        "label": f"{cid}:validate-deep",
                        "command": "validate",
                        "flags": ["--deep"],
                        "expected_state": exp_state,
                        "expected_exit_code": exp_exit,
                        "expected_error_code": exp_err,
                        "expected_depth": exp_depth,
                        "expected_checks": exp_checks,
                        "expected_error_details": exp_details,
                        "expected_descriptor_is_null": exp_desc_null,
                    }
                )
            elif mode_label == "deep_blobs":
                invocations.append(
                    {
                        "label": f"{cid}:validate-deep-blobs",
                        "command": "validate",
                        "flags": ["--deep", "--blobs"],
                        "expected_state": exp_state,
                        "expected_exit_code": exp_exit,
                        "expected_error_code": exp_err,
                        "expected_depth": exp_depth,
                        "expected_checks": exp_checks,
                        "expected_error_details": exp_details,
                        "expected_descriptor_is_null": exp_desc_null,
                    }
                )
            else:
                invocations.append(
                    {
                        "label": f"{cid}:{mode_label}",
                        "command": str(exp_obj.get("command") or "info"),
                        "flags": list(exp_obj.get("flags") or []),
                        "expected_state": exp_state,
                        "expected_exit_code": exp_exit,
                        "expected_error_code": exp_err,
                        "expected_depth": exp_depth,
                        "expected_checks": exp_checks,
                        "expected_error_details": exp_details,
                        "expected_descriptor_is_null": exp_desc_null,
                    }
                )

        with tempfile.TemporaryDirectory(prefix="fsqlite-conf-rec-") as tmp:
            root = Path(tmp)
            try:
                target_path = _materialize_declarative_recipe(case, root, conformance_dir)
                for inv in invocations:
                    subcmd = str(inv["command"])
                    flags = [str(f) for f in (inv.get("flags") or [])]
                    exp_state = inv.get("expected_state")
                    exp_exit = inv.get("expected_exit_code")
                    if exp_exit is None and isinstance(exp_state, str):
                        exp_exit = RECOGNITION_STATE_EXIT_CODES.get(exp_state, 1)
                    assert _is_exact_int(exp_exit)
                    exp_err = inv.get("expected_error_code")
                    exp_depth = inv.get("expected_depth")
                    exp_checks = inv.get("expected_checks")
                    exp_details = inv.get("expected_error_details")
                    exp_desc_null = inv.get("expected_descriptor_is_null")
                    results.append(
                        _run_store_invocation(
                            suite="recognition",
                            case_id=str(inv["label"]),
                            cli_cmd=cli_cmd,
                            subcommand_args=[subcmd, str(target_path), *flags, "--json"],
                            root_dir=root,
                            store_dir=target_path,
                            expected_exit_code=exp_exit,
                            expected_state=exp_state,
                            expected_error_code=exp_err,
                            expected_depth=exp_depth,
                            expected_checks=(
                                exp_checks if isinstance(exp_checks, Mapping) else None
                            ),
                            expected_error_details=(
                                exp_details if isinstance(exp_details, Mapping) else None
                            ),
                            expected_descriptor_is_null=(
                                exp_desc_null if isinstance(exp_desc_null, bool) else None
                            ),
                            taxonomy_codes=taxonomy_codes,
                            norm_spec=norm_spec,
                            timeout_seconds=timeout_seconds,
                        )
                    )
            finally:
                _restore_tree_permissions(root)

    return results


def _run_fsinspect_suite(
    cli_cmd: Sequence[str],
    norm_spec: Mapping[str, Any] | None,
    *,
    permission_bits_ok: bool,
    skip_permission_bits: bool,
    timeout_seconds: float,
) -> list[CaseResult]:
    """Run D7 mount-only fsinspect vectors (empty dir, missing child, EACCES)."""
    results: list[CaseResult] = []

    def _run_one(
        case_id: str,
        target: Path,
        root: Path,
        *,
        expected_exit: int,
        expected_path_exists: bool | None,
        expected_error_code: str | None = None,
        check_zero_writes_in: Path | None = None,
    ) -> CaseResult:
        before_entries: list[str] | None = None
        if check_zero_writes_in is not None:
            before_entries = sorted(p.name for p in check_zero_writes_in.iterdir())
        args = ["fsinspect", str(target), "--json"]
        full_cmd = [*cli_cmd, *args]
        try:
            rc, stdout, stderr = _invoke_cli(
                cli_cmd, args, timeout_seconds=timeout_seconds
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return CaseResult(
                suite="fsinspect",
                case_id=case_id,
                command=full_cmd,
                passed=False,
                expected_exit_code=expected_exit,
                diffs=[f"CLI invocation failed: {exc}"],
            )
        diffs: list[str] = []
        if rc != expected_exit:
            diffs.append(f"exit_code={rc}, expected {expected_exit}")
        if check_zero_writes_in is not None and before_entries is not None:
            after_entries = sorted(p.name for p in check_zero_writes_in.iterdir())
            if after_entries != before_entries:
                diffs.append(
                    f"fsinspect mutated directory: before={before_entries}, after={after_entries}"
                )
        norm_out: Any = None
        try:
            parsed = parse_json_strict_text(stdout, source=f"{case_id} stdout")
        except StrictJsonError as exc:
            diffs.append(f"invalid stdout JSON: {exc}")
            return CaseResult(
                suite="fsinspect",
                case_id=case_id,
                command=full_cmd,
                passed=False,
                expected_exit_code=expected_exit,
                actual_exit_code=rc,
                diffs=diffs,
                stderr=stderr.strip(),
            )
        diffs.extend(
            _assert_fsinspect_envelope(
                parsed,
                expected_exit_code=expected_exit,
                expected_path_exists=expected_path_exists,
                expected_error_code=expected_error_code,
            )
        )
        try:
            norm_out = normalize_value(
                parsed,
                root_dir=root,
                store_dir=target,
                normalization_spec=norm_spec,
                normalize_reloc_hash=True,
                strict_validation=True,
            )
        except NormalizationError as exc:
            diffs.append(f"normalization validation failed: {exc}")

        return CaseResult(
            suite="fsinspect",
            case_id=case_id,
            command=full_cmd,
            passed=len(diffs) == 0,
            expected_exit_code=expected_exit,
            actual_exit_code=rc,
            diffs=diffs,
            normalized_output=norm_out,
            stderr=stderr.strip(),
        )

    # 1. Empty directory -> exit 0, path_exists=True, store=null, zero writes.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-fsi-empty-") as tmp:
        root = Path(tmp)
        empty = root / "empty"
        empty.mkdir(mode=0o700)
        results.append(
            _run_one(
                "fsinspect-empty-dir",
                empty,
                root,
                expected_exit=0,
                expected_path_exists=True,
                check_zero_writes_in=empty,
            )
        )

    # 2. Non-existent nested child path -> exit 0, path_exists=False, store=null, zero writes.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-fsi-missing-") as tmp:
        root = Path(tmp)
        missing = root / "does-not-exist" / "nested-store"
        results.append(
            _run_one(
                "fsinspect-missing-child",
                missing,
                root,
                expected_exit=0,
                expected_path_exists=False,
                check_zero_writes_in=root,
            )
        )

    # 3. Existing healthy store directory -> exit 0, path_exists=True, store=null ALWAYS (E11), zero writes.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-fsi-store-") as tmp:
        root = Path(tmp)
        existing = root / "existing-store"
        materialize_wal_store(existing)
        results.append(
            _run_one(
                "fsinspect-existing-store",
                existing,
                root,
                expected_exit=0,
                expected_path_exists=True,
                check_zero_writes_in=existing,
            )
        )

    # 4. Unreadable mode-000 ancestor -> exit 1, IO_ERROR.
    if skip_permission_bits:
        results.append(
            CaseResult(
                suite="fsinspect",
                case_id="fsinspect-eacces-ancestor",
                command=[],
                passed=True,
                skipped=True,
                skip_reason="skipped by --skip-permission-bits",
            )
        )
    elif not permission_bits_ok:
        results.append(
            CaseResult(
                suite="fsinspect",
                case_id="fsinspect-eacces-ancestor",
                command=[],
                passed=False,
                diffs=[
                    "permission bits are not enforced (root or CAP_DAC_OVERRIDE); "
                    "pass --skip-permission-bits to opt out"
                ],
            )
        )
    else:
        with tempfile.TemporaryDirectory(prefix="fsqlite-conf-fsi-eacces-") as tmp:
            root = Path(tmp)
            locked = root / "locked"
            locked.mkdir(mode=0o700)
            os.chmod(locked, 0o000)
            try:
                results.append(
                    _run_one(
                        "fsinspect-eacces-ancestor",
                        locked / "child",
                        root,
                        expected_exit=1,
                        expected_path_exists=None,
                        expected_error_code="IO_ERROR",
                    )
                )
            finally:
                _restore_tree_permissions(root)

    return results


def _run_cli_contract_suite(
    cli_cmd: Sequence[str],
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    norm_spec: Mapping[str, Any] | None,
    timeout_seconds: float,
) -> list[CaseResult]:
    """Run D6 validate (deep, blobs) flag matrix & snapshot read-only / reclaimed checks."""
    results: list[CaseResult] = []

    # 1. Healthy WAL store with blobs_mode="none": all 4 validate (deep, blobs) combos.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-wal-none-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        materialize_wal_store(store_dir, blobs_mode="none")
        matrix = [
            (
                "wal-none-validate-structural",
                ["validate", str(store_dir), "--json"],
                0,
                "healthy",
                None,
                "structural",
                {
                    "verified_checksums": False,
                    "verified_sqlite_integrity": False,
                    "verified_blobs": None,
                    "foreign_key_violations": None,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                },
            ),
            (
                "wal-none-validate-deep",
                ["validate", str(store_dir), "--deep", "--json"],
                0,
                "healthy",
                None,
                "deep",
                {
                    "verified_checksums": None,
                    "verified_sqlite_integrity": True,
                    "verified_blobs": None,
                    "foreign_key_violations": 0,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                },
            ),
            (
                "wal-none-validate-deep-blobs-rejected",
                ["validate", str(store_dir), "--deep", "--blobs", "--json"],
                1,
                "error",
                "INVALID_ARGUMENT",
                None,
                None,
            ),
            (
                "wal-none-validate-blobs-without-deep-rejected",
                ["validate", str(store_dir), "--blobs", "--json"],
                1,
                "error",
                "INVALID_ARGUMENT",
                None,
                None,
            ),
        ]
        for cid, args, ec, st, err_code, depth, checks in matrix:
            results.append(
                _run_store_invocation(
                    suite="cli",
                    case_id=cid,
                    cli_cmd=cli_cmd,
                    subcommand_args=args,
                    root_dir=root,
                    store_dir=store_dir,
                    expected_exit_code=ec,
                    expected_state=st,
                    expected_error_code=err_code,
                    expected_depth=depth,
                    expected_checks=checks,
                    taxonomy_codes=taxonomy_codes,
                    norm_spec=norm_spec,
                    timeout_seconds=timeout_seconds,
                )
            )

    # 2. Healthy WAL store with blobs_mode="cas": all 4 validate (deep, blobs) combos.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-wal-cas-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        materialize_wal_store(
            store_dir, blobs_mode="cas", cas_payloads=[b"fsqlite-f2-cas-blob"]
        )
        cas_matrix = [
            (
                "wal-cas-validate-deep",
                ["validate", str(store_dir), "--deep", "--json"],
                0,
                "healthy",
                None,
                "deep",
                {
                    "verified_checksums": None,
                    "verified_sqlite_integrity": True,
                    "verified_blobs": False,
                    "foreign_key_violations": 0,
                },
            ),
            (
                "wal-cas-validate-deep-blobs",
                ["validate", str(store_dir), "--deep", "--blobs", "--json"],
                0,
                "healthy",
                None,
                "deep",
                {
                    "verified_checksums": None,
                    "verified_sqlite_integrity": True,
                    "verified_blobs": True,
                    "foreign_key_violations": 0,
                },
            ),
            (
                "wal-cas-validate-blobs-without-deep-rejected",
                ["validate", str(store_dir), "--blobs", "--json"],
                1,
                "error",
                "INVALID_ARGUMENT",
                None,
                None,
            ),
        ]
        for cid, args, ec, st, err_code, depth, checks in cas_matrix:
            results.append(
                _run_store_invocation(
                    suite="cli",
                    case_id=cid,
                    cli_cmd=cli_cmd,
                    subcommand_args=args,
                    root_dir=root,
                    store_dir=store_dir,
                    expected_exit_code=ec,
                    expected_state=st,
                    expected_error_code=err_code,
                    expected_depth=depth,
                    expected_checks=checks,
                    taxonomy_codes=taxonomy_codes,
                    norm_spec=norm_spec,
                    timeout_seconds=timeout_seconds,
                )
            )

    # 3. Healthy snapshot store with legally reclaimed gen-1 snapshot (C11, C17).
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-snap-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        materialize_snapshot_store(
            store_dir, generations=2, reclaim_generations=(1,)
        )
        results.append(
            _run_store_invocation(
                suite="cli",
                case_id="snapshot-reclaimed-validate-deep",
                cli_cmd=cli_cmd,
                subcommand_args=["validate", str(store_dir), "--deep", "--json"],
                root_dir=root,
                store_dir=store_dir,
                expected_exit_code=0,
                expected_state="healthy",
                expected_error_code=None,
                expected_depth="deep",
                expected_checks={
                    "verified_checksums": True,
                    "verified_sqlite_integrity": True,
                    "verified_blobs": None,
                    "foreign_key_violations": 0,
                    "present_snapshots": 1,
                    "reclaimed_snapshots": 1,
                },
                taxonomy_codes=taxonomy_codes,
                norm_spec=norm_spec,
                timeout_seconds=timeout_seconds,
            )
        )

    # 4. Unified CLI gc flag matrix (E7): bare, --dry-run, --quiescent, --dry-run --quiescent
    #    preview (exit 0, zero deletions); --apply alone -> QuiescenceRequiredError (exit 1);
    #    --dry-run --apply -> InvalidArgumentError (exit 1); --retain 0 -> InvalidArgumentError;
    #    ONLY --apply --quiescent deletes.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-gc-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        materialize_snapshot_store(store_dir, generations=2)
        gc_matrix = [
            ("gc-bare-preview", ["gc", str(store_dir), "--retain", "1", "--json"], 0, "healthy", None),
            ("gc-dry-run-preview", ["gc", str(store_dir), "--dry-run", "--retain", "1", "--json"], 0, "healthy", None),
            ("gc-quiescent-preview", ["gc", str(store_dir), "--quiescent", "--retain", "1", "--json"], 0, "healthy", None),
            ("gc-dry-run-quiescent-preview", ["gc", str(store_dir), "--dry-run", "--quiescent", "--retain", "1", "--json"], 0, "healthy", None),
            ("gc-apply-alone-rejected", ["gc", str(store_dir), "--apply", "--retain", "1", "--json"], 1, "error", "QUIESCENCE_REQUIRED"),
            ("gc-dry-run-apply-rejected", ["gc", str(store_dir), "--dry-run", "--apply", "--json"], 1, "error", "INVALID_ARGUMENT"),
            ("gc-dry-run-apply-quiescent-rejected", ["gc", str(store_dir), "--dry-run", "--apply", "--quiescent", "--json"], 1, "error", "INVALID_ARGUMENT"),
            ("gc-retain-zero-rejected", ["gc", str(store_dir), "--retain", "0", "--json"], 1, "error", "INVALID_ARGUMENT"),
            ("gc-apply-quiescent-deletes", ["gc", str(store_dir), "--apply", "--quiescent", "--retain", "1", "--json"], 0, "healthy", None),
        ]
        for cid, args, ec, st, err_code in gc_matrix:
            results.append(
                _run_store_invocation(
                    suite="cli",
                    case_id=cid,
                    cli_cmd=cli_cmd,
                    subcommand_args=args,
                    root_dir=root,
                    store_dir=store_dir,
                    expected_exit_code=ec,
                    expected_state=st,
                    expected_error_code=err_code,
                    expected_depth=None,
                    expected_checks=None,
                    taxonomy_codes=taxonomy_codes,
                    norm_spec=norm_spec,
                    timeout_seconds=timeout_seconds,
                )
            )

    return results


def run_cli_conformance(
    cli_cmd: Sequence[str],
    *,
    suite: str = "all",
    conformance_dir: Path | str | None = None,
    skip_permission_bits: bool = False,
    timeout_seconds: float = 30.0,
) -> ConformanceRunResult:
    """Drive any black-box fsqlite CLI implementation against the f2.0 corpus."""
    if suite not in VALID_SUITES:
        raise ValueError(f"Unknown suite {suite!r}; expected one of {VALID_SUITES}")
    if not cli_cmd:
        raise ValueError("cli_cmd must contain at least one executable token")

    root = _resolve_conformance_dir(conformance_dir)
    taxonomy_raw = load_json_strict(root / "schemas" / "error-taxonomy.json")
    taxonomy_codes = _extract_error_taxonomy_codes(taxonomy_raw)
    norm_spec = load_json_strict(root / "schemas" / "normalization.json")

    env_skip = os.environ.get("FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS") == "1"
    effective_skip_perm = skip_permission_bits or env_skip
    perm_ok = True if effective_skip_perm else check_permission_bits_enforced()

    results: list[CaseResult] = []
    if suite in ("strict-json", "all"):
        results.extend(
            _run_strict_json_suite(
                cli_cmd, root, taxonomy_codes, norm_spec, timeout_seconds
            )
        )
    if suite in ("recognition", "all"):
        results.extend(
            _run_recognition_suite(
                cli_cmd,
                root,
                taxonomy_codes,
                norm_spec,
                permission_bits_ok=perm_ok,
                skip_permission_bits=effective_skip_perm,
                timeout_seconds=timeout_seconds,
            )
        )
    if suite in ("fsinspect", "all"):
        results.extend(
            _run_fsinspect_suite(
                cli_cmd,
                norm_spec,
                permission_bits_ok=perm_ok,
                skip_permission_bits=effective_skip_perm,
                timeout_seconds=timeout_seconds,
            )
        )
    if suite in ("cli", "all"):
        results.extend(
            _run_cli_contract_suite(
                cli_cmd, taxonomy_codes, norm_spec, timeout_seconds
            )
        )

    skipped_count = sum(1 for r in results if r.skipped)
    passed_count = sum(1 for r in results if r.passed and not r.skipped)
    failed_count = sum(1 for r in results if not r.passed)

    return ConformanceRunResult(
        ok=failed_count == 0,
        cli=list(cli_cmd),
        suite=suite,
        passed=passed_count,
        failed=failed_count,
        skipped=skipped_count,
        results=results,
    )


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="conformance/runner.py",
        description="Universal black-box fsqlite f2.0 conformance runner and corpus validator.",
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--self-check",
        action="store_true",
        help="Validate the entire conformance/ corpus on disk.",
    )
    mode.add_argument(
        "--cli",
        nargs=argparse.REMAINDER,
        metavar="CMD",
        help=(
            "Target fsqlite CLI command tokens to drive (place other runner flags "
            "before --cli, e.g. --suite all --cli uv run fsqlite)."
        ),
    )
    parser.add_argument(
        "--suite",
        choices=VALID_SUITES,
        default="all",
        help="Conformance suite to run with --cli (default: all).",
    )
    parser.add_argument(
        "--skip-permission-bits",
        action="store_true",
        help="Skip mode-000 EACCES probes (e.g. inside root containers).",
    )
    parser.add_argument(
        "--conformance-dir",
        type=Path,
        default=DEFAULT_CONFORMANCE_DIR,
        help="Path to the conformance/ directory.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-invocation CLI timeout in seconds (default: 30).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON summary to stdout.",
    )
    return parser


def _split_trailing_runner_flags(
    raw_cli_tokens: list[str],
    args: argparse.Namespace,
) -> list[str]:
    """Allow runner flags like --suite or --skip-permission-bits after --cli too."""
    cli_tokens: list[str] = []
    i = 0
    while i < len(raw_cli_tokens):
        tok = raw_cli_tokens[i]
        if tok == "--":
            cli_tokens.extend(raw_cli_tokens[i + 1 :])
            break
        if tok == "--suite" and i + 1 < len(raw_cli_tokens):
            args.suite = raw_cli_tokens[i + 1]
            i += 2
            continue
        if tok == "--skip-permission-bits":
            args.skip_permission_bits = True
            i += 1
            continue
        if tok == "--json":
            args.json = True
            i += 1
            continue
        if tok == "--timeout" and i + 1 < len(raw_cli_tokens):
            args.timeout = float(raw_cli_tokens[i + 1])
            i += 2
            continue
        if tok == "--conformance-dir" and i + 1 < len(raw_cli_tokens):
            args.conformance_dir = Path(raw_cli_tokens[i + 1])
            i += 2
            continue
        cli_tokens.append(tok)
        i += 1
    return cli_tokens


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    if args.self_check:
        res = self_check(args.conformance_dir)
        if args.json:
            print(json.dumps(res.to_dict(), indent=2))
        else:
            if res.ok:
                summary_parts = ", ".join(f"{k}={v}" for k, v in sorted(res.counts.items()))
                print(f"conformance self-check PASSED ({summary_parts})")
            else:
                print(
                    f"conformance self-check FAILED with {len(res.errors)} error(s):",
                    file=sys.stderr,
                )
                for err in res.errors:
                    print(f"  - {err}", file=sys.stderr)
        return 0 if res.ok else 1

    cli_tokens = _split_trailing_runner_flags(list(args.cli or []), args)
    if not cli_tokens:
        parser.error("--cli requires a command executable")

    run_res = run_cli_conformance(
        cli_tokens,
        suite=args.suite,
        conformance_dir=args.conformance_dir,
        skip_permission_bits=args.skip_permission_bits,
        timeout_seconds=args.timeout,
    )
    if args.json:
        print(json.dumps(run_res.to_dict(), indent=2))
    else:
        status = "PASSED" if run_res.ok else "FAILED"
        print(
            f"conformance cli ({run_res.suite}) {status}: "
            f"passed={run_res.passed}, failed={run_res.failed}, skipped={run_res.skipped}"
        )
        for case in run_res.results:
            if not case.passed:
                print(f"  FAIL [{case.suite}] {case.case_id}", file=sys.stderr)
                for diff in case.diffs:
                    print(f"       {diff}", file=sys.stderr)
                if case.stderr:
                    print(f"       stderr: {case.stderr}", file=sys.stderr)
    return 0 if run_res.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
