#!/usr/bin/env python3
"""Universal black-box conformance corpus validator and CLI runner for fsqlite f2.0.

Pure Python standard library (>= 3.11), zero third-party dependencies.

CLI usage:
    python3 conformance/runner.py --self-check [--json]
    python3 conformance/runner.py --cli uv run --directory packages/python --frozen fsqlite
    python3 conformance/runner.py --cli node packages/typescript/dist/cli.js
    python3 conformance/runner.py --suite cli --cli target/debug/fsqlite [--skip-permission-bits] [--json]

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
import math
import os
import re
import shutil
import sqlite3
import stat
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
REQUIRED_REVIEW_F_REFS: frozenset[str] = frozenset(f"F{i}" for i in range(1, 11))
PUBLISHED_CLI_SUBCOMMANDS: tuple[str, ...] = (
    "info",
    "validate",
    "stats",
    "doctor",
    "fsinspect",
    "compact",
    "gc",
    "seal",
)
VALID_DIRLOCK_PLATFORMS: frozenset[str] = frozenset({"linux", "darwin"})
VALID_ENVELOPE_STATES: frozenset[str] = frozenset(
    {
        "healthy",
        "error",
        "in-flight",
        "corrupt",
        "not-a-store",
        "invalid",
        "unsupported",
    }
)
_UNSPECIFIED: Any = object()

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
class ManifestLayout:
    """Manifest-resolved schema, fixture, and CLI contract paths."""

    error_taxonomy: Path
    cli_envelopes: Path
    normalization: Path
    strict_json: Path
    recognition: Path
    mountinfo: Path
    dirlock: Path
    schedules: Path
    subcommands: tuple[str, ...]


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
    covered_commands: list[str] = field(default_factory=list)
    uncovered_commands: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "cli": list(self.cli),
            "suite": self.suite,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "covered_commands": list(self.covered_commands),
            "uncovered_commands": list(self.uncovered_commands),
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


def _reject_json_constant(token: str) -> Any:
    raise StrictJsonError(f"non-standard JSON numeric constant: {token!r}")


def parse_json_strict_text(text: str, *, source: str = "<input>") -> Any:
    """Parse JSON text strictly (no BOM, no duplicate object keys, no NaN/Infinity)."""
    if text.startswith("\ufeff"):
        raise StrictJsonError(f"{source}: unexpected UTF-8 BOM")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except StrictJsonError as exc:
        raise StrictJsonError(f"{source}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise StrictJsonError(f"{source}: invalid JSON: {exc}") from exc


def load_json_strict(path: Path) -> Any:
    """Load a UTF-8 JSON file strictly (no BOM, valid UTF-8, no duplicate keys, no NaN/Infinity)."""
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


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def _strict_json_equal(actual: Any, expected: Any) -> bool:
    """Compare two JSON values strictly without Python bool/int coercion (0 != False, 1 != True)."""
    if expected is None or actual is None:
        return actual is None and expected is None
    if isinstance(expected, bool) or isinstance(actual, bool):
        return isinstance(actual, bool) and isinstance(expected, bool) and actual is expected
    if _is_exact_int(expected) or _is_exact_int(actual):
        return _is_exact_int(actual) and _is_exact_int(expected) and actual == expected
    if isinstance(expected, float) or isinstance(actual, float):
        return (
            isinstance(actual, float)
            and isinstance(expected, float)
            and math.isfinite(actual)
            and math.isfinite(expected)
            and actual == expected
        )
    if isinstance(expected, str) or isinstance(actual, str):
        return isinstance(actual, str) and isinstance(expected, str) and actual == expected
    if isinstance(expected, list) or isinstance(actual, list):
        return (
            isinstance(actual, list)
            and isinstance(expected, list)
            and len(actual) == len(expected)
            and all(_strict_json_equal(a, b) for a, b in zip(actual, expected))
        )
    if isinstance(expected, Mapping) or isinstance(actual, Mapping):
        if not (isinstance(actual, Mapping) and isinstance(expected, Mapping)):
            return False
        if set(actual.keys()) != set(expected.keys()):
            return False
        return all(_strict_json_equal(actual[k], expected[k]) for k in expected)
    return type(actual) is type(expected) and actual == expected


def _canonicalize_path_for_compare(path_str: str) -> str:
    """Canonicalize a path string, resolving nearest existing ancestor for symlinks."""
    normalized = path_str.replace("\\", "/")
    if normalized == ":memory:":
        return normalized
    p = Path(normalized)
    if p.exists():
        return os.path.realpath(str(p)).replace("\\", "/").rstrip("/") or "/"
    # Resolve nearest existing ancestor + trailing non-existent components.
    missing_parts: list[str] = []
    cur = p
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            break
        missing_parts.append(cur.name)
        cur = parent
    base = os.path.realpath(str(cur)).replace("\\", "/").rstrip("/")
    if not missing_parts:
        return base or "/"
    tail = "/".join(reversed(missing_parts))
    return f"{base}/{tail}" if base else f"/{tail}"


def _paths_match(actual: str, expected: Path | str) -> bool:
    """Return True if actual path refers to the same path as expected (allowing realpath alias)."""
    if not isinstance(actual, str) or not actual:
        return False
    raw_a = actual.replace("\\", "/").rstrip("/") or "/"
    raw_e = str(expected).replace("\\", "/").rstrip("/") or "/"
    if raw_a == raw_e:
        return True
    return _canonicalize_path_for_compare(raw_a) == _canonicalize_path_for_compare(raw_e)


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
        json.loads(text, object_pairs_hook=_hook, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, StrictJsonError):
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


def classify_mount_category(local_locks: bool, persistent: bool) -> str:
    """Map (local_locks, persistent) onto canonical mount classification."""
    if local_locks and persistent:
        return "local-disk"
    if local_locks and not persistent:
        return "volatile-local"
    if (not local_locks) and persistent:
        return "persistent-shared"
    return "unknown"


def evaluate_mount_admission(
    local_locks: bool, persistent: bool
) -> dict[str, dict[str, Any]]:
    """Reference f2.0 admission matrix across all 4 (engine, durability) modes."""
    refuse: dict[str, Any] = {
        "action": "refuse",
        "error_code": "NON_LOCAL_MOUNT",
        "library_error": "NonLocalMountError",
        "exit_code": 1,
    }
    if local_locks and persistent:
        return {
            "wal+authoritative": {"action": "allow"},
            "wal+cache": {"action": "allow"},
            "snapshot+authoritative": {"action": "allow"},
            "snapshot+cache": {"action": "allow"},
        }
    if local_locks and not persistent:
        return {
            "wal+authoritative": dict(refuse),
            "wal+cache": {"action": "allow"},
            "snapshot+authoritative": dict(refuse),
            "snapshot+cache": {"action": "allow"},
        }
    if (not local_locks) and persistent:
        return {
            "wal+authoritative": dict(refuse),
            "wal+cache": {"action": "relocate", "would_relocate_wal_cache": True},
            "snapshot+authoritative": {"action": "allow_qualified"},
            "snapshot+cache": {"action": "allow_qualified"},
        }
    # Unknown / unverified (local_locks=False, persistent=False): fail closed.
    return {
        "wal+authoritative": dict(refuse),
        "wal+cache": {"action": "relocate", "would_relocate_wal_cache": True},
        "snapshot+authoritative": dict(refuse),
        "snapshot+cache": {
            "action": "refuse_unless_explicit",
            "error_code": "NON_LOCAL_MOUNT",
            "library_error": "NonLocalMountError",
            "exit_code": 1,
        },
    }


def evaluate_dirlock_decision(case: Mapping[str, Any]) -> tuple[bool, bool]:
    """Reference f2.0 DirLock stale-owner decision logic (A9, A18, B3, B8).

    Returns ``(stale, allow_instant_reclaim)``:
    - Platform is explicit (``"linux"`` or ``"darwin"``).
    - Linux requires two equal non-null ``pid_namespace`` values for local PID proof;
      Darwin allows ``null`` namespaces (no Linux PID namespaces).
    - ``EPERM`` on ``kill(pid, 0)`` is treated as alive (never instant proof of death).
    - Missing or incomparable ``pid_start`` / ``pid_start_unit`` is inconclusive and
      routes to ``(fs_now_ms - owner_mtime_ms) > ttl_ms`` expiry.
    - Reboot proof (``owner.boot_id != local.boot_id`` on same host) applies ONLY when
      ``local_locks is True``.
    """
    platform = case.get("platform")
    if platform not in VALID_DIRLOCK_PLATFORMS:
        raise ValueError(
            f"dirlock decision case must specify platform in {sorted(VALID_DIRLOCK_PLATFORMS)}, got {platform!r}"
        )
    local_locks = case.get("local_locks")
    if not isinstance(local_locks, bool):
        raise ValueError(f"dirlock decision local_locks must be bool, got {local_locks!r}")
    local_id = case.get("local_identity")
    owner = case.get("owner")
    os_probe = case.get("os_probe")
    clock = case.get("clock")
    if not (
        isinstance(local_id, Mapping)
        and isinstance(owner, Mapping)
        and isinstance(os_probe, Mapping)
        and isinstance(clock, Mapping)
    ):
        raise ValueError("dirlock decision case missing local_identity/owner/os_probe/clock objects")

    ttl_ms = owner.get("ttl_ms")
    fs_now_ms = clock.get("fs_now_ms")
    owner_mtime_ms = clock.get("owner_mtime_ms")
    if not (_is_exact_int(ttl_ms) and _is_exact_int(fs_now_ms) and _is_exact_int(owner_mtime_ms)):
        raise ValueError("dirlock decision ttl_ms, fs_now_ms, owner_mtime_ms must be exact integers")

    ttl_expired = (fs_now_ms - owner_mtime_ms) > ttl_ms

    o_host = owner.get("host")
    l_host = local_id.get("host")
    if isinstance(o_host, str) and isinstance(l_host, str) and o_host == l_host:
        o_boot = owner.get("boot_id")
        l_boot = local_id.get("boot_id")
        if isinstance(o_boot, str) and isinstance(l_boot, str):
            if o_boot != l_boot:
                if local_locks:
                    return (True, True)
                # Shared mount (local_locks == False): different boot_id on same hostname
                # is inconclusive -> fall through to fs_now_ms TTL expiry.
                return (ttl_expired, False)

            # Same host and same non-null boot_id: check platform namespace rule.
            o_ns = owner.get("pid_namespace")
            l_ns = local_id.get("pid_namespace")
            if platform == "linux":
                ns_ok = (
                    isinstance(o_ns, str)
                    and isinstance(l_ns, str)
                    and o_ns == l_ns
                )
            else:
                # Darwin has no Linux PID namespaces; null is valid.
                ns_ok = o_ns is None and l_ns is None

            if ns_ok and _is_exact_int(owner.get("pid")):
                kill_res = os_probe.get("kill_0_result")
                if kill_res == "ESRCH":
                    return (True, True)
                if kill_res in ("0", "EPERM"):
                    o_start = owner.get("pid_start")
                    o_unit = owner.get("pid_start_unit")
                    obs_start = os_probe.get("observed_pid_start")
                    obs_unit = os_probe.get(
                        "observed_pid_start_unit", local_id.get("pid_start_unit")
                    )
                    if (
                        _is_exact_int(o_start)
                        and _is_exact_int(obs_start)
                        and isinstance(o_unit, str)
                        and isinstance(obs_unit, str)
                        and o_unit == obs_unit
                    ):
                        if o_start != obs_start:
                            return (True, True)
                        return (False, False)
                    # Missing or incomparable pid_start / pid_start_unit -> TTL expiry.
                    return (ttl_expired, False)

    return (ttl_expired, False)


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
                and _is_finite_number(val)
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
        if _is_finite_number(val):
            minimum = fspec.get("minimum")
            if isinstance(minimum, (int, float)) and val < minimum:
                raise NormalizationError(
                    f"{field_path}: value {val} is below minimum {minimum}"
                )

    def _walk(node: Any, dotted_path: str, key: str) -> Any:
        if isinstance(node, float) and not math.isfinite(node):
            raise NormalizationError(
                f"{dotted_path or '<root>'}: non-finite float value {node!r} is forbidden in JSON"
            )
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


def _resolve_manifest_layout(
    conformance_dir: Path,
    manifest: Mapping[str, Any],
    errors: list[str],
) -> ManifestLayout | None:
    """Resolve ALL required schema and fixture paths ONCE from manifest.json (A15)."""
    schemas_sec = manifest.get("schemas")
    fixtures_sec = manifest.get("fixtures")
    if not isinstance(schemas_sec, Mapping):
        errors.append("manifest.json: missing 'schemas' mapping")
        return None
    if not isinstance(fixtures_sec, Mapping):
        errors.append("manifest.json: missing 'fixtures' mapping")
        return None

    def _resolve_entry(section: Mapping[str, Any], section_name: str, key: str) -> Path | None:
        entry = section.get(key)
        rel: str | None = None
        if isinstance(entry, str):
            rel = entry
        elif isinstance(entry, Mapping) and isinstance(entry.get("path"), str):
            rel = entry["path"]
        if not rel:
            errors.append(f"manifest.json: missing required entry {section_name}.{key}")
            return None
        full_path = (conformance_dir / rel).resolve()
        if not _is_within_dir(full_path, conformance_dir):
            errors.append(
                f"manifest.json: {section_name}.{key} escapes conformance directory: {rel}"
            )
            return None
        if not full_path.exists():
            errors.append(f"manifest.json: {section_name}.{key} does not exist: {rel}")
            return None
        return full_path

    error_taxonomy = _resolve_entry(schemas_sec, "schemas", "error_taxonomy")
    cli_envelopes = _resolve_entry(schemas_sec, "schemas", "cli_envelopes")
    normalization = _resolve_entry(schemas_sec, "schemas", "normalization")
    strict_json = _resolve_entry(fixtures_sec, "fixtures", "strict_json")
    recognition = _resolve_entry(fixtures_sec, "fixtures", "recognition")
    mountinfo = _resolve_entry(fixtures_sec, "fixtures", "mountinfo")
    dirlock = _resolve_entry(fixtures_sec, "fixtures", "dirlock")
    schedules = _resolve_entry(fixtures_sec, "fixtures", "schedules")

    cli_contract = manifest.get("cli_adapter_contract")
    subcommands_raw = (
        cli_contract.get("subcommands") if isinstance(cli_contract, Mapping) else None
    )
    subcommands: tuple[str, ...] = ()
    if not isinstance(subcommands_raw, list) or not all(
        isinstance(s, str) and s for s in subcommands_raw
    ):
        errors.append(
            "manifest.json: cli_adapter_contract.subcommands must be a non-empty list of strings"
        )
    else:
        subcommands = tuple(subcommands_raw)
        missing_cmds = [c for c in PUBLISHED_CLI_SUBCOMMANDS if c not in subcommands]
        if missing_cmds:
            errors.append(
                f"manifest.json: cli_adapter_contract.subcommands missing published commands {missing_cmds}"
            )

    if any(
        p is None
        for p in (
            error_taxonomy,
            cli_envelopes,
            normalization,
            strict_json,
            recognition,
            mountinfo,
            dirlock,
            schedules,
        )
    ):
        return None
    assert error_taxonomy is not None
    assert cli_envelopes is not None
    assert normalization is not None
    assert strict_json is not None
    assert recognition is not None
    assert mountinfo is not None
    assert dirlock is not None
    assert schedules is not None
    return ManifestLayout(
        error_taxonomy=error_taxonomy,
        cli_envelopes=cli_envelopes,
        normalization=normalization,
        strict_json=strict_json,
        recognition=recognition,
        mountinfo=mountinfo,
        dirlock=dirlock,
        schedules=schedules,
        subcommands=subcommands or PUBLISHED_CLI_SUBCOMMANDS,
    )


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


def _extract_state_taxonomy(
    taxonomy: Mapping[str, Any],
) -> dict[str, tuple[int, str | None, str | None]]:
    """Extract envelope_state -> (exit_code, expected_error_code_or_none, expected_error_name_or_none)."""
    states: dict[str, tuple[int, str | None, str | None]] = {
        "error": (1, None, None),
    }
    rec_states = taxonomy.get("recognition_states")
    if isinstance(rec_states, list):
        for item in rec_states:
            if not isinstance(item, Mapping):
                continue
            st = item.get("state")
            ec = item.get("exit_code")
            err_code = item.get("error_code")
            lib_err = item.get("library_error")
            if isinstance(st, str) and _is_exact_int(ec):
                states[st] = (
                    ec,
                    str(err_code) if isinstance(err_code, str) else None,
                    str(lib_err) if isinstance(lib_err, str) else None,
                )
    return states


def _validate_state_code_exit_consistency(
    *,
    context: str,
    state: Any,
    exit_code: Any,
    error_code: Any,
    error_name: Any,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    state_taxonomy: Mapping[str, tuple[int, str | None, str | None]],
    errors: list[str],
) -> None:
    """Assert state, exit_code, error_code, and error_name agree strictly with error-taxonomy.json."""
    if not isinstance(state, str) or state not in VALID_ENVELOPE_STATES:
        errors.append(f"{context}: invalid or missing expected_state {state!r}")
        return
    if not _is_exact_int(exit_code) or exit_code not in REQUIRED_EXIT_CODES:
        errors.append(f"{context}: invalid or missing expected_exit_code {exit_code!r}")
        return

    if state in state_taxonomy:
        exp_ec, exp_code, exp_name = state_taxonomy[state]
        if exit_code != exp_ec:
            errors.append(
                f"{context}: state {state!r} has expected_exit_code={exit_code}, "
                f"but error-taxonomy.json requires exit_code={exp_ec}"
            )
        if state == "healthy":
            if error_code is not None:
                errors.append(
                    f"{context}: state 'healthy' must have expected_error_code=null, got {error_code!r}"
                )
            if error_name is not None:
                errors.append(
                    f"{context}: state 'healthy' must have expected_error_name=null, got {error_name!r}"
                )
        elif state == "error":
            if not isinstance(error_code, str) or error_code not in taxonomy_codes:
                errors.append(
                    f"{context}: state 'error' requires an operational error_code from taxonomy, got {error_code!r}"
                )
            else:
                tax_name, tax_ec = taxonomy_codes[error_code]
                if tax_ec is not None and tax_ec != 1:
                    errors.append(
                        f"{context}: state 'error' references error_code {error_code!r} "
                        f"with taxonomy exit_code={tax_ec} (expected 1)"
                    )
                if error_name is not None and tax_name is not None and error_name != tax_name:
                    errors.append(
                        f"{context}: error_name {error_name!r} disagrees with taxonomy name {tax_name!r} for {error_code!r}"
                    )
        else:
            if exp_code is not None and error_code != exp_code:
                errors.append(
                    f"{context}: state {state!r} has expected_error_code={error_code!r}, "
                    f"expected {exp_code!r}"
                )
            if error_name is not None and exp_name is not None and error_name != exp_name:
                errors.append(
                    f"{context}: state {state!r} has expected_error_name={error_name!r}, "
                    f"expected {exp_name!r}"
                )

    if error_code is not None:
        if not isinstance(error_code, str) or error_code not in taxonomy_codes:
            errors.append(
                f"{context}: expected_error_code {error_code!r} not found in error-taxonomy.json"
            )
        else:
            tax_name, tax_ec = taxonomy_codes[error_code]
            if tax_ec is not None and exit_code != tax_ec:
                errors.append(
                    f"{context}: expected_exit_code={exit_code} disagrees with taxonomy "
                    f"exit_code={tax_ec} for error_code {error_code!r}"
                )
            if error_name is not None and tax_name is not None and error_name != tax_name:
                errors.append(
                    f"{context}: expected_error_name={error_name!r} disagrees with taxonomy "
                    f"name={tax_name!r} for error_code {error_code!r}"
                )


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

    # Validate commands section (all 8 published CLI subcommands).
    commands = envelopes.get("commands")
    if not isinstance(commands, Mapping):
        errors.append("cli-envelopes.json: missing commands section")
    else:
        for req_cmd in PUBLISHED_CLI_SUBCOMMANDS:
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
            sig_contract = gc_spec.get("library_signature_contract")
            if not (
                isinstance(sig_contract, Mapping)
                and sig_contract.get("spec_ref") == "F2"
                and "(*, dry_run" in str(sig_contract.get("python", ""))
            ):
                errors.append(
                    "cli-envelopes.json: gc.library_signature_contract must document keyword-only Python gc (F2)"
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
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    state_taxonomy: Mapping[str, tuple[int, str | None, str | None]],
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

        expected_state = case.get("expected_state") or case.get("state")
        expected_error_code = case.get("expected_error_code")
        if expected_error_code is None and "error_code" in case:
            expected_error_code = case.get("error_code")
        expected_error_name = case.get("expected_error_name")
        ec = case.get("expected_exit_code")
        if ec is None and "exit_code" in case:
            ec = case.get("exit_code")

        _validate_state_code_exit_consistency(
            context=f"strict-json case {cid!r}",
            state=expected_state,
            exit_code=ec,
            error_code=expected_error_code,
            error_name=expected_error_name,
            taxonomy_codes=taxonomy_codes,
            state_taxonomy=state_taxonomy,
            errors=errors,
        )
        if expected_error_code == "UNSUPPORTED_FORMAT":
            details = case.get("expected_error_details")
            if not isinstance(details, Mapping) or not isinstance(details.get("format"), str):
                errors.append(
                    f"strict-json case {cid!r}: UNSUPPORTED_FORMAT must specify string expected_error_details.format"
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

    # Forensic Check 7 (A16): nan-constant.json & unknown-format-malformed-json.json
    # MUST fail strict JSON parsing before format dispatch and expect invalid (exit 4).
    for special_name, expected_substr in (
        ("nan-constant.json", "NaN"),
        ("unknown-format-malformed-json.json", "f3.0"),
    ):
        sp_path = _find_named_fixture(special_name)
        if sp_path is None:
            errors.append(f"strict-json: required fixture {special_name!r} not found (A16)")
            continue
        raw_txt = sp_path.read_bytes().decode("utf-8", errors="replace")
        if expected_substr not in raw_txt:
            errors.append(
                f"strict-json: {special_name} must contain {expected_substr!r} (A16)"
            )
        try:
            load_json_strict(sp_path)
            errors.append(
                f"strict-json: {special_name} unexpectedly parsed cleanly under load_json_strict (A16)"
            )
        except StrictJsonError:
            pass
        sp_cases = [c for c in cases if str(c.get("file") or "") == special_name]
        if not sp_cases:
            errors.append(
                f"strict-json/cases.json: missing case referencing {special_name!r} (A16)"
            )
        else:
            sc = sp_cases[0]
            if (
                sc.get("expected_state") != "invalid"
                or sc.get("expected_exit_code") != 4
                or sc.get("expected_error_code") != "INVALID_DESCRIPTOR"
            ):
                errors.append(
                    f"strict-json/cases.json: {special_name} must expect invalid / exit 4 / INVALID_DESCRIPTOR (A16)"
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
    strict_json_dir: Path,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    state_taxonomy: Mapping[str, tuple[int, str | None, str | None]],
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

    for idx, case in enumerate(cases):
        cid = str(case.get("id") or case.get("name") or f"case[{idx}]")
        if cid in seen_ids:
            errors.append(f"recognition/cases.json: duplicate case id {cid!r}")
        seen_ids.add(cid)

        exps = _extract_recognition_expectations(case)
        if not exps:
            errors.append(f"recognition case {cid!r}: contains no invocations/expectations")
        for mode_label, exp in exps:
            st = exp.get("expected_state") or exp.get("state")
            if isinstance(st, str):
                covered_states.add(st)
            ec = exp.get("expected_exit_code")
            if ec is None and "exit_code" in exp:
                ec = exp.get("exit_code")
            err_code = exp.get("expected_error_code")
            if err_code is None and "error_code" in exp:
                err_code = exp.get("error_code")
            err_name = exp.get("expected_error_name")
            if isinstance(err_code, str) and err_code in taxonomy_codes:
                covered_error_codes.add(err_code)

            _validate_state_code_exit_consistency(
                context=f"recognition case {cid!r} ({mode_label})",
                state=st,
                exit_code=ec,
                error_code=err_code,
                error_name=err_name,
                taxonomy_codes=taxonomy_codes,
                state_taxonomy=state_taxonomy,
                errors=errors,
            )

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
    """Validate conformance/fixtures/mountinfo/ cases, topology, and reference admission matrix."""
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
    if not cases_path.is_file():
        errors.append(f"missing mountinfo cases file: {cases_path}")
        return len(parsed_files)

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
        if not isinstance(ref, str) or not ref:
            errors.append(f"mountinfo case {cid!r}: missing .mountinfo file reference")
            continue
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

        # Cross-verify visible mount-tree topology resolution & reference admission matrix (A15).
        target_path = case.get("target_path") or case.get("query_path")
        if not isinstance(target_path, str):
            errors.append(f"mountinfo case {cid!r}: missing target_path")
            continue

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
        if resolved is None:
            errors.append(f"mountinfo case {cid!r}: failed to resolve {target_path!r}")
            continue

        local_locks, persistent = classify_linux_fstype(resolved.fstype)
        if not isinstance(exp_obj.get("local_locks"), bool) or (
            local_locks != exp_obj["local_locks"]
        ):
            errors.append(
                f"mountinfo case {cid!r}: fstype {resolved.fstype!r} classified "
                f"local_locks={local_locks}, expected {exp_obj.get('local_locks')!r}"
            )
        if not isinstance(exp_obj.get("persistent"), bool) or (
            persistent != exp_obj["persistent"]
        ):
            errors.append(
                f"mountinfo case {cid!r}: fstype {resolved.fstype!r} classified "
                f"persistent={persistent}, expected {exp_obj.get('persistent')!r}"
            )
        expected_class = classify_mount_category(local_locks, persistent)
        if exp_obj.get("classification") != expected_class:
            errors.append(
                f"mountinfo case {cid!r}: classification={exp_obj.get('classification')!r}, "
                f"reference expects {expected_class!r}"
            )

        # Verify ALL 4 admission modes against reference admission matrix (A15).
        ref_admission = evaluate_mount_admission(local_locks, persistent)
        admission = exp_obj.get("admission")
        if not isinstance(admission, Mapping):
            errors.append(f"mountinfo case {cid!r}: missing expected.admission matrix")
            continue
        for mode_key, ref_adm in ref_admission.items():
            adm = admission.get(mode_key)
            if not isinstance(adm, Mapping):
                errors.append(
                    f"mountinfo case {cid!r}: missing admission.{mode_key}"
                )
                continue
            if adm.get("action") != ref_adm["action"]:
                errors.append(
                    f"mountinfo case {cid!r} admission.{mode_key}: action={adm.get('action')!r}, "
                    f"reference expects {ref_adm['action']!r}"
                )
            for req_field in ("error_code", "library_error", "exit_code", "would_relocate_wal_cache"):
                if req_field in ref_adm:
                    if not _strict_json_equal(adm.get(req_field), ref_adm[req_field]):
                        errors.append(
                            f"mountinfo case {cid!r} admission.{mode_key}.{req_field}="
                            f"{adm.get(req_field)!r}, reference expects {ref_adm[req_field]!r}"
                        )
            if isinstance(adm.get("error_code"), str) and adm["error_code"] not in taxonomy_codes:
                errors.append(
                    f"mountinfo case {cid!r} admission.{mode_key}: "
                    f"unknown error_code {adm['error_code']!r}"
                )

    return len(parsed_files)


def _check_dirlock_wire_vector(
    item: Mapping[str, Any],
    owner_filename_re: re.Pattern[str],
    required_keys: set[str],
    ttl_min: int,
) -> list[str]:
    """Return list of wire-schema violations for one DirLock wire_vectors item."""
    violations: list[str] = []
    owner = item.get("owner") or item.get("owner_metadata")
    if not isinstance(owner, Mapping):
        return ["missing owner object"]
    missing = sorted(required_keys - set(owner.keys()))
    if missing:
        violations.append(f"missing required keys {missing}")
    extra = sorted(set(owner.keys()) - required_keys)
    if extra:
        violations.append(f"unexpected keys {extra}")
    filename = item.get("filename")
    if not isinstance(filename, str) or not owner_filename_re.match(filename):
        violations.append(f"invalid owner filename {filename!r}")
    token = owner.get("token")
    if not isinstance(token, str) or not UUID4_RE.match(token):
        violations.append(f"invalid owner.token {token!r}")
    elif isinstance(filename, str) and filename != f"owner-{token}.json":
        violations.append(f"owner.token {token!r} disagrees with filename {filename!r}")
    pid_start = owner.get("pid_start")
    pid_start_unit = owner.get("pid_start_unit")
    if (pid_start is None) != (pid_start_unit is None):
        violations.append("pid_start and pid_start_unit must be null/non-null together")
    if pid_start is not None and not _is_exact_int(pid_start):
        violations.append(f"pid_start must be exact int or null, got {pid_start!r}")
    if pid_start_unit is not None and pid_start_unit not in VALID_PID_START_UNITS:
        violations.append(f"invalid pid_start_unit {pid_start_unit!r}")
    ttl_ms = owner.get("ttl_ms")
    if not _is_exact_int(ttl_ms) or ttl_ms < ttl_min:
        violations.append(f"ttl_ms must be exact integer >= {ttl_min}, got {ttl_ms!r}")
    if not isinstance(owner.get("host"), str) or not owner["host"]:
        violations.append("host must be non-empty string")
    if not _is_exact_int(owner.get("pid")) or owner["pid"] < 1:
        violations.append(f"pid must be exact integer >= 1, got {owner.get('pid')!r}")
    for ts_key in ("created_at", "heartbeat_at"):
        ts = owner.get(ts_key)
        if not isinstance(ts, str) or not TIMESTAMP_UTC_RE.match(ts):
            violations.append(f"{ts_key} invalid UTC timestamp {ts!r}")
    return violations


def _validate_dirlock_fixtures(
    cases_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> int:
    """Validate conformance/fixtures/dirlock/cases.json wire vectors, proc/stat, and decisions (A9, A15)."""
    if not cases_path.is_file():
        errors.append(f"missing dirlock cases file: {cases_path}")
        return 0
    try:
        data = load_json_strict(cases_path)
    except ConformanceError as exc:
        errors.append(f"dirlock/cases.json: {exc}")
        return 0
    if not isinstance(data, Mapping):
        errors.append("dirlock/cases.json: root must be a JSON object")
        return 0

    for rpath, pattern in _collect_regex_strings(data, "dirlock"):
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"dirlock/cases.json: invalid regex at {rpath}: {exc}")

    constraints = data.get("schema_constraints")
    req_keys = set(
        constraints.get("required_keys")
        if isinstance(constraints, Mapping) and isinstance(constraints.get("required_keys"), list)
        else (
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
        )
    )
    owner_fn_re = re.compile(
        str(constraints.get("owner_filename_regex"))
        if isinstance(constraints, Mapping) and isinstance(constraints.get("owner_filename_regex"), str)
        else r"^owner-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json$"
    )
    ttl_min = (
        int(constraints["ttl_ms_minimum"])
        if isinstance(constraints, Mapping) and _is_exact_int(constraints.get("ttl_ms_minimum"))
        else 1000
    )

    wire_vectors = data.get("wire_vectors")
    proc_vectors = data.get("linux_proc_stat_vectors")
    decision_cases = data.get("decision_cases")
    if not isinstance(wire_vectors, list) or not wire_vectors:
        errors.append("dirlock/cases.json: wire_vectors must be a non-empty list")
        wire_vectors = []
    if not isinstance(proc_vectors, list) or not proc_vectors:
        errors.append("dirlock/cases.json: linux_proc_stat_vectors must be a non-empty list")
        proc_vectors = []
    if not isinstance(decision_cases, list) or not decision_cases:
        errors.append("dirlock/cases.json: decision_cases must be a non-empty list")
        decision_cases = []

    seen_ids: set[str] = set()
    total_count = 0

    for idx, item in enumerate(wire_vectors):
        if not isinstance(item, Mapping):
            errors.append(f"dirlock wire_vectors[{idx}]: expected object")
            continue
        total_count += 1
        cid = str(item.get("id") or f"wire[{idx}]")
        if cid in seen_ids:
            errors.append(f"dirlock/cases.json: duplicate case id {cid!r}")
        seen_ids.add(cid)

        is_invalid_case = bool(item.get("expect_invalid") or item.get("valid") is False)
        violations = _check_dirlock_wire_vector(item, owner_fn_re, req_keys, ttl_min)
        if not is_invalid_case and violations:
            errors.append(f"dirlock wire vector {cid!r}: unexpected violations {violations}")
        elif is_invalid_case and not violations:
            errors.append(
                f"dirlock wire vector {cid!r}: marked valid=false but passed all wire constraints"
            )
        owner = item.get("owner")
        src = item.get("source_inputs")
        if (
            not is_invalid_case
            and isinstance(owner, Mapping)
            and isinstance(src, Mapping)
            and _is_exact_int(src.get("kp_proc_p_starttime_tv_sec"))
            and _is_exact_int(src.get("kp_proc_p_starttime_tv_usec"))
            and _is_exact_int(owner.get("pid_start"))
        ):
            expected_us = (
                src["kp_proc_p_starttime_tv_sec"] * 1_000_000
                + src["kp_proc_p_starttime_tv_usec"]
            )
            if owner["pid_start"] != expected_us:
                errors.append(
                    f"dirlock case {cid!r}: darwin_epoch_us {owner['pid_start']} != {expected_us}"
                )

    for idx, item in enumerate(proc_vectors):
        if not isinstance(item, Mapping):
            errors.append(f"dirlock linux_proc_stat_vectors[{idx}]: expected object")
            continue
        total_count += 1
        cid = str(item.get("id") or f"proc_stat[{idx}]")
        if cid in seen_ids:
            errors.append(f"dirlock/cases.json: duplicate case id {cid!r}")
        seen_ids.add(cid)
        raw_stat = item.get("raw_stat")
        if isinstance(raw_stat, str) and _is_exact_int(item.get("expected_pid_start")):
            try:
                last_rparen = raw_stat.rindex(")")
                fields_after = raw_stat[last_rparen + 1 :].strip().split()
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

    observed_platforms: set[str] = set()
    for idx, item in enumerate(decision_cases):
        if not isinstance(item, Mapping):
            errors.append(f"dirlock decision_cases[{idx}]: expected object")
            continue
        total_count += 1
        cid = str(item.get("id") or f"decision[{idx}]")
        if cid in seen_ids:
            errors.append(f"dirlock/cases.json: duplicate case id {cid!r}")
        seen_ids.add(cid)

        plat = item.get("platform")
        if plat not in VALID_DIRLOCK_PLATFORMS:
            errors.append(
                f"dirlock decision {cid!r}: missing or invalid platform {plat!r}; "
                f"expected one of {sorted(VALID_DIRLOCK_PLATFORMS)} (A9)"
            )
            continue
        observed_platforms.add(str(plat))

        exp = item.get("expected")
        if not isinstance(exp, Mapping) or not isinstance(exp.get("stale"), bool) or not isinstance(
            exp.get("allow_instant_reclaim"), bool
        ):
            errors.append(
                f"dirlock decision {cid!r}: expected must include boolean stale and allow_instant_reclaim"
            )
            continue

        try:
            actual_stale, actual_instant = evaluate_dirlock_decision(item)
        except ValueError as exc:
            errors.append(f"dirlock decision {cid!r}: {exc}")
            continue
        if actual_stale is not exp["stale"]:
            errors.append(
                f"dirlock decision {cid!r}: reference evaluator got stale={actual_stale}, "
                f"fixture expects stale={exp['stale']} (A9, A15)"
            )
        if actual_instant is not exp["allow_instant_reclaim"]:
            errors.append(
                f"dirlock decision {cid!r}: reference evaluator got "
                f"allow_instant_reclaim={actual_instant}, fixture expects {exp['allow_instant_reclaim']} (A9, A15)"
            )

        err_code = item.get("expected_error_code") or item.get("error_code")
        if isinstance(err_code, str) and err_code not in taxonomy_codes:
            errors.append(
                f"dirlock case {cid!r}: unknown error code {err_code!r}"
            )

    missing_plats = sorted(VALID_DIRLOCK_PLATFORMS - observed_platforms)
    if missing_plats:
        errors.append(
            f"dirlock/cases.json: decision_cases must cover both linux and darwin, missing {missing_plats} (A9)"
        )

    return total_count


def _validate_schedules_fixtures(
    schedules_path: Path,
    taxonomy_codes: Mapping[str, Any],
    errors: list[str],
) -> int:
    """Validate conformance/fixtures/schedules/schedules.json (A15, E1-E14, F1-F10)."""
    if not schedules_path.is_file():
        errors.append(f"missing schedules file: {schedules_path}")
        return 0
    try:
        data = load_json_strict(schedules_path)
    except ConformanceError as exc:
        errors.append(f"schedules/schedules.json: {exc}")
        return 0
    if not isinstance(data, Mapping):
        errors.append("schedules/schedules.json: root must be a JSON object")
        return 0

    raw_schedules = data.get("schedules")
    if not isinstance(raw_schedules, list) or not raw_schedules:
        errors.append("schedules/schedules.json: schedules must be a non-empty list")
        return 0
    schedules = [x for x in raw_schedules if isinstance(x, dict)]
    if len(schedules) != len(raw_schedules):
        errors.append("schedules/schedules.json: all entries in schedules must be JSON objects")

    categories_by_num: dict[int, str] = {}
    raw_categories = data.get("categories")
    if not isinstance(raw_categories, list) or not raw_categories:
        errors.append("schedules/schedules.json: categories must be a non-empty list")
    else:
        for cat in raw_categories:
            if (
                isinstance(cat, Mapping)
                and _is_exact_int(cat.get("number"))
                and isinstance(cat.get("name"), str)
                and cat["name"].strip()
            ):
                categories_by_num[cat["number"]] = cat["name"]
            else:
                errors.append(
                    f"schedules/schedules.json: invalid category entry {cat!r}"
                )
    expected_cat_nums = set(range(1, 14))
    missing_cats = sorted(expected_cat_nums - set(categories_by_num.keys()))
    if missing_cats:
        errors.append(
            f"schedules/schedules.json: categories missing numbers {missing_cats}"
        )

    seen_ids: set[str] = set()
    observed_spec_refs: set[str] = set()
    covered_cat_nums: set[int] = set()
    for idx, sched in enumerate(schedules):
        sid = str(sched.get("id") or sched.get("schedule_id") or f"schedule[{idx}]")
        if sid in seen_ids:
            errors.append(f"schedules/schedules.json: duplicate schedule id {sid!r}")
        seen_ids.add(sid)

        cat_name = sched.get("category")
        if not isinstance(cat_name, str) or not cat_name.strip():
            errors.append(
                f"schedules/schedules.json: schedule {sid!r} missing non-empty category"
            )
        cat_num = sched.get("category_number")
        if not _is_exact_int(cat_num) or cat_num not in categories_by_num:
            errors.append(
                f"schedules/schedules.json: schedule {sid!r} has missing/unknown category_number {cat_num!r}"
            )
        else:
            covered_cat_nums.add(cat_num)
            if isinstance(cat_name, str) and cat_name != categories_by_num[cat_num]:
                errors.append(
                    f"schedules/schedules.json: schedule {sid!r} category {cat_name!r} "
                    f"disagrees with category {cat_num} name {categories_by_num[cat_num]!r}"
                )

        spec_refs = sched.get("spec_refs")
        if not isinstance(spec_refs, list) or not spec_refs or not all(
            isinstance(ref, str) and ref.strip() for ref in spec_refs
        ):
            errors.append(
                f"schedules/schedules.json: schedule {sid!r} spec_refs must be a non-empty list of strings"
            )
        else:
            for ref in spec_refs:
                observed_spec_refs.add(ref)

        scenario = sched.get("scenario")
        if not isinstance(scenario, str) or not scenario.strip():
            errors.append(
                f"schedules/schedules.json: schedule {sid!r} missing non-empty scenario"
            )

        # Unconditionally require non-empty assertions on EVERY schedule (A15).
        assertions = sched.get("assertions")
        if not isinstance(assertions, list) or not assertions or not all(
            isinstance(a, str) and a.strip() for a in assertions
        ):
            errors.append(
                f"schedules/schedules.json: schedule {sid!r} assertions must be a non-empty list of strings"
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

    uncovered_cats = sorted(set(categories_by_num.keys()) - covered_cat_nums)
    if uncovered_cats:
        errors.append(
            f"schedules/schedules.json: categories without any schedule {uncovered_cats}"
        )

    # Validate Cross-Language JSON Numeric Profile metadata (E10 + binary64 rounding)
    # and Review E (E1-E14) + Review F (F1-F10) coverage.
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
        rejected = num_prof.get("rejected_tokens")
        if not isinstance(rejected, list) or "9007199254740991.5" not in rejected:
            errors.append(
                "schedules/schedules.json: cross_language_numeric_profile.rejected_tokens "
                "must include '9007199254740991.5' (binary64 rounding)"
            )
    missing_review_e = sorted(
        REQUIRED_REVIEW_E_REFS - observed_spec_refs, key=lambda r: int(r[1:])
    )
    if missing_review_e:
        errors.append(
            f"schedules/schedules.json: missing Review E spec_refs {missing_review_e}"
        )
    missing_review_f = sorted(
        REQUIRED_REVIEW_F_REFS - observed_spec_refs, key=lambda r: int(r[1:])
    )
    if missing_review_f:
        errors.append(
            f"schedules/schedules.json: missing Review F spec_refs {missing_review_f}"
        )

    return len(schedules)


def self_check(conformance_dir: Path | str | None = None) -> SelfCheckResult:
    """Validate the entire conformance/ corpus on disk via manifest-driven discovery (A15)."""
    root = _resolve_conformance_dir(conformance_dir)
    errors: list[str] = []
    warnings: list[str] = []
    counts: dict[str, int] = {}

    # 1. Load manifest.json and resolve ALL schema & fixture paths ONCE from manifest.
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

    for label, rel_path in manifest_refs:
        full_path = (root / rel_path).resolve()
        if not _is_within_dir(full_path, root):
            errors.append(
                f"manifest.json: {label} escapes conformance directory: {rel_path}"
            )
            continue
        if not full_path.exists():
            errors.append(f"manifest.json: {label} does not exist: {rel_path}")

    layout = _resolve_manifest_layout(root, manifest, errors)
    if layout is None:
        return SelfCheckResult(
            ok=False,
            conformance_dir=root,
            errors=errors,
            warnings=warnings,
            counts=counts,
        )

    # 2. Validate schemas strictly from manifest-resolved paths.
    taxonomy_codes = _validate_error_taxonomy(layout.error_taxonomy, errors)
    state_taxonomy: dict[str, tuple[int, str | None, str | None]] = {}
    try:
        tax_raw = load_json_strict(layout.error_taxonomy)
        if isinstance(tax_raw, Mapping):
            state_taxonomy = _extract_state_taxonomy(tax_raw)
    except ConformanceError:
        pass
    counts["taxonomy_error_codes"] = len(taxonomy_codes)
    _validate_cli_envelopes(layout.cli_envelopes, taxonomy_codes, errors)
    norm_spec = _validate_normalization_schema(layout.normalization, errors)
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

    # 3. Validate fixtures strictly from manifest-resolved paths (never hardcoded duplicates).
    counts["strict_json_cases"] = _validate_strict_json_fixtures(
        root,
        layout.strict_json,
        taxonomy_codes,
        state_taxonomy,
        errors,
    )
    counts["recognition_cases"] = _validate_recognition_fixtures(
        root,
        layout.recognition,
        layout.strict_json.parent,
        taxonomy_codes,
        state_taxonomy,
        errors,
    )
    counts["mountinfo_files"] = _validate_mountinfo_fixtures(
        root,
        layout.mountinfo,
        taxonomy_codes,
        errors,
    )
    counts["dirlock_cases"] = _validate_dirlock_fixtures(
        layout.dirlock,
        taxonomy_codes,
        errors,
    )
    sched_count = _validate_schedules_fixtures(
        layout.schedules,
        taxonomy_codes,
        errors,
    )
    counts["schedules"] = sched_count
    counts["cataloged_schedules"] = sched_count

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


def _chmod_tree_readonly(root: Path) -> None:
    """Apply permission-enforced read-only bits (0555 dirs, 0444 files) bottom-up."""
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for name in filenames:
            p = dp / name
            if not p.is_symlink():
                os.chmod(p, 0o444)
        for name in dirnames:
            p = dp / name
            if not p.is_symlink():
                os.chmod(p, 0o555)
        if not dp.is_symlink():
            os.chmod(dp, 0o555)


def _snapshot_tree(root: Path) -> dict[str, tuple[str, int, str, int]]:
    """Capture a full recursive tree snapshot: relpath -> (kind, size, digest_or_target, mode)."""
    snap: dict[str, tuple[str, int, str, int]] = {}
    if not root.exists() and not root.is_symlink():
        return snap

    def _record(path: Path, rel: str) -> None:
        st = os.lstat(path)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            target = os.readlink(path)
            snap[rel] = ("symlink", len(target), target, mode)
        elif stat.S_ISDIR(st.st_mode):
            snap[rel] = ("dir", 0, "", mode)
        elif stat.S_ISREG(st.st_mode):
            raw = path.read_bytes()
            snap[rel] = ("file", len(raw), hashlib.sha256(raw).hexdigest(), mode)
        else:
            snap[rel] = ("other", int(st.st_size), "", mode)

    _record(root, ".")
    if root.is_symlink() or not root.is_dir():
        return snap

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        dp = Path(dirpath)
        for name in dirnames:
            p = dp / name
            rel = p.relative_to(root).as_posix()
            _record(p, rel)
        for name in filenames:
            p = dp / name
            rel = p.relative_to(root).as_posix()
            _record(p, rel)
    return snap


def _diff_tree_snapshots(
    before: Mapping[str, tuple[str, int, str, int]],
    after: Mapping[str, tuple[str, int, str, int]],
    *,
    allow_wal_ro_sidecars: bool = False,
) -> list[str]:
    """Compare two recursive tree snapshots and describe any created/deleted/modified entries.

    When ``allow_wal_ro_sidecars=True`` (for coordinated SQLite ``mode=ro`` reads on a
    live ``wal`` store), SQLite's ephemeral ``data.sqlite-shm`` and 0-byte
    ``data.sqlite-wal`` coordination files are permitted; ANY non-empty ``-wal`` write
    or ANY change to ``data.sqlite``, ``fsqlite.json``, ``blobs/``, ``leases/``,
    ``locks/``, or any other entry fails immediately.
    """
    def _is_allowed_wal_sidecar(rel: str, entry: tuple[str, int, str, int] | None) -> bool:
        if not allow_wal_ro_sidecars:
            return False
        name = rel.rsplit("/", 1)[-1]
        if name == "data.sqlite-shm":
            return entry is None or entry[0] == "file"
        if name == "data.sqlite-wal":
            return entry is None or (entry[0] == "file" and entry[1] == 0)
        return False

    diffs: list[str] = []
    before_keys = set(before.keys())
    after_keys = set(after.keys())
    for added in sorted(after_keys - before_keys):
        if _is_allowed_wal_sidecar(added, after[added]):
            continue
        diffs.append(f"read-only mutation: created {added!r} ({after[added][0]})")
    for removed in sorted(before_keys - after_keys):
        if _is_allowed_wal_sidecar(removed, None):
            continue
        diffs.append(f"read-only mutation: deleted {removed!r} ({before[removed][0]})")
    for common in sorted(before_keys & after_keys):
        if before[common] != after[common]:
            if _is_allowed_wal_sidecar(common, after[common]):
                continue
            diffs.append(
                f"read-only mutation: modified {common!r}: before={before[common]}, after={after[common]}"
            )
    return diffs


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
    blob_refs_registry_version: int = 1,
    blob_refs_bad_target: tuple[str, str] | None = None,
    cas_blob_hashes: Sequence[str] = (),
    corrupt_app_table_btree: bool = False,
    inject_caller_fk_violation: bool = False,
    seed_items: Sequence[tuple[int, str]] = (),
) -> None:
    """Create a genuine f2.0 SQLite database file with stdlib sqlite3."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    app_payload_rootpage: int | None = None
    page_size: int = 4096

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("PRAGMA page_size = 4096;")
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
        if include_blob_refs:
            if blob_refs_registry_version == 1:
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
            else:
                # Allow non-1 registry_version for A14 negative validation fixture.
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
                        registry_version INTEGER NOT NULL,
                        table_name TEXT NOT NULL,
                        column_name TEXT NOT NULL,
                        nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
                        PRIMARY KEY (table_name, column_name)
                    );
                    """
                )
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
                    "VALUES (?, 'items', 'blob_sha256', 1);",
                    (blob_refs_registry_version,),
                )
            if blob_refs_bad_target is not None:
                bad_table, bad_col = blob_refs_bad_target
                conn.execute(
                    "INSERT OR REPLACE INTO fsqlite_blob_refs"
                    "(registry_version, table_name, column_name, nullable) "
                    "VALUES (1, ?, ?, 1);",
                    (bad_table, bad_col),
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
        if seed_items:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sealed_records (
                    id INTEGER PRIMARY KEY,
                    label TEXT NOT NULL
                );
                """
            )
            conn.executemany(
                "INSERT OR REPLACE INTO sealed_records(id, label) VALUES (?, ?);",
                [(int(k), str(v)) for k, v in seed_items],
            )
        if corrupt_app_table_btree:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS app_payload (
                    id INTEGER PRIMARY KEY,
                    body TEXT NOT NULL
                );
                """
            )
            for idx in range(1, 33):
                conn.execute(
                    "INSERT INTO app_payload(id, body) VALUES (?, ?);",
                    (idx, f"payload-row-{idx:03d}-" + ("x" * 512)),
                )
        conn.execute("COMMIT;")

        if inject_caller_fk_violation:
            conn.execute("PRAGMA foreign_keys = OFF;")
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("CREATE TABLE IF NOT EXISTS fk_parents (id INTEGER PRIMARY KEY);")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fk_children (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER REFERENCES fk_parents(id)
                );
                """
            )
            conn.execute("INSERT INTO fk_children(id, parent_id) VALUES (1, 999);")
            conn.execute("COMMIT;")

        if corrupt_app_table_btree:
            ps_row = conn.execute("PRAGMA page_size;").fetchone()
            if ps_row:
                page_size = int(ps_row[0])
            rp_row = conn.execute(
                "SELECT rootpage FROM sqlite_master WHERE type='table' AND name='app_payload';"
            ).fetchone()
            if rp_row:
                app_payload_rootpage = int(rp_row[0])

        if journal_mode.upper() == "WAL":
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        conn.close()

    # A14: Surgically corrupt ONLY app_payload's B-tree page while keeping the
    # 100-byte SQLite header, application_id, fsqlite_meta (and its autoindex),
    # and fsqlite_revision completely intact so structural checks pass and
    # PRAGMA quick_check fails cleanly.
    if corrupt_app_table_btree and app_payload_rootpage is not None and app_payload_rootpage >= 2:
        raw = bytearray(db_path.read_bytes())
        page_start = (app_payload_rootpage - 1) * page_size
        if page_start >= 100 and page_start + 64 <= len(raw):
            # Overwrite B-tree page type byte and cell pointer header with invalid bytes.
            raw[page_start] = 0xFF
            for pos in range(page_start + 1, page_start + 64):
                raw[pos] ^= 0xAA
            db_path.write_bytes(bytes(raw))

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
    omit_blob_refs_table: bool = False,
    blob_refs_registry_version: int = 1,
    blob_refs_bad_target: tuple[str, str] | None = None,
    drop_cas_blob: bool = False,
    tamper_cas_blob: bool = False,
    corrupt_app_table_btree: bool = False,
    inject_caller_fk_violation: bool = False,
    seed_items: Sequence[tuple[int, str]] = (),
) -> dict[str, Any]:
    """Materialize a minimal valid (or fault-injected) f2.0 WAL store directory."""
    sid = store_id or str(uuid.uuid4())
    store_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(store_dir, 0o700)
    (store_dir / "locks").mkdir(mode=0o700, exist_ok=True)

    blob_hashes: list[str] = []
    blob_files: list[Path] = []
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
            blob_files.append(blob_file)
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
            include_blob_refs=(blobs_mode == "cas" and not omit_blob_refs_table),
            blob_refs_registry_version=blob_refs_registry_version,
            blob_refs_bad_target=blob_refs_bad_target,
            cas_blob_hashes=blob_hashes,
            corrupt_app_table_btree=corrupt_app_table_btree,
            inject_caller_fk_violation=inject_caller_fk_violation,
            seed_items=seed_items,
        )

    if drop_cas_blob and blob_files:
        blob_files[0].unlink()
    elif tamper_cas_blob and blob_files:
        raw_blob = bytearray(blob_files[0].read_bytes())
        if raw_blob:
            raw_blob[0] ^= 0xFF
        blob_files[0].write_bytes(bytes(raw_blob))
        os.chmod(blob_files[0], 0o600)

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
    seed_items: Sequence[tuple[int, str]] = (),
    cas_payloads: Sequence[bytes] = (),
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
            cas_blob_hashes=blob_hashes,
            seed_items=seed_items,
        )
        raw_bytes = snap_path.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        byte_len = len(raw_bytes)

        # A13: Isolate checksum failure cleanly from structural corruption by
        # keeping the SQLite snapshot 100% intact (all 4 indexed fsqlite_meta
        # lookups, size_bytes, and PRAGMA quick_check pass) and mutating ONLY
        # the manifest's sha256 to a different valid 64-hex digest.
        manifest_digest = digest
        if gen == generations and corrupt_head_sha256:
            manifest_digest = ("0" if digest[0] != "0" else "1") + digest[1:]

        manifest = {
            "version": gen,
            "attempt_id": attempt_id,
            "snapshot": snap_name,
            "parent_snapshot": prev_snapshot,
            "store_id": sid,
            "schema_version": user_version,
            "sha256": manifest_digest,
            "bytes": byte_len,
            "created_at": "2026-12-15T23:00:00.000Z",
            "writer_id": f"conformance:1:{attempt_id[:8]}",
        }
        _write_json_file(commits_dir / f"{gen:012d}.json", manifest)

        if gen in reclaim_set and gen < generations:
            snap_path.unlink()
        if gen == generations and drop_head_snapshot:
            snap_path.unlink()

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
    *,
    strict_json_dir: Path | None = None,
) -> Path:
    """Materialize a recognition directory recipe into root_dir and return target path."""
    store_dir = root_dir / "store"
    resolved_sj_dir = strict_json_dir or (conformance_dir / "fixtures" / "strict-json")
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

        raw_cas_payloads = setup.get("cas_payloads") or ()
        cas_payload_bytes = [
            p.encode("utf-8") if isinstance(p, str) else bytes(p)
            for p in raw_cas_payloads
        ]
        bad_target_raw = setup.get("blob_refs_bad_target")
        bad_target: tuple[str, str] | None = None
        if isinstance(bad_target_raw, (list, tuple)) and len(bad_target_raw) == 2:
            bad_target = (str(bad_target_raw[0]), str(bad_target_raw[1]))

        # Optional `base_engine` / `engine` shortcuts.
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
                cas_payloads=cas_payload_bytes,
                omit_blob_refs_table=bool(setup.get("omit_blob_refs_table", False)),
                blob_refs_registry_version=int(setup.get("blob_refs_registry_version", 1)),
                blob_refs_bad_target=bad_target,
                drop_cas_blob=bool(setup.get("drop_cas_blob", False)),
                tamper_cas_blob=bool(setup.get("tamper_cas_blob", False)),
                corrupt_app_table_btree=bool(setup.get("corrupt_app_table_btree", False)),
                inject_caller_fk_violation=bool(setup.get("inject_caller_fk_violation", False)),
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
                cas_payloads=cas_payload_bytes,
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
            src_path = _resolve_fixture_file(str(src), resolved_sj_dir, conformance_dir)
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
# Schema-Driven Envelope Validation & Normalization Assertion Helpers (A11, C14, D6, D7, E11)
# ---------------------------------------------------------------------------

_DEFAULT_CLI_ENVELOPES_CACHE: dict[str, Any] | None = None
_DEFAULT_TAXONOMY_CODES_CACHE: dict[str, tuple[str | None, int | None]] | None = None


def _get_default_cli_envelopes() -> dict[str, Any]:
    global _DEFAULT_CLI_ENVELOPES_CACHE
    if _DEFAULT_CLI_ENVELOPES_CACHE is None:
        _DEFAULT_CLI_ENVELOPES_CACHE = load_json_strict(
            DEFAULT_CONFORMANCE_DIR / "schemas" / "cli-envelopes.json"
        )
    return _DEFAULT_CLI_ENVELOPES_CACHE


def _get_default_taxonomy_codes() -> dict[str, tuple[str | None, int | None]]:
    global _DEFAULT_TAXONOMY_CODES_CACHE
    if _DEFAULT_TAXONOMY_CODES_CACHE is None:
        tax = load_json_strict(
            DEFAULT_CONFORMANCE_DIR / "schemas" / "error-taxonomy.json"
        )
        _DEFAULT_TAXONOMY_CODES_CACHE = _extract_error_taxonomy_codes(tax)
    return _DEFAULT_TAXONOMY_CODES_CACHE


def _matches_json_type(val: Any, type_name: str) -> bool:
    if type_name == "null":
        return val is None
    if type_name == "boolean":
        return isinstance(val, bool)
    if type_name == "integer":
        return _is_exact_int(val)
    if type_name == "number":
        return _is_finite_number(val)
    if type_name == "string":
        return isinstance(val, str)
    if type_name == "object":
        return isinstance(val, dict)
    if type_name == "array":
        return isinstance(val, list)
    return False


def _validate_error_object_strict(
    err_obj: Any,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    field_path: str,
    diffs: list[str],
) -> None:
    """Strictly validate an f2.0 error object (exact 4 keys, known code, matching name, non-empty message)."""
    if not isinstance(err_obj, dict):
        diffs.append(f"{field_path}: must be an object, got {type(err_obj).__name__}")
        return
    req_set = set(ERROR_OBJECT_REQUIRED_KEYS)
    missing = sorted(req_set - set(err_obj.keys()))
    extra = sorted(set(err_obj.keys()) - req_set)
    for mk in missing:
        diffs.append(f"{field_path}.{mk}: missing required key {mk!r}")
    for ek in extra:
        diffs.append(f"{field_path}.{ek}: unexpected key {ek!r}")

    code = err_obj.get("code")
    if not isinstance(code, str) or not code.strip():
        diffs.append(f"{field_path}.code: must be a non-empty string, got {code!r}")
    elif code not in taxonomy_codes:
        diffs.append(
            f"{field_path}.code: unknown error code {code!r} not in error-taxonomy.json"
        )
    else:
        exp_name, _ = taxonomy_codes[code]
        obs_name = err_obj.get("name")
        if not isinstance(obs_name, str) or not obs_name.strip():
            diffs.append(f"{field_path}.name: must be a non-empty string, got {obs_name!r}")
        elif exp_name is not None and obs_name != exp_name:
            diffs.append(
                f"{field_path}.name={obs_name!r}, expected {exp_name!r} for code {code!r}"
            )

    if "name" in err_obj and (not isinstance(err_obj["name"], str) or not err_obj["name"].strip()):
        if not any(f"{field_path}.name:" in d for d in diffs):
            diffs.append(
                f"{field_path}.name: must be a non-empty string, got {err_obj['name']!r}"
            )

    msg = err_obj.get("message")
    if not isinstance(msg, str) or not msg.strip():
        diffs.append(f"{field_path}.message: must be a non-empty string, got {msg!r}")

    details = err_obj.get("details")
    if not isinstance(details, dict):
        diffs.append(
            f"{field_path}.details: must be an object, got {type(details).__name__}"
        )
    else:
        if code == "UNSUPPORTED_FORMAT":
            fmt = details.get("format")
            if not isinstance(fmt, str) or not fmt:
                diffs.append(
                    f"{field_path}.details.format: UNSUPPORTED_FORMAT requires non-empty string 'format'"
                )
        elif code == "COMMIT_OUTCOME_UNKNOWN":
            aid = details.get("attempt_id")
            ver = details.get("version")
            if not isinstance(aid, str) or not UUID4_RE.match(aid):
                diffs.append(
                    f"{field_path}.details.attempt_id: COMMIT_OUTCOME_UNKNOWN requires UUIDv4 'attempt_id'"
                )
            if not _is_exact_int(ver) or ver < 1:
                diffs.append(
                    f"{field_path}.details.version: COMMIT_OUTCOME_UNKNOWN requires exact int >= 1 'version'"
                )


def _validate_schema_field(
    val: Any,
    spec: Mapping[str, Any],
    shared_objects: Mapping[str, Any],
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    field_path: str,
    diffs: list[str],
) -> None:
    """Validate a single JSON value strictly against a cli-envelopes.json field schema."""
    if isinstance(val, float) and not math.isfinite(val):
        diffs.append(f"{field_path}: non-finite float {val!r} is forbidden")
        return

    allowed_raw = spec.get("type")
    if allowed_raw is not None:
        allowed_types = [allowed_raw] if isinstance(allowed_raw, str) else list(allowed_raw)
        if not any(_matches_json_type(val, t) for t in allowed_types):
            diffs.append(
                f"{field_path}: expected JSON type {allowed_types}, "
                f"got {type(val).__name__} ({val!r})"
            )
            return

    if "const" in spec and not _strict_json_equal(val, spec["const"]):
        diffs.append(f"{field_path}: expected const {spec['const']!r}, got {val!r}")
        return

    if "enum" in spec:
        enum_vals = spec["enum"]
        if isinstance(enum_vals, list) and not any(
            _strict_json_equal(val, ev) for ev in enum_vals
        ):
            diffs.append(
                f"{field_path}: invalid value {val!r}; expected one of {enum_vals!r}"
            )
            return

    if val is None:
        return

    if isinstance(val, str):
        min_len = spec.get("min_length")
        if _is_exact_int(min_len) and len(val.strip() if field_path.endswith(".message") else val) < min_len:
            diffs.append(f"{field_path}: string shorter than min_length {min_len}")
        pat = spec.get("pattern")
        if isinstance(pat, str) and not re.match(pat, val):
            diffs.append(f"{field_path}: value {val!r} does not match pattern {pat!r}")

    if _is_finite_number(val):
        minimum = spec.get("minimum")
        if _is_finite_number(minimum) and val < minimum:
            diffs.append(f"{field_path}: value {val!r} is below minimum {minimum!r}")

    # Resolve shared_objects reference if present.
    ref = spec.get("ref")
    if isinstance(ref, str) and ref.startswith("shared_objects."):
        ref_name = ref.split(".", 1)[1]
        if ref_name == "error":
            _validate_error_object_strict(val, taxonomy_codes, field_path, diffs)
            return
        ref_spec = shared_objects.get(ref_name)
        if isinstance(ref_spec, Mapping):
            _validate_schema_field(
                val, ref_spec, shared_objects, taxonomy_codes, field_path, diffs
            )
            if ref_name == "descriptor" and isinstance(val, dict):
                if val.get("durability") == "cache" and val.get("blobs_mode") == "cas":
                    diffs.append(
                        f"{field_path}: forbidden descriptor combination durability='cache' with blobs_mode='cas' (E12)"
                    )
            return

    if isinstance(val, dict):
        req_keys = spec.get("required_keys")
        fields_map = spec.get("fields")
        if isinstance(req_keys, list):
            req_set = {str(k) for k in req_keys}
            for mk in sorted(req_set - set(val.keys())):
                diffs.append(f"{field_path}.{mk}: missing required key {mk!r}")
            if spec.get("additional_properties", False) is False:
                for ek in sorted(set(val.keys()) - req_set):
                    diffs.append(f"{field_path}.{ek}: unexpected key {ek!r}")
        if isinstance(fields_map, Mapping):
            for fk, fspec in fields_map.items():
                if fk in val and isinstance(fspec, Mapping):
                    _validate_schema_field(
                        val[fk],
                        fspec,
                        shared_objects,
                        taxonomy_codes,
                        f"{field_path}.{fk}",
                        diffs,
                    )

    if isinstance(val, list):
        item_spec = spec.get("items")
        if isinstance(item_spec, Mapping):
            for idx, item in enumerate(val):
                _validate_schema_field(
                    item,
                    item_spec,
                    shared_objects,
                    taxonomy_codes,
                    f"{field_path}[{idx}]",
                    diffs,
                )


def _validate_envelope_against_schema(
    envelope: Any,
    *,
    command: str,
    cli_envelopes_schema: Mapping[str, Any],
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
) -> list[str]:
    """Strictly validate raw CLI JSON response against conformance/schemas/cli-envelopes.json BEFORE normalization (A11)."""
    diffs: list[str] = []
    if not isinstance(envelope, dict):
        return [f"stdout JSON root must be an object, got {type(envelope).__name__}"]

    shared_objects = cli_envelopes_schema.get("shared_objects") or {}
    commands = cli_envelopes_schema.get("commands") or {}
    cmd_spec = commands.get(command)
    if not isinstance(cmd_spec, Mapping):
        return [f"cli-envelopes.json has no schema for command {command!r}"]

    if cmd_spec.get("extends") == "store_command_base_envelope":
        base = cli_envelopes_schema.get("store_command_base_envelope") or {}
        base_req = list(base.get("required_top_level_keys") or STORE_ENVELOPE_REQUIRED_KEYS)
        base_fields = base.get("field_types") or {}
        add_fields = cmd_spec.get("additional_fields") or {}
        expected_keys = set(base_req) | set(add_fields.keys())
        field_specs: dict[str, Any] = {**base_fields, **add_fields}
    else:
        expected_keys = set(cmd_spec.get("required_top_level_keys") or [])
        field_specs = dict(cmd_spec.get("field_types") or {})

    for mk in sorted(expected_keys - set(envelope.keys())):
        diffs.append(f"{mk}: missing required top-level key {mk!r} (C14 no-omitted-keys)")
    for ek in sorted(set(envelope.keys()) - expected_keys):
        diffs.append(f"{ek}: unexpected top-level key {ek!r}")

    for key, fspec in field_specs.items():
        if key in envelope and isinstance(fspec, Mapping):
            _validate_schema_field(
                envelope[key],
                fspec,
                shared_objects,
                taxonomy_codes,
                key,
                diffs,
            )

    # Non-empty path check.
    if isinstance(envelope.get("path"), str) and not envelope["path"].strip():
        diffs.append("path: must be a non-empty string")

    if command == "fsinspect":
        ok_val = envelope.get("ok")
        if envelope.get("store") is not None:
            diffs.append(
                f"store: must ALWAYS be null on strictly mount-only fsinspect (E11), got {envelope.get('store')!r}"
            )
        if ok_val is True:
            if not isinstance(envelope.get("resolved_ancestor"), str) or not envelope["resolved_ancestor"].strip():
                diffs.append("resolved_ancestor: must be a non-empty string on fsinspect exit 0")
            if not isinstance(envelope.get("path_exists"), bool):
                diffs.append("path_exists: must be a boolean on fsinspect exit 0")
            if not isinstance(envelope.get("mount"), dict):
                diffs.append("mount: must be an object on fsinspect exit 0")
            if not isinstance(envelope.get("relocation"), dict):
                diffs.append("relocation: must be an object on fsinspect exit 0")
            if envelope.get("error") is not None:
                diffs.append(f"error: must be null on fsinspect exit 0, got {envelope.get('error')!r}")
        elif ok_val is False:
            for null_key in ("resolved_ancestor", "path_exists", "mount", "relocation", "store"):
                if envelope.get(null_key) is not None:
                    diffs.append(
                        f"{null_key}: must be null on fsinspect error, got {envelope.get(null_key)!r}"
                    )
            if not isinstance(envelope.get("error"), dict):
                diffs.append("error: must be a full error object on fsinspect exit 1")
        return diffs

    # Store command state-specific nullability from store_command_base_envelope.state_matrix.
    base = cli_envelopes_schema.get("store_command_base_envelope") or {}
    state_matrix = base.get("state_matrix") or {}
    state = envelope.get("state")
    if isinstance(state, str) and isinstance(state_matrix.get(state), Mapping):
        st_spec = state_matrix[state]
        if "ok" in st_spec and envelope.get("ok") is not st_spec["ok"]:
            diffs.append(
                f"ok={envelope.get('ok')!r}, state {state!r} requires ok={st_spec['ok']!r}"
            )
        # Depth nullability / allowed values for this state.
        st_depths = st_spec.get("depth")
        if isinstance(st_depths, list) and not any(
            _strict_json_equal(envelope.get("depth"), d) for d in st_depths
        ):
            diffs.append(
                f"depth={envelope.get('depth')!r}, state {state!r} requires one of {st_depths!r}"
            )
        # effective_path, relocated, sharing_scope nullability.
        for fname, spec_key in (
            ("effective_path", "effective_path_type"),
            ("relocated", "relocated_type"),
            ("sharing_scope", "sharing_scope_type"),
        ):
            if spec_key in st_spec:
                t_spec = st_spec[spec_key]
                allowed = [t_spec] if isinstance(t_spec, str) else (["null"] if t_spec is None else list(t_spec))
                val = envelope.get(fname)
                if not any(_matches_json_type(val, t) for t in allowed):
                    diffs.append(
                        f"{fname}: state {state!r} requires type {allowed}, got {type(val).__name__} ({val!r})"
                    )
                elif fname == "effective_path" and isinstance(val, str) and not val.strip():
                    diffs.append("effective_path: must be a non-empty string when non-null")

        # Descriptor nullability.
        desc_policy = st_spec.get("descriptor")
        desc_val = envelope.get("descriptor")
        if desc_policy is None and desc_val is not None:
            diffs.append(
                f"descriptor: state {state!r} requires null, got {type(desc_val).__name__}"
            )
        elif desc_policy == "object" and not isinstance(desc_val, dict):
            diffs.append(
                f"descriptor: state {state!r} requires descriptor object, got {desc_val!r}"
            )

        # Checks nullability.
        checks_val = envelope.get("checks")
        if st_spec.get("checks_policy") == "all_six_null" and isinstance(checks_val, dict):
            non_null = {k: v for k, v in checks_val.items() if v is not None}
            if non_null:
                diffs.append(
                    f"checks: state {state!r} requires all 6 checks keys to be null, got non-null {non_null}"
                )

        # Error object nullability & state match.
        err_policy = st_spec.get("error")
        err_val = envelope.get("error")
        if err_policy is None:
            if err_val is not None:
                diffs.append(f"error: state {state!r} requires null, got {err_val!r}")
        else:
            if not isinstance(err_val, dict):
                diffs.append(f"error: state {state!r} requires error object, got {err_val!r}")
            elif isinstance(err_policy, Mapping):
                if isinstance(err_policy.get("code"), str) and err_val.get("code") != err_policy["code"]:
                    diffs.append(
                        f"error.code={err_val.get('code')!r}, state {state!r} requires {err_policy['code']!r}"
                    )
                if isinstance(err_policy.get("name"), str) and err_val.get("name") != err_policy["name"]:
                    diffs.append(
                        f"error.name={err_val.get('name')!r}, state {state!r} requires {err_policy['name']!r}"
                    )
                if err_policy.get("required_code_source") == "operational_taxonomy":
                    obs_code = err_val.get("code")
                    if isinstance(obs_code, str) and obs_code in taxonomy_codes:
                        _, tax_ec = taxonomy_codes[obs_code]
                        if tax_ec is not None and tax_ec != 1:
                            diffs.append(
                                f"error.code={obs_code!r} has taxonomy exit_code={tax_ec}, "
                                "expected operational error (exit_code=1)"
                            )

    # Command-specific semantic checks on healthy / non-healthy envelopes.
    is_healthy = state == "healthy"
    if is_healthy:
        if "fixed_depth" in cmd_spec:
            if not _strict_json_equal(envelope.get("depth"), cmd_spec["fixed_depth"]):
                diffs.append(
                    f"depth={envelope.get('depth')!r}, {command} requires depth={cmd_spec['fixed_depth']!r}"
                )
        elif "depth_on_healthy" in cmd_spec:
            doh = cmd_spec["depth_on_healthy"]
            allowed_doh = doh if isinstance(doh, list) else [doh]
            if not any(_strict_json_equal(envelope.get("depth"), d) for d in allowed_doh):
                diffs.append(
                    f"depth={envelope.get('depth')!r}, {command} requires healthy depth in {allowed_doh!r}"
                )

    if command in ("stats", "compact", "gc", "seal"):
        payload = envelope.get(command)
        if is_healthy and not isinstance(payload, dict):
            diffs.append(f"{command}: must be populated object on healthy exit 0, got {payload!r}")
        elif not is_healthy and payload is not None:
            diffs.append(f"{command}: must be null on non-healthy state {state!r}, got {payload!r}")

    if command == "compact" and is_healthy and isinstance(envelope.get("compact"), dict):
        comp = envelope["compact"]
        chk = comp.get("checkpoint")
        if isinstance(chk, dict) and all(
            _is_exact_int(chk.get(k)) for k in ("busy", "log", "checkpointed")
        ):
            expected_complete = chk["busy"] == 0 and chk["checkpointed"] == chk["log"]
            if comp.get("checkpoint_complete") is not expected_complete:
                diffs.append(
                    f"compact.checkpoint_complete={comp.get('checkpoint_complete')!r}, "
                    f"expected {expected_complete!r} for checkpoint={chk!r}"
                )

    if command == "seal" and is_healthy and isinstance(envelope.get("seal"), dict):
        seal_obj = envelope["seal"]
        desc = envelope.get("descriptor")
        if isinstance(desc, dict) and isinstance(desc.get("blobs_mode"), str):
            exp_ext = desc["blobs_mode"] == "cas"
            if seal_obj.get("has_external_blobs") is not exp_ext:
                diffs.append(
                    f"seal.has_external_blobs={seal_obj.get('has_external_blobs')!r}, "
                    f"expected {exp_ext!r} for blobs_mode={desc['blobs_mode']!r}"
                )
            if exp_ext:
                warns = seal_obj.get("warnings")
                if not isinstance(warns, list) or len(warns) == 0 or not all(
                    isinstance(w, str) and w.strip() for w in warns
                ):
                    diffs.append(
                        "seal.warnings: must contain at least one non-empty warning when has_external_blobs is true"
                    )

    return diffs


def _assert_store_envelope(
    envelope: Any,
    *,
    command: str = "validate",
    expected_exit_code: int,
    expected_state: Any = _UNSPECIFIED,
    expected_error_code: Any = _UNSPECIFIED,
    expected_depth: Any = _UNSPECIFIED,
    expected_checks: Any = _UNSPECIFIED,
    expected_error_details: Any = _UNSPECIFIED,
    expected_descriptor: Any = _UNSPECIFIED,
    expected_descriptor_is_null: bool | None = None,
    expected_path: Any = _UNSPECIFIED,
    expected_effective_path: Any = _UNSPECIFIED,
    expected_relocated: Any = _UNSPECIFIED,
    expected_sharing_scope: Any = _UNSPECIFIED,
    expected_command_fields: Mapping[str, Any] | None = None,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]] | None = None,
    cli_envelopes_schema: Mapping[str, Any] | None = None,
) -> list[str]:
    """Assert f2.0 store command JSON envelope schema & deterministic fixture expectations (A11)."""
    tax = taxonomy_codes if taxonomy_codes is not None else _get_default_taxonomy_codes()
    schema = (
        cli_envelopes_schema
        if cli_envelopes_schema is not None
        else _get_default_cli_envelopes()
    )

    # 1. Strict schema validation BEFORE normalization.
    diffs = _validate_envelope_against_schema(
        envelope,
        command=command,
        cli_envelopes_schema=schema,
        taxonomy_codes=tax,
    )
    if not isinstance(envelope, dict):
        return diffs

    # 2. Deterministic fixture expectations (using _UNSPECIFIED sentinel so explicit None asserts null!).
    expected_ok = expected_exit_code == 0
    if envelope.get("ok") is not expected_ok:
        diffs.append(f"ok={envelope.get('ok')!r}, expected {expected_ok!r}")

    if expected_state is not _UNSPECIFIED:
        if not _strict_json_equal(envelope.get("state"), expected_state):
            diffs.append(f"state={envelope.get('state')!r}, expected {expected_state!r}")

    if expected_depth is not _UNSPECIFIED:
        if isinstance(expected_depth, (set, frozenset, tuple)):
            if not any(_strict_json_equal(envelope.get("depth"), d) for d in expected_depth):
                diffs.append(
                    f"depth={envelope.get('depth')!r}, expected one of {list(expected_depth)!r}"
                )
        elif not _strict_json_equal(envelope.get("depth"), expected_depth):
            diffs.append(f"depth={envelope.get('depth')!r}, expected {expected_depth!r}")

    if expected_path is not _UNSPECIFIED:
        actual_path = envelope.get("path")
        if expected_path is None:
            if actual_path is not None:
                diffs.append(f"path={actual_path!r}, expected null")
        elif not isinstance(actual_path, str) or not _paths_match(actual_path, expected_path):
            diffs.append(f"path={actual_path!r}, expected {str(expected_path)!r}")

    if expected_relocated is not _UNSPECIFIED:
        if not _strict_json_equal(envelope.get("relocated"), expected_relocated):
            diffs.append(
                f"relocated={envelope.get('relocated')!r}, expected {expected_relocated!r}"
            )

    if expected_effective_path is not _UNSPECIFIED:
        actual_eff = envelope.get("effective_path")
        if expected_effective_path is None:
            if actual_eff is not None:
                diffs.append(f"effective_path={actual_eff!r}, expected null")
        elif not isinstance(actual_eff, str) or not _paths_match(
            actual_eff, expected_effective_path
        ):
            diffs.append(
                f"effective_path={actual_eff!r}, expected {str(expected_effective_path)!r}"
            )
    elif (
        expected_path is not _UNSPECIFIED
        and expected_path is not None
        and envelope.get("relocated") is False
        and isinstance(envelope.get("effective_path"), str)
    ):
        if not _paths_match(envelope["effective_path"], expected_path):
            diffs.append(
                f"effective_path={envelope['effective_path']!r} disagrees with non-relocated path {str(expected_path)!r}"
            )

    if expected_sharing_scope is not _UNSPECIFIED:
        if not _strict_json_equal(envelope.get("sharing_scope"), expected_sharing_scope):
            diffs.append(
                f"sharing_scope={envelope.get('sharing_scope')!r}, expected {expected_sharing_scope!r}"
            )

    # Strict type-aware checks comparison (0 != False, 1 != True).
    checks = envelope.get("checks")
    if isinstance(checks, dict):
        if expected_checks is not _UNSPECIFIED and expected_checks is not None:
            for ck, cval in expected_checks.items():
                if not _strict_json_equal(checks.get(ck), cval):
                    diffs.append(
                        f"checks.{ck}={checks.get(ck)!r} ({type(checks.get(ck)).__name__}), "
                        f"expected {cval!r} ({type(cval).__name__})"
                    )
        elif expected_exit_code in (1, 2, 4):
            non_null = {k: v for k, v in checks.items() if v is not None}
            if non_null:
                diffs.append(
                    f"checks must have all 6 keys explicitly null for exit {expected_exit_code}, "
                    f"got non-null {non_null}"
                )

    # Descriptor deterministic expectations.
    desc = envelope.get("descriptor")
    if expected_descriptor_is_null is True and desc is not None:
        diffs.append(f"descriptor={desc!r}, expected null")
    elif expected_descriptor_is_null is False and not isinstance(desc, dict):
        diffs.append(f"descriptor={desc!r}, expected object")

    if expected_descriptor is not _UNSPECIFIED:
        if expected_descriptor is None:
            if desc is not None:
                diffs.append(f"descriptor={desc!r}, expected null")
        elif isinstance(expected_descriptor, Mapping):
            if not isinstance(desc, dict):
                diffs.append(f"descriptor={desc!r}, expected object matching fixture")
            else:
                for dk, dv in expected_descriptor.items():
                    if not _strict_json_equal(desc.get(dk), dv):
                        diffs.append(
                            f"descriptor.{dk}={desc.get(dk)!r}, expected {dv!r}"
                        )

    # Error expectations.
    err_obj = envelope.get("error")
    if expected_exit_code == 0:
        if err_obj is not None:
            diffs.append(f"error={err_obj!r}, expected null on exit 0")
    else:
        if isinstance(err_obj, dict):
            if expected_error_code is not _UNSPECIFIED and expected_error_code is not None:
                if not _strict_json_equal(err_obj.get("code"), expected_error_code):
                    diffs.append(
                        f"error.code={err_obj.get('code')!r}, expected {expected_error_code!r}"
                    )
            if (
                expected_error_details is not _UNSPECIFIED
                and isinstance(expected_error_details, Mapping)
                and isinstance(err_obj.get("details"), dict)
            ):
                for dk, dv in expected_error_details.items():
                    if not _strict_json_equal(err_obj["details"].get(dk), dv):
                        diffs.append(
                            f"error.details.{dk}={err_obj['details'].get(dk)!r}, expected {dv!r}"
                        )

    # Command-specific deterministic expectations (info/stats/doctor/compact/gc/seal).
    if expected_command_fields:
        for dotted_key, expected_val in expected_command_fields.items():
            cur: Any = envelope
            parts = dotted_key.split(".")
            found = True
            for part in parts:
                if isinstance(cur, Mapping) and part in cur:
                    cur = cur[part]
                else:
                    found = False
                    break
            if not found:
                diffs.append(f"{dotted_key}: missing expected field")
                continue
            if dotted_key.endswith(".dest") and isinstance(expected_val, (Path, str)):
                if not isinstance(cur, str) or not _paths_match(cur, expected_val):
                    diffs.append(f"{dotted_key}={cur!r}, expected {str(expected_val)!r}")
            elif not _strict_json_equal(cur, expected_val):
                diffs.append(
                    f"{dotted_key}={cur!r} ({type(cur).__name__}), "
                    f"expected {expected_val!r} ({type(expected_val).__name__})"
                )

    return diffs


def _assert_fsinspect_envelope(
    envelope: Any,
    *,
    expected_exit_code: int,
    expected_path_exists: Any = _UNSPECIFIED,
    expected_error_code: Any = _UNSPECIFIED,
    expected_path: Any = _UNSPECIFIED,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]] | None = None,
    cli_envelopes_schema: Mapping[str, Any] | None = None,
) -> list[str]:
    """Assert f2.0 strictly mount-only fsinspect JSON envelope invariants (A11, D7, E11)."""
    tax = taxonomy_codes if taxonomy_codes is not None else _get_default_taxonomy_codes()
    schema = (
        cli_envelopes_schema
        if cli_envelopes_schema is not None
        else _get_default_cli_envelopes()
    )
    diffs = _validate_envelope_against_schema(
        envelope,
        command="fsinspect",
        cli_envelopes_schema=schema,
        taxonomy_codes=tax,
    )
    if not isinstance(envelope, dict):
        return diffs

    expected_ok = expected_exit_code == 0
    if envelope.get("ok") is not expected_ok:
        diffs.append(f"ok={envelope.get('ok')!r}, expected {expected_ok!r}")

    if expected_path is not _UNSPECIFIED and expected_path is not None:
        actual_path = envelope.get("path")
        if not isinstance(actual_path, str) or not _paths_match(actual_path, expected_path):
            diffs.append(f"path={actual_path!r}, expected {str(expected_path)!r}")

    if expected_path_exists is not _UNSPECIFIED:
        if not _strict_json_equal(envelope.get("path_exists"), expected_path_exists):
            diffs.append(
                f"path_exists={envelope.get('path_exists')!r}, expected {expected_path_exists!r}"
            )

    if expected_exit_code != 0 and expected_error_code is not _UNSPECIFIED and expected_error_code is not None:
        err_obj = envelope.get("error")
        if isinstance(err_obj, dict) and err_obj.get("code") != expected_error_code:
            diffs.append(
                f"error.code={err_obj.get('code')!r}, expected {expected_error_code!r}"
            )

    return diffs


def _assert_normalized_envelope_shape(
    raw_envelope: Mapping[str, Any],
    normalized_envelope: Any,
    *,
    command: str,
    expected_norm_path: str | None = None,
    norm_spec: Mapping[str, Any] | None = None,
) -> list[str]:
    """Verify normalized envelope actually applied placeholders and preserved never-normalize fields (A11)."""
    diffs: list[str] = []
    if not isinstance(normalized_envelope, Mapping):
        return [f"normalized envelope must be a mapping, got {type(normalized_envelope).__name__}"]

    if set(normalized_envelope.keys()) != set(raw_envelope.keys()):
        diffs.append(
            f"normalized envelope keys {sorted(normalized_envelope.keys())} != raw keys {sorted(raw_envelope.keys())}"
        )

    if expected_norm_path is not None:
        if normalized_envelope.get("path") != expected_norm_path:
            diffs.append(
                f"normalized.path={normalized_envelope.get('path')!r}, expected {expected_norm_path!r}"
            )
        if (
            command != "fsinspect"
            and raw_envelope.get("relocated") is False
            and raw_envelope.get("effective_path") is not None
            and normalized_envelope.get("effective_path") != expected_norm_path
        ):
            diffs.append(
                f"normalized.effective_path={normalized_envelope.get('effective_path')!r}, "
                f"expected {expected_norm_path!r}"
            )

    uuid_placeholder_re = re.compile(r"^<UUID(?:_\d+)?>$")
    raw_desc = raw_envelope.get("descriptor")
    norm_desc = normalized_envelope.get("descriptor")
    if isinstance(raw_desc, Mapping):
        if not isinstance(norm_desc, Mapping):
            diffs.append("normalized.descriptor: expected object matching raw descriptor")
        else:
            if not isinstance(norm_desc.get("store_id"), str) or not uuid_placeholder_re.match(
                norm_desc["store_id"]
            ):
                diffs.append(
                    f"normalized.descriptor.store_id={norm_desc.get('store_id')!r}, expected <UUID_n> placeholder"
                )
            if norm_desc.get("created_at") != "<TIMESTAMP>":
                diffs.append(
                    f"normalized.descriptor.created_at={norm_desc.get('created_at')!r}, expected '<TIMESTAMP>'"
                )
    elif raw_desc is None and norm_desc is not None:
        diffs.append(f"normalized.descriptor={norm_desc!r}, expected null")

    raw_err = raw_envelope.get("error")
    norm_err = normalized_envelope.get("error")
    if isinstance(raw_err, Mapping):
        if not isinstance(norm_err, Mapping) or norm_err.get("message") != "<ERROR_MESSAGE>":
            diffs.append(
                f"normalized.error.message={norm_err.get('message') if isinstance(norm_err, Mapping) else norm_err!r}, "
                "expected '<ERROR_MESSAGE>'"
            )
    elif raw_err is None and norm_err is not None:
        diffs.append(f"normalized.error={norm_err!r}, expected null")

    raw_mount = raw_envelope.get("mount")
    norm_mount = normalized_envelope.get("mount")
    if isinstance(raw_mount, Mapping):
        if not isinstance(norm_mount, Mapping) or norm_mount.get("resolution_method") != "<RESOLUTION_METHOD>":
            diffs.append(
                f"normalized.mount.resolution_method="
                f"{norm_mount.get('resolution_method') if isinstance(norm_mount, Mapping) else norm_mount!r}, "
                "expected '<RESOLUTION_METHOD>'"
            )

    never_fields = (
        norm_spec.get("never_normalize_fields")
        if isinstance(norm_spec, Mapping) and isinstance(norm_spec.get("never_normalize_fields"), list)
        else list(DEFAULT_NEVER_NORMALIZE_FIELDS)
    )
    for dotted in never_fields:
        parts = str(dotted).split(".")
        raw_cur: Any = raw_envelope
        norm_cur: Any = normalized_envelope
        present = True
        for part in parts:
            if isinstance(raw_cur, Mapping) and part in raw_cur and isinstance(norm_cur, Mapping) and part in norm_cur:
                raw_cur = raw_cur[part]
                norm_cur = norm_cur[part]
            else:
                present = False
                break
        if present and not _strict_json_equal(norm_cur, raw_cur):
            diffs.append(
                f"normalized.{dotted}={norm_cur!r} altered never_normalize raw value {raw_cur!r}"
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
    expected_state: Any = _UNSPECIFIED,
    expected_error_code: Any = _UNSPECIFIED,
    expected_depth: Any = _UNSPECIFIED,
    expected_checks: Any = _UNSPECIFIED,
    expected_error_details: Any = _UNSPECIFIED,
    expected_descriptor: Any = _UNSPECIFIED,
    expected_descriptor_is_null: bool | None = None,
    expected_path: Any = _UNSPECIFIED,
    expected_effective_path: Any = _UNSPECIFIED,
    expected_relocated: Any = _UNSPECIFIED,
    expected_sharing_scope: Any = _UNSPECIFIED,
    expected_command_fields: Mapping[str, Any] | None = None,
    read_only_guard_dir: Path | None = None,
    allow_wal_ro_sidecars: bool = False,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    cli_envelopes_schema: Mapping[str, Any],
    norm_spec: Mapping[str, Any] | None,
    timeout_seconds: float,
) -> CaseResult:
    command = str(subcommand_args[0])
    full_cmd = [*cli_cmd, *subcommand_args]
    before_tree: dict[str, tuple[str, int, str, int]] | None = None
    if read_only_guard_dir is not None and read_only_guard_dir.exists():
        try:
            before_tree = _snapshot_tree(read_only_guard_dir)
        except PermissionError:
            before_tree = None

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
    if before_tree is not None and read_only_guard_dir is not None:
        try:
            after_tree = _snapshot_tree(read_only_guard_dir)
            diffs.extend(
                _diff_tree_snapshots(
                    before_tree,
                    after_tree,
                    allow_wal_ro_sidecars=allow_wal_ro_sidecars,
                )
            )
        except PermissionError as exc:
            diffs.append(f"read-only mutation: tree became unreadable after {command}: {exc}")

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

    effective_expected_path = store_dir if expected_path is _UNSPECIFIED else expected_path
    diffs.extend(
        _assert_store_envelope(
            parsed,
            command=command,
            expected_exit_code=expected_exit_code,
            expected_state=expected_state,
            expected_error_code=expected_error_code,
            expected_depth=expected_depth,
            expected_checks=expected_checks,
            expected_error_details=expected_error_details,
            expected_descriptor=expected_descriptor,
            expected_descriptor_is_null=expected_descriptor_is_null,
            expected_path=effective_expected_path,
            expected_effective_path=expected_effective_path,
            expected_relocated=expected_relocated,
            expected_sharing_scope=expected_sharing_scope,
            expected_command_fields=expected_command_fields,
            taxonomy_codes=taxonomy_codes,
            cli_envelopes_schema=cli_envelopes_schema,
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
    else:
        if isinstance(parsed, Mapping):
            diffs.extend(
                _assert_normalized_envelope_shape(
                    parsed,
                    normalized_out,
                    command=command,
                    expected_norm_path="<STORE_DIR>",
                    norm_spec=norm_spec,
                )
            )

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
    cases_path: Path,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    cli_envelopes_schema: Mapping[str, Any],
    norm_spec: Mapping[str, Any] | None,
    timeout_seconds: float,
) -> list[CaseResult]:
    data = load_json_strict(cases_path)
    cases = _extract_case_list(data, "cases", "vectors", "fixtures")
    if not cases:
        return [
            CaseResult(
                suite="strict-json",
                case_id="strict-json-empty-selection",
                command=[],
                passed=False,
                diffs=[f"empty strict-json case selection in {cases_path} (0 cases)"],
            )
        ]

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

        expected_desc: Any = None
        if expected_exit == 0:
            try:
                parsed_desc = parse_json_strict_text(raw_bytes.decode("utf-8"))
                if isinstance(parsed_desc, dict):
                    expected_desc = parsed_desc
            except (UnicodeDecodeError, StrictJsonError):
                expected_desc = _UNSPECIFIED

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

                is_wal_store = (
                    isinstance(expected_desc, Mapping)
                    and expected_desc.get("engine") == "wal"
                )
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
                            expected_checks=_UNSPECIFIED,
                            expected_error_details=(
                                exp_details if isinstance(exp_details, Mapping) else _UNSPECIFIED
                            ),
                            expected_descriptor=expected_desc,
                            expected_relocated=(False if expected_exit == 0 else _UNSPECIFIED),
                            read_only_guard_dir=store_dir,
                            allow_wal_ro_sidecars=is_wal_store,
                            taxonomy_codes=taxonomy_codes,
                            cli_envelopes_schema=cli_envelopes_schema,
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
    cases_path: Path,
    strict_json_dir: Path,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    cli_envelopes_schema: Mapping[str, Any],
    norm_spec: Mapping[str, Any] | None,
    *,
    permission_bits_ok: bool,
    skip_permission_bits: bool,
    timeout_seconds: float,
) -> list[CaseResult]:
    data = load_json_strict(cases_path)
    cases = _extract_case_list(data, "cases", "recipes", "vectors")
    if not cases:
        return [
            CaseResult(
                suite="recognition",
                case_id="recognition-empty-selection",
                command=[],
                passed=False,
                diffs=[f"empty recognition case selection in {cases_path} (0 cases)"],
            )
        ]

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

        invocations: list[dict[str, Any]] = []
        for inv_idx, (mode_label, exp_obj) in enumerate(_extract_recognition_expectations(case)):
            exp_state = exp_obj.get("expected_state") or exp_obj.get("state")
            exp_exit = exp_obj.get("expected_exit_code")
            if exp_exit is None:
                exp_exit = exp_obj.get("exit_code")
            exp_err = (
                exp_obj.get("expected_error_code")
                if "expected_error_code" in exp_obj
                else exp_obj.get("error_code", _UNSPECIFIED)
            )
            if "expected_depth" in exp_obj:
                exp_depth: Any = exp_obj["expected_depth"]
            elif "depth" in exp_obj:
                exp_depth = exp_obj["depth"]
            else:
                exp_depth = _UNSPECIFIED
            exp_checks = exp_obj.get("expected_checks", exp_obj.get("checks", _UNSPECIFIED))
            exp_details = exp_obj.get(
                "expected_error_details", exp_obj.get("error_details", _UNSPECIFIED)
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
                flags_list = [str(f) for f in (exp_obj.get("flags") or [])]
                suffix = "-".join(f.lstrip("-") for f in flags_list)
                lbl = f"{cid}:{mode_label}-{suffix}" if suffix else f"{cid}:{mode_label}"
                invocations.append(
                    {
                        "label": lbl if inv_idx == 0 or suffix else f"{lbl}#{inv_idx}",
                        "command": str(exp_obj.get("command") or "info"),
                        "flags": flags_list,
                        "expected_state": exp_state,
                        "expected_exit_code": exp_exit,
                        "expected_error_code": exp_err,
                        "expected_depth": exp_depth,
                        "expected_checks": exp_checks,
                        "expected_error_details": exp_details,
                        "expected_descriptor_is_null": exp_desc_null,
                    }
                )

        if not invocations:
            results.append(
                CaseResult(
                    suite="recognition",
                    case_id=cid,
                    command=[],
                    passed=False,
                    diffs=[f"recognition case {cid!r} produced 0 invocations"],
                )
            )
            continue

        with tempfile.TemporaryDirectory(prefix="fsqlite-conf-rec-") as tmp:
            root = Path(tmp)
            try:
                target_path = _materialize_declarative_recipe(
                    case, root, conformance_dir, strict_json_dir=strict_json_dir
                )
                # Read materialized valid descriptor (if readable and valid JSON) to assert exact descriptor identity!
                expected_mat_desc: Any = _UNSPECIFIED
                if not needs_perm and target_path.is_dir():
                    desc_file = target_path / "fsqlite.json"
                    if desc_file.is_file() and not desc_file.is_symlink():
                        try:
                            d_obj = load_json_strict(desc_file)
                            if (
                                isinstance(d_obj, dict)
                                and d_obj.get("format") == FORMAT_VERSION
                                and set(d_obj.keys()) == set(DESCRIPTOR_REQUIRED_KEYS)
                                and d_obj.get("app_id") == APP_ID
                            ):
                                expected_mat_desc = d_obj
                        except (OSError, ConformanceError):
                            pass

                for inv in invocations:
                    subcmd = str(inv["command"])
                    flags = [str(f) for f in (inv.get("flags") or [])]
                    exp_state = inv.get("expected_state")
                    exp_exit = inv.get("expected_exit_code")
                    if exp_exit is None and isinstance(exp_state, str):
                        exp_exit = RECOGNITION_STATE_EXIT_CODES.get(exp_state, 1)
                    assert _is_exact_int(exp_exit)
                    exp_err = inv.get("expected_error_code", _UNSPECIFIED)
                    exp_depth = inv.get("expected_depth", _UNSPECIFIED)
                    exp_checks = inv.get("expected_checks", _UNSPECIFIED)
                    exp_details = inv.get("expected_error_details", _UNSPECIFIED)
                    exp_desc_null = inv.get("expected_descriptor_is_null")
                    exp_desc_arg: Any = (
                        expected_mat_desc
                        if exp_exit in (0, 3) and expected_mat_desc is not _UNSPECIFIED
                        else (None if exp_exit in (2, 4) else _UNSPECIFIED)
                    )
                    is_wal_target = (
                        isinstance(expected_mat_desc, Mapping)
                        and expected_mat_desc.get("engine") == "wal"
                    )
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
                                exp_checks if isinstance(exp_checks, Mapping) else _UNSPECIFIED
                            ),
                            expected_error_details=(
                                exp_details if isinstance(exp_details, Mapping) else _UNSPECIFIED
                            ),
                            expected_descriptor=exp_desc_arg,
                            expected_descriptor_is_null=(
                                exp_desc_null if isinstance(exp_desc_null, bool) else None
                            ),
                            expected_relocated=(False if exp_exit in (0, 3) else _UNSPECIFIED),
                            read_only_guard_dir=(None if needs_perm else root),
                            allow_wal_ro_sidecars=is_wal_target,
                            taxonomy_codes=taxonomy_codes,
                            cli_envelopes_schema=cli_envelopes_schema,
                            norm_spec=norm_spec,
                            timeout_seconds=timeout_seconds,
                        )
                    )
            finally:
                _restore_tree_permissions(root)

    return results


def _run_fsinspect_invocation(
    *,
    suite: str,
    case_id: str,
    cli_cmd: Sequence[str],
    target: Path,
    root: Path,
    expected_exit: int,
    expected_path_exists: Any,
    expected_error_code: Any = _UNSPECIFIED,
    check_zero_writes_in: Path | None = None,
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    cli_envelopes_schema: Mapping[str, Any],
    norm_spec: Mapping[str, Any] | None,
    timeout_seconds: float,
) -> CaseResult:
    before_tree: dict[str, tuple[str, int, str, int]] | None = None
    if check_zero_writes_in is not None and check_zero_writes_in.exists():
        try:
            before_tree = _snapshot_tree(check_zero_writes_in)
        except PermissionError:
            before_tree = None

    args = ["fsinspect", str(target), "--json"]
    full_cmd = [*cli_cmd, *args]
    try:
        rc, stdout, stderr = _invoke_cli(
            cli_cmd, args, timeout_seconds=timeout_seconds
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CaseResult(
            suite=suite,
            case_id=case_id,
            command=full_cmd,
            passed=False,
            expected_exit_code=expected_exit,
            diffs=[f"CLI invocation failed: {exc}"],
        )

    diffs: list[str] = []
    if before_tree is not None and check_zero_writes_in is not None:
        try:
            after_tree = _snapshot_tree(check_zero_writes_in)
            diffs.extend(_diff_tree_snapshots(before_tree, after_tree))
        except PermissionError as exc:
            diffs.append(f"read-only mutation: tree became unreadable after fsinspect: {exc}")

    if rc != expected_exit:
        diffs.append(f"exit_code={rc}, expected {expected_exit}")

    norm_out: Any = None
    try:
        parsed = parse_json_strict_text(stdout, source=f"{case_id} stdout")
    except StrictJsonError as exc:
        diffs.append(f"invalid stdout JSON: {exc}")
        return CaseResult(
            suite=suite,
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
            expected_path=target,
            taxonomy_codes=taxonomy_codes,
            cli_envelopes_schema=cli_envelopes_schema,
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
    else:
        if isinstance(parsed, Mapping):
            diffs.extend(
                _assert_normalized_envelope_shape(
                    parsed,
                    norm_out,
                    command="fsinspect",
                    expected_norm_path="<STORE_DIR>",
                    norm_spec=norm_spec,
                )
            )

    return CaseResult(
        suite=suite,
        case_id=case_id,
        command=full_cmd,
        passed=len(diffs) == 0,
        expected_exit_code=expected_exit,
        actual_exit_code=rc,
        diffs=diffs,
        normalized_output=norm_out,
        stderr=stderr.strip(),
    )


def _run_fsinspect_suite(
    cli_cmd: Sequence[str],
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    cli_envelopes_schema: Mapping[str, Any],
    norm_spec: Mapping[str, Any] | None,
    *,
    permission_bits_ok: bool,
    skip_permission_bits: bool,
    timeout_seconds: float,
    suite_name: str = "fsinspect",
    include_eacces: bool = True,
) -> list[CaseResult]:
    """Run D7/E11 strictly mount-only fsinspect vectors with recursive zero-write tree guards."""
    results: list[CaseResult] = []

    # 1. Empty directory -> exit 0, path_exists=True, store=null, zero writes.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-fsi-empty-") as tmp:
        root = Path(tmp)
        empty = root / "empty"
        empty.mkdir(mode=0o700)
        results.append(
            _run_fsinspect_invocation(
                suite=suite_name,
                case_id="fsinspect-empty-dir",
                cli_cmd=cli_cmd,
                target=empty,
                root=root,
                expected_exit=0,
                expected_path_exists=True,
                check_zero_writes_in=root,
                taxonomy_codes=taxonomy_codes,
                cli_envelopes_schema=cli_envelopes_schema,
                norm_spec=norm_spec,
                timeout_seconds=timeout_seconds,
            )
        )

    # 2. Non-existent nested child path -> exit 0, path_exists=False, store=null, zero writes.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-fsi-missing-") as tmp:
        root = Path(tmp)
        missing = root / "does-not-exist" / "nested-store"
        results.append(
            _run_fsinspect_invocation(
                suite=suite_name,
                case_id="fsinspect-missing-child",
                cli_cmd=cli_cmd,
                target=missing,
                root=root,
                expected_exit=0,
                expected_path_exists=False,
                check_zero_writes_in=root,
                taxonomy_codes=taxonomy_codes,
                cli_envelopes_schema=cli_envelopes_schema,
                norm_spec=norm_spec,
                timeout_seconds=timeout_seconds,
            )
        )

    # 3. Existing healthy store directory -> exit 0, path_exists=True, store=null ALWAYS (E11), zero writes.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-fsi-store-") as tmp:
        root = Path(tmp)
        existing = root / "existing-store"
        materialize_wal_store(existing)
        results.append(
            _run_fsinspect_invocation(
                suite=suite_name,
                case_id="fsinspect-existing-store",
                cli_cmd=cli_cmd,
                target=existing,
                root=root,
                expected_exit=0,
                expected_path_exists=True,
                check_zero_writes_in=root,
                taxonomy_codes=taxonomy_codes,
                cli_envelopes_schema=cli_envelopes_schema,
                norm_spec=norm_spec,
                timeout_seconds=timeout_seconds,
            )
        )

    if not include_eacces:
        return results

    # 4. Unreadable mode-000 ancestor -> exit 1, IO_ERROR.
    if skip_permission_bits:
        results.append(
            CaseResult(
                suite=suite_name,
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
                suite=suite_name,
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
                    _run_fsinspect_invocation(
                        suite=suite_name,
                        case_id="fsinspect-eacces-ancestor",
                        cli_cmd=cli_cmd,
                        target=locked / "child",
                        root=root,
                        expected_exit=1,
                        expected_path_exists=None,
                        expected_error_code="IO_ERROR",
                        taxonomy_codes=taxonomy_codes,
                        cli_envelopes_schema=cli_envelopes_schema,
                        norm_spec=norm_spec,
                        timeout_seconds=timeout_seconds,
                    )
                )
            finally:
                _restore_tree_permissions(root)

    return results


def _verify_sealed_export(
    dest_path: Path,
    *,
    expected_rows: Sequence[tuple[int, str]],
    permission_bits_ok: bool,
) -> list[str]:
    """Verify observable on-disk invariants for a sealed standalone SQLite export (A12)."""
    diffs: list[str] = []
    if not dest_path.exists() or dest_path.is_symlink() or not dest_path.is_file():
        return [f"seal dest {dest_path} was not created as a regular non-symlink file"]
    if permission_bits_ok and not sys.platform.startswith(("win", "cygwin")):
        mode = stat.S_IMODE(dest_path.stat().st_mode)
        if mode != 0o600:
            diffs.append(f"seal dest mode={oct(mode)}, expected 0o600")
    for sidecar in ("-wal", "-shm", "-journal"):
        sc_path = Path(f"{dest_path}{sidecar}")
        if sc_path.exists():
            diffs.append(f"seal dest left unexpected SQLite sidecar {sc_path.name}")

    # Copy dest to a fresh isolated directory with no sidecars and inspect via stdlib sqlite3.
    with tempfile.TemporaryDirectory(prefix="fsqlite-verify-seal-") as verify_tmp:
        isolated = Path(verify_tmp) / "sealed.sqlite"
        shutil.copyfile(dest_path, isolated)
        try:
            conn = sqlite3.connect(f"file:{isolated}?mode=ro", uri=True)
            try:
                jm = conn.execute("PRAGMA journal_mode;").fetchone()
                if not jm or str(jm[0]).lower() != "delete":
                    diffs.append(
                        f"seal dest PRAGMA journal_mode={jm[0] if jm else None!r}, expected 'delete'"
                    )
                qc = conn.execute("PRAGMA quick_check;").fetchall()
                if qc != [("ok",)]:
                    diffs.append(f"seal dest PRAGMA quick_check failed: {qc!r}")
                rows = conn.execute(
                    "SELECT id, label FROM sealed_records ORDER BY id;"
                ).fetchall()
                if rows != list(expected_rows):
                    diffs.append(
                        f"seal dest sealed_records rows={rows!r}, expected {list(expected_rows)!r}"
                    )
            finally:
                conn.close()
        except sqlite3.Error as exc:
            diffs.append(f"seal dest could not be read as standalone SQLite DB: {exc}")
    return diffs


def _run_cli_contract_suite(
    cli_cmd: Sequence[str],
    taxonomy_codes: Mapping[str, tuple[str | None, int | None]],
    cli_envelopes_schema: Mapping[str, Any],
    norm_spec: Mapping[str, Any] | None,
    *,
    permission_bits_ok: bool,
    skip_permission_bits: bool,
    timeout_seconds: float,
) -> list[CaseResult]:
    """Exercise ALL 8 published CLI subcommands with strict schema validation and observable effects (A11, A12)."""
    results: list[CaseResult] = []
    seed_rows: list[tuple[int, str]] = [(1, "alpha"), (2, "beta")]

    # 1. Healthy WAL store (blobs_mode="none"): info, validate (all 4 combos), stats, doctor.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-wal-none-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        wal_desc = materialize_wal_store(
            store_dir, blobs_mode="none", seed_items=seed_rows
        )
        wal_read_cases: list[dict[str, Any]] = [
            {
                "id": "wal-none-info",
                "args": ["info", str(store_dir), "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": "structural",
                "checks": {
                    "verified_checksums": False,
                    "verified_sqlite_integrity": False,
                    "verified_blobs": None,
                    "foreign_key_violations": None,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                },
                "desc": wal_desc,
                "cmd_fields": {"head_version": None},
            },
            {
                "id": "wal-none-validate-structural",
                "args": ["validate", str(store_dir), "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": "structural",
                "checks": {
                    "verified_checksums": False,
                    "verified_sqlite_integrity": False,
                    "verified_blobs": None,
                    "foreign_key_violations": None,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                },
                "desc": wal_desc,
            },
            {
                "id": "wal-none-validate-deep",
                "args": ["validate", str(store_dir), "--deep", "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": "deep",
                "checks": {
                    "verified_checksums": None,
                    "verified_sqlite_integrity": True,
                    "verified_blobs": None,
                    "foreign_key_violations": 0,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                },
                "desc": wal_desc,
            },
            {
                "id": "wal-none-validate-deep-blobs-rejected",
                "args": ["validate", str(store_dir), "--deep", "--blobs", "--json"],
                "exit": 1,
                "state": "error",
                "err": "INVALID_ARGUMENT",
                "depth": "deep",
                "checks": {k: None for k in CHECKS_REQUIRED_KEYS},
                "desc": _UNSPECIFIED,
            },
            {
                "id": "wal-none-validate-blobs-without-deep-rejected",
                "args": ["validate", str(store_dir), "--blobs", "--json"],
                "exit": 1,
                "state": "error",
                "err": "INVALID_ARGUMENT",
                "depth": None,
                "checks": {k: None for k in CHECKS_REQUIRED_KEYS},
                "desc": None,
            },
            {
                "id": "wal-none-stats",
                "args": ["stats", str(store_dir), "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": ("structural", None),
                "checks": _UNSPECIFIED,
                "desc": wal_desc,
                "cmd_fields": {
                    "stats.wal_soft_limit_bytes": 67108864,
                    "stats.snapshot_count": None,
                    "stats.receipt_count": None,
                    "stats.blobs_cas_count": 0,
                    "stats.blobs_cas_bytes": 0,
                },
            },
            {
                "id": "wal-none-doctor",
                "args": ["doctor", str(store_dir), "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": "structural",
                "checks": _UNSPECIFIED,
                "desc": wal_desc,
            },
        ]
        for spec in wal_read_cases:
            results.append(
                _run_store_invocation(
                    suite="cli",
                    case_id=spec["id"],
                    cli_cmd=cli_cmd,
                    subcommand_args=spec["args"],
                    root_dir=root,
                    store_dir=store_dir,
                    expected_exit_code=spec["exit"],
                    expected_state=spec["state"],
                    expected_error_code=spec["err"],
                    expected_depth=spec["depth"],
                    expected_checks=spec["checks"],
                    expected_descriptor=spec["desc"],
                    expected_relocated=(False if spec["exit"] == 0 else _UNSPECIFIED),
                    expected_command_fields=spec.get("cmd_fields"),
                    read_only_guard_dir=store_dir,
                    allow_wal_ro_sidecars=True,
                    taxonomy_codes=taxonomy_codes,
                    cli_envelopes_schema=cli_envelopes_schema,
                    norm_spec=norm_spec,
                    timeout_seconds=timeout_seconds,
                )
            )

        # 1b. compact (default vacuum=False and --vacuum) on WAL store + observable DB verification.
        compact_default_res = _run_store_invocation(
            suite="cli",
            case_id="wal-compact-default",
            cli_cmd=cli_cmd,
            subcommand_args=["compact", str(store_dir), "--json"],
            root_dir=root,
            store_dir=store_dir,
            expected_exit_code=0,
            expected_state="healthy",
            expected_error_code=None,
            expected_depth=None,
            expected_checks=_UNSPECIFIED,
            expected_descriptor=wal_desc,
            expected_relocated=False,
            expected_command_fields={
                "compact.vacuum": False,
                "compact.optimize_ran": True,
                "compact.epoch_rotated": False,
                "compact.vacuum_state": 0,
            },
            taxonomy_codes=taxonomy_codes,
            cli_envelopes_schema=cli_envelopes_schema,
            norm_spec=norm_spec,
            timeout_seconds=timeout_seconds,
        )
        results.append(compact_default_res)

        # Capture fsqlite_revision.epoch BEFORE compact --vacuum to assert rotation.
        conn_pre = sqlite3.connect(str(store_dir / "data.sqlite"))
        try:
            pre_epoch = conn_pre.execute(
                "SELECT epoch FROM fsqlite_revision WHERE id = 1;"
            ).fetchone()[0]
        finally:
            conn_pre.close()

        compact_vac_res = _run_store_invocation(
            suite="cli",
            case_id="wal-compact-vacuum",
            cli_cmd=cli_cmd,
            subcommand_args=["compact", str(store_dir), "--vacuum", "--json"],
            root_dir=root,
            store_dir=store_dir,
            expected_exit_code=0,
            expected_state="healthy",
            expected_error_code=None,
            expected_depth=None,
            expected_checks=_UNSPECIFIED,
            expected_descriptor=wal_desc,
            expected_relocated=False,
            expected_command_fields={
                "compact.vacuum": True,
                "compact.optimize_ran": True,
                "compact.checkpoint_complete": True,
                "compact.epoch_rotated": True,
                "compact.vacuum_state": 0,
            },
            taxonomy_codes=taxonomy_codes,
            cli_envelopes_schema=cli_envelopes_schema,
            norm_spec=norm_spec,
            timeout_seconds=timeout_seconds,
        )
        vac_obs_diffs: list[str] = []
        try:
            conn_post = sqlite3.connect(str(store_dir / "data.sqlite"))
            try:
                post_row = conn_post.execute(
                    "SELECT epoch, vacuum_state FROM fsqlite_revision WHERE id = 1;"
                ).fetchone()
                if not post_row or post_row[0] == pre_epoch or not UUID4_RE.match(str(post_row[0])):
                    vac_obs_diffs.append(
                        f"compact --vacuum failed to rotate fsqlite_revision.epoch (before={pre_epoch!r}, after={post_row[0] if post_row else None!r})"
                    )
                if not post_row or post_row[1] != 0:
                    vac_obs_diffs.append(
                        f"compact --vacuum left vacuum_state={post_row[1] if post_row else None!r}, expected 0"
                    )
                qc = conn_post.execute("PRAGMA quick_check;").fetchall()
                if qc != [("ok",)]:
                    vac_obs_diffs.append(f"compact --vacuum broke PRAGMA quick_check: {qc!r}")
                rows = conn_post.execute(
                    "SELECT id, label FROM sealed_records ORDER BY id;"
                ).fetchall()
                if rows != seed_rows:
                    vac_obs_diffs.append(
                        f"compact --vacuum altered rows: got {rows!r}, expected {seed_rows!r}"
                    )
            finally:
                conn_post.close()
        except sqlite3.Error as exc:
            vac_obs_diffs.append(f"compact --vacuum DB verification failed: {exc}")
        if vac_obs_diffs:
            compact_vac_res = CaseResult(
                suite=compact_vac_res.suite,
                case_id=compact_vac_res.case_id,
                command=compact_vac_res.command,
                passed=False,
                expected_exit_code=compact_vac_res.expected_exit_code,
                actual_exit_code=compact_vac_res.actual_exit_code,
                diffs=[*compact_vac_res.diffs, *vac_obs_diffs],
                normalized_output=compact_vac_res.normalized_output,
                stderr=compact_vac_res.stderr,
            )
        results.append(compact_vac_res)

    # 2. Healthy WAL CAS store: validate (--deep, --deep --blobs, --blobs), stats, and seal (has_external_blobs=True).
    cas_payload = b"fsqlite-f2-cas-blob"
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-wal-cas-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        cas_desc = materialize_wal_store(
            store_dir,
            blobs_mode="cas",
            cas_payloads=[cas_payload],
            seed_items=seed_rows,
        )
        cas_cases: list[dict[str, Any]] = [
            {
                "id": "wal-cas-validate-deep",
                "args": ["validate", str(store_dir), "--deep", "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": "deep",
                "checks": {
                    "verified_checksums": None,
                    "verified_sqlite_integrity": True,
                    "verified_blobs": False,
                    "foreign_key_violations": 0,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                },
                "desc": cas_desc,
            },
            {
                "id": "wal-cas-validate-deep-blobs",
                "args": ["validate", str(store_dir), "--deep", "--blobs", "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": "deep",
                "checks": {
                    "verified_checksums": None,
                    "verified_sqlite_integrity": True,
                    "verified_blobs": True,
                    "foreign_key_violations": 0,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                },
                "desc": cas_desc,
            },
            {
                "id": "wal-cas-validate-blobs-without-deep-rejected",
                "args": ["validate", str(store_dir), "--blobs", "--json"],
                "exit": 1,
                "state": "error",
                "err": "INVALID_ARGUMENT",
                "depth": None,
                "checks": {k: None for k in CHECKS_REQUIRED_KEYS},
                "desc": None,
            },
            {
                "id": "wal-cas-stats",
                "args": ["stats", str(store_dir), "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "depth": ("structural", None),
                "checks": _UNSPECIFIED,
                "desc": cas_desc,
                "cmd_fields": {
                    "stats.blobs_cas_count": 1,
                    "stats.blobs_cas_bytes": len(cas_payload),
                    "stats.wal_soft_limit_bytes": 67108864,
                    "stats.snapshot_count": None,
                    "stats.receipt_count": None,
                },
            },
        ]
        for spec in cas_cases:
            results.append(
                _run_store_invocation(
                    suite="cli",
                    case_id=spec["id"],
                    cli_cmd=cli_cmd,
                    subcommand_args=spec["args"],
                    root_dir=root,
                    store_dir=store_dir,
                    expected_exit_code=spec["exit"],
                    expected_state=spec["state"],
                    expected_error_code=spec["err"],
                    expected_depth=spec["depth"],
                    expected_checks=spec["checks"],
                    expected_descriptor=spec["desc"],
                    expected_relocated=(False if spec["exit"] == 0 else _UNSPECIFIED),
                    expected_command_fields=spec.get("cmd_fields"),
                    read_only_guard_dir=store_dir,
                    allow_wal_ro_sidecars=True,
                    taxonomy_codes=taxonomy_codes,
                    cli_envelopes_schema=cli_envelopes_schema,
                    norm_spec=norm_spec,
                    timeout_seconds=timeout_seconds,
                )
            )

        # Seal WAL CAS store -> has_external_blobs=True + standalone DELETE DB.
        seal_cas_dest = root / "sealed-wal-cas.sqlite"
        seal_cas_res = _run_store_invocation(
            suite="cli",
            case_id="wal-cas-seal",
            cli_cmd=cli_cmd,
            subcommand_args=["seal", str(store_dir), str(seal_cas_dest), "--json"],
            root_dir=root,
            store_dir=store_dir,
            expected_exit_code=0,
            expected_state="healthy",
            expected_error_code=None,
            expected_depth=None,
            expected_checks=_UNSPECIFIED,
            expected_descriptor=cas_desc,
            expected_relocated=False,
            expected_command_fields={
                "seal.dest": seal_cas_dest,
                "seal.export_scope": "database-only",
                "seal.has_external_blobs": True,
                "seal.foreign_key_violations": 0,
            },
            taxonomy_codes=taxonomy_codes,
            cli_envelopes_schema=cli_envelopes_schema,
            norm_spec=norm_spec,
            timeout_seconds=timeout_seconds,
        )
        seal_cas_obs = _verify_sealed_export(
            seal_cas_dest,
            expected_rows=seed_rows,
            permission_bits_ok=(permission_bits_ok and not skip_permission_bits),
        )
        if seal_cas_obs:
            seal_cas_res = CaseResult(
                suite=seal_cas_res.suite,
                case_id=seal_cas_res.case_id,
                command=seal_cas_res.command,
                passed=False,
                expected_exit_code=seal_cas_res.expected_exit_code,
                actual_exit_code=seal_cas_res.actual_exit_code,
                diffs=[*seal_cas_res.diffs, *seal_cas_obs],
                normalized_output=seal_cas_res.normalized_output,
                stderr=seal_cas_res.stderr,
            )
        results.append(seal_cas_res)

    # 3. Healthy snapshot store (reclaimed gen 1): info, validate --deep, stats, doctor,
    #    seal (zero writes on snapshot source, has_external_blobs=False), AND permission-enforced
    #    0555 read-only tree checks (A12).
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-snap-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        snap_desc = materialize_snapshot_store(
            store_dir, generations=2, reclaim_generations=(1,), seed_items=seed_rows
        )
        try:
            snap_cases: list[dict[str, Any]] = [
                {
                    "id": "snapshot-reclaimed-info",
                    "args": ["info", str(store_dir), "--json"],
                    "depth": "structural",
                    "checks": {
                        "verified_checksums": False,
                        "verified_sqlite_integrity": False,
                        "verified_blobs": None,
                        "foreign_key_violations": None,
                        "present_snapshots": None,
                        "reclaimed_snapshots": None,
                    },
                    "cmd_fields": {"wal_bytes": None, "head_version": 2, "revision": None},
                },
                {
                    "id": "snapshot-reclaimed-validate-deep",
                    "args": ["validate", str(store_dir), "--deep", "--json"],
                    "depth": "deep",
                    "checks": {
                        "verified_checksums": True,
                        "verified_sqlite_integrity": True,
                        "verified_blobs": None,
                        "foreign_key_violations": 0,
                        "present_snapshots": 1,
                        "reclaimed_snapshots": 1,
                    },
                },
                {
                    "id": "snapshot-reclaimed-stats",
                    "args": ["stats", str(store_dir), "--json"],
                    "depth": ("structural", None),
                    "checks": _UNSPECIFIED,
                    "cmd_fields": {
                        "stats.wal_bytes": None,
                        "stats.wal_soft_limit_bytes": None,
                        "stats.snapshot_count": 1,
                        "stats.receipt_count": 2,
                    },
                },
                {
                    "id": "snapshot-reclaimed-doctor",
                    "args": ["doctor", str(store_dir), "--json"],
                    "depth": "structural",
                    "checks": _UNSPECIFIED,
                },
            ]
            for spec in snap_cases:
                results.append(
                    _run_store_invocation(
                        suite="cli",
                        case_id=spec["id"],
                        cli_cmd=cli_cmd,
                        subcommand_args=spec["args"],
                        root_dir=root,
                        store_dir=store_dir,
                        expected_exit_code=0,
                        expected_state="healthy",
                        expected_error_code=None,
                        expected_depth=spec["depth"],
                        expected_checks=spec["checks"],
                        expected_descriptor=snap_desc,
                        expected_relocated=False,
                        expected_command_fields=spec.get("cmd_fields"),
                        read_only_guard_dir=store_dir,
                        taxonomy_codes=taxonomy_codes,
                        cli_envelopes_schema=cli_envelopes_schema,
                        norm_spec=norm_spec,
                        timeout_seconds=timeout_seconds,
                    )
                )

            # Seal snapshot store: zero writes on snapshot source + valid 0600 DELETE SQLite export.
            seal_snap_dest = root / "sealed-snapshot.sqlite"
            seal_snap_res = _run_store_invocation(
                suite="cli",
                case_id="snapshot-seal",
                cli_cmd=cli_cmd,
                subcommand_args=["seal", str(store_dir), str(seal_snap_dest), "--json"],
                root_dir=root,
                store_dir=store_dir,
                expected_exit_code=0,
                expected_state="healthy",
                expected_error_code=None,
                expected_depth=None,
                expected_checks=_UNSPECIFIED,
                expected_descriptor=snap_desc,
                expected_relocated=False,
                expected_command_fields={
                    "seal.dest": seal_snap_dest,
                    "seal.export_scope": "database-only",
                    "seal.has_external_blobs": False,
                    "seal.foreign_key_violations": 0,
                },
                read_only_guard_dir=store_dir,
                taxonomy_codes=taxonomy_codes,
                cli_envelopes_schema=cli_envelopes_schema,
                norm_spec=norm_spec,
                timeout_seconds=timeout_seconds,
            )
            seal_snap_obs = _verify_sealed_export(
                seal_snap_dest,
                expected_rows=seed_rows,
                permission_bits_ok=(permission_bits_ok and not skip_permission_bits),
            )
            if seal_snap_obs:
                seal_snap_res = CaseResult(
                    suite=seal_snap_res.suite,
                    case_id=seal_snap_res.case_id,
                    command=seal_snap_res.command,
                    passed=False,
                    expected_exit_code=seal_snap_res.expected_exit_code,
                    actual_exit_code=seal_snap_res.actual_exit_code,
                    diffs=[*seal_snap_res.diffs, *seal_snap_obs],
                    normalized_output=seal_snap_res.normalized_output,
                    stderr=seal_snap_res.stderr,
                )
            results.append(seal_snap_res)

            # Permission-enforced 0555/0444 read-only snapshot tree (A12).
            if permission_bits_ok and not skip_permission_bits:
                _chmod_tree_readonly(store_dir)
                for ro_id, ro_args, ro_depth in (
                    ("snapshot-ro-0555-info", ["info", str(store_dir), "--json"], "structural"),
                    ("snapshot-ro-0555-validate", ["validate", str(store_dir), "--json"], "structural"),
                    (
                        "snapshot-ro-0555-validate-deep",
                        ["validate", str(store_dir), "--deep", "--json"],
                        "deep",
                    ),
                ):
                    results.append(
                        _run_store_invocation(
                            suite="cli",
                            case_id=ro_id,
                            cli_cmd=cli_cmd,
                            subcommand_args=ro_args,
                            root_dir=root,
                            store_dir=store_dir,
                            expected_exit_code=0,
                            expected_state="healthy",
                            expected_error_code=None,
                            expected_depth=ro_depth,
                            expected_checks=_UNSPECIFIED,
                            expected_descriptor=snap_desc,
                            expected_relocated=False,
                            read_only_guard_dir=store_dir,
                            taxonomy_codes=taxonomy_codes,
                            cli_envelopes_schema=cli_envelopes_schema,
                            norm_spec=norm_spec,
                            timeout_seconds=timeout_seconds,
                        )
                    )
        finally:
            _restore_tree_permissions(root)

    # 4. Strictly mount-only fsinspect inside --suite cli so all 8 published commands are exercised.
    results.extend(
        _run_fsinspect_suite(
            cli_cmd,
            taxonomy_codes,
            cli_envelopes_schema,
            norm_spec,
            permission_bits_ok=permission_bits_ok,
            skip_permission_bits=skip_permission_bits,
            timeout_seconds=timeout_seconds,
            suite_name="cli",
            include_eacces=False,
        )
    )

    # 5. Unified CLI gc flag matrix (E7, A12): preview & refusal zero-mutation guards +
    #    --apply --quiescent --retain 1 observable on-disk reclamation & preserved receipts.
    with tempfile.TemporaryDirectory(prefix="fsqlite-conf-cli-gc-") as tmp:
        root = Path(tmp)
        store_dir = root / "store"
        gc_desc = materialize_snapshot_store(store_dir, generations=2)
        m1_path = store_dir / "commits" / "000000000001.json"
        m2_path = store_dir / "commits" / "000000000002.json"
        m1_bytes = m1_path.read_bytes()
        m2_bytes = m2_path.read_bytes()
        m1 = load_json_strict(m1_path)
        m2 = load_json_strict(m2_path)
        gen1_snap = store_dir / "snapshots" / m1["snapshot"]
        gen2_snap = store_dir / "snapshots" / m2["snapshot"]
        gen2_sha = hashlib.sha256(gen2_snap.read_bytes()).hexdigest()

        gc_readonly_cases: list[dict[str, Any]] = [
            {
                "id": "gc-bare-preview",
                "args": ["gc", str(store_dir), "--retain", "1", "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "desc": gc_desc,
                "cmd_fields": {
                    "gc.dry_run": True,
                    "gc.quiescent": False,
                    "gc.retain": 1,
                    "gc.reclaimable_snapshots": 1,
                    "gc.deleted_snapshots": 0,
                    "gc.retained_receipts": 2,
                },
            },
            {
                "id": "gc-dry-run-preview",
                "args": ["gc", str(store_dir), "--dry-run", "--retain", "1", "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "desc": gc_desc,
                "cmd_fields": {
                    "gc.dry_run": True,
                    "gc.quiescent": False,
                    "gc.retain": 1,
                    "gc.reclaimable_snapshots": 1,
                    "gc.deleted_snapshots": 0,
                    "gc.retained_receipts": 2,
                },
            },
            {
                "id": "gc-quiescent-preview",
                "args": ["gc", str(store_dir), "--quiescent", "--retain", "1", "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "desc": gc_desc,
                "cmd_fields": {
                    "gc.dry_run": True,
                    "gc.quiescent": True,
                    "gc.retain": 1,
                    "gc.reclaimable_snapshots": 1,
                    "gc.deleted_snapshots": 0,
                    "gc.retained_receipts": 2,
                },
            },
            {
                "id": "gc-dry-run-quiescent-preview",
                "args": ["gc", str(store_dir), "--dry-run", "--quiescent", "--retain", "1", "--json"],
                "exit": 0,
                "state": "healthy",
                "err": None,
                "desc": gc_desc,
                "cmd_fields": {
                    "gc.dry_run": True,
                    "gc.quiescent": True,
                    "gc.retain": 1,
                    "gc.reclaimable_snapshots": 1,
                    "gc.deleted_snapshots": 0,
                    "gc.retained_receipts": 2,
                },
            },
            {
                "id": "gc-apply-alone-rejected",
                "args": ["gc", str(store_dir), "--apply", "--retain", "1", "--json"],
                "exit": 1,
                "state": "error",
                "err": "QUIESCENCE_REQUIRED",
                "desc": _UNSPECIFIED,
            },
            {
                "id": "gc-dry-run-apply-rejected",
                "args": ["gc", str(store_dir), "--dry-run", "--apply", "--json"],
                "exit": 1,
                "state": "error",
                "err": "INVALID_ARGUMENT",
                "desc": _UNSPECIFIED,
            },
            {
                "id": "gc-dry-run-apply-quiescent-rejected",
                "args": ["gc", str(store_dir), "--dry-run", "--apply", "--quiescent", "--json"],
                "exit": 1,
                "state": "error",
                "err": "INVALID_ARGUMENT",
                "desc": _UNSPECIFIED,
            },
            {
                "id": "gc-retain-zero-rejected",
                "args": ["gc", str(store_dir), "--retain", "0", "--json"],
                "exit": 1,
                "state": "error",
                "err": "INVALID_ARGUMENT",
                "desc": _UNSPECIFIED,
            },
        ]
        for spec in gc_readonly_cases:
            results.append(
                _run_store_invocation(
                    suite="cli",
                    case_id=spec["id"],
                    cli_cmd=cli_cmd,
                    subcommand_args=spec["args"],
                    root_dir=root,
                    store_dir=store_dir,
                    expected_exit_code=spec["exit"],
                    expected_state=spec["state"],
                    expected_error_code=spec["err"],
                    expected_depth=(None if spec["exit"] == 0 else _UNSPECIFIED),
                    expected_checks=(
                        _UNSPECIFIED
                        if spec["exit"] == 0
                        else {k: None for k in CHECKS_REQUIRED_KEYS}
                    ),
                    expected_descriptor=spec["desc"],
                    expected_relocated=(False if spec["exit"] == 0 else _UNSPECIFIED),
                    expected_command_fields=spec.get("cmd_fields"),
                    read_only_guard_dir=store_dir,
                    taxonomy_codes=taxonomy_codes,
                    cli_envelopes_schema=cli_envelopes_schema,
                    norm_spec=norm_spec,
                    timeout_seconds=timeout_seconds,
                )
            )

        # Destructive quiescent GC: assert actual on-disk reclamation & preserved permanent receipts!
        gc_apply_res = _run_store_invocation(
            suite="cli",
            case_id="gc-apply-quiescent-deletes",
            cli_cmd=cli_cmd,
            subcommand_args=["gc", str(store_dir), "--apply", "--quiescent", "--retain", "1", "--json"],
            root_dir=root,
            store_dir=store_dir,
            expected_exit_code=0,
            expected_state="healthy",
            expected_error_code=None,
            expected_depth=None,
            expected_checks=_UNSPECIFIED,
            expected_descriptor=gc_desc,
            expected_relocated=False,
            expected_command_fields={
                "gc.dry_run": False,
                "gc.quiescent": True,
                "gc.retain": 1,
                "gc.deleted_snapshots": 1,
                "gc.retained_receipts": 2,
            },
            taxonomy_codes=taxonomy_codes,
            cli_envelopes_schema=cli_envelopes_schema,
            norm_spec=norm_spec,
            timeout_seconds=timeout_seconds,
        )
        gc_obs_diffs: list[str] = []
        if gen1_snap.exists():
            gc_obs_diffs.append(
                f"gc --apply --quiescent --retain 1 failed to reclaim historical snapshot {gen1_snap.name}"
            )
        if not gen2_snap.is_file():
            gc_obs_diffs.append(
                f"gc --apply --quiescent --retain 1 deleted HEAD snapshot {gen2_snap.name}"
            )
        elif hashlib.sha256(gen2_snap.read_bytes()).hexdigest() != gen2_sha:
            gc_obs_diffs.append(
                f"gc --apply --quiescent --retain 1 altered HEAD snapshot {gen2_snap.name}"
            )
        if not m1_path.is_file() or m1_path.read_bytes() != m1_bytes:
            gc_obs_diffs.append("gc --apply --quiescent altered or deleted permanent receipt commits/000000000001.json")
        if not m2_path.is_file() or m2_path.read_bytes() != m2_bytes:
            gc_obs_diffs.append("gc --apply --quiescent altered or deleted permanent receipt commits/000000000002.json")
        if gc_obs_diffs:
            gc_apply_res = CaseResult(
                suite=gc_apply_res.suite,
                case_id=gc_apply_res.case_id,
                command=gc_apply_res.command,
                passed=False,
                expected_exit_code=gc_apply_res.expected_exit_code,
                actual_exit_code=gc_apply_res.actual_exit_code,
                diffs=[*gc_apply_res.diffs, *gc_obs_diffs],
                normalized_output=gc_apply_res.normalized_output,
                stderr=gc_apply_res.stderr,
            )
        results.append(gc_apply_res)

    return results


def run_cli_conformance(
    cli_cmd: Sequence[str],
    *,
    suite: str = "all",
    conformance_dir: Path | str | None = None,
    skip_permission_bits: bool = False,
    timeout_seconds: float = 30.0,
) -> ConformanceRunResult:
    """Drive any black-box fsqlite CLI implementation against the manifest-resolved f2.0 corpus."""
    if suite not in VALID_SUITES:
        raise ValueError(f"Unknown suite {suite!r}; expected one of {VALID_SUITES}")
    if not cli_cmd:
        raise ValueError("cli_cmd must contain at least one executable token")

    root = _resolve_conformance_dir(conformance_dir)
    manifest_errors: list[str] = []
    try:
        manifest = load_manifest(root)
    except (FileNotFoundError, ConformanceError, OSError) as exc:
        return ConformanceRunResult(
            ok=False,
            cli=list(cli_cmd),
            suite=suite,
            passed=0,
            failed=1,
            skipped=0,
            results=[
                CaseResult(
                    suite=suite,
                    case_id="manifest-discovery",
                    command=[],
                    passed=False,
                    diffs=[f"manifest.json load failed: {exc}"],
                )
            ],
            covered_commands=[],
            uncovered_commands=list(PUBLISHED_CLI_SUBCOMMANDS),
        )

    layout = _resolve_manifest_layout(root, manifest, manifest_errors)
    if layout is None or manifest_errors:
        return ConformanceRunResult(
            ok=False,
            cli=list(cli_cmd),
            suite=suite,
            passed=0,
            failed=1,
            skipped=0,
            results=[
                CaseResult(
                    suite=suite,
                    case_id="manifest-discovery",
                    command=[],
                    passed=False,
                    diffs=manifest_errors or ["failed to resolve manifest layout"],
                )
            ],
            covered_commands=[],
            uncovered_commands=list(PUBLISHED_CLI_SUBCOMMANDS),
        )

    taxonomy_raw = load_json_strict(layout.error_taxonomy)
    taxonomy_codes = _extract_error_taxonomy_codes(taxonomy_raw)
    cli_envelopes_schema = load_json_strict(layout.cli_envelopes)
    norm_spec = load_json_strict(layout.normalization)

    env_skip = os.environ.get("FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS") == "1"
    effective_skip_perm = skip_permission_bits or env_skip
    perm_ok = True if effective_skip_perm else check_permission_bits_enforced()

    results: list[CaseResult] = []
    if suite in ("strict-json", "all"):
        results.extend(
            _run_strict_json_suite(
                cli_cmd,
                root,
                layout.strict_json,
                taxonomy_codes,
                cli_envelopes_schema,
                norm_spec,
                timeout_seconds,
            )
        )
    if suite in ("recognition", "all"):
        results.extend(
            _run_recognition_suite(
                cli_cmd,
                root,
                layout.recognition,
                layout.strict_json.parent,
                taxonomy_codes,
                cli_envelopes_schema,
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
                taxonomy_codes,
                cli_envelopes_schema,
                norm_spec,
                permission_bits_ok=perm_ok,
                skip_permission_bits=effective_skip_perm,
                timeout_seconds=timeout_seconds,
            )
        )
    if suite in ("cli", "all"):
        results.extend(
            _run_cli_contract_suite(
                cli_cmd,
                taxonomy_codes,
                cli_envelopes_schema,
                norm_spec,
                permission_bits_ok=perm_ok,
                skip_permission_bits=effective_skip_perm,
                timeout_seconds=timeout_seconds,
            )
        )

    # Track invoked CLI subcommands vs manifest.json cli_adapter_contract.subcommands (A12).
    cli_len = len(cli_cmd)
    invoked_cmds: set[str] = set()
    for r in results:
        if not r.skipped and len(r.command) > cli_len:
            invoked_cmds.add(str(r.command[cli_len]))
    covered = [c for c in layout.subcommands if c in invoked_cmds]
    uncovered = [c for c in layout.subcommands if c not in invoked_cmds]

    if suite in ("cli", "all") and uncovered:
        results.append(
            CaseResult(
                suite=suite,
                case_id="cli-subcommand-coverage",
                command=[],
                passed=False,
                diffs=[
                    f"published manifest subcommands not exercised: {uncovered}"
                ],
            )
        )

    if not results or all(r.skipped for r in results):
        results.append(
            CaseResult(
                suite=suite,
                case_id="empty-conformance-selection",
                command=[],
                passed=False,
                diffs=[f"suite {suite!r} executed 0 conformance checks"],
            )
        )

    skipped_count = sum(1 for r in results if r.skipped)
    passed_count = sum(1 for r in results if r.passed and not r.skipped)
    failed_count = sum(1 for r in results if not r.passed)

    return ConformanceRunResult(
        ok=(failed_count == 0 and passed_count > 0),
        cli=list(cli_cmd),
        suite=suite,
        passed=passed_count,
        failed=failed_count,
        skipped=skipped_count,
        results=results,
        covered_commands=covered,
        uncovered_commands=uncovered,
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
            "Target fsqlite CLI command tokens as separate argv items (place other runner "
            "flags before --cli, e.g. --suite all --cli uv run --directory packages/python "
            "--frozen fsqlite or --cli node packages/typescript/dist/cli.js)."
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
