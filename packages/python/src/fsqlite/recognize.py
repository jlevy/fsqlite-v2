"""Store recognition, deep verification, filesystem inspection, stats, doctor, compact, and seal.

Implements:
- ``docs/format-spec.md#store-recognition-deep-verification-and-error-taxonomy``
- ``docs/format-spec.md#cli---json-output-schemas-and-golden-normalization-rules``
- ``docs/format-spec.md#snapshot-engine-contract`` (strictly read-only recognition, validation, seal)
- ``conformance/schemas/cli-envelopes.json``
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

from fsqlite.dirlock import inspect_locks_readonly
from fsqlite.durability import sync_dir, sync_fd, sync_file
from fsqlite.errors import (
    CorruptStoreError,
    FsqliteError,
    GuestReadRequiresExportError,
    InvalidArgumentError,
    InvalidDescriptorError,
    IoError,
    NonLocalMountError,
    NotAStoreError,
    StoreInFlightError,
    UnsupportedFormatError,
)
from fsqlite.json_strict import (
    APP_ID,
    FORMAT_VERSION,
    INT32_MAX,
    INT32_MIN,
    MAX_DESCRIPTOR_BYTES,
    MAX_MANIFEST_BYTES,
    NonRegularFileError,
    StoreDescriptor,
    StrictJsonError,
    is_exact_int,
    is_safe_single_segment,
    is_valid_rfc3339_utc,
    is_valid_sha256,
    is_valid_uuidv4,
    new_uuidv4,
    parse_descriptor_bytes,
    parse_json_strict_bytes,
    read_bounded_regular_file,
)
from fsqlite.mount import (
    MountInfo,
    admit_mount,
    resolve_mount,
    resolve_nearest_existing_ancestor,
    resolve_relocation,
)
from fsqlite.wal import (
    DEFAULT_BUSY_TIMEOUT_MS,
    DEFAULT_JOURNAL_SIZE_LIMIT,
    MIN_SQLITE_VERSION,
    SealResult,
    borrow_registry_connection,
    check_process_not_forked,
    check_sqlite_version,
    open_wal_store,
    read_sqlite_header_readonly,
)

# ---------------------------------------------------------------------------
# Normative constants & regexes
# ---------------------------------------------------------------------------

MAX_HEAD_REVALIDATIONS: int = 3
MAX_SNAPSHOT_VERSION: int = 999_999_999_999

COMMIT_FILENAME_RE: re.Pattern[str] = re.compile(r"^([0-9]{12})\.json$")
SNAPSHOT_FILENAME_RE: re.Pattern[str] = re.compile(
    r"^([0-9]{12})-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.sqlite$"
)
HEX_SHARD_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{2}$")

COMMIT_MANIFEST_REQUIRED_KEYS: frozenset[str] = frozenset(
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

BLOB_REFS_REQUIRED_COLUMNS: frozenset[str] = frozenset(
    {"registry_version", "table_name", "column_name", "nullable"}
)

_SQLITE_READONLY: int = 8
_SQLITE_IOERR: int = 10
_SQLITE_CORRUPT: int = 11
_SQLITE_FULL: int = 13
_SQLITE_CANTOPEN: int = 14
_SQLITE_NOTADB: int = 26

_SQLITE_IOERR_SHM_CODES: frozenset[int] = frozenset(
    {
        4618,  # SQLITE_IOERR_SHMOPEN
        4874,  # SQLITE_IOERR_SHMSIZE
        5130,  # SQLITE_IOERR_SHMLOCK
        5386,  # SQLITE_IOERR_SHMMAP
    }
)

# ---------------------------------------------------------------------------
# Shared envelope builders matching conformance/schemas/cli-envelopes.json
# ---------------------------------------------------------------------------


def empty_checks() -> dict[str, Any]:
    """Return the normative 6-key ``checks`` object with every field explicitly ``None``."""
    return {
        "verified_checksums": None,
        "verified_sqlite_integrity": None,
        "verified_blobs": None,
        "foreign_key_violations": None,
        "present_snapshots": None,
        "reclaimed_snapshots": None,
    }


def structural_healthy_checks() -> dict[str, Any]:
    """Return the normative 6-key ``checks`` object for healthy structural recognition."""
    return {
        "verified_checksums": False,
        "verified_sqlite_integrity": False,
        "verified_blobs": None,
        "foreign_key_violations": None,
        "present_snapshots": None,
        "reclaimed_snapshots": None,
    }


def build_store_base_envelope(
    *,
    ok: bool,
    state: str,
    depth: Literal["structural", "deep"] | None,
    path: Path | str,
    effective_path: Path | str | None,
    relocated: bool | None,
    sharing_scope: str | None,
    descriptor: StoreDescriptor | Mapping[str, Any] | None,
    checks: Mapping[str, Any] | None = None,
    error: FsqliteError | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct the exact 10-key ``store_command_base_envelope`` with no omitted keys."""
    if isinstance(descriptor, StoreDescriptor):
        desc_dict: dict[str, Any] | None = descriptor.to_dict()
    elif isinstance(descriptor, Mapping):
        desc_dict = dict(descriptor)
    else:
        desc_dict = None

    if isinstance(error, FsqliteError):
        err_dict: dict[str, Any] | None = error.to_dict()
    elif isinstance(error, Mapping):
        err_dict = dict(error)
    else:
        err_dict = None

    resolved_checks = empty_checks()
    if checks is not None:
        for key in resolved_checks:
            if key in checks:
                resolved_checks[key] = checks[key]

    return {
        "ok": ok,
        "state": state,
        "depth": depth,
        "path": str(path),
        "effective_path": str(effective_path) if effective_path is not None else None,
        "relocated": relocated,
        "sharing_scope": sharing_scope,
        "descriptor": desc_dict,
        "checks": resolved_checks,
        "error": err_dict,
    }


def build_error_envelope_for_store_command(
    *,
    command: str,
    error: FsqliteError,
    path: Path | str,
    depth: Literal["structural", "deep"] | None = None,
    effective_path: Path | str | None = None,
    relocated: bool | None = None,
    sharing_scope: str | None = None,
    descriptor: StoreDescriptor | Mapping[str, Any] | None = None,
    checks: Mapping[str, Any] | None = None,
    mount: MountInfo | None = None,
    sqlite_version_str: str | None = None,
    sqlite_version_supported: bool | None = None,
) -> dict[str, Any]:
    """Build a schema-exact error/non-healthy envelope for any of the 7 store CLI subcommands."""
    state = error.envelope_state
    # State matrix: recognition states (in-flight, corrupt, not-a-store, invalid, unsupported)
    # require depth in {"structural", "deep"} (never null).
    eff_depth = depth
    if state in ("in-flight", "corrupt", "not-a-store", "invalid", "unsupported"):
        if eff_depth is None:
            eff_depth = "structural"
    elif command in ("info", "doctor") and eff_depth is None:
        eff_depth = "structural"

    # State matrix nullability rules:
    eff_path: Path | str | None = effective_path
    eff_relocated: bool | None = relocated
    eff_scope: str | None = sharing_scope
    eff_desc: StoreDescriptor | Mapping[str, Any] | None = descriptor
    eff_checks: Mapping[str, Any] = empty_checks()

    if state == "corrupt":
        eff_path = path if eff_path is None else eff_path
        eff_relocated = False if eff_relocated is None else eff_relocated
        if checks is not None:
            eff_checks = checks
    elif state in ("not-a-store", "invalid", "unsupported"):
        eff_scope = None
        eff_desc = None
    elif state == "in-flight":
        eff_desc = None
    # state == "error": checks MUST be all-six null.

    envelope = build_store_base_envelope(
        ok=False,
        state=state,
        depth=eff_depth,
        path=path,
        effective_path=eff_path,
        relocated=eff_relocated,
        sharing_scope=eff_scope,
        descriptor=eff_desc,
        checks=eff_checks,
        error=error,
    )

    if command == "info":
        envelope.update(
            {
                "sqlite_version": sqlite_version_str,
                "user_version": None,
                "wal_bytes": None,
                "head_version": None,
                "revision": None,
                "mount": mount.to_dict() if mount is not None else None,
                "diagnostics": [],
            }
        )
    elif command == "stats":
        envelope["stats"] = None
    elif command == "doctor":
        envelope.update(
            {
                "mount": mount.to_dict() if mount is not None else None,
                "sqlite_version": sqlite_version_str,
                "sqlite_version_supported": sqlite_version_supported,
                "locks": [],
                "findings": [
                    {
                        "severity": "error",
                        "code": error.code,
                        "message": error.message,
                        "hint": None,
                    }
                ],
            }
        )
    elif command == "compact":
        envelope["compact"] = None
    elif command == "gc":
        envelope["gc"] = None
    elif command == "seal":
        envelope["seal"] = None
    # command == "validate" has no additional top-level keys.

    return envelope


# ---------------------------------------------------------------------------
# Internal SQLite error & query helpers
# ---------------------------------------------------------------------------


def _sqlite_errcode(exc: sqlite3.Error) -> int | None:
    code = getattr(exc, "sqlite_errorcode", None)
    return int(code) if isinstance(code, int) else None


def _sqlite_primary_code(exc: sqlite3.Error) -> int | None:
    code = _sqlite_errcode(exc)
    return (code & 0xFF) if code is not None else None


def _sqlite_error_details(exc: sqlite3.Error) -> dict[str, Any]:
    details: dict[str, Any] = {}
    code = _sqlite_errcode(exc)
    if code is not None:
        details["sqlite_errorcode"] = code
    name = getattr(exc, "sqlite_errorname", None)
    if isinstance(name, str):
        details["sqlite_errorname"] = name
    return details


def _is_sqlite_ioerr(exc: sqlite3.Error) -> bool:
    primary = _sqlite_primary_code(exc)
    if primary is not None:
        return primary in (_SQLITE_IOERR, _SQLITE_FULL)
    msg = str(exc).lower()
    return "disk i/o error" in msg or "database or disk is full" in msg


def _is_sqlite_corrupt(exc: sqlite3.Error) -> bool:
    primary = _sqlite_primary_code(exc)
    if primary is not None:
        return primary in (_SQLITE_CORRUPT, _SQLITE_NOTADB)
    msg = str(exc).lower()
    return "malformed" in msg or "not a database" in msg


def _is_guest_coordination_unavailable(exc: sqlite3.Error) -> bool:
    code = _sqlite_errcode(exc)
    primary = _sqlite_primary_code(exc)
    if primary in (_SQLITE_READONLY, _SQLITE_CANTOPEN):
        return True
    if code in _SQLITE_IOERR_SHM_CODES:
        return True
    msg = str(exc).lower()
    return "readonly" in msg or "unable to open database file" in msg


def _enable_defensive_mode(conn: sqlite3.Connection) -> None:
    setconfig = getattr(conn, "setconfig", None)
    defensive = getattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", None)
    if callable(setconfig) and isinstance(defensive, int):
        setconfig(defensive, True)


def _format_sqlite_version(
    version_override: tuple[int, int, int] | None = None,
) -> tuple[tuple[int, int, int], str]:
    raw = sqlite3.sqlite_version_info if version_override is None else version_override
    ver = (int(raw[0]), int(raw[1]), int(raw[2]))
    ver_str = sqlite3.sqlite_version if version_override is None else f"{ver[0]}.{ver[1]}.{ver[2]}"
    return ver, ver_str


def _quote_sql_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def sha256_regular_file(path: Path | str) -> tuple[str, int]:
    """Stream-hash *path* with ``O_RDONLY | O_NOFOLLOW``, returning ``(sha256_hex, size_bytes)``.

    - Re-raises ``FileNotFoundError`` if *path* does not exist.
    - Raises ``CorruptStoreError`` if *path* is a symlink, directory, or non-regular file.
    - Raises ``IoError`` on OS permission or hardware I/O errors.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise CorruptStoreError(
                f"Expected regular non-symlink file, got symlink or directory: {path}"
            ) from exc
        raise IoError.from_os_error(exc, f"Failed to open {path}: {exc}") from exc

    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to fstat {path}: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise CorruptStoreError(f"Path is not a regular file: {path}")

        hasher = hashlib.sha256()
        total = 0
        while True:
            try:
                chunk = os.read(fd, 65_536)
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to read {path}: {exc}") from exc
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
        return hasher.hexdigest(), total
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


# ---------------------------------------------------------------------------
# Commit Manifest Schema & Strictly Read-Only Snapshot Discovery
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CommitManifest:
    """Validated f2.0 snapshot commit receipt ``commits/<12-digit>.json``."""

    version: int
    attempt_id: str
    snapshot: str
    parent_snapshot: str | None
    store_id: str
    schema_version: int
    sha256: str
    bytes: int
    created_at: str
    writer_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "attempt_id": self.attempt_id,
            "snapshot": self.snapshot,
            "parent_snapshot": self.parent_snapshot,
            "store_id": self.store_id,
            "schema_version": self.schema_version,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "created_at": self.created_at,
            "writer_id": self.writer_id,
        }


def parse_commit_manifest_bytes(
    raw: bytes,
    *,
    expected_version: int | None = None,
    expected_store_id: str | None = None,
) -> CommitManifest:
    """Strictly parse and validate ``commits/<12-digit>.json`` bytes (F4 exact filename binding)."""
    try:
        parsed = parse_json_strict_bytes(
            raw,
            max_bytes=MAX_MANIFEST_BYTES,
            schema_int_keys=frozenset({"version", "schema_version", "bytes"}),
            validate_payload_numbers=True,
        )
    except StrictJsonError as exc:
        raise CorruptStoreError(f"Malformed commit manifest JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise CorruptStoreError("Commit manifest root value must be a JSON object.")

    keys = set(parsed.keys())
    unknown = sorted(keys - COMMIT_MANIFEST_REQUIRED_KEYS)
    if unknown:
        raise CorruptStoreError(f"Unknown keys in commit manifest: {unknown}.")
    missing = sorted(COMMIT_MANIFEST_REQUIRED_KEYS - keys)
    if missing:
        raise CorruptStoreError(f"Missing required keys in commit manifest: {missing}.")

    version = parsed["version"]
    if not is_exact_int(version) or not (1 <= version <= MAX_SNAPSHOT_VERSION):
        raise CorruptStoreError(f"Invalid commit manifest version: {version!r}.")
    if expected_version is not None and version != expected_version:
        raise CorruptStoreError(
            f"Commit manifest version {version} disagrees with slot {expected_version}."
        )

    attempt_id = parsed["attempt_id"]
    if not isinstance(attempt_id, str) or not is_valid_uuidv4(attempt_id):
        raise CorruptStoreError(f"Invalid commit manifest attempt_id: {attempt_id!r}.")

    # F4: Exact derived filename binding <12-digit-version>-<attempt_id>.sqlite.
    snapshot = parsed["snapshot"]
    expected_snapshot = f"{version:012d}-{attempt_id}.sqlite"
    if (
        not isinstance(snapshot, str)
        or not is_safe_single_segment(snapshot)
        or SNAPSHOT_FILENAME_RE.match(snapshot) is None
        or snapshot != expected_snapshot
    ):
        raise CorruptStoreError(
            f"Commit manifest snapshot {snapshot!r} fails exact derived binding {expected_snapshot!r}."
        )

    parent_snapshot = parsed["parent_snapshot"]
    if version == 1:
        if parent_snapshot is not None:
            raise CorruptStoreError(
                f"Generation 1 commit manifest must have parent_snapshot=null, got {parent_snapshot!r}."
            )
    else:
        if not isinstance(parent_snapshot, str) or not is_safe_single_segment(parent_snapshot):
            raise CorruptStoreError(
                f"Generation {version} commit manifest has invalid parent_snapshot: {parent_snapshot!r}."
            )
        pm = SNAPSHOT_FILENAME_RE.match(parent_snapshot)
        if pm is None:
            raise CorruptStoreError(
                f"Generation {version} parent_snapshot does not match snapshot pattern: {parent_snapshot!r}."
            )
        parent_ver = int(pm.group(1))
        if not (1 <= parent_ver < version):
            raise CorruptStoreError(
                f"Generation {version} parent_snapshot version {parent_ver} must be in 1..{version - 1}."
            )

    store_id = parsed["store_id"]
    if not isinstance(store_id, str) or not is_valid_uuidv4(store_id):
        raise CorruptStoreError(f"Invalid commit manifest store_id: {store_id!r}.")
    if expected_store_id is not None and store_id != expected_store_id:
        raise CorruptStoreError(
            f"Commit manifest store_id {store_id!r} disagrees with descriptor {expected_store_id!r}."
        )

    schema_version = parsed["schema_version"]
    if not is_exact_int(schema_version) or not (INT32_MIN <= schema_version <= INT32_MAX):
        raise CorruptStoreError(
            f"Invalid commit manifest schema_version (expected int32): {schema_version!r}."
        )

    sha256 = parsed["sha256"]
    if not isinstance(sha256, str) or not is_valid_sha256(sha256):
        raise CorruptStoreError(f"Invalid commit manifest sha256: {sha256!r}.")

    byte_len = parsed["bytes"]
    if not is_exact_int(byte_len) or byte_len <= 0:
        raise CorruptStoreError(f"Invalid commit manifest bytes (expected > 0): {byte_len!r}.")

    created_at = parsed["created_at"]
    if not isinstance(created_at, str) or not is_valid_rfc3339_utc(created_at):
        raise CorruptStoreError(f"Invalid commit manifest created_at: {created_at!r}.")

    writer_id = parsed["writer_id"]
    if not isinstance(writer_id, str) or not writer_id.strip():
        raise CorruptStoreError(f"Invalid commit manifest writer_id: {writer_id!r}.")

    return CommitManifest(
        version=version,
        attempt_id=attempt_id,
        snapshot=snapshot,
        parent_snapshot=parent_snapshot,
        store_id=store_id,
        schema_version=schema_version,
        sha256=sha256,
        bytes=byte_len,
        created_at=created_at,
        writer_id=writer_id,
    )


def read_commit_manifest(
    store_dir: Path,
    version: int,
    *,
    expected_store_id: str,
) -> CommitManifest:
    """Strictly read and validate ``<store_dir>/commits/<12-digit-version>.json``."""
    manifest_path = store_dir / "commits" / f"{version:012d}.json"
    try:
        raw, _ = read_bounded_regular_file(manifest_path, max_bytes=MAX_MANIFEST_BYTES)
    except FileNotFoundError as exc:
        raise CorruptStoreError(f"Missing required commit receipt: {manifest_path.name}") from exc
    except (NonRegularFileError, StrictJsonError) as exc:
        raise CorruptStoreError(f"Invalid commit receipt {manifest_path}: {exc}") from exc
    return parse_commit_manifest_bytes(
        raw,
        expected_version=version,
        expected_store_id=expected_store_id,
    )


def discover_snapshot_head(store_dir: Path) -> int:
    """Strictly read-only snapshot head discovery with empty-readdir and forward H+1 probes."""
    commits_dir = store_dir / "commits"
    snapshots_dir = store_dir / "snapshots"

    for req_dir, label in ((commits_dir, "commits"), (snapshots_dir, "snapshots")):
        try:
            st = os.lstat(req_dir)
        except FileNotFoundError as exc:
            raise CorruptStoreError(
                f"Snapshot store missing required {label}/ directory: {req_dir}"
            ) from exc
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to stat {req_dir}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise CorruptStoreError(
                f"Snapshot store {label} path is not a regular directory: {req_dir}"
            )

    try:
        entries = os.listdir(commits_dir)
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to list {commits_dir}: {exc}") from exc

    head = 0
    for name in entries:
        m = COMMIT_FILENAME_RE.match(name)
        if m is not None:
            ver = int(m.group(1))
            if ver >= 1 and ver > head:
                head = ver

    # Empty cached readdir probe on generation 1.
    if head == 0:
        gen1 = commits_dir / "000000000001.json"
        try:
            os.stat(gen1)
            head = 1
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed probing {gen1}: {exc}") from exc

    # Forward freshness probe H + 1 until ENOENT.
    while head >= 1:
        nxt = commits_dir / f"{head + 1:012d}.json"
        try:
            os.stat(nxt)
            head += 1
        except FileNotFoundError:
            break
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed probing {nxt}: {exc}") from exc

    if head < 1:
        raise CorruptStoreError(f"Snapshot store has no committed generations in {commits_dir}.")
    return head


def load_verified_receipt_chain(
    store_dir: Path,
    head: int,
    *,
    expected_store_id: str,
) -> dict[int, CommitManifest]:
    """Validate complete gap-free ``commits/1..head`` receipts including ``parent_snapshot`` chain."""
    manifests: dict[int, CommitManifest] = {}
    prev_snapshot: str | None = None
    for gen in range(1, head + 1):
        manifest = read_commit_manifest(store_dir, gen, expected_store_id=expected_store_id)
        if gen == 1:
            if manifest.parent_snapshot is not None:
                raise CorruptStoreError(
                    f"Generation 1 parent_snapshot must be null, got {manifest.parent_snapshot!r}."
                )
        elif manifest.parent_snapshot != prev_snapshot:
            raise CorruptStoreError(
                f"Generation {gen} parent_snapshot {manifest.parent_snapshot!r} does not chain "
                f"to generation {gen - 1} snapshot {prev_snapshot!r}."
            )
        manifests[gen] = manifest
        prev_snapshot = manifest.snapshot
    return manifests


# ---------------------------------------------------------------------------
# Descriptor & in-flight recognition (Steps 1 & 2 of decision tree)
# ---------------------------------------------------------------------------


def has_init_or_baseline_markers(store_dir: Path) -> bool:
    """Return True iff *store_dir* contains initialization markers or orphaned baseline files."""
    try:
        top_entries = sorted(os.listdir(store_dir))
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to list {store_dir}: {exc}") from exc

    for name in top_entries:
        if name in ("init.intent.json", "data.sqlite"):
            return True
        if name.startswith(("init.intent.json.tmp.", "fsqlite.json.tmp.", "data.sqlite.tmp.")):
            return True

    init_lock = store_dir / "locks" / "init.lock"
    try:
        os.lstat(init_lock)
        return True
    except FileNotFoundError:
        pass
    except OSError as exc:
        if exc.errno != errno.ENOTDIR:
            raise IoError.from_os_error(exc, f"Failed to inspect {init_lock}: {exc}") from exc

    for subdir in ("commits", "snapshots"):
        sub = store_dir / subdir
        try:
            sub_st = os.lstat(sub)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to inspect {sub}: {exc}") from exc
        if stat.S_ISDIR(sub_st.st_mode):
            try:
                sub_entries = os.listdir(sub)
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to list {sub}: {exc}") from exc
            for entry in sub_entries:
                if entry.startswith(".tmp-"):
                    return True
                if subdir == "commits" and COMMIT_FILENAME_RE.match(entry) is not None:
                    return True
                if subdir == "snapshots" and (
                    SNAPSHOT_FILENAME_RE.match(entry) is not None or entry.endswith(".sqlite")
                ):
                    return True
    return False


def read_store_descriptor(store_dir: Path) -> StoreDescriptor:
    """Execute Steps 1 & 2 of the normative f2.0 recognition sequence.

    Raises:
    - ``NotAStoreError`` (exit 4)
    - ``StoreInFlightError`` (exit 2)
    - ``InvalidDescriptorError`` (exit 4)
    - ``UnsupportedFormatError`` (exit 4)
    - ``IoError`` (exit 1)
    """
    # Step 1: stat(<dir>) (follows target directory symlink; ENOENT/non-dir -> not-a-store).
    try:
        st = os.stat(store_dir)
    except FileNotFoundError as exc:
        raise NotAStoreError(f"Path does not exist: {store_dir}") from exc
    except OSError as exc:
        if exc.errno == errno.ENOTDIR:
            raise NotAStoreError(f"Path is not a directory: {store_dir}") from exc
        raise IoError.from_os_error(exc, f"Failed to stat {store_dir}: {exc}") from exc

    if not stat.S_ISDIR(st.st_mode):
        raise NotAStoreError(f"Path is not a directory: {store_dir}")

    # Step 2: Descriptor lookup via O_NOFOLLOW bounded regular-file read.
    desc_path = store_dir / "fsqlite.json"
    try:
        raw, _ = read_bounded_regular_file(desc_path, max_bytes=MAX_DESCRIPTOR_BYTES)
    except FileNotFoundError:
        if has_init_or_baseline_markers(store_dir):
            raise StoreInFlightError(
                f"Store initialization is in-flight at {store_dir} (fsqlite.json absent)."
            ) from None
        raise NotAStoreError(
            f"Directory is not an fsqlite store (missing fsqlite.json): {store_dir}"
        ) from None
    except (NonRegularFileError, StrictJsonError) as exc:
        raise InvalidDescriptorError(f"Invalid fsqlite.json at {desc_path}: {exc}") from exc

    return parse_descriptor_bytes(raw)


# ---------------------------------------------------------------------------
# SQLite structural & deep verification helpers (shared with gc.py)
# ---------------------------------------------------------------------------


def verify_fsqlite_meta_indexed(
    conn: sqlite3.Connection,
    descriptor: StoreDescriptor,
) -> None:
    """Verify the 4 normative ``fsqlite_meta`` rows via O(1) indexed primary-key lookups."""
    expected_pairs = (
        ("format", FORMAT_VERSION),
        ("store_id", descriptor.store_id),
        ("engine", descriptor.engine),
        ("blobs_mode", descriptor.blobs_mode),
    )
    try:
        for key, expected_val in expected_pairs:
            row = conn.execute(
                "SELECT value FROM fsqlite_meta WHERE key = ?;",
                (key,),
            ).fetchone()
            if row is None or not isinstance(row[0], str) or row[0] != expected_val:
                got = row[0] if row is not None else None
                raise CorruptStoreError(
                    f"fsqlite_meta[{key!r}] mismatch: expected {expected_val!r}, got {got!r}."
                )
    except CorruptStoreError:
        raise
    except sqlite3.Error as exc:
        if _is_sqlite_ioerr(exc):
            raise IoError(
                f"SQLite I/O error reading fsqlite_meta: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise CorruptStoreError(
            f"Failed verifying fsqlite_meta: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc


def read_wal_revision_dict(conn: sqlite3.Connection) -> dict[str, Any]:
    """Read and validate the single ``fsqlite_revision`` row ``id = 1``."""
    try:
        row = conn.execute(
            "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;"
        ).fetchone()
    except sqlite3.Error as exc:
        if _is_sqlite_ioerr(exc):
            raise IoError(
                f"SQLite I/O error reading fsqlite_revision: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise CorruptStoreError(
            f"Failed reading fsqlite_revision: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc

    if row is None:
        raise CorruptStoreError("fsqlite_revision row id=1 is missing.")
    epoch, rev, vac_state = row[0], row[1], row[2]
    if not isinstance(epoch, str) or not is_valid_uuidv4(epoch):
        raise CorruptStoreError(f"Invalid fsqlite_revision.epoch: {epoch!r}.")
    if not is_exact_int(rev) or rev < 0:
        raise CorruptStoreError(f"Invalid fsqlite_revision.revision: {rev!r}.")
    if not is_exact_int(vac_state) or vac_state not in (0, 1):
        raise CorruptStoreError(f"Invalid fsqlite_revision.vacuum_state: {vac_state!r}.")
    return {
        "epoch": epoch,
        "revision": rev,
        "vacuum_state": vac_state,
    }


def read_pragma_int(conn: sqlite3.Connection, pragma: str) -> int:
    try:
        row = conn.execute(f"PRAGMA {pragma};").fetchone()
    except sqlite3.Error as exc:
        if _is_sqlite_ioerr(exc):
            raise IoError(
                f"SQLite I/O error executing PRAGMA {pragma}: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise CorruptStoreError(
            f"SQLite error executing PRAGMA {pragma}: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc
    if row is None or not is_exact_int(row[0]):
        raise CorruptStoreError(f"PRAGMA {pragma} returned unexpected result: {row!r}.")
    return int(row[0])


def run_pragma_quick_check(conn: sqlite3.Connection) -> None:
    """Run ``PRAGMA quick_check``, separating ``SQLITE_IOERR`` (``IoError``) from corruption."""
    try:
        rows = conn.execute("PRAGMA quick_check;").fetchall()
    except sqlite3.Error as exc:
        if _is_sqlite_ioerr(exc):
            raise IoError(
                f"SQLite I/O error during PRAGMA quick_check: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise CorruptStoreError(
            f"SQLite PRAGMA quick_check failed: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc
    if rows != [("ok",)]:
        raise CorruptStoreError(f"SQLite PRAGMA quick_check reported errors: {rows!r}.")


def count_foreign_key_violations(conn: sqlite3.Connection) -> int:
    """Run ``PRAGMA foreign_key_check`` and return violation count distinctly without failing."""
    try:
        rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
    except sqlite3.Error as exc:
        if _is_sqlite_ioerr(exc):
            raise IoError(
                f"SQLite I/O error during PRAGMA foreign_key_check: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise CorruptStoreError(
            f"SQLite PRAGMA foreign_key_check failed: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc
    return len(rows)


def validate_blob_refs_table(conn: sqlite3.Connection) -> list[tuple[str, str, bool]]:
    """Validate ``fsqlite_blob_refs`` schema, ``registry_version == 1``, and target columns (C13)."""
    try:
        tbl = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_blob_refs';"
        ).fetchone()
        if tbl is None:
            raise CorruptStoreError(
                "Missing required fsqlite_blob_refs table for blobs_mode='cas'."
            )

        col_rows = conn.execute("PRAGMA table_info('fsqlite_blob_refs');").fetchall()
        col_names = {str(r[1]) for r in col_rows if len(r) > 1 and isinstance(r[1], str)}
        missing_cols = sorted(BLOB_REFS_REQUIRED_COLUMNS - col_names)
        if missing_cols:
            raise CorruptStoreError(f"fsqlite_blob_refs missing required columns: {missing_cols}.")

        rows = conn.execute(
            "SELECT registry_version, table_name, column_name, nullable FROM fsqlite_blob_refs;"
        ).fetchall()
    except CorruptStoreError:
        raise
    except sqlite3.Error as exc:
        if _is_sqlite_ioerr(exc):
            raise IoError(
                f"SQLite I/O error inspecting fsqlite_blob_refs: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise CorruptStoreError(
            f"Failed inspecting fsqlite_blob_refs: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc

    validated: list[tuple[str, str, bool]] = []
    for reg_ver, table_name, column_name, nullable in rows:
        if not is_exact_int(reg_ver) or reg_ver != 1:
            raise CorruptStoreError(
                f"Unsupported fsqlite_blob_refs.registry_version: expected 1, got {reg_ver!r}."
            )
        if not isinstance(table_name, str) or not table_name or "\x00" in table_name:
            raise CorruptStoreError(f"Invalid fsqlite_blob_refs.table_name: {table_name!r}.")
        if not isinstance(column_name, str) or not column_name or "\x00" in column_name:
            raise CorruptStoreError(f"Invalid fsqlite_blob_refs.column_name: {column_name!r}.")
        if not is_exact_int(nullable) or nullable not in (0, 1):
            raise CorruptStoreError(
                f"Invalid fsqlite_blob_refs.nullable: expected 0 or 1, got {nullable!r}."
            )

        try:
            target_tbl = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?;",
                (table_name,),
            ).fetchone()
            if target_tbl is None:
                raise CorruptStoreError(
                    f"fsqlite_blob_refs references non-existent table {table_name!r}."
                )
            info_rows = conn.execute(
                f"PRAGMA table_info({_quote_sql_ident(table_name)});"
            ).fetchall()
            target_cols = {str(r[1]) for r in info_rows if len(r) > 1 and isinstance(r[1], str)}
            if column_name not in target_cols:
                raise CorruptStoreError(
                    f"fsqlite_blob_refs references non-existent column "
                    f"{table_name!r}.{column_name!r}."
                )
        except CorruptStoreError:
            raise
        except sqlite3.Error as exc:
            if _is_sqlite_ioerr(exc):
                raise IoError(
                    f"SQLite I/O error validating fsqlite_blob_refs target {table_name!r}: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            raise CorruptStoreError(
                f"Failed validating fsqlite_blob_refs target {table_name!r}: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc

        validated.append((table_name, column_name, bool(nullable)))

    return validated


def collect_referenced_cas_hashes(
    conn: sqlite3.Connection,
    refs: Sequence[tuple[str, str, bool]],
) -> set[str]:
    """Collect all non-null 64-hex SHA-256 hashes referenced via validated ``fsqlite_blob_refs``."""
    hashes: set[str] = set()
    for table_name, column_name, nullable in refs:
        q_tbl = _quote_sql_ident(table_name)
        q_col = _quote_sql_ident(column_name)
        try:
            if not nullable:
                null_row = conn.execute(
                    f"SELECT 1 FROM {q_tbl} WHERE {q_col} IS NULL LIMIT 1;"
                ).fetchone()
                if null_row is not None:
                    raise CorruptStoreError(
                        f"Non-nullable blob reference column {table_name!r}.{column_name!r} "
                        "contains NULL."
                    )
            cur = conn.execute(f"SELECT {q_col} FROM {q_tbl} WHERE {q_col} IS NOT NULL;")
            try:
                for (val,) in cur:
                    if not isinstance(val, str) or not is_valid_sha256(val):
                        raise CorruptStoreError(
                            f"Invalid CAS SHA-256 reference in {table_name!r}.{column_name!r}: {val!r}."
                        )
                    hashes.add(val)
            finally:
                cur.close()
        except CorruptStoreError:
            raise
        except sqlite3.Error as exc:
            if _is_sqlite_ioerr(exc):
                raise IoError(
                    f"SQLite I/O error scanning blob references in {table_name!r}.{column_name!r}: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            raise CorruptStoreError(
                f"Failed scanning blob references in {table_name!r}.{column_name!r}: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
    return hashes


def verify_cas_blobs(store_dir: Path, hashes: Iterable[str]) -> None:
    """Verify every referenced CAS blob exists as a regular non-symlink file matching its SHA-256."""
    cas_root = store_dir / "blobs" / "cas"
    for digest in sorted(set(hashes)):
        blob_path = cas_root / digest[:2] / digest
        try:
            actual_digest, _ = sha256_regular_file(blob_path)
        except FileNotFoundError as exc:
            raise CorruptStoreError(
                f"Missing referenced CAS blob: blobs/cas/{digest[:2]}/{digest}"
            ) from exc
        if actual_digest != digest:
            raise CorruptStoreError(
                f"CAS blob SHA-256 mismatch for blobs/cas/{digest[:2]}/{digest}: "
                f"got {actual_digest}."
            )


@contextlib.contextmanager
def open_frozen_snapshot_readonly(snap_path: Path):
    """Open a committed immutable snapshot file with ``mode=ro&immutable=1`` (ZERO writes)."""
    resolved = os.path.realpath(snap_path)
    uri = f"file:{quote(resolved, safe='/')}?mode=ro&immutable=1"
    conn: sqlite3.Connection | None = None
    try:
        try:
            conn = sqlite3.connect(uri, uri=True, isolation_level=None)
            _enable_defensive_mode(conn)
            conn.execute("PRAGMA query_only = ON;")
        except sqlite3.Error as exc:
            if _is_sqlite_ioerr(exc):
                raise IoError(
                    f"SQLite I/O error opening snapshot {snap_path}: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            raise CorruptStoreError(
                f"Failed opening snapshot {snap_path} as SQLite database: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        yield conn
    finally:
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()


@contextlib.contextmanager
def open_wal_readonly_for_inspection(
    store_dir: Path,
    *,
    descriptor: StoreDescriptor,
    mount_info: MountInfo,
    allow_header_only_fallback: bool,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
):
    """Inspect ``data.sqlite`` safely: reuse in-process registry or enforce mount/SQLite gates.

    Yields ``(conn, header_user_version, diagnostics)`` where ``conn`` is ``None`` ONLY when
    ``allow_header_only_fallback=True`` and mount/SQLite/guest coordination disallowed opening WAL.
    """
    data_path = store_dir / "data.sqlite"
    try:
        st = os.lstat(data_path)
    except FileNotFoundError as exc:
        raise CorruptStoreError(f"WAL store missing required data.sqlite: {data_path}") from exc
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to lstat {data_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CorruptStoreError(f"WAL data.sqlite is not a regular non-symlink file: {data_path}")

    # Fast path: reuse already-open process registry connection (NEVER raw open/close!).
    with borrow_registry_connection(st.st_dev, st.st_ino) as entry:
        if entry is not None:
            conn = entry.conn
            app_id = read_pragma_int(conn, "application_id")
            if app_id != APP_ID:
                raise CorruptStoreError(
                    f"WAL data.sqlite application_id mismatch: expected {APP_ID}, got {app_id}."
                )
            uv = read_pragma_int(conn, "user_version")
            yield (conn, uv, [])
            return

    # Cold path: enforce mount locality and SQLite >= 3.51.3 BEFORE opening SQLite (B6).
    diagnostics: list[str] = []
    mount_ok = admit_mount(mount_info, engine="wal", durability=descriptor.durability)
    ver_tuple, ver_str = _format_sqlite_version(sqlite_version_override)
    sqlite_ok = attested_backport or ver_tuple >= MIN_SQLITE_VERSION

    if not mount_ok:
        msg = (
            f"Disallowed WAL mount {mount_info.mount_point!r} (fstype={mount_info.fstype!r}, "
            f"local_locks={mount_info.local_locks}, persistent={mount_info.persistent}) "
            f"for durability={descriptor.durability!r}."
        )
        if not allow_header_only_fallback:
            raise NonLocalMountError(msg)
        diagnostics.append(msg)

    if not sqlite_ok:
        min_str = f"{MIN_SQLITE_VERSION[0]}.{MIN_SQLITE_VERSION[1]}.{MIN_SQLITE_VERSION[2]}"
        msg = (
            f"Linked SQLite {ver_str} is older than required minimum {min_str} for concurrent WAL."
        )
        if not allow_header_only_fallback:
            check_sqlite_version(sqlite_version_override, attested_backport=attested_backport)
        diagnostics.append(msg)

    # Verify 100-byte SQLite header before opening SQLite (ZERO -wal/-shm sidecars on corrupt header).
    header = read_sqlite_header_readonly(data_path)
    if header.application_id != APP_ID:
        raise CorruptStoreError(
            f"data.sqlite header application_id mismatch: expected {APP_ID}, got {header.application_id}."
        )

    if diagnostics:
        yield (None, header.user_version, diagnostics)
        return

    resolved = os.path.realpath(data_path)
    uri = f"file:{quote(resolved, safe='/')}?mode=ro"
    conn = None
    try:
        try:
            conn = sqlite3.connect(uri, uri=True, isolation_level=None)
            _enable_defensive_mode(conn)
            conn.execute(f"PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS};")
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("BEGIN DEFERRED;")
        except sqlite3.Error as exc:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()
                conn = None
            if _is_sqlite_corrupt(exc):
                raise CorruptStoreError(
                    f"SQLite corruption opening WAL data.sqlite: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            if _is_guest_coordination_unavailable(exc):
                if allow_header_only_fallback:
                    diagnostics.append(
                        f"Coordinated WAL read unavailable (header-only fallback): {exc}"
                    )
                    yield (None, header.user_version, diagnostics)
                    return
                raise GuestReadRequiresExportError(
                    f"Coordinated read-only WAL inspection unavailable on {store_dir}: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            if _is_sqlite_ioerr(exc):
                raise IoError(
                    f"SQLite I/O error opening WAL data.sqlite: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            raise IoError(
                f"SQLite error opening WAL data.sqlite: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc

        uv = read_pragma_int(conn, "user_version")
        yield (conn, uv, diagnostics)
    finally:
        if conn is not None:
            if conn.in_transaction:
                with contextlib.suppress(Exception):
                    conn.execute("ROLLBACK;")
            with contextlib.suppress(Exception):
                conn.close()


def _wal_sidecar_bytes(store_dir: Path) -> int:
    wal_path = store_dir / "data.sqlite-wal"
    try:
        return int(os.stat(wal_path).st_size)
    except FileNotFoundError:
        return 0
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stat {wal_path}: {exc}") from exc


def _verify_snapshot_structural_with_revalidation(
    store_dir: Path,
    *,
    descriptor: StoreDescriptor,
    freshness_qualified: bool = True,
) -> tuple[CommitManifest, Path, int]:
    """Resolve and structurally verify HEAD snapshot with bounded stale-head revalidation (F6)."""
    head = discover_snapshot_head(store_dir)
    for reval in range(MAX_HEAD_REVALIDATIONS + 1):
        manifest = read_commit_manifest(store_dir, head, expected_store_id=descriptor.store_id)
        snap_path = store_dir / "snapshots" / manifest.snapshot
        try:
            snap_st = os.lstat(snap_path)
        except FileNotFoundError as exc:
            if reval < MAX_HEAD_REVALIDATIONS:
                fresh_head = discover_snapshot_head(store_dir)
                if fresh_head > head:
                    head = fresh_head
                    continue
            if not freshness_qualified:
                raise IoError(
                    f"Cannot establish snapshot freshness for missing head candidate {head} "
                    f"on unqualified mount: {snap_path}"
                ) from exc
            raise CorruptStoreError(
                f"Missing HEAD snapshot file for generation {head}: {manifest.snapshot}"
            ) from exc
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {snap_path}: {exc}") from exc

        if stat.S_ISLNK(snap_st.st_mode) or not stat.S_ISREG(snap_st.st_mode):
            raise CorruptStoreError(f"HEAD snapshot is not a regular non-symlink file: {snap_path}")
        if snap_st.st_size != manifest.bytes:
            raise CorruptStoreError(
                f"HEAD snapshot size mismatch: expected {manifest.bytes}, got {snap_st.st_size}."
            )

        header = read_sqlite_header_readonly(snap_path)
        if header.application_id != APP_ID:
            raise CorruptStoreError(
                f"HEAD snapshot header application_id mismatch: expected {APP_ID}, got {header.application_id}."
            )
        if header.user_version != manifest.schema_version:
            raise CorruptStoreError(
                f"HEAD snapshot header user_version {header.user_version} disagrees with "
                f"manifest schema_version {manifest.schema_version}."
            )

        with open_frozen_snapshot_readonly(snap_path) as conn:
            verify_fsqlite_meta_indexed(conn, descriptor)
            uv = read_pragma_int(conn, "user_version")
            if uv != manifest.schema_version:
                raise CorruptStoreError(
                    f"HEAD snapshot PRAGMA user_version {uv} disagrees with "
                    f"manifest schema_version {manifest.schema_version}."
                )
        return (manifest, snap_path, header.user_version)

    raise CorruptStoreError(f"Exhausted head revalidations for snapshot store {store_dir}.")


def _scan_blob_subtree_stats(root: Path, *, cas_mode: bool) -> tuple[int, int]:
    """Return ``(file_count, total_bytes)`` of regular non-symlink files under ``blobs/cas`` or ``blobs/cache``."""
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return (0, 0)
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stat {root}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return (0, 0)

    count = 0
    total_bytes = 0
    try:
        shards = sorted(os.listdir(root))
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to list {root}: {exc}") from exc

    for shard in shards:
        if HEX_SHARD_RE.match(shard) is None:
            continue
        shard_path = root / shard
        try:
            sst = os.lstat(shard_path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to stat {shard_path}: {exc}") from exc
        if stat.S_ISLNK(sst.st_mode) or not stat.S_ISDIR(sst.st_mode):
            continue
        try:
            names = sorted(os.listdir(shard_path))
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to list {shard_path}: {exc}") from exc
        for name in names:
            if name.startswith("."):
                continue
            if cas_mode and (not is_valid_sha256(name) or name[:2] != shard):
                continue
            fpath = shard_path / name
            try:
                fst = os.lstat(fpath)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to stat {fpath}: {exc}") from exc
            if stat.S_ISREG(fst.st_mode) and not stat.S_ISLNK(fst.st_mode):
                count += 1
                total_bytes += int(fst.st_size)
    return (count, total_bytes)


# ---------------------------------------------------------------------------
# Public Entry Point #1: inspect_filesystem (fsinspect, D7/E11)
# ---------------------------------------------------------------------------


def inspect_filesystem(
    path: Path | str,
    *,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Strictly mount-only read-only inspection (ZERO writes, ``store`` ALWAYS ``None``)."""
    check_process_not_forked()
    req_path = Path(path)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver

    ancestor, _tail, path_exists = resolve_nearest_existing_ancestor(req_path)
    mount_info = resolve_fn(req_path)
    reloc = resolve_relocation(
        req_path,
        mount_info,
        engine="wal",
        durability="cache",
        env=env,
        mount_resolver=resolve_fn,
        create_dirs=False,
    )
    return {
        "ok": True,
        "path": str(req_path),
        "resolved_ancestor": str(ancestor),
        "path_exists": path_exists,
        "mount": mount_info.to_dict(),
        "relocation": reloc.to_fsinspect_dict(),
        "store": None,
        "error": None,
    }


# ---------------------------------------------------------------------------
# Public Entry Point #2: recognize_store (info, structural 6-state decision tree)
# ---------------------------------------------------------------------------


def recognize_store(
    path: Path | str,
    *,
    allow_header_only_fallback: bool = True,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
    freshness_qualified: bool = True,
) -> dict[str, Any]:
    """Run fast structural 6-state recognition returning the exact ``info`` JSON envelope.

    Raises operational errors (``HandleOwnershipError``, ``IoError``, ``NonLocalMountError``,
    ``UnsupportedSqliteVersionError``, ``GuestReadRequiresExportError``). Returns structured
    envelopes for all 6 recognition states (``healthy``, ``in-flight``, ``corrupt``,
    ``not-a-store``, ``invalid``, ``unsupported``).
    """
    check_process_not_forked()
    req_path = Path(path)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver
    _, sqlite_ver_str = _format_sqlite_version(sqlite_version_override)

    try:
        descriptor = read_store_descriptor(req_path)
    except (
        NotAStoreError,
        StoreInFlightError,
        InvalidDescriptorError,
        UnsupportedFormatError,
    ) as exc:
        return build_error_envelope_for_store_command(
            command="info",
            error=exc,
            path=req_path,
            depth="structural",
            effective_path=req_path,
            relocated=False,
            sharing_scope=None,
            descriptor=None,
            mount=None,
            sqlite_version_str=sqlite_ver_str,
        )

    mount_info = resolve_fn(req_path)

    try:
        if descriptor.engine == "wal":
            with open_wal_readonly_for_inspection(
                req_path,
                descriptor=descriptor,
                mount_info=mount_info,
                allow_header_only_fallback=allow_header_only_fallback,
                sqlite_version_override=sqlite_version_override,
                attested_backport=attested_backport,
            ) as (conn, user_version, diagnostics):
                revision: dict[str, Any] | None = None
                if conn is not None:
                    verify_fsqlite_meta_indexed(conn, descriptor)
                    revision = read_wal_revision_dict(conn)
                wal_bytes = _wal_sidecar_bytes(req_path)

            envelope = build_store_base_envelope(
                ok=True,
                state="healthy",
                depth="structural",
                path=req_path,
                effective_path=req_path,
                relocated=False,
                sharing_scope="shared-local",
                descriptor=descriptor,
                checks=structural_healthy_checks(),
                error=None,
            )
            envelope.update(
                {
                    "sqlite_version": sqlite_ver_str,
                    "user_version": user_version,
                    "wal_bytes": wal_bytes,
                    "head_version": None,
                    "revision": revision,
                    "mount": mount_info.to_dict(),
                    "diagnostics": diagnostics,
                }
            )
            return envelope

        # engine == "snapshot": strictly read-only, zero writes!
        manifest, _snap_path, user_version = _verify_snapshot_structural_with_revalidation(
            req_path,
            descriptor=descriptor,
            freshness_qualified=freshness_qualified,
        )
        envelope = build_store_base_envelope(
            ok=True,
            state="healthy",
            depth="structural",
            path=req_path,
            effective_path=req_path,
            relocated=False,
            sharing_scope="shared-local",
            descriptor=descriptor,
            checks=structural_healthy_checks(),
            error=None,
        )
        envelope.update(
            {
                "sqlite_version": sqlite_ver_str,
                "user_version": user_version,
                "wal_bytes": None,
                "head_version": manifest.version,
                "revision": None,
                "mount": mount_info.to_dict(),
                "diagnostics": [],
            }
        )
        return envelope

    except CorruptStoreError as exc:
        return build_error_envelope_for_store_command(
            command="info",
            error=exc,
            path=req_path,
            depth="structural",
            effective_path=req_path,
            relocated=False,
            sharing_scope="shared-local",
            descriptor=descriptor,
            checks=empty_checks(),
            mount=mount_info,
            sqlite_version_str=sqlite_ver_str,
        )


# ---------------------------------------------------------------------------
# Public Entry Point #3: validate_store (structural, --deep, --deep --blobs)
# ---------------------------------------------------------------------------


def validate_store(
    path: Path | str,
    *,
    deep: bool = False,
    verify_blobs: bool = False,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
    freshness_qualified: bool = True,
) -> dict[str, Any]:
    """Validate an f2.0 store enforcing all 4 ``(deep, verify_blobs)`` combinations (D6).

    Returns the exact 10-key ``validate`` JSON envelope for all 6 recognition states.
    Raises operational errors (``HandleOwnershipError``, ``InvalidArgumentError``, ``IoError``,
    ``NonLocalMountError``, ``UnsupportedSqliteVersionError``, ``GuestReadRequiresExportError``).
    """
    check_process_not_forked()
    if type(deep) is not bool:
        raise InvalidArgumentError(f"deep must be a bool, got {type(deep).__name__}.")
    if type(verify_blobs) is not bool:
        raise InvalidArgumentError(
            f"verify_blobs must be a bool, got {type(verify_blobs).__name__}."
        )
    if not deep and verify_blobs:
        raise InvalidArgumentError("--blobs requires --deep.")

    req_path = Path(path)
    depth: Literal["structural", "deep"] = "deep" if deep else "structural"
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver

    # Steps 1 & 2: descriptor recognition.
    try:
        descriptor = read_store_descriptor(req_path)
    except (
        NotAStoreError,
        StoreInFlightError,
        InvalidDescriptorError,
        UnsupportedFormatError,
    ) as exc:
        return build_error_envelope_for_store_command(
            command="validate",
            error=exc,
            path=req_path,
            depth=depth,
            effective_path=req_path,
            relocated=False,
            sharing_scope=None,
            descriptor=None,
        )

    # D6: (deep=True, verify_blobs=True) on non-CAS store -> InvalidArgumentError (exit 1).
    if deep and verify_blobs and descriptor.blobs_mode != "cas":
        err = InvalidArgumentError(
            f"--blobs requires blobs_mode='cas' (store has blobs_mode={descriptor.blobs_mode!r})."
        )
        err.details["blobs_mode"] = descriptor.blobs_mode
        raise err

    mount_info = resolve_fn(req_path)

    # Structural validation path (deep=False, verify_blobs=False).
    if not deep:
        try:
            if descriptor.engine == "wal":
                with open_wal_readonly_for_inspection(
                    req_path,
                    descriptor=descriptor,
                    mount_info=mount_info,
                    allow_header_only_fallback=False,
                    sqlite_version_override=sqlite_version_override,
                    attested_backport=attested_backport,
                ) as (conn, _uv, _diags):
                    assert conn is not None
                    verify_fsqlite_meta_indexed(conn, descriptor)
                    read_wal_revision_dict(conn)
            else:
                _verify_snapshot_structural_with_revalidation(
                    req_path,
                    descriptor=descriptor,
                    freshness_qualified=freshness_qualified,
                )
        except CorruptStoreError as exc:
            return build_error_envelope_for_store_command(
                command="validate",
                error=exc,
                path=req_path,
                depth="structural",
                effective_path=req_path,
                relocated=False,
                sharing_scope="shared-local",
                descriptor=descriptor,
                checks=empty_checks(),
            )

        return build_store_base_envelope(
            ok=True,
            state="healthy",
            depth="structural",
            path=req_path,
            effective_path=req_path,
            relocated=False,
            sharing_scope="shared-local",
            descriptor=descriptor,
            checks=structural_healthy_checks(),
            error=None,
        )

    # Deep validation path (deep=True).
    checks = empty_checks()
    try:
        if descriptor.engine == "wal":
            with open_wal_readonly_for_inspection(
                req_path,
                descriptor=descriptor,
                mount_info=mount_info,
                allow_header_only_fallback=False,
                sqlite_version_override=sqlite_version_override,
                attested_backport=attested_backport,
            ) as (conn, _uv, _diags):
                assert conn is not None
                verify_fsqlite_meta_indexed(conn, descriptor)
                read_wal_revision_dict(conn)
                try:
                    run_pragma_quick_check(conn)
                except CorruptStoreError:
                    checks["verified_sqlite_integrity"] = False
                    raise
                checks["verified_sqlite_integrity"] = True
                checks["foreign_key_violations"] = count_foreign_key_violations(conn)

                if descriptor.blobs_mode == "cas":
                    refs = validate_blob_refs_table(conn)
                    if verify_blobs:
                        hashes = collect_referenced_cas_hashes(conn, refs)
                        try:
                            verify_cas_blobs(req_path, hashes)
                        except CorruptStoreError:
                            checks["verified_blobs"] = False
                            raise
                        checks["verified_blobs"] = True
                    else:
                        checks["verified_blobs"] = False
                else:
                    checks["verified_blobs"] = None

            return build_store_base_envelope(
                ok=True,
                state="healthy",
                depth="deep",
                path=req_path,
                effective_path=req_path,
                relocated=False,
                sharing_scope="shared-local",
                descriptor=descriptor,
                checks=checks,
                error=None,
            )

        # Snapshot deep validation (100% read-only, works on 0555/0444 trees).
        head = discover_snapshot_head(req_path)
        for reval in range(MAX_HEAD_REVALIDATIONS + 1):
            manifests = load_verified_receipt_chain(
                req_path,
                head,
                expected_store_id=descriptor.store_id,
            )
            head_manifest = manifests[head]
            head_snap_path = req_path / "snapshots" / head_manifest.snapshot
            try:
                head_digest, head_size = sha256_regular_file(head_snap_path)
                break
            except FileNotFoundError as exc:
                if reval < MAX_HEAD_REVALIDATIONS:
                    fresh_head = discover_snapshot_head(req_path)
                    if fresh_head > head:
                        head = fresh_head
                        continue
                if not freshness_qualified:
                    raise IoError(
                        f"Cannot establish snapshot freshness for missing head candidate {head}: "
                        f"{head_snap_path}"
                    ) from exc
                raise CorruptStoreError(
                    f"Missing HEAD snapshot file for generation {head}: {head_manifest.snapshot}"
                ) from exc
        else:  # pragma: no cover - defensive loop bound
            raise CorruptStoreError(f"Exhausted head revalidations for {req_path}.")

        if head_size != head_manifest.bytes or head_digest != head_manifest.sha256:
            checks["verified_checksums"] = False
            raise CorruptStoreError(
                f"HEAD snapshot checksum/size mismatch for {head_manifest.snapshot}: "
                f"expected ({head_manifest.bytes}, {head_manifest.sha256}), "
                f"got ({head_size}, {head_digest})."
            )

        head_header = read_sqlite_header_readonly(head_snap_path)
        if head_header.application_id != APP_ID:
            raise CorruptStoreError(
                f"HEAD snapshot application_id mismatch: expected {APP_ID}, got {head_header.application_id}."
            )
        if head_header.user_version != head_manifest.schema_version:
            raise CorruptStoreError(
                f"HEAD snapshot header user_version {head_header.user_version} disagrees with "
                f"manifest schema_version {head_manifest.schema_version}."
            )

        all_cas_hashes: set[str] = set()
        with open_frozen_snapshot_readonly(head_snap_path) as hconn:
            verify_fsqlite_meta_indexed(hconn, descriptor)
            h_uv = read_pragma_int(hconn, "user_version")
            if h_uv != head_manifest.schema_version:
                raise CorruptStoreError(
                    f"HEAD snapshot PRAGMA user_version {h_uv} disagrees with "
                    f"manifest schema_version {head_manifest.schema_version}."
                )
            try:
                run_pragma_quick_check(hconn)
            except CorruptStoreError:
                checks["verified_sqlite_integrity"] = False
                raise
            fk_violations = count_foreign_key_violations(hconn)
            if descriptor.blobs_mode == "cas":
                h_refs = validate_blob_refs_table(hconn)
                if verify_blobs:
                    all_cas_hashes.update(collect_referenced_cas_hashes(hconn, h_refs))

        present_snapshots = 1
        reclaimed_snapshots = 0
        for gen in range(1, head):
            m = manifests[gen]
            hist_path = req_path / "snapshots" / m.snapshot
            try:
                hist_digest, hist_size = sha256_regular_file(hist_path)
            except FileNotFoundError:
                reclaimed_snapshots += 1
                continue

            if hist_size != m.bytes or hist_digest != m.sha256:
                checks["verified_checksums"] = False
                raise CorruptStoreError(
                    f"Historical snapshot {m.snapshot} checksum/size mismatch: "
                    f"expected ({m.bytes}, {m.sha256}), got ({hist_size}, {hist_digest})."
                )

            hist_header = read_sqlite_header_readonly(hist_path)
            if hist_header.application_id != APP_ID:
                raise CorruptStoreError(
                    f"Historical snapshot {m.snapshot} application_id mismatch: "
                    f"expected {APP_ID}, got {hist_header.application_id}."
                )
            if hist_header.user_version != m.schema_version:
                raise CorruptStoreError(
                    f"Historical snapshot {m.snapshot} user_version {hist_header.user_version} "
                    f"disagrees with manifest {m.schema_version}."
                )

            with open_frozen_snapshot_readonly(hist_path) as pconn:
                verify_fsqlite_meta_indexed(pconn, descriptor)
                p_uv = read_pragma_int(pconn, "user_version")
                if p_uv != m.schema_version:
                    raise CorruptStoreError(
                        f"Historical snapshot {m.snapshot} PRAGMA user_version {p_uv} "
                        f"disagrees with manifest {m.schema_version}."
                    )
                try:
                    run_pragma_quick_check(pconn)
                except CorruptStoreError:
                    checks["verified_sqlite_integrity"] = False
                    raise
                if descriptor.blobs_mode == "cas":
                    p_refs = validate_blob_refs_table(pconn)
                    if verify_blobs:
                        all_cas_hashes.update(collect_referenced_cas_hashes(pconn, p_refs))

            present_snapshots += 1

        checks["verified_checksums"] = True
        checks["verified_sqlite_integrity"] = True
        checks["foreign_key_violations"] = fk_violations
        checks["present_snapshots"] = present_snapshots
        checks["reclaimed_snapshots"] = reclaimed_snapshots

        if descriptor.blobs_mode == "cas":
            if verify_blobs:
                try:
                    verify_cas_blobs(req_path, all_cas_hashes)
                except CorruptStoreError:
                    checks["verified_blobs"] = False
                    raise
                checks["verified_blobs"] = True
            else:
                checks["verified_blobs"] = False
        else:
            checks["verified_blobs"] = None

        return build_store_base_envelope(
            ok=True,
            state="healthy",
            depth="deep",
            path=req_path,
            effective_path=req_path,
            relocated=False,
            sharing_scope="shared-local",
            descriptor=descriptor,
            checks=checks,
            error=None,
        )

    except CorruptStoreError as exc:
        return build_error_envelope_for_store_command(
            command="validate",
            error=exc,
            path=req_path,
            depth="deep",
            effective_path=req_path,
            relocated=False,
            sharing_scope="shared-local",
            descriptor=descriptor,
            checks=checks,
        )


# ---------------------------------------------------------------------------
# Public Entry Point #4: stats_store (strictly read-only)
# ---------------------------------------------------------------------------


def stats_store(
    path: Path | str,
    *,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
    freshness_qualified: bool = True,
) -> dict[str, Any]:
    """Collect read-only storage statistics returning the exact ``stats`` JSON envelope."""
    check_process_not_forked()
    req_path = Path(path)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver

    try:
        descriptor = read_store_descriptor(req_path)
    except (
        NotAStoreError,
        StoreInFlightError,
        InvalidDescriptorError,
        UnsupportedFormatError,
    ) as exc:
        return build_error_envelope_for_store_command(
            command="stats",
            error=exc,
            path=req_path,
            depth="structural",
            effective_path=req_path,
            relocated=False,
            sharing_scope=None,
            descriptor=None,
        )

    mount_info = resolve_fn(req_path)
    try:
        if descriptor.engine == "wal":
            with open_wal_readonly_for_inspection(
                req_path,
                descriptor=descriptor,
                mount_info=mount_info,
                allow_header_only_fallback=False,
                sqlite_version_override=sqlite_version_override,
                attested_backport=attested_backport,
            ) as (conn, _uv, _diags):
                assert conn is not None
                verify_fsqlite_meta_indexed(conn, descriptor)
                read_wal_revision_dict(conn)
                page_size = read_pragma_int(conn, "page_size")
                page_count = read_pragma_int(conn, "page_count")
                freelist_count = read_pragma_int(conn, "freelist_count")

            try:
                db_bytes = int(os.stat(req_path / "data.sqlite").st_size)
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to stat data.sqlite in {req_path}: {exc}"
                ) from exc
            wal_bytes: int | None = _wal_sidecar_bytes(req_path)
            wal_soft_limit_bytes: int | None = DEFAULT_JOURNAL_SIZE_LIMIT
            snapshot_count: int | None = None
            receipt_count: int | None = None
        else:
            manifest, snap_path, _uv = _verify_snapshot_structural_with_revalidation(
                req_path,
                descriptor=descriptor,
                freshness_qualified=freshness_qualified,
            )
            with open_frozen_snapshot_readonly(snap_path) as sconn:
                page_size = read_pragma_int(sconn, "page_size")
                page_count = read_pragma_int(sconn, "page_count")
                freelist_count = read_pragma_int(sconn, "freelist_count")

            try:
                db_bytes = int(os.stat(snap_path).st_size)
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to stat {snap_path}: {exc}") from exc

            try:
                commit_entries = os.listdir(req_path / "commits")
                snap_entries = os.listdir(req_path / "snapshots")
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed listing commits/snapshots in {req_path}: {exc}"
                ) from exc

            receipt_versions = {
                int(m.group(1))
                for name in commit_entries
                if (m := COMMIT_FILENAME_RE.match(name)) is not None and int(m.group(1)) >= 1
            }
            receipt_count = len(receipt_versions) if receipt_versions else manifest.version

            present_snap_count = 0
            for name in snap_entries:
                if SNAPSHOT_FILENAME_RE.match(name) is None:
                    continue
                p = req_path / "snapshots" / name
                try:
                    pst = os.lstat(p)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise IoError.from_os_error(exc, f"Failed to lstat {p}: {exc}") from exc
                if stat.S_ISREG(pst.st_mode) and not stat.S_ISLNK(pst.st_mode):
                    present_snap_count += 1
            snapshot_count = present_snap_count
            wal_bytes = None
            wal_soft_limit_bytes = None

        blobs_cas_count, blobs_cas_bytes = _scan_blob_subtree_stats(
            req_path / "blobs" / "cas", cas_mode=True
        )
        blobs_cache_count, blobs_cache_bytes = _scan_blob_subtree_stats(
            req_path / "blobs" / "cache", cas_mode=False
        )
    except CorruptStoreError as exc:
        return build_error_envelope_for_store_command(
            command="stats",
            error=exc,
            path=req_path,
            depth="structural",
            effective_path=req_path,
            relocated=False,
            sharing_scope="shared-local",
            descriptor=descriptor,
            checks=empty_checks(),
        )

    envelope = build_store_base_envelope(
        ok=True,
        state="healthy",
        depth="structural",
        path=req_path,
        effective_path=req_path,
        relocated=False,
        sharing_scope="shared-local",
        descriptor=descriptor,
        checks=structural_healthy_checks(),
        error=None,
    )
    envelope["stats"] = {
        "page_size": page_size,
        "page_count": page_count,
        "freelist_count": freelist_count,
        "db_bytes": db_bytes,
        "wal_bytes": wal_bytes,
        "wal_soft_limit_bytes": wal_soft_limit_bytes,
        "snapshot_count": snapshot_count,
        "receipt_count": receipt_count,
        "blobs_cas_count": blobs_cas_count,
        "blobs_cas_bytes": blobs_cas_bytes,
        "blobs_cache_count": blobs_cache_count,
        "blobs_cache_bytes": blobs_cache_bytes,
    }
    return envelope


# ---------------------------------------------------------------------------
# Public Entry Point #5: doctor_store (strictly read-only, zero clock probes)
# ---------------------------------------------------------------------------


def doctor_store(
    path: Path | str,
    *,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
    freshness_qualified: bool = True,
) -> dict[str, Any]:
    """Run read-only diagnostics returning the exact ``doctor`` JSON envelope."""
    check_process_not_forked()
    req_path = Path(path)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver
    ver_tuple, sqlite_ver_str = _format_sqlite_version(sqlite_version_override)
    sqlite_supported = attested_backport or ver_tuple >= MIN_SQLITE_VERSION

    try:
        descriptor = read_store_descriptor(req_path)
    except (
        NotAStoreError,
        StoreInFlightError,
        InvalidDescriptorError,
        UnsupportedFormatError,
    ) as exc:
        return build_error_envelope_for_store_command(
            command="doctor",
            error=exc,
            path=req_path,
            depth="structural",
            effective_path=req_path,
            relocated=False,
            sharing_scope=None,
            descriptor=None,
            mount=None,
            sqlite_version_str=sqlite_ver_str,
            sqlite_version_supported=sqlite_supported,
        )

    mount_info = resolve_fn(req_path)
    locks = inspect_locks_readonly(req_path / "locks", local_locks=mount_info.local_locks)
    findings: list[dict[str, Any]] = []

    for lock in locks:
        if lock["stale"]:
            findings.append(
                {
                    "severity": "warning",
                    "code": "STALE_LOCK",
                    "message": f"Advisory lock {lock['name']!r} appears stale (host={lock['host']!r}, pid={lock['pid']!r}).",
                    "hint": "Next contender will reclaim it safely, or run quiescent GC if store is idle.",
                }
            )

    if os.path.lexists(req_path / "init.intent.json"):
        findings.append(
            {
                "severity": "info",
                "code": "LEFTOVER_INIT_INTENT",
                "message": "Leftover init.intent.json present alongside published fsqlite.json.",
                "hint": "Run 'fsqlite gc <path> --apply --quiescent' during maintenance to remove it.",
            }
        )

    try:
        if descriptor.engine == "wal":
            with open_wal_readonly_for_inspection(
                req_path,
                descriptor=descriptor,
                mount_info=mount_info,
                allow_header_only_fallback=True,
                sqlite_version_override=sqlite_version_override,
                attested_backport=attested_backport,
            ) as (conn, _uv, diagnostics):
                for diag in diagnostics:
                    code = (
                        "UNSUPPORTED_SQLITE_VERSION"
                        if "SQLite" in diag
                        else "NON_LOCAL_MOUNT"
                        if "mount" in diag.lower()
                        else "HEADER_ONLY_FALLBACK"
                    )
                    findings.append(
                        {
                            "severity": "warning",
                            "code": code,
                            "message": diag,
                            "hint": "Use a local persistent mount and SQLite >= 3.51.3 for live WAL access.",
                        }
                    )
                if conn is not None:
                    verify_fsqlite_meta_indexed(conn, descriptor)
                    rev = read_wal_revision_dict(conn)
                    if rev["vacuum_state"] != 0:
                        findings.append(
                            {
                                "severity": "warning",
                                "code": "INCOMPLETE_VACUUM",
                                "message": "fsqlite_revision.vacuum_state == 1 indicates an interrupted VACUUM.",
                                "hint": "Run 'fsqlite compact <path> --vacuum' to finish recovery.",
                            }
                        )
            wal_bytes = _wal_sidecar_bytes(req_path)
            if wal_bytes > DEFAULT_JOURNAL_SIZE_LIMIT:
                findings.append(
                    {
                        "severity": "warning",
                        "code": "WAL_SOFT_LIMIT_EXCEEDED",
                        "message": f"data.sqlite-wal ({wal_bytes} bytes) exceeds 64 MiB soft limit.",
                        "hint": "Run 'fsqlite compact <path>' to checkpoint and truncate WAL.",
                    }
                )
        else:
            _verify_snapshot_structural_with_revalidation(
                req_path,
                descriptor=descriptor,
                freshness_qualified=freshness_qualified,
            )
    except CorruptStoreError as exc:
        env = build_error_envelope_for_store_command(
            command="doctor",
            error=exc,
            path=req_path,
            depth="structural",
            effective_path=req_path,
            relocated=False,
            sharing_scope="shared-local",
            descriptor=descriptor,
            checks=empty_checks(),
            mount=mount_info,
            sqlite_version_str=sqlite_ver_str,
            sqlite_version_supported=sqlite_supported,
        )
        env["locks"] = locks
        env["findings"] = [
            *findings,
            {
                "severity": "error",
                "code": exc.code,
                "message": exc.message,
                "hint": "Run 'fsqlite validate <path> --deep' to inspect integrity failures.",
            },
        ]
        return env

    envelope = build_store_base_envelope(
        ok=True,
        state="healthy",
        depth="structural",
        path=req_path,
        effective_path=req_path,
        relocated=False,
        sharing_scope="shared-local",
        descriptor=descriptor,
        checks=structural_healthy_checks(),
        error=None,
    )
    envelope.update(
        {
            "mount": mount_info.to_dict(),
            "sqlite_version": sqlite_ver_str,
            "sqlite_version_supported": sqlite_supported,
            "locks": locks,
            "findings": findings,
        }
    )
    return envelope


# ---------------------------------------------------------------------------
# Public Entry Point #6: compact_store (WAL online maintenance)
# ---------------------------------------------------------------------------


def compact_store(
    path: Path | str,
    *,
    vacuum: bool = False,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
) -> dict[str, Any]:
    """Run online WAL compaction returning the exact ``compact`` JSON envelope."""
    check_process_not_forked()
    if type(vacuum) is not bool:
        raise InvalidArgumentError(f"vacuum must be a bool, got {type(vacuum).__name__}.")

    req_path = Path(path)
    descriptor = read_store_descriptor(req_path)
    if descriptor.engine != "wal":
        raise InvalidArgumentError(
            f"compact is only supported on wal stores (found engine={descriptor.engine!r})."
        )

    with open_wal_store(
        req_path,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
    ) as store:
        result = store.compact(vacuum=vacuum)
        envelope = build_store_base_envelope(
            ok=True,
            state="healthy",
            depth=None,
            path=req_path,
            effective_path=store.effective_path,
            relocated=store.relocated,
            sharing_scope=store.sharing_scope,
            descriptor=store.descriptor,
            checks=empty_checks(),
            error=None,
        )
        envelope["compact"] = result.to_dict()
        return envelope


# ---------------------------------------------------------------------------
# Public Entry Point #7: seal_store (WAL & snapshot atomic database-only export)
# ---------------------------------------------------------------------------


def _validate_seal_destination(store_dir: Path, dest: Path | str) -> tuple[Path, Path]:
    """Verify seal *dest* does not exist and does not resolve inside *store_dir* (walking to '/')."""
    dest_path = Path(os.path.abspath(os.fspath(dest)))

    try:
        os.lstat(dest_path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to inspect seal destination {dest_path}: {exc}"
        ) from exc
    else:
        raise InvalidArgumentError(f"Seal destination already exists: {dest_path}")

    dest_parent = dest_path.parent
    try:
        parent_st = os.stat(dest_parent)
    except FileNotFoundError as exc:
        raise InvalidArgumentError(
            f"Seal destination parent directory does not exist: {dest_parent}"
        ) from exc
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to inspect seal destination parent {dest_parent}: {exc}"
        ) from exc
    if not stat.S_ISDIR(parent_st.st_mode):
        raise InvalidArgumentError(f"Seal destination parent is not a directory: {dest_parent}")

    forbidden_inodes: set[tuple[int, int]] = set()
    try:
        real_st = os.stat(os.path.realpath(store_dir))
        forbidden_inodes.add((real_st.st_dev, real_st.st_ino))
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to stat store directory {store_dir}: {exc}"
        ) from exc

    try:
        cur = Path(os.path.realpath(dest_parent))
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to resolve realpath of {dest_parent}: {exc}"
        ) from exc

    while True:
        try:
            cur_st = os.stat(cur)
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to stat ancestor {cur}: {exc}") from exc
        if (cur_st.st_dev, cur_st.st_ino) in forbidden_inodes:
            raise InvalidArgumentError(
                f"Seal destination {dest_path} resolves inside store directory {store_dir}."
            )
        if cur.parent == cur:
            break
        cur = cur.parent

    return dest_path, dest_parent


def _seal_snapshot_store(
    store_dir: Path,
    dest: Path | str,
    *,
    descriptor: StoreDescriptor,
    freshness_qualified: bool = True,
    sync_file_fn: Callable[[Path], None] = sync_file,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> SealResult:
    """Atomically export a standalone 0600 DELETE-journal copy of HEAD snapshot (ZERO source writes)."""
    dest_path, dest_parent = _validate_seal_destination(store_dir, dest)

    # Resolve HEAD with bounded stale-head revalidation (F6), strictly read-only on source.
    head = discover_snapshot_head(store_dir)
    manifest: CommitManifest | None = None
    snap_path: Path | None = None
    for reval in range(MAX_HEAD_REVALIDATIONS + 1):
        manifest = read_commit_manifest(store_dir, head, expected_store_id=descriptor.store_id)
        snap_path = store_dir / "snapshots" / manifest.snapshot
        try:
            st = os.lstat(snap_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise CorruptStoreError(
                    f"HEAD snapshot is not a regular non-symlink file: {snap_path}"
                )
            break
        except FileNotFoundError as exc:
            if reval < MAX_HEAD_REVALIDATIONS:
                fresh_head = discover_snapshot_head(store_dir)
                if fresh_head > head:
                    head = fresh_head
                    continue
            if not freshness_qualified:
                raise IoError(
                    f"Cannot establish snapshot freshness for missing head candidate {head}: {snap_path}"
                ) from exc
            raise CorruptStoreError(
                f"Missing HEAD snapshot file for generation {head}: {manifest.snapshot}"
            ) from exc
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {snap_path}: {exc}") from exc

    assert manifest is not None
    assert snap_path is not None

    # Stage inside owner-only 0700 sibling directory using pre-created 0600 file.
    staging_dir: Path | None = None
    staged_file: Path | None = None
    linked = False
    try:
        staging_dir = dest_parent / f".fsqlite-seal-{new_uuidv4()}"
        try:
            os.mkdir(staging_dir, 0o700)
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to create seal staging directory {staging_dir}: {exc}"
            ) from exc

        staged_file = staging_dir / "sealed.sqlite"
        src_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        dst_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)

        try:
            src_fd = os.open(os.fspath(snap_path), src_flags)
        except FileNotFoundError as exc:
            raise CorruptStoreError(f"HEAD snapshot disappeared during seal: {snap_path}") from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR):
                raise CorruptStoreError(
                    f"HEAD snapshot is not a regular file: {snap_path}"
                ) from exc
            raise IoError.from_os_error(exc, f"Failed to open {snap_path}: {exc}") from exc

        try:
            src_st = os.fstat(src_fd)
            if not stat.S_ISREG(src_st.st_mode):
                raise CorruptStoreError(f"HEAD snapshot is not a regular file: {snap_path}")

            try:
                dst_fd = os.open(os.fspath(staged_file), dst_flags, 0o600)
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to create staged seal file {staged_file}: {exc}"
                ) from exc

            dst_closed = False
            try:
                hasher = hashlib.sha256()
                copied = 0
                while True:
                    try:
                        chunk = os.read(src_fd, 65_536)
                    except OSError as exc:
                        raise IoError.from_os_error(
                            exc, f"Failed reading {snap_path}: {exc}"
                        ) from exc
                    if not chunk:
                        break
                    hasher.update(chunk)
                    view = memoryview(chunk)
                    written = 0
                    while written < len(view):
                        try:
                            n = os.write(dst_fd, view[written:])
                        except OSError as exc:
                            raise IoError.from_os_error(
                                exc, f"Failed writing staged seal file {staged_file}: {exc}"
                            ) from exc
                        if n <= 0:
                            raise IoError(f"Short write copying snapshot to {staged_file}.")
                        written += n
                    copied += len(chunk)

                if copied != manifest.bytes or hasher.hexdigest() != manifest.sha256:
                    raise CorruptStoreError(
                        f"HEAD snapshot {manifest.snapshot} checksum/size mismatch during seal: "
                        f"expected ({manifest.bytes}, {manifest.sha256}), "
                        f"got ({copied}, {hasher.hexdigest()})."
                    )
                sync_fd(dst_fd)
                dst_closed = True
                os.close(dst_fd)
            except FsqliteError:
                if not dst_closed:
                    with contextlib.suppress(OSError):
                        os.close(dst_fd)
                raise
            except OSError as exc:
                if not dst_closed:
                    with contextlib.suppress(OSError):
                        os.close(dst_fd)
                raise IoError.from_os_error(
                    exc, f"Failed syncing/closing staged seal file {staged_file}: {exc}"
                ) from exc
        finally:
            with contextlib.suppress(OSError):
                os.close(src_fd)

        try:
            os.chmod(staged_file, 0o600)
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to enforce 0600 mode on {staged_file}: {exc}"
            ) from exc

        # Verify standalone DELETE-journal export integrity, metadata, and FK count on staged file.
        verify_uri = f"file:{quote(os.fspath(staged_file), safe='/')}?mode=ro"
        vconn = sqlite3.connect(verify_uri, uri=True, isolation_level=None)
        try:
            _enable_defensive_mode(vconn)
            jm_row = vconn.execute("PRAGMA journal_mode;").fetchone()
            jm = str(jm_row[0]).lower() if jm_row and jm_row[0] is not None else ""
            if jm != "delete":
                raise CorruptStoreError(
                    f"Sealed snapshot export expected journal_mode='delete', got {jm!r}."
                )
            app_id = read_pragma_int(vconn, "application_id")
            if app_id != APP_ID:
                raise CorruptStoreError(
                    f"Sealed snapshot export application_id mismatch: expected {APP_ID}, got {app_id}."
                )
            uv = read_pragma_int(vconn, "user_version")
            if uv != manifest.schema_version:
                raise CorruptStoreError(
                    f"Sealed snapshot export user_version {uv} disagrees with manifest {manifest.schema_version}."
                )
            verify_fsqlite_meta_indexed(vconn, descriptor)
            run_pragma_quick_check(vconn)
            fk_violations = count_foreign_key_violations(vconn)
        except (CorruptStoreError, IoError):
            raise
        except sqlite3.Error as exc:
            if _is_sqlite_ioerr(exc):
                raise IoError(
                    f"SQLite I/O error verifying sealed snapshot {staged_file}: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            raise CorruptStoreError(
                f"Failed verifying sealed snapshot {staged_file}: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        finally:
            with contextlib.suppress(Exception):
                vconn.close()

        sync_file_fn(staged_file)

        # Create-only publication via link() (F9).
        try:
            os.link(staged_file, dest_path)
            linked = True
        except FileExistsError as exc:
            raise InvalidArgumentError(f"Seal destination already exists: {dest_path}") from exc
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed publishing sealed export via link({staged_file}, {dest_path}): {exc}"
            ) from exc

        # F9: sync_dir(dest_parent) STRICTLY BEFORE unlinking staging files!
        sync_dir_fn(dest_parent)

        try:
            os.unlink(staged_file)
            staged_file = None
            os.rmdir(staging_dir)
            staging_dir = None
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed removing seal staging directory after publish: {exc}"
            ) from exc

        sync_dir_fn(dest_parent)

        try:
            exported_bytes = int(os.stat(dest_path).st_size)
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to stat sealed export {dest_path}: {exc}"
            ) from exc

        has_external_blobs = descriptor.blobs_mode == "cas"
        warnings: tuple[str, ...] = (
            (
                "Database-only export: this store uses blobs_mode='cas' and external "
                "content-addressed blobs under blobs/cas/ are NOT bundled in the sealed file; "
                "archive blobs/cas/ separately.",
            )
            if has_external_blobs
            else ()
        )
        return SealResult(
            dest=str(dest_path),
            export_scope="database-only",
            has_external_blobs=has_external_blobs,
            bytes=exported_bytes,
            foreign_key_violations=fk_violations,
            warnings=warnings,
        )
    finally:
        if not linked:
            if staged_file is not None:
                with contextlib.suppress(OSError):
                    os.unlink(staged_file)
            if staging_dir is not None:
                with contextlib.suppress(OSError):
                    os.rmdir(staging_dir)


def seal_store(
    path: Path | str,
    dest: Path | str,
    *,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
    freshness_qualified: bool = True,
    sync_file_fn: Callable[[Path], None] = sync_file,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> dict[str, Any]:
    """Export a standalone ``0600`` ``DELETE``-journal SQLite file from a ``wal`` or ``snapshot`` store."""
    check_process_not_forked()
    req_path = Path(path)
    descriptor = read_store_descriptor(req_path)

    if descriptor.engine == "wal":
        with open_wal_store(
            req_path,
            mount_resolver=mount_resolver,
            sqlite_version_override=sqlite_version_override,
            attested_backport=attested_backport,
        ) as store:
            result = store.seal(
                dest,
                sync_file_fn=sync_file_fn,
                sync_dir_fn=sync_dir_fn,
            )
            envelope = build_store_base_envelope(
                ok=True,
                state="healthy",
                depth=None,
                path=req_path,
                effective_path=store.effective_path,
                relocated=store.relocated,
                sharing_scope=store.sharing_scope,
                descriptor=store.descriptor,
                checks=empty_checks(),
                error=None,
            )
            envelope["seal"] = result.to_dict()
            return envelope

    result = _seal_snapshot_store(
        req_path,
        dest,
        descriptor=descriptor,
        freshness_qualified=freshness_qualified,
        sync_file_fn=sync_file_fn,
        sync_dir_fn=sync_dir_fn,
    )
    envelope = build_store_base_envelope(
        ok=True,
        state="healthy",
        depth=None,
        path=req_path,
        effective_path=req_path,
        relocated=False,
        sharing_scope="shared-local",
        descriptor=descriptor,
        checks=empty_checks(),
        error=None,
    )
    envelope["seal"] = result.to_dict()
    return envelope


__all__ = [
    "BLOB_REFS_REQUIRED_COLUMNS",
    "COMMIT_FILENAME_RE",
    "COMMIT_MANIFEST_REQUIRED_KEYS",
    "HEX_SHARD_RE",
    "MAX_HEAD_REVALIDATIONS",
    "MAX_SNAPSHOT_VERSION",
    "SNAPSHOT_FILENAME_RE",
    "CommitManifest",
    "build_error_envelope_for_store_command",
    "build_store_base_envelope",
    "collect_referenced_cas_hashes",
    "compact_store",
    "count_foreign_key_violations",
    "discover_snapshot_head",
    "doctor_store",
    "empty_checks",
    "has_init_or_baseline_markers",
    "inspect_filesystem",
    "load_verified_receipt_chain",
    "open_frozen_snapshot_readonly",
    "open_wal_readonly_for_inspection",
    "parse_commit_manifest_bytes",
    "read_commit_manifest",
    "read_pragma_int",
    "read_store_descriptor",
    "read_wal_revision_dict",
    "recognize_store",
    "run_pragma_quick_check",
    "seal_store",
    "sha256_regular_file",
    "stats_store",
    "structural_healthy_checks",
    "validate_blob_refs_table",
    "validate_store",
    "verify_cas_blobs",
    "verify_fsqlite_meta_indexed",
]
