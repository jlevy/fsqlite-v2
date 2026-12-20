"""Phase 2B SnapshotStore engine: lock-free CAS immutable SQLite snapshots (f2.0).

Implements:
- ``docs/format-spec.md#initialization-ownership-immutable-initintentjson-and-create-only-publication``
- ``docs/format-spec.md#snapshot-engine-contract``
- Normative invariants: A1, A2, A3, A4, A7, A9, A12, A13, B2, B5, C3, C4, C5, D1, D2,
  E1, E2, E3, E8, E12, E13, F1, F2, F3, F4, F5, F6, F9, F10.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import random
import socket
import sqlite3
import stat
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, TypeVar
from urllib.parse import quote

from fsqlite.dirlock import DirLock
from fsqlite.durability import (
    LINK_UNSUPPORTED_ERRNOS,
    canonical_publish_create_only,
    ensure_dir_0700,
    sync_dir,
    sync_file,
    write_file_exclusive_and_sync,
)
from fsqlite.errors import (
    CommitOutcomeUnknownError,
    CorruptStoreError,
    FsqliteError,
    HandleOwnershipError,
    InvalidArgumentError,
    IoError,
    NewerSchemaError,
    NonLocalMountError,
    StoreAlreadyExistsError,
    StoreConfigConflictError,
    TransactionAbortedError,
    WriteConflictError,
)
from fsqlite.gc import gc_store
from fsqlite.json_strict import (
    APP_ID,
    FORMAT_VERSION,
    INT32_MAX,
    INT32_MIN,
    MAX_INTENT_BYTES,
    MAX_MANIFEST_BYTES,
    VALID_BLOBS_MODES,
    VALID_DURABILITIES,
    NonRegularFileError,
    StoreDescriptor,
    StrictJsonError,
    canonical_json_bytes,
    is_exact_int,
    new_uuidv4,
    read_bounded_regular_file,
    utc_now_iso,
)
from fsqlite.mount import MountInfo, admit_mount, resolve_mount
from fsqlite.recognize import (
    MAX_HEAD_REVALIDATIONS,
    MAX_SNAPSHOT_VERSION,
    CommitManifest,
    discover_snapshot_head,
    load_verified_receipt_chain,
    open_frozen_snapshot_readonly,
    parse_commit_manifest_bytes,
    read_commit_manifest,
    read_pragma_int,
    read_store_descriptor,
    run_pragma_quick_check,
    seal_store,
    sha256_regular_file,
    validate_blob_refs_table,
    verify_fsqlite_meta_indexed,
)
from fsqlite.wal import (
    DEFAULT_INIT_LOCK_TIMEOUT_MS,
    DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
    DEFAULT_WRITE_ACQUIRE_BASE_MS,
    DEFAULT_WRITE_ACQUIRE_CAP_MS,
    InitIntent,
    ReadTx,
    SealResult,
    Tx,
    check_process_not_forked,
    parse_init_intent_bytes,
    parse_sqlite_header_bytes,
    read_sqlite_header_readonly,
)

T = TypeVar("T")

DEFAULT_SNAPSHOT_WRITE_RETRY_MAX: int = 8

_SQLITE_IOERR: int = 10
_SQLITE_CORRUPT: int = 11
_SQLITE_FULL: int = 13
_SQLITE_NOTADB: int = 26

_FSQLITE_META_DDL: str = """
CREATE TABLE IF NOT EXISTS fsqlite_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_FSQLITE_REVISION_DDL: str = """
CREATE TABLE IF NOT EXISTS fsqlite_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    vacuum_state INTEGER NOT NULL DEFAULT 0 CHECK (vacuum_state IN (0, 1))
);
"""

_FSQLITE_BLOB_REFS_DDL: str = """
CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
    PRIMARY KEY (table_name, column_name)
);
"""

FSQLITE_INBOX_APPLIED_DDL: str = """
CREATE TABLE IF NOT EXISTS fsqlite_inbox_applied (
    envelope_id TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT '',
    applied_at_ms INTEGER NOT NULL DEFAULT 0
);
"""


# ---------------------------------------------------------------------------
# Internal SQLite & filesystem helpers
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


def _enable_defensive_mode(conn: sqlite3.Connection) -> None:
    setconfig = getattr(conn, "setconfig", None)
    defensive = getattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", None)
    if callable(setconfig) and isinstance(defensive, int):
        setconfig(defensive, True)


def _make_writer_id(attempt_id: str) -> str:
    host = socket.gethostname() or "unknown-host"
    return f"{host}:{os.getpid()}:{attempt_id[:8]}"


def _ensure_dir_tree_0700(
    target_dir: Path,
    *,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> None:
    """Create *target_dir* (and missing parents) with mode ``0o700``, syncing parents."""
    try:
        st = os.stat(target_dir)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stat {target_dir}: {exc}") from exc
    else:
        if not stat.S_ISDIR(st.st_mode):
            raise InvalidArgumentError(f"Store path exists and is not a directory: {target_dir}")
        return

    missing: list[Path] = []
    cur = target_dir
    while True:
        try:
            st = os.stat(cur)
        except FileNotFoundError:
            if cur.parent == cur:
                raise IoError(f"No existing ancestor directory for {target_dir}.") from None
            missing.append(cur)
            cur = cur.parent
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to stat ancestor {cur}: {exc}") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise InvalidArgumentError(f"Ancestor path is not a directory: {cur}")
        break

    for directory in reversed(missing):
        ensure_dir_0700(directory, sync_parent=True, sync_dir_fn=sync_dir_fn)


def _has_orphaned_baseline_artifacts(store_dir: Path) -> bool:
    """Return True iff orphaned baseline artifacts exist without ``fsqlite.json``/``init.intent.json``."""
    if os.path.lexists(store_dir / "data.sqlite"):
        return True
    if os.path.lexists(store_dir / "commits"):
        return True
    return bool(os.path.lexists(store_dir / "snapshots"))


def _precreate_snapshot_subdirs(
    store_dir: Path,
    blobs_mode: str,
    *,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> None:
    """Pre-create ``commits/``, ``snapshots/``, ``snapshots/.trash/``, ``locks/``, ``inbox/``, and ``blobs/``."""
    ensure_dir_0700(store_dir / "commits", sync_parent=True, sync_dir_fn=sync_dir_fn)
    ensure_dir_0700(store_dir / "snapshots", sync_parent=True, sync_dir_fn=sync_dir_fn)
    ensure_dir_0700(store_dir / "snapshots" / ".trash", sync_parent=True, sync_dir_fn=sync_dir_fn)
    ensure_dir_0700(store_dir / "locks", sync_parent=True, sync_dir_fn=sync_dir_fn)
    ensure_dir_0700(store_dir / "inbox", sync_parent=True, sync_dir_fn=sync_dir_fn)

    if blobs_mode in ("cas", "cache"):
        blobs_dir = store_dir / "blobs"
        ensure_dir_0700(blobs_dir, sync_parent=True, sync_dir_fn=sync_dir_fn)
        sync_dir_fn(store_dir)
        ensure_dir_0700(blobs_dir / ".trash", sync_parent=True, sync_dir_fn=sync_dir_fn)
        leaf = "cas" if blobs_mode == "cas" else "cache"
        ensure_dir_0700(blobs_dir / leaf, sync_parent=True, sync_dir_fn=sync_dir_fn)
        sync_dir_fn(blobs_dir)


def _select_verified_local_temp_base() -> str | None:
    """Select an existing local (``local_locks=True``) base directory for private SQLite staging (A9)."""
    candidates: list[Path] = []
    tmpdir_env = os.environ.get("TMPDIR", "").strip()
    if tmpdir_env:
        candidates.append(Path(tmpdir_env))
    candidates.append(Path(tempfile.gettempdir()))
    candidates.append(Path("/tmp"))

    seen: set[str] = set()
    for base in candidates:
        key = os.fspath(base)
        if key in seen:
            continue
        seen.add(key)
        try:
            if not base.is_dir():
                continue
            info = resolve_mount(base)
        except (OSError, IoError):
            continue
        if info.local_locks:
            return key
    return None


@contextlib.contextmanager
def _private_local_staging_dir():
    """Create an owner-only ``0700`` private local staging directory (NEVER inside ``<store_dir>``)."""
    base = _select_verified_local_temp_base()
    with tempfile.TemporaryDirectory(prefix="fsqlite-snap-stage-", dir=base) as tmp_dir:
        tmp_path = Path(tmp_dir)
        try:
            os.chmod(tmp_path, 0o700)
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to set 0700 mode on local staging dir {tmp_path}: {exc}"
            ) from exc
        yield tmp_path


def _copy_fd_to_exclusive_file_and_hash(
    src_fd: int,
    dst_path: Path,
    *,
    mode: int = 0o600,
) -> tuple[str, int]:
    """Stream-copy bytes from open regular *src_fd* into new exclusive *dst_path*, returning ``(sha256, bytes)``."""
    dst_flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        dst_fd = os.open(os.fspath(dst_path), dst_flags, mode)
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed creating exclusive staging file {dst_path}: {exc}"
        ) from exc

    closed = False
    hasher = hashlib.sha256()
    total = 0
    try:
        while True:
            try:
                chunk = os.read(src_fd, 65_536)
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed reading source snapshot into {dst_path}: {exc}"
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
                        exc, f"Failed writing staging file {dst_path}: {exc}"
                    ) from exc
                if n <= 0:
                    raise IoError(f"Short write (0 bytes) while writing {dst_path}.")
                written += n
            total += len(chunk)
        closed = True
        os.close(dst_fd)
    except IoError:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(dst_fd)
        with contextlib.suppress(OSError):
            os.unlink(dst_path)
        raise
    except OSError as exc:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(dst_fd)
        with contextlib.suppress(OSError):
            os.unlink(dst_path)
        raise IoError.from_os_error(exc, f"Failed closing staging file {dst_path}: {exc}") from exc

    return hasher.hexdigest(), total


def _transfer_and_publish_snapshot_payload(
    local_db_path: Path,
    *,
    snapshots_dir: Path,
    attempt_id: str,
    snapshot_name: str,
    expected_sha256: str,
    expected_bytes: int,
    sync_file_fn: Callable[[Path], None],
    sync_dir_fn: Callable[[Path], None],
    link_fn: Callable[[Path, Path], None],
) -> Path:
    """Transfer closed local SQLite file to ``snapshots/<snapshot_name>`` via F9 create-only ``link()``."""
    tmp_snap_path = snapshots_dir / f".tmp-{attempt_id}.sqlite"
    final_snap_path = snapshots_dir / snapshot_name

    src_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        src_fd = os.open(os.fspath(local_db_path), src_flags)
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed opening local staged snapshot {local_db_path}: {exc}"
        ) from exc

    try:
        copied_sha256, copied_bytes = _copy_fd_to_exclusive_file_and_hash(
            src_fd, tmp_snap_path, mode=0o600
        )
    finally:
        with contextlib.suppress(OSError):
            os.close(src_fd)

    if copied_bytes != expected_bytes or copied_sha256 != expected_sha256:
        with contextlib.suppress(OSError):
            os.unlink(tmp_snap_path)
        raise IoError(
            f"Transferred snapshot digest/size mismatch for {tmp_snap_path}: "
            f"expected ({expected_bytes}, {expected_sha256}), got ({copied_bytes}, {copied_sha256})."
        )

    # Re-verify transferred file on destination mount BEFORE sync and publication.
    try:
        dest_sha256, dest_bytes = sha256_regular_file(tmp_snap_path)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_snap_path)
        raise
    if dest_bytes != expected_bytes or dest_sha256 != expected_sha256:
        with contextlib.suppress(OSError):
            os.unlink(tmp_snap_path)
        raise IoError(
            f"Destination snapshot verification mismatch for {tmp_snap_path}: "
            f"expected ({expected_bytes}, {expected_sha256}), got ({dest_bytes}, {dest_sha256})."
        )

    # Sync staged file before create-only link().
    try:
        sync_file_fn(tmp_snap_path)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_snap_path)
        raise

    # Create-only link into final snapshot filename.
    try:
        link_fn(tmp_snap_path, final_snap_path)
    except OSError as exc:
        if exc.errno in LINK_UNSUPPORTED_ERRNOS:
            with contextlib.suppress(OSError):
                os.unlink(tmp_snap_path)
        raise IoError.from_os_error(
            exc, f"Create-only link({tmp_snap_path}, {final_snap_path}) failed: {exc}"
        ) from exc

    # F9: sync_dir(snapshots/) STRICTLY BEFORE unlinking temp staging file.
    sync_dir_fn(snapshots_dir)

    try:
        os.unlink(tmp_snap_path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed unlinking staged snapshot temp file {tmp_snap_path}: {exc}"
        ) from exc

    return final_snap_path


def _assert_no_sqlite_sidecars(db_path: Path) -> None:
    """Verify SQLite left zero ``-journal``, ``-wal``, or ``-shm`` sidecars after close."""
    for suffix in ("-journal", "-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        if os.path.lexists(sidecar):
            raise IoError(
                f"Unexpected SQLite sidecar {sidecar.name} remained after closing DELETE-journal snapshot."
            )


def _rollback_local_conn_or_close(conn: sqlite3.Connection) -> None:
    """Immediately ``ROLLBACK`` if *conn* owns an active transaction; close if unconfirmed (F3)."""
    try:
        in_tx = conn.in_transaction
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        return
    if not in_tx:
        return
    try:
        conn.execute("ROLLBACK;")
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        return
    try:
        still_in_tx = conn.in_transaction
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        return
    if still_in_tx:
        with contextlib.suppress(Exception):
            conn.close()


# ---------------------------------------------------------------------------
# Strict Commit Receipt Validation & Shared Receipt-First Reconciliation (D1, F4, A1, A2, A3)
# ---------------------------------------------------------------------------


def validate_commit_receipt(
    raw: bytes,
    *,
    expected_version: int,
    expected_store_id: str,
) -> CommitManifest:
    """Strictly parse and validate a 10-key commit receipt including F4 exact filename binding.

    Enforces:
    - Exact 10-key schema (``version``, ``attempt_id``, ``snapshot``, ``parent_snapshot``,
      ``store_id``, ``schema_version``, ``sha256``, ``bytes``, ``created_at``, ``writer_id``).
    - ``version == expected_version`` and ``store_id == expected_store_id``.
    - F4 exact derived filename binding: ``snapshot == f"{version:012d}-{attempt_id}.sqlite"``.
    """
    return parse_commit_manifest_bytes(
        raw,
        expected_version=expected_version,
        expected_store_id=expected_store_id,
    )


def _reconcile_commit_slot_publication(
    *,
    store_dir: Path,
    target_version: int,
    expected_store_id: str,
    attempt_id: str,
    snapshot_name: str,
    tmp_manifest_path: Path,
    target_manifest_path: Path,
    staged_snapshot_path: Path,
    sync_dir_fn: Callable[[Path], None],
    link_fn: Callable[[Path, Path], None],
    post_link_before_sync_hook: Callable[[int], None] | None = None,
) -> tuple[Literal["won", "foreign_win"], CommitManifest | None]:
    """Shared irrevocable ``link(2)`` CAS publication & receipt-first reconciliation helper.

    Used identically by BOTH Generation-1 initialization (Branch B, D1/F4) AND ordinary
    ``SnapshotStore`` writes (A1/A2/F4):
    - On ``link() == 0``: calls ``sync_dir(commits/)`` BEFORE unlinking ``tmp_manifest_path``;
      if ``sync_dir`` fails, preserves ALL files and raises ``CommitOutcomeUnknownError``.
    - On ``EOPNOTSUPP`` / ``ENOTSUP`` / ``ENOSYS`` / ``EXDEV``: cleans own staged files and
      raises ``IoError`` (NEVER falls back to ``rename(2)``).
    - On ``EEXIST`` or ambiguous error (``ETIMEDOUT``, ``EIO``, ``ESTALE``, etc.):
      strictly parses and validates ``target_manifest_path`` FIRST via
      ``validate_commit_receipt`` (enforcing 10-key schema, slot ``version``, ``store_id``,
      and F4 exact ``<12-digit-version>-<attempt_id>.sqlite`` binding):
      - Own valid match (``attempt_id`` AND ``snapshot`` match ours) -> verifies snapshot
        payload, finishes ``sync_dir(snapshots/)`` + ``sync_dir(commits/)``, unlinks ONLY
        ``tmp_manifest_path``, NEVER unlinks our snapshot, returns ``("won", manifest)``.
      - Proven distinct valid foreign winner (``attempt_id != ours`` AND
        ``snapshot != ours``) -> unlinks ONLY our distinct losing ``tmp_manifest_path``
        and ``staged_snapshot_path`` (NEVER touching winner or foreign files), returns
        ``("foreign_win", manifest)``.
      - Unreadable, missing, malformed, or inconsistent identity -> preserves ALL files
        and raises ``CommitOutcomeUnknownError(attempt_id=attempt_id, version=target_version)``.
    """
    commits_dir = store_dir / "commits"
    snapshots_dir = store_dir / "snapshots"

    try:
        link_fn(tmp_manifest_path, target_manifest_path)
    except FileExistsError:
        pass
    except OSError as exc:
        if exc.errno in LINK_UNSUPPORTED_ERRNOS:
            with contextlib.suppress(OSError):
                os.unlink(tmp_manifest_path)
            with contextlib.suppress(OSError):
                os.unlink(staged_snapshot_path)
            raise IoError.from_os_error(
                exc,
                f"Create-only link({tmp_manifest_path}, {target_manifest_path}) unsupported: {exc}",
            ) from exc
        # Ambiguous link() error (ETIMEDOUT, EIO, ESTALE, ...): fall through to receipt-first reconciliation!
    else:
        # Outcome A: link() returned 0 -> publication is IRREVOCABLE (A1)!
        if post_link_before_sync_hook is not None:
            post_link_before_sync_hook(target_version)

        try:
            sync_dir_fn(commits_dir)
        except Exception as exc:
            # Post-link durability failure: preserve ALL files!
            raise CommitOutcomeUnknownError(
                f"Post-link sync_dir(commits/) failed for generation {target_version}: {exc}",
                attempt_id=attempt_id,
                version=target_version,
            ) from exc

        try:
            os.unlink(tmp_manifest_path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise IoError.from_os_error(
                exc,
                f"Failed to unlink staged commit manifest {tmp_manifest_path} after durable publish: {exc}",
            ) from exc

        return ("won", None)

    # Outcome B: EEXIST or ambiguous link() error -> STRICT RECEIPT-FIRST RECONCILIATION!
    try:
        raw, _ = read_bounded_regular_file(target_manifest_path, max_bytes=MAX_MANIFEST_BYTES)
    except (FileNotFoundError, NonRegularFileError, StrictJsonError, IoError, OSError) as exc:
        # Unreadable/missing/oversized/symlink receipt: preserve ALL files!
        raise CommitOutcomeUnknownError(
            f"Unable to read commit receipt {target_manifest_path} for reconciliation: {exc}",
            attempt_id=attempt_id,
            version=target_version,
        ) from exc

    try:
        winning = validate_commit_receipt(
            raw,
            expected_version=target_version,
            expected_store_id=expected_store_id,
        )
    except (CorruptStoreError, StrictJsonError, ValueError) as exc:
        # Malformed, wrong version/store_id, or F4 attempt_id/snapshot mismatch: preserve ALL files!
        raise CommitOutcomeUnknownError(
            f"Commit receipt {target_manifest_path} failed strict reconciliation validation: {exc}",
            attempt_id=attempt_id,
            version=target_version,
        ) from exc

    # Own attempt won: BOTH attempt_id AND exact derived snapshot filename match ours.
    if winning.attempt_id == attempt_id and winning.snapshot == snapshot_name:
        try:
            actual_sha256, actual_bytes = sha256_regular_file(staged_snapshot_path)
        except Exception as exc:
            raise CommitOutcomeUnknownError(
                f"Own winning snapshot {staged_snapshot_path} could not be verified during reconciliation: {exc}",
                attempt_id=attempt_id,
                version=target_version,
            ) from exc
        if actual_bytes != winning.bytes or actual_sha256 != winning.sha256:
            raise CommitOutcomeUnknownError(
                f"Own winning snapshot {staged_snapshot_path} digest/size mismatch during reconciliation.",
                attempt_id=attempt_id,
                version=target_version,
            )

        if post_link_before_sync_hook is not None:
            post_link_before_sync_hook(target_version)

        try:
            sync_dir_fn(snapshots_dir)
            sync_dir_fn(commits_dir)
        except Exception as exc:
            # Preserve ALL files on sync_dir failure!
            raise CommitOutcomeUnknownError(
                f"Durability sync_dir failed after own-win reconciliation for generation {target_version}: {exc}",
                attempt_id=attempt_id,
                version=target_version,
            ) from exc

        try:
            os.unlink(tmp_manifest_path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise IoError.from_os_error(
                exc,
                f"Failed to unlink staged commit manifest {tmp_manifest_path} after own-win sync: {exc}",
            ) from exc

        return ("won", winning)

    # Proven distinct foreign winner: schema-valid AND BOTH attempt_id and snapshot differ from ours.
    if winning.attempt_id != attempt_id and winning.snapshot != snapshot_name:
        with contextlib.suppress(OSError):
            os.unlink(tmp_manifest_path)
        with contextlib.suppress(OSError):
            os.unlink(staged_snapshot_path)
        return ("foreign_win", winning)

    # Defensive guard for any inconsistent identity (preserve ALL files!).
    raise CommitOutcomeUnknownError(
        f"Inconsistent commit receipt identity at {target_manifest_path}; preserving all files.",
        attempt_id=attempt_id,
        version=target_version,
    )


# ---------------------------------------------------------------------------
# SnapshotStore Handle
# ---------------------------------------------------------------------------


class SnapshotStore:
    """Lock-free CAS immutable SQLite snapshot store handle (``engine == "snapshot"``).

    - 100% read-only ``read()`` and ``read_latest()`` (zero writes, zero leases, bounded
      ``F6`` stale-head ``ENOENT`` revalidation, guarded single-statement ``ReadTx``).
    - Local private ``journal_mode=DELETE`` SQLite staging with ``C5`` unmodified base
      SHA-256 verification before callback entry, guarded single-statement ``Tx``
      (``C3``/``E13``/``F3``/``F5``/``F10``), mandatory ``F1`` predecessor
      ``sync_dir(commits/)`` barrier, and irrevocable ``link(2)`` CAS with ``A1``/``A2``/``F4``
      receipt-first reconciliation.
    """

    def __init__(
        self,
        *,
        path: Path,
        descriptor: StoreDescriptor,
        mount: MountInfo,
        schema_version: int | None,
        allow_qualified_shared: bool = False,
        allow_unverified_snapshot_cache: bool = False,
        freshness_qualified: bool = True,
        mount_resolver: Callable[[Path], MountInfo] | None = None,
        sync_file_fn: Callable[[Path], None] = sync_file,
        sync_dir_fn: Callable[[Path], None] = sync_dir,
        link_fn: Callable[[Path, Path], None] | None = None,
        discover_head_fn: Callable[[Path], int] | None = None,
        initial_head: int | None = None,
    ) -> None:
        self._path: Path = path
        self._descriptor: StoreDescriptor = descriptor
        self._mount: MountInfo = mount
        self._schema_version: int | None = schema_version
        self._allow_qualified_shared: bool = allow_qualified_shared
        self._allow_unverified_snapshot_cache: bool = allow_unverified_snapshot_cache
        self._freshness_qualified: bool = freshness_qualified
        self._mount_resolver: Callable[[Path], MountInfo] | None = mount_resolver
        self._sync_file_fn: Callable[[Path], None] = sync_file_fn
        self._sync_dir_fn: Callable[[Path], None] = sync_dir_fn
        self._link_fn: Callable[[Path, Path], None] = os.link if link_fn is None else link_fn
        self._discover_head_fn: Callable[[Path], int] = (
            discover_snapshot_head if discover_head_fn is None else discover_head_fn
        )
        self._cached_head: int | None = initial_head
        self._creator_pid: int = os.getpid()
        self._closed: bool = False

    @property
    def path(self) -> Path:
        return self._path

    @property
    def effective_path(self) -> Path:
        return self._path

    @property
    def relocated(self) -> bool:
        return False

    @property
    def sharing_scope(self) -> Literal["shared-local"]:
        return "shared-local"

    @property
    def descriptor(self) -> StoreDescriptor:
        return self._descriptor

    @property
    def store_id(self) -> str:
        return self._descriptor.store_id

    @property
    def engine(self) -> Literal["snapshot"]:
        return "snapshot"

    @property
    def durability(self) -> Literal["authoritative", "cache"]:
        return self._descriptor.durability

    @property
    def blobs_mode(self) -> Literal["none", "cache", "cas", "projection"]:
        return self._descriptor.blobs_mode

    @property
    def schema_version(self) -> int | None:
        return self._schema_version

    @property
    def mount(self) -> MountInfo:
        return self._mount

    @property
    def closed(self) -> bool:
        return self._closed

    def _check_handle_usable(self) -> None:
        """Enforce post-``fork()`` and closed-handle guards BEFORE touching filesystem or SQLite."""
        if os.getpid() != self._creator_pid:
            raise HandleOwnershipError(
                "SnapshotStore handle cannot be used across fork() "
                f"(creator_pid={self._creator_pid}, current_pid={os.getpid()}).",
                details={"creator_pid": self._creator_pid, "current_pid": os.getpid()},
            )
        check_process_not_forked()
        if self._closed:
            raise HandleOwnershipError("SnapshotStore handle has already been closed.")

    def _resolve_head_with_revalidation_for_read(
        self,
        *,
        use_cached_first: bool,
        discover_head_fn: Callable[[Path], int] | None = None,
    ) -> tuple[CommitManifest, Path]:
        """Resolve HEAD manifest & verified snapshot path with bounded F6 ``ENOENT`` revalidation."""
        discover = self._discover_head_fn if discover_head_fn is None else discover_head_fn
        head = (
            self._cached_head
            if (use_cached_first and self._cached_head is not None)
            else discover(self._path)
        )

        for reval in range(MAX_HEAD_REVALIDATIONS + 1):
            manifest = read_commit_manifest(
                self._path, head, expected_store_id=self._descriptor.store_id
            )
            snap_path = self._path / "snapshots" / manifest.snapshot
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(os.fspath(snap_path), flags)
            except FileNotFoundError as exc:
                if reval < MAX_HEAD_REVALIDATIONS:
                    fresh_head = discover(self._path)
                    if fresh_head > head:
                        head = fresh_head
                        self._cached_head = head
                        continue
                if not self._freshness_qualified:
                    raise IoError(
                        f"Cannot establish snapshot freshness for missing head candidate {head} "
                        f"on unqualified mount: {snap_path}"
                    ) from exc
                raise CorruptStoreError(
                    f"Missing HEAD snapshot file for generation {head}: {manifest.snapshot}"
                ) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EISDIR):
                    raise CorruptStoreError(
                        f"HEAD snapshot is not a regular non-symlink file: {snap_path}"
                    ) from exc
                raise IoError.from_os_error(exc, f"Failed opening {snap_path}: {exc}") from exc

            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise CorruptStoreError(
                        f"HEAD snapshot is not a regular non-symlink file: {snap_path}"
                    )
                if st.st_size != manifest.bytes:
                    raise CorruptStoreError(
                        f"HEAD snapshot size mismatch for {manifest.snapshot}: "
                        f"expected {manifest.bytes}, got {st.st_size}."
                    )
                header_buf = bytearray()
                while len(header_buf) < 100:
                    chunk = os.read(fd, 100 - len(header_buf))
                    if not chunk:
                        break
                    header_buf.extend(chunk)
                header = parse_sqlite_header_bytes(bytes(header_buf))
            except FsqliteError:
                raise
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed inspecting HEAD snapshot {snap_path}: {exc}"
                ) from exc
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)

            if header.application_id != APP_ID:
                raise CorruptStoreError(
                    f"HEAD snapshot {manifest.snapshot} application_id mismatch: "
                    f"expected {APP_ID}, got {header.application_id}."
                )
            if header.user_version != manifest.schema_version:
                raise CorruptStoreError(
                    f"HEAD snapshot {manifest.snapshot} header user_version {header.user_version} "
                    f"disagrees with manifest schema_version {manifest.schema_version}."
                )

            self._cached_head = head
            return manifest, snap_path

        raise CorruptStoreError(f"Exhausted head revalidations for snapshot store {self._path}.")

    # ------------------------------------------------------------------
    # 100% Read-Only Reads (A7, A13, C9, E2, F5, F6)
    # ------------------------------------------------------------------

    def _execute_read(
        self,
        fn: Callable[[ReadTx], T],
        *,
        use_cached_first: bool,
        discover_head_fn: Callable[[Path], int] | None = None,
    ) -> T:
        """Open immutable committed snapshot with ``mode=ro&immutable=1`` and guarded ``ReadTx``."""
        self._check_handle_usable()
        manifest, snap_path = self._resolve_head_with_revalidation_for_read(
            use_cached_first=use_cached_first,
            discover_head_fn=discover_head_fn,
        )

        resolved = os.path.realpath(snap_path)
        uri = f"file:{quote(resolved, safe='/')}?mode=ro&immutable=1"
        conn: sqlite3.Connection | None = None
        rtx: ReadTx | None = None
        try:
            try:
                conn = sqlite3.connect(uri, uri=True, isolation_level=None)
                _enable_defensive_mode(conn)
                conn.execute("PRAGMA query_only = ON;")
                conn.execute("BEGIN DEFERRED;")
                verify_fsqlite_meta_indexed(conn, self._descriptor)
                app_id = read_pragma_int(conn, "application_id")
                if app_id != APP_ID:
                    raise CorruptStoreError(
                        f"Snapshot {manifest.snapshot} application_id mismatch: "
                        f"expected {APP_ID}, got {app_id}."
                    )
                uv = read_pragma_int(conn, "user_version")
                if uv != manifest.schema_version:
                    raise CorruptStoreError(
                        f"Snapshot {manifest.snapshot} PRAGMA user_version {uv} disagrees with "
                        f"manifest schema_version {manifest.schema_version}."
                    )
                if self._schema_version is not None and uv > self._schema_version:
                    raise NewerSchemaError(
                        f"Store PRAGMA user_version ({uv}) exceeds handle schema_version "
                        f"ceiling ({self._schema_version}).",
                        details={"user_version": uv, "schema_version": self._schema_version},
                    )
            except (NewerSchemaError, CorruptStoreError, IoError):
                raise
            except sqlite3.Error as exc:
                if _is_sqlite_ioerr(exc):
                    raise IoError(
                        f"SQLite I/O error opening snapshot {snap_path}: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                raise CorruptStoreError(
                    f"Failed opening snapshot {snap_path}: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc

            rtx = ReadTx(conn, owner_thread=threading.get_ident())
            result = fn(rtx)

            # E2: Post-callback / pre-return transaction ownership verification.
            if rtx._invalidated or not conn.in_transaction:
                rtx._invalidated = True
                raise TransactionAbortedError(
                    "SQLite terminated the snapshot read transaction before callback returned."
                )
            return result
        finally:
            if rtx is not None:
                rtx._closed = True
            if conn is not None:
                if conn.in_transaction:
                    with contextlib.suppress(Exception):
                        conn.execute("ROLLBACK;")
                with contextlib.suppress(Exception):
                    conn.close()

    def read(
        self,
        fn: Callable[[ReadTx], T],
        *,
        _discover_head_fn: Callable[[Path], int] | None = None,
    ) -> T:
        """Execute 100% read-only callback *fn(read_tx)* against a committed snapshot generation.

        Zero writes on ``<store_dir>`` (works on ``0555``/``0444`` trees). Performs bounded
        ``F6`` revalidation if a stale cached head encounters ``ENOENT`` after offline GC.
        """
        return self._execute_read(
            fn,
            use_cached_first=False,
            discover_head_fn=_discover_head_fn,
        )

    def read_latest(
        self,
        fn: Callable[[ReadTx], T],
        *,
        _discover_head_fn: Callable[[Path], int] | None = None,
    ) -> T:
        """Execute 100% read-only callback *fn(read_tx)* against freshly discovered HEAD.

        Probes ``commits/000000000001.json`` on empty directory listing (``A7``), forward-probes
        ``H + 1`` until ``ENOENT``, and executes bounded ``F6`` revalidation on ``ENOENT``.
        """
        return self._execute_read(
            fn,
            use_cached_first=False,
            discover_head_fn=_discover_head_fn,
        )

    def _read_with_stale_head_candidate(
        self,
        fn: Callable[[ReadTx], T],
        *,
        stale_head: int,
        discover_head_fn: Callable[[Path], int] | None = None,
    ) -> T:
        """Helper executing ``read`` starting from an explicit stale cached head candidate (F6)."""
        self._cached_head = stale_head
        return self._execute_read(
            fn,
            use_cached_first=True,
            discover_head_fn=discover_head_fn,
        )

    # ------------------------------------------------------------------
    # Local Private Staging & Irrevocable CAS Write (F1, A1, A2, A9, A12, A13, C3, C5, E13, F3, F4, F5)
    # ------------------------------------------------------------------

    def write(
        self,
        fn: Callable[[Tx], T],
        *,
        _sync_file_fn: Callable[[Path], None] | None = None,
        _sync_dir_fn: Callable[[Path], None] | None = None,
        _link_fn: Callable[[Path, Path], None] | None = None,
        _commit_link_fn: Callable[[Path, Path], None] | None = None,
        _discover_head_fn: Callable[[Path], int] | None = None,
        _before_commit_link_hook: Callable[[int], None] | None = None,
        _post_link_before_sync_hook: Callable[[int], None] | None = None,
        _attempt_id_override: str | None = None,
    ) -> tuple[int, T]:
        """Execute single-invocation *fn(tx)* locally and publish via irrevocable ``link(2)`` CAS.

        Returns ``(committed_version, result)``. NEVER silently replays *fn* on
        ``WriteConflictError`` (``A12``).
        """
        self._check_handle_usable()
        do_sync_file = self._sync_file_fn if _sync_file_fn is None else _sync_file_fn
        do_sync_dir = self._sync_dir_fn if _sync_dir_fn is None else _sync_dir_fn
        do_link = self._link_fn if _link_fn is None else _link_fn
        do_commit_link = do_link if _commit_link_fn is None else _commit_link_fn
        do_discover = self._discover_head_fn if _discover_head_fn is None else _discover_head_fn

        attempt_id = new_uuidv4() if _attempt_id_override is None else _attempt_id_override

        # Step 1 & 2: Resolve parent head N (with bounded F6 ENOENT revalidation), copy
        # base snapshot into verified local private 0700 temp dir, and verify unmodified
        # base byte length and SHA-256 against parent_manifest BEFORE entering user code (C5)!
        with _private_local_staging_dir() as local_tmp_dir:
            local_db_path = local_tmp_dir / "stage.sqlite"
            parent_manifest: CommitManifest | None = None
            head = do_discover(self._path)

            for reval in range(MAX_HEAD_REVALIDATIONS + 1):
                candidate_manifest = read_commit_manifest(
                    self._path, head, expected_store_id=self._descriptor.store_id
                )
                base_snap_path = self._path / "snapshots" / candidate_manifest.snapshot
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                try:
                    src_fd = os.open(os.fspath(base_snap_path), flags)
                except FileNotFoundError as exc:
                    if reval < MAX_HEAD_REVALIDATIONS:
                        fresh_head = do_discover(self._path)
                        if fresh_head > head:
                            head = fresh_head
                            continue
                    if not self._freshness_qualified:
                        raise IoError(
                            f"Cannot establish snapshot freshness for missing base candidate {head}: "
                            f"{base_snap_path}"
                        ) from exc
                    raise CorruptStoreError(
                        f"Missing HEAD snapshot file for generation {head}: {candidate_manifest.snapshot}"
                    ) from exc
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.EISDIR):
                        raise CorruptStoreError(
                            f"Base snapshot is not a regular non-symlink file: {base_snap_path}"
                        ) from exc
                    raise IoError.from_os_error(
                        exc, f"Failed opening base snapshot {base_snap_path}: {exc}"
                    ) from exc

                try:
                    src_st = os.fstat(src_fd)
                    if not stat.S_ISREG(src_st.st_mode):
                        raise CorruptStoreError(
                            f"Base snapshot is not a regular non-symlink file: {base_snap_path}"
                        )
                    copied_sha256, copied_bytes = _copy_fd_to_exclusive_file_and_hash(
                        src_fd, local_db_path, mode=0o600
                    )
                finally:
                    with contextlib.suppress(OSError):
                        os.close(src_fd)

                # C5: Verify unmodified local private base copy byte length & full SHA-256
                # STRICTLY BEFORE opening SQLite or invoking caller callback fn!
                staged_sha256, staged_bytes = sha256_regular_file(local_db_path)
                if (
                    copied_bytes != candidate_manifest.bytes
                    or copied_sha256 != candidate_manifest.sha256
                    or staged_bytes != candidate_manifest.bytes
                    or staged_sha256 != candidate_manifest.sha256
                ):
                    raise CorruptStoreError(
                        f"Unmodified base snapshot {candidate_manifest.snapshot} checksum/size mismatch: "
                        f"expected ({candidate_manifest.bytes}, {candidate_manifest.sha256}), "
                        f"got ({staged_bytes}, {staged_sha256})."
                    )

                parent_manifest = candidate_manifest
                break

            if parent_manifest is None:  # pragma: no cover - defensive loop bound
                raise CorruptStoreError(f"Exhausted base head revalidations for {self._path}.")

            target_version = parent_manifest.version + 1
            if target_version > MAX_SNAPSHOT_VERSION:
                raise IoError(
                    f"Snapshot generation {target_version} exceeds f2.0 maximum {MAX_SNAPSHOT_VERSION}."
                )

            # Step 3: Execute mutable SQLite transaction on local private copy ONLY (A9: ZERO
            # SQLite lock calls on the store/shared mount!) via guarded single-statement Tx.
            committed = False
            new_user_version: int = parent_manifest.schema_version
            conn: sqlite3.Connection | None = None
            tx: Tx | None = None
            try:
                try:
                    conn = sqlite3.connect(os.fspath(local_db_path), isolation_level=None)
                    _enable_defensive_mode(conn)
                    jm_row = conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
                    jm = str(jm_row[0]).lower() if jm_row and jm_row[0] is not None else ""
                    if jm != "delete":
                        raise IoError(
                            f"Failed setting local snapshot staging journal_mode=DELETE (got {jm!r})."
                        )
                    conn.execute("PRAGMA foreign_keys = ON;")
                    conn.execute("PRAGMA temp_store = MEMORY;")
                    conn.execute("BEGIN IMMEDIATE;")

                    app_id = read_pragma_int(conn, "application_id")
                    if app_id != APP_ID:
                        raise CorruptStoreError(
                            f"Base snapshot {parent_manifest.snapshot} application_id mismatch: "
                            f"expected {APP_ID}, got {app_id}."
                        )
                    verify_fsqlite_meta_indexed(conn, self._descriptor)
                    base_uv = read_pragma_int(conn, "user_version")
                    if base_uv != parent_manifest.schema_version:
                        raise CorruptStoreError(
                            f"Base snapshot {parent_manifest.snapshot} PRAGMA user_version {base_uv} "
                            f"disagrees with manifest schema_version {parent_manifest.schema_version}."
                        )
                    if self._schema_version is not None and base_uv > self._schema_version:
                        raise NewerSchemaError(
                            f"Store PRAGMA user_version ({base_uv}) exceeds handle schema_version "
                            f"ceiling ({self._schema_version}).",
                            details={
                                "user_version": base_uv,
                                "schema_version": self._schema_version,
                            },
                        )
                except (NewerSchemaError, CorruptStoreError, IoError):
                    raise
                except sqlite3.Error as exc:
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error preparing local snapshot staging DB: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    if _is_sqlite_corrupt(exc):
                        raise CorruptStoreError(
                            f"SQLite corruption preparing local snapshot staging DB: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

                # Invoke fn(tx) AT MOST ONCE (A12).
                tx = Tx(conn, owner_thread=threading.get_ident())
                try:
                    result = fn(tx)
                except sqlite3.Error as exc:
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error inside snapshot write callback: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    if _is_sqlite_corrupt(exc):
                        raise CorruptStoreError(
                            f"SQLite corruption inside snapshot write callback: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

                # C3/E13: Final pre-commit transaction ownership verification BEFORE revision bump & COMMIT.
                if tx._invalidated or not conn.in_transaction:
                    tx._invalidated = True
                    raise TransactionAbortedError(
                        "SQLite terminated the write transaction before commit; zero snapshots published."
                    )
                tx._closed = True

                # Increment fsqlite_revision if present, then COMMIT with mandatory F3 rollback on error.
                try:
                    has_rev = conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_revision';"
                    ).fetchone()
                    if has_rev is not None:
                        conn.execute(
                            "UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;"
                        )
                    conn.execute("COMMIT;")
                    # E13: Record commit success IMMEDIATELY after COMMIT succeeds and BEFORE closing!
                    committed = True
                except sqlite3.Error as exc:
                    # F3: Immediately execute ROLLBACK if active (retiring/closing if unconfirmed),
                    # preserve & re-raise constraint errors distinctly, NEVER retry, publish ZERO snapshots!
                    _rollback_local_conn_or_close(conn)
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error during local snapshot COMMIT: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    if _is_sqlite_corrupt(exc):
                        raise CorruptStoreError(
                            f"SQLite corruption during local snapshot COMMIT: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

                # Post-COMMIT integrity & metadata verification before closing SQLite.
                try:
                    post_app_id = read_pragma_int(conn, "application_id")
                    if post_app_id != APP_ID:
                        raise CorruptStoreError(
                            f"Callback mutated PRAGMA application_id to {post_app_id}; expected {APP_ID}."
                        )
                    verify_fsqlite_meta_indexed(conn, self._descriptor)
                    post_jm_row = conn.execute("PRAGMA journal_mode;").fetchone()
                    post_jm = (
                        str(post_jm_row[0]).lower()
                        if post_jm_row and post_jm_row[0] is not None
                        else ""
                    )
                    if post_jm != "delete":
                        raise CorruptStoreError(
                            f"Callback changed journal_mode to {post_jm!r}; snapshot requires 'delete'."
                        )
                    run_pragma_quick_check(conn)
                    new_user_version = read_pragma_int(conn, "user_version")
                except (CorruptStoreError, IoError):
                    committed = False
                    raise
                except sqlite3.Error as exc:
                    committed = False
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error verifying committed local snapshot: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise CorruptStoreError(
                        f"Failed verifying committed local snapshot: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
            finally:
                if tx is not None:
                    tx._closed = True
                if conn is not None:
                    if not committed:
                        _rollback_local_conn_or_close(conn)
                    with contextlib.suppress(Exception):
                        conn.close()

            # E13: Gate transfer & publication strictly on recorded COMMIT success.
            if not committed:  # pragma: no cover - defensive invariant
                raise TransactionAbortedError(
                    "Local snapshot commit did not succeed; aborting publication."
                )
            _assert_no_sqlite_sidecars(local_db_path)

            # Compute exact SHA-256 and byte length of closed local SQLite file.
            new_sha256, new_bytes = sha256_regular_file(local_db_path)

            # Step 4: Transfer closed private SQLite file to destination snapshots/.tmp-<attempt>.sqlite,
            # verify SHA-256, sync_file, create-only link -> snapshots/<N+1>-<attempt>.sqlite,
            # sync_dir(snapshots/), unlink temp.
            snapshot_name = f"{target_version:012d}-{attempt_id}.sqlite"
            snapshots_dir = self._path / "snapshots"
            final_snap_path = _transfer_and_publish_snapshot_payload(
                local_db_path,
                snapshots_dir=snapshots_dir,
                attempt_id=attempt_id,
                snapshot_name=snapshot_name,
                expected_sha256=new_sha256,
                expected_bytes=new_bytes,
                sync_file_fn=do_sync_file,
                sync_dir_fn=do_sync_dir,
                link_fn=do_link,
            )

        # Step 5: Stage commit manifest & execute MANDATORY PREDECESSOR DURABILITY BARRIER (F1)!
        commits_dir = self._path / "commits"
        tmp_manifest_path = commits_dir / f".tmp-{attempt_id}.json"
        target_manifest_path = commits_dir / f"{target_version:012d}.json"

        manifest_obj = CommitManifest(
            version=target_version,
            attempt_id=attempt_id,
            snapshot=snapshot_name,
            parent_snapshot=parent_manifest.snapshot,
            store_id=self._descriptor.store_id,
            schema_version=new_user_version,
            sha256=new_sha256,
            bytes=new_bytes,
            created_at=utc_now_iso(),
            writer_id=_make_writer_id(attempt_id),
        )
        manifest_bytes = canonical_json_bytes(manifest_obj.to_dict())

        try:
            write_file_exclusive_and_sync(tmp_manifest_path, manifest_bytes, mode=0o600)
        except Exception:
            with contextlib.suppress(OSError):
                os.unlink(tmp_manifest_path)
            with contextlib.suppress(OSError):
                os.unlink(final_snap_path)
            raise

        # F1: Mandatory predecessor durability barrier sync_dir(commits/) for validated parent N
        # STRICTLY BEFORE calling link() on commits/<N+1>.json!
        try:
            do_sync_dir(commits_dir)
        except Exception as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp_manifest_path)
            with contextlib.suppress(OSError):
                os.unlink(final_snap_path)
            if isinstance(exc, IoError):
                raise
            if isinstance(exc, OSError):
                raise IoError.from_os_error(
                    exc,
                    f"Predecessor durability sync_dir(commits/) failed for parent {parent_manifest.version}: {exc}",
                ) from exc
            raise IoError(
                f"Predecessor durability sync_dir(commits/) failed for parent {parent_manifest.version}: {exc}"
            ) from exc

        if _before_commit_link_hook is not None:
            _before_commit_link_hook(target_version)

        # Step 6: Irrevocable slot publication via link(2) & receipt-first reconciliation (A1, A2, F4).
        outcome, winning_manifest = _reconcile_commit_slot_publication(
            store_dir=self._path,
            target_version=target_version,
            expected_store_id=self._descriptor.store_id,
            attempt_id=attempt_id,
            snapshot_name=snapshot_name,
            tmp_manifest_path=tmp_manifest_path,
            target_manifest_path=target_manifest_path,
            staged_snapshot_path=final_snap_path,
            sync_dir_fn=do_sync_dir,
            link_fn=do_commit_link,
            post_link_before_sync_hook=_post_link_before_sync_hook,
        )

        if outcome == "won":
            self._cached_head = max(self._cached_head or 0, target_version)
            return (target_version, result)

        # Proven distinct foreign winner -> raise WriteConflictError (A12: never replay inside write()).
        winner_attempt = winning_manifest.attempt_id if winning_manifest is not None else None
        raise WriteConflictError(
            f"Concurrent writer committed generation {target_version}; attempt {attempt_id} lost CAS race.",
            details={
                "version": target_version,
                "attempt_id": attempt_id,
                "winning_attempt_id": winner_attempt,
            },
        )

    def write_retryable(
        self,
        fn: Callable[[Tx], T],
        *,
        max_retries: int = DEFAULT_SNAPSHOT_WRITE_RETRY_MAX,
    ) -> tuple[int, T]:
        """Opt-in replay-safe write retrying ONLY ``WriteConflictError`` (A12, F3).

        NEVER retries ``CommitOutcomeUnknownError``, SQLite constraint errors (``F3``),
        ``TransactionAbortedError`` (``C3``), ``CorruptStoreError`` (``C5``), or
        ``NewerSchemaError`` (``A13``).
        """
        self._check_handle_usable()
        if not is_exact_int(max_retries) or max_retries < 0:
            raise InvalidArgumentError(
                f"max_retries must be a non-negative integer, got {max_retries!r}."
            )

        attempt = 0
        while True:
            try:
                return self.write(fn)
            except WriteConflictError:
                if attempt >= max_retries:
                    raise
                cap_ms = min(
                    DEFAULT_WRITE_ACQUIRE_CAP_MS,
                    DEFAULT_WRITE_ACQUIRE_BASE_MS * (2 ** min(attempt, 10)),
                )
                sleep_s = random.uniform(0.0, cap_ms / 1000.0)
                attempt += 1
                if sleep_s > 0:
                    time.sleep(sleep_s)

    # ------------------------------------------------------------------
    # Metadata, Maintenance, Export, & Teardown
    # ------------------------------------------------------------------

    def revision(self) -> tuple[str, int]:
        """Return ``(store_id, head_version)`` from freshly discovered HEAD."""
        self._check_handle_usable()
        head = self._discover_head_fn(self._path)
        self._cached_head = head
        return (self._descriptor.store_id, head)

    def gc(
        self,
        *,
        dry_run: bool = True,
        quiescent: bool = False,
        retain: int = 2,
        lock_timeout_ms: int = DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
    ) -> dict[str, Any]:
        """Run unified 4-phase preview or quiescent destructive GC (keyword-only, F2)."""
        self._check_handle_usable()
        return gc_store(
            self._path,
            dry_run=dry_run,
            quiescent=quiescent,
            retain=retain,
            lock_timeout_ms=lock_timeout_ms,
            allow_qualified_shared=self._allow_qualified_shared,
            mount_resolver=self._mount_resolver,
            sync_dir_fn=self._sync_dir_fn,
        )

    def seal(
        self,
        dest: Path | str,
        *,
        sync_file_fn: Callable[[Path], None] | None = None,
        sync_dir_fn: Callable[[Path], None] | None = None,
    ) -> SealResult:
        """Export a standalone ``0600`` ``DELETE``-journal SQLite database to *dest* via ``seal_store()``."""
        self._check_handle_usable()
        envelope = seal_store(
            self._path,
            dest,
            mount_resolver=self._mount_resolver,
            freshness_qualified=self._freshness_qualified,
            sync_file_fn=self._sync_file_fn if sync_file_fn is None else sync_file_fn,
            sync_dir_fn=self._sync_dir_fn if sync_dir_fn is None else sync_dir_fn,
        )
        s = envelope["seal"]
        return SealResult(
            dest=str(s["dest"]),
            export_scope="database-only",
            has_external_blobs=bool(s["has_external_blobs"]),
            bytes=int(s["bytes"]),
            foreign_key_violations=int(s["foreign_key_violations"]),
            warnings=tuple(s["warnings"]),
        )

    def close(self) -> None:
        """Close this ``SnapshotStore`` handle safely."""
        if os.getpid() != self._creator_pid:
            raise HandleOwnershipError(
                "SnapshotStore.close() cannot be called in a forked child process.",
                details={"creator_pid": self._creator_pid, "current_pid": os.getpid()},
            )
        check_process_not_forked()
        self._closed = True

    def __enter__(self) -> SnapshotStore:
        self._check_handle_usable()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Initialization, Crash Recovery (Branch A & Branch B), & Open Entry Points
# ---------------------------------------------------------------------------


def _validate_snapshot_init_options(
    *,
    durability: str,
    blobs_mode: str,
    schema_version: int | None,
    init_lock_timeout_ms: int,
) -> tuple[Literal["authoritative", "cache"], Literal["none", "cache", "cas", "projection"]]:
    if not isinstance(durability, str) or durability not in VALID_DURABILITIES:
        raise InvalidArgumentError(
            f"Invalid durability {durability!r}; expected 'authoritative' or 'cache'."
        )
    if not isinstance(blobs_mode, str) or blobs_mode not in VALID_BLOBS_MODES:
        raise InvalidArgumentError(
            f"Invalid blobs_mode {blobs_mode!r}; expected one of {sorted(VALID_BLOBS_MODES)}."
        )
    # E12: Forbidden cross-field combination must fail closed BEFORE any filesystem I/O.
    if durability == "cache" and blobs_mode == "cas":
        raise InvalidArgumentError(
            "Invalid f2.0 option combination: durability='cache' cannot be paired with blobs_mode='cas'."
        )
    if schema_version is not None and (
        not is_exact_int(schema_version) or not (INT32_MIN <= schema_version <= INT32_MAX)
    ):
        raise InvalidArgumentError(
            f"schema_version must be a 32-bit signed integer or None, got {schema_version!r}."
        )
    if not is_exact_int(init_lock_timeout_ms) or init_lock_timeout_ms < 0:
        raise InvalidArgumentError(
            f"init_lock_timeout_ms must be a non-negative integer, got {init_lock_timeout_ms!r}."
        )
    return (durability, blobs_mode)  # type: ignore[return-value]


def _check_snapshot_mount_admission(
    mount_info: MountInfo,
    *,
    durability: Literal["authoritative", "cache"],
    allow_qualified_shared: bool,
    allow_unverified_snapshot_cache: bool,
) -> None:
    if not admit_mount(
        mount_info,
        engine="snapshot",
        durability=durability,
        allow_qualified_shared=allow_qualified_shared,
        allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
    ):
        raise NonLocalMountError(
            f"Mount {mount_info.mount_point!r} (fstype={mount_info.fstype!r}, "
            f"local_locks={mount_info.local_locks}, persistent={mount_info.persistent}) "
            f"cannot admit snapshot store with durability={durability!r}."
        )


def _create_gen1_local_database(
    local_db_path: Path,
    *,
    intent: InitIntent,
) -> int:
    """Build generation-1 SQLite database inside local private staging dir and close cleanly.

    Returns the committed ``PRAGMA user_version``.
    """
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(local_db_path), flags, 0o600)
        os.close(fd)
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed pre-creating generation-1 staging DB {local_db_path}: {exc}"
        ) from exc

    conn = sqlite3.connect(os.fspath(local_db_path), isolation_level=None)
    try:
        _enable_defensive_mode(conn)
        jm_row = conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
        jm = str(jm_row[0]).lower() if jm_row and jm_row[0] is not None else ""
        if jm != "delete":
            raise IoError(f"Failed setting journal_mode=DELETE for generation 1 (got {jm!r}).")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute(f"PRAGMA application_id = {APP_ID};")
        if intent.schema_version is not None:
            conn.execute(f"PRAGMA user_version = {intent.schema_version};")

        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(_FSQLITE_META_DDL)
            conn.executemany(
                "INSERT INTO fsqlite_meta (key, value) VALUES (?, ?);",
                [
                    ("format", FORMAT_VERSION),
                    ("store_id", intent.store_id),
                    ("engine", "snapshot"),
                    ("blobs_mode", intent.blobs_mode),
                ],
            )
            conn.execute(_FSQLITE_REVISION_DDL)
            conn.execute(
                "INSERT INTO fsqlite_revision (id, epoch, revision, vacuum_state) VALUES (1, ?, 0, 0);",
                (new_uuidv4(),),
            )
            if intent.blobs_mode == "cas":
                conn.execute(_FSQLITE_BLOB_REFS_DDL)
            conn.execute(FSQLITE_INBOX_APPLIED_DDL)
            conn.execute("COMMIT;")
        except Exception:
            _rollback_local_conn_or_close(conn)
            raise

        run_pragma_quick_check(conn)
        return read_pragma_int(conn, "user_version")
    except (CorruptStoreError, IoError):
        raise
    except sqlite3.Error as exc:
        raise IoError(
            f"Failed initializing generation-1 snapshot database {local_db_path}: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc
    finally:
        with contextlib.suppress(Exception):
            conn.close()


def _adopt_gen1_baseline(
    store_dir: Path,
    *,
    intent: InitIntent,
    sync_file_fn: Callable[[Path], None],
    sync_dir_fn: Callable[[Path], None],
) -> None:
    """Branch A adoption of existing ``commits/000000000001.json`` (D2, F4)."""
    commits_dir = store_dir / "commits"
    snapshots_dir = store_dir / "snapshots"
    gen1_path = commits_dir / "000000000001.json"

    try:
        raw, _ = read_bounded_regular_file(gen1_path, max_bytes=MAX_MANIFEST_BYTES)
    except FileNotFoundError as exc:
        raise CorruptStoreError(f"Missing generation-1 commit receipt: {gen1_path}") from exc
    except (NonRegularFileError, StrictJsonError) as exc:
        raise CorruptStoreError(f"Invalid generation-1 commit receipt {gen1_path}: {exc}") from exc

    manifest = validate_commit_receipt(
        raw,
        expected_version=1,
        expected_store_id=intent.store_id,
    )
    if manifest.parent_snapshot is not None:
        raise CorruptStoreError(
            f"Generation-1 receipt must have parent_snapshot=null, got {manifest.parent_snapshot!r}."
        )

    snap_path = snapshots_dir / manifest.snapshot
    try:
        actual_sha256, actual_bytes = sha256_regular_file(snap_path)
    except FileNotFoundError as exc:
        raise CorruptStoreError(
            f"Missing generation-1 snapshot file referenced by receipt: {snap_path}"
        ) from exc

    if actual_bytes != manifest.bytes or actual_sha256 != manifest.sha256:
        raise CorruptStoreError(
            f"Adopted generation-1 snapshot {manifest.snapshot} checksum/size mismatch: "
            f"expected ({manifest.bytes}, {manifest.sha256}), got ({actual_bytes}, {actual_sha256})."
        )

    header = read_sqlite_header_readonly(snap_path)
    if header.application_id != APP_ID:
        raise CorruptStoreError(
            f"Adopted generation-1 snapshot application_id mismatch: "
            f"expected {APP_ID}, got {header.application_id}."
        )
    if header.user_version != manifest.schema_version:
        raise CorruptStoreError(
            f"Adopted generation-1 snapshot header user_version {header.user_version} disagrees "
            f"with manifest schema_version {manifest.schema_version}."
        )

    expected_desc = StoreDescriptor(
        format="f2.0",
        store_id=intent.store_id,
        engine="snapshot",
        durability=intent.durability,
        blobs_mode=intent.blobs_mode,
        app_id=APP_ID,
        created_at=intent.created_at,
    )
    with open_frozen_snapshot_readonly(snap_path) as conn:
        verify_fsqlite_meta_indexed(conn, expected_desc)
        uv = read_pragma_int(conn, "user_version")
        if uv != manifest.schema_version:
            raise CorruptStoreError(
                f"Adopted generation-1 snapshot PRAGMA user_version {uv} disagrees with "
                f"manifest schema_version {manifest.schema_version}."
            )
        if intent.schema_version is not None and uv != intent.schema_version:
            raise CorruptStoreError(
                f"Adopted generation-1 snapshot PRAGMA user_version {uv} disagrees with "
                f"init.intent.json schema_version {intent.schema_version}."
            )
        run_pragma_quick_check(conn)
        if intent.blobs_mode == "cas":
            validate_blob_refs_table(conn)

    # D2: Unconditional durability barriers BEFORE proceeding to Step 5 (fsqlite.json).
    sync_file_fn(snap_path)
    sync_dir_fn(snapshots_dir)
    sync_dir_fn(commits_dir)


def _adopt_init_intent_snapshot(
    store_dir: Path,
    *,
    durability: Literal["authoritative", "cache"],
    blobs_mode: Literal["none", "cache", "cas", "projection"],
    schema_version: int | None,
    exist_ok: bool,
    sync_dir_fn: Callable[[Path], None],
) -> InitIntent:
    """Strictly parse existing ``init.intent.json``, verify compatibility, and execute ``sync_dir`` (E3)."""
    intent_path = store_dir / "init.intent.json"
    try:
        raw, _ = read_bounded_regular_file(intent_path, max_bytes=MAX_INTENT_BYTES)
    except (NonRegularFileError, StrictJsonError) as exc:
        raise CorruptStoreError(f"Invalid init.intent.json at {intent_path}: {exc}") from exc
    intent = parse_init_intent_bytes(raw)

    if not exist_ok:
        raise StoreAlreadyExistsError(
            f"Store initialization is already in progress at {store_dir} (init.intent.json present)."
        )

    if (
        intent.engine != "snapshot"
        or intent.durability != durability
        or intent.blobs_mode != blobs_mode
        or intent.app_id != APP_ID
        or intent.schema_version != schema_version
    ):
        raise StoreConfigConflictError(
            "Requested options conflict with existing init.intent.json "
            f"(intent: engine={intent.engine!r}, durability={intent.durability!r}, "
            f"blobs_mode={intent.blobs_mode!r}, schema_version={intent.schema_version!r}; "
            f"requested: engine='snapshot', durability={durability!r}, blobs_mode={blobs_mode!r}, "
            f"schema_version={schema_version!r})."
        )

    # E3: Mandatory sync_dir(<store_dir>) IMMEDIATELY upon adopting existing intent BEFORE any payload write!
    sync_dir_fn(store_dir)
    return intent


def _load_or_publish_init_intent_snapshot(
    store_dir: Path,
    *,
    durability: Literal["authoritative", "cache"],
    blobs_mode: Literal["none", "cache", "cas", "projection"],
    schema_version: int | None,
    exist_ok: bool,
    sync_dir_fn: Callable[[Path], None],
    link_fn: Callable[[Path, Path], None] | None,
) -> InitIntent:
    """Inspect or publish immutable ``<store_dir>/init.intent.json`` via F9 create-only ``link()``."""
    intent_path = store_dir / "init.intent.json"
    if os.path.lexists(intent_path):
        return _adopt_init_intent_snapshot(
            store_dir,
            durability=durability,
            blobs_mode=blobs_mode,
            schema_version=schema_version,
            exist_ok=exist_ok,
            sync_dir_fn=sync_dir_fn,
        )

    if _has_orphaned_baseline_artifacts(store_dir):
        if not exist_ok:
            raise StoreAlreadyExistsError(
                f"Pre-existing baseline artifacts found in {store_dir} without fsqlite.json."
            )
        raise CorruptStoreError(
            f"Orphaned baseline artifacts found in {store_dir} without fsqlite.json or init.intent.json."
        )

    fresh_intent = InitIntent(
        format="f2.0",
        store_id=new_uuidv4(),
        engine="snapshot",
        durability=durability,
        blobs_mode=blobs_mode,
        app_id=APP_ID,
        schema_version=schema_version,
        attempt_id=new_uuidv4(),
        created_at=utc_now_iso(),
    )
    intent_bytes = canonical_json_bytes(fresh_intent.to_dict())
    linked, _ = canonical_publish_create_only(
        store_dir,
        "init.intent.json",
        intent_bytes,
        temp_prefix="init.intent.json.tmp",
        mode=0o600,
        unlink_tmp_on_eexist=True,
        sync_dir_fn=sync_dir_fn,
        link_fn=link_fn,
    )
    if linked:
        return fresh_intent
    return _adopt_init_intent_snapshot(
        store_dir,
        durability=durability,
        blobs_mode=blobs_mode,
        schema_version=schema_version,
        exist_ok=exist_ok,
        sync_dir_fn=sync_dir_fn,
    )


def _adopt_published_snapshot_store_for_init(
    store_dir: Path,
    *,
    durability: Literal["authoritative", "cache"],
    blobs_mode: Literal["none", "cache", "cas", "projection"],
    schema_version: int | None,
    exist_ok: bool,
    allow_qualified_shared: bool,
    allow_unverified_snapshot_cache: bool,
    freshness_qualified: bool,
    mount_info: MountInfo,
    mount_resolver: Callable[[Path], MountInfo] | None,
    sync_file_fn: Callable[[Path], None],
    sync_dir_fn: Callable[[Path], None],
    link_fn: Callable[[Path, Path], None] | None,
    discover_head_fn: Callable[[Path], int] | None,
) -> SnapshotStore:
    """Step 1 handler when ``fsqlite.json`` already exists on disk (B2, A4, D2, E8)."""
    if not exist_ok:
        raise StoreAlreadyExistsError(f"Store already exists at {store_dir}.")

    descriptor = read_store_descriptor(store_dir)
    if (
        descriptor.engine != "snapshot"
        or descriptor.durability != durability
        or descriptor.blobs_mode != blobs_mode
        or descriptor.app_id != APP_ID
    ):
        raise StoreConfigConflictError(
            "Requested options conflict with existing fsqlite.json descriptor "
            f"(existing: engine={descriptor.engine!r}, durability={descriptor.durability!r}, "
            f"blobs_mode={descriptor.blobs_mode!r}; requested: engine='snapshot', "
            f"durability={durability!r}, blobs_mode={blobs_mode!r})."
        )

    discover = discover_snapshot_head if discover_head_fn is None else discover_head_fn
    head = discover(store_dir)
    head_manifest: CommitManifest | None = None
    head_snap_path: Path | None = None

    for reval in range(MAX_HEAD_REVALIDATIONS + 1):
        # Verify gap-free receipts 1..head WITHOUT requiring legally reclaimed historical snapshots < head (E8).
        manifests = load_verified_receipt_chain(
            store_dir, head, expected_store_id=descriptor.store_id
        )
        candidate = manifests[head]
        snap_path = store_dir / "snapshots" / candidate.snapshot
        try:
            actual_sha256, actual_bytes = sha256_regular_file(snap_path)
        except FileNotFoundError as exc:
            if reval < MAX_HEAD_REVALIDATIONS:
                fresh_head = discover(store_dir)
                if fresh_head > head:
                    head = fresh_head
                    continue
            if not freshness_qualified:
                raise IoError(
                    f"Cannot establish snapshot freshness for missing HEAD candidate {head}: {snap_path}"
                ) from exc
            raise CorruptStoreError(
                f"Missing HEAD snapshot file for generation {head}: {candidate.snapshot}"
            ) from exc

        if actual_bytes != candidate.bytes or actual_sha256 != candidate.sha256:
            raise CorruptStoreError(
                f"HEAD snapshot {candidate.snapshot} checksum/size mismatch: "
                f"expected ({candidate.bytes}, {candidate.sha256}), "
                f"got ({actual_bytes}, {actual_sha256})."
            )
        head_manifest = candidate
        head_snap_path = snap_path
        break

    assert head_manifest is not None
    assert head_snap_path is not None

    header = read_sqlite_header_readonly(head_snap_path)
    if header.application_id != APP_ID:
        raise CorruptStoreError(
            f"HEAD snapshot application_id mismatch: expected {APP_ID}, got {header.application_id}."
        )
    if header.user_version != head_manifest.schema_version:
        raise CorruptStoreError(
            f"HEAD snapshot header user_version {header.user_version} disagrees with "
            f"manifest schema_version {head_manifest.schema_version}."
        )

    with open_frozen_snapshot_readonly(head_snap_path) as conn:
        verify_fsqlite_meta_indexed(conn, descriptor)
        uv = read_pragma_int(conn, "user_version")
        if uv != head_manifest.schema_version:
            raise CorruptStoreError(
                f"HEAD snapshot PRAGMA user_version {uv} disagrees with "
                f"manifest schema_version {head_manifest.schema_version}."
            )
        if descriptor.blobs_mode == "cas":
            validate_blob_refs_table(conn)
        # A4: Verify HEAD snapshot user_version <= schema_version ceiling!
        if schema_version is not None and uv > schema_version:
            raise NewerSchemaError(
                f"Store PRAGMA user_version ({uv}) exceeds handle schema_version "
                f"ceiling ({schema_version}).",
                details={"user_version": uv, "schema_version": schema_version},
            )

    # D2: Mandatory adoption durability barriers BEFORE returning success!
    sync_dir_fn(store_dir / "snapshots")
    sync_dir_fn(store_dir / "commits")
    sync_dir_fn(store_dir)

    return SnapshotStore(
        path=store_dir,
        descriptor=descriptor,
        mount=mount_info,
        schema_version=schema_version,
        allow_qualified_shared=allow_qualified_shared,
        allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
        freshness_qualified=freshness_qualified,
        mount_resolver=mount_resolver,
        sync_file_fn=sync_file_fn,
        sync_dir_fn=sync_dir_fn,
        link_fn=link_fn,
        discover_head_fn=discover_head_fn,
        initial_head=head,
    )


def init_snapshot_store(
    path: Path | str,
    *,
    durability: str = "authoritative",
    blobs_mode: str = "none",
    schema_version: int | None = 0,
    allow_qualified_shared: bool = False,
    allow_unverified_snapshot_cache: bool = False,
    freshness_qualified: bool = True,
    exist_ok: bool = False,
    init_lock_timeout_ms: int = DEFAULT_INIT_LOCK_TIMEOUT_MS,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sync_file_fn: Callable[[Path], None] = sync_file,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
    link_fn: Callable[[Path, Path], None] | None = None,
    discover_head_fn: Callable[[Path], int] | None = None,
    _gen1_link_fn: Callable[[Path, Path], None] | None = None,
    _gen1_attempt_id_override: str | None = None,
) -> SnapshotStore:
    """Initialize (or compatibly adopt when ``exist_ok=True``) an f2.0 ``snapshot`` store.

    Enforces:
    - Pre-lock post-``fork()`` guard
    - Pre-step rejection of ``durability="cache"`` + ``blobs_mode="cas"`` (``E12``)
    - Mount admission (local persistent, volatile cache, qualified shared with
      ``allow_qualified_shared=True``, failing closed on unknown/volatile authoritative)
    - Advisory ``locks/init.lock/`` with immediate post-lock ``fsqlite.json`` re-check (``B2``)
    - Immutable ``init.intent.json`` F9 publication and adoption ``sync_dir`` barrier (``E3``, ``F9``)
    - Pre-creation of ``commits/``, ``snapshots/``, ``snapshots/.trash/``, ``locks/``, ``inbox/``,
      and ``blobs/`` subdirs (``B5``)
    - Branch A adoption (``D2``) & Branch B fresh-UUID rebuild with zero foreign deletion (``E1``)
      and receipt-first ``EEXIST`` reconciliation (``D1``, ``F4``, ``A3``)
    - ``fsqlite.json`` published strictly LAST via F9 ``link()``, then ``init.intent.json`` unlink
    """
    check_process_not_forked()

    dur, bmode = _validate_snapshot_init_options(
        durability=durability,
        blobs_mode=blobs_mode,
        schema_version=schema_version,
        init_lock_timeout_ms=init_lock_timeout_ms,
    )

    store_dir = Path(path)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver
    req_mount = resolve_fn(store_dir)
    _check_snapshot_mount_admission(
        req_mount,
        durability=dur,
        allow_qualified_shared=allow_qualified_shared,
        allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
    )

    # Step 1: Fast pre-check for existing fsqlite.json before taking init lock.
    desc_path = store_dir / "fsqlite.json"
    if os.path.lexists(desc_path):
        return _adopt_published_snapshot_store_for_init(
            store_dir,
            durability=dur,
            blobs_mode=bmode,
            schema_version=schema_version,
            exist_ok=exist_ok,
            allow_qualified_shared=allow_qualified_shared,
            allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
            freshness_qualified=freshness_qualified,
            mount_info=req_mount,
            mount_resolver=mount_resolver,
            sync_file_fn=sync_file_fn,
            sync_dir_fn=sync_dir_fn,
            link_fn=link_fn,
            discover_head_fn=discover_head_fn,
        )

    # Step 2: Ensure <store_dir> (0700) and acquire advisory locks/init.lock/.
    _ensure_dir_tree_0700(store_dir, sync_dir_fn=sync_dir_fn)
    init_lock = DirLock(
        store_dir / "locks",
        "init",
        local_locks=req_mount.local_locks,
        timeout_ms=init_lock_timeout_ms,
        purpose="init",
        sync_dir_fn=sync_dir_fn,
    )

    do_link: Callable[[Path, Path], None] = os.link if link_fn is None else link_fn
    do_gen1_link: Callable[[Path, Path], None] = do_link if _gen1_link_fn is None else _gen1_link_fn
    adopted_after_lock = False

    with init_lock:
        # B2: Mandatory immediate post-lock re-check of fsqlite.json.
        if os.path.lexists(desc_path):
            adopted_after_lock = True
        else:
            intent = _load_or_publish_init_intent_snapshot(
                store_dir,
                durability=dur,
                blobs_mode=bmode,
                schema_version=schema_version,
                exist_ok=exist_ok,
                sync_dir_fn=sync_dir_fn,
                link_fn=link_fn,
            )

            # Pre-create required directories (including blobs/ when cas or cache).
            _precreate_snapshot_subdirs(store_dir, intent.blobs_mode, sync_dir_fn=sync_dir_fn)

            commits_dir = store_dir / "commits"
            snapshots_dir = store_dir / "snapshots"
            gen1_receipt_path = commits_dir / "000000000001.json"

            if os.path.lexists(gen1_receipt_path):
                # Branch A: Generation 1 receipt already exists -> verify & sync barriers (D2).
                _adopt_gen1_baseline(
                    store_dir,
                    intent=intent,
                    sync_file_fn=sync_file_fn,
                    sync_dir_fn=sync_dir_fn,
                )
            else:
                # Branch B (E1): NEVER delete pre-existing foreign snapshot or staging files!
                # Always generate a fresh UUIDv4 attempt_id and build gen 1 locally.
                my_attempt_id = (
                    new_uuidv4() if _gen1_attempt_id_override is None else _gen1_attempt_id_override
                )
                my_snapshot = f"000000000001-{my_attempt_id}.sqlite"

                with _private_local_staging_dir() as local_tmp_dir:
                    local_db_path = local_tmp_dir / "gen1.sqlite"
                    actual_uv = _create_gen1_local_database(local_db_path, intent=intent)
                    _assert_no_sqlite_sidecars(local_db_path)
                    gen1_sha256, gen1_bytes = sha256_regular_file(local_db_path)

                    final_snap_path = _transfer_and_publish_snapshot_payload(
                        local_db_path,
                        snapshots_dir=snapshots_dir,
                        attempt_id=my_attempt_id,
                        snapshot_name=my_snapshot,
                        expected_sha256=gen1_sha256,
                        expected_bytes=gen1_bytes,
                        sync_file_fn=sync_file_fn,
                        sync_dir_fn=sync_dir_fn,
                        link_fn=do_link,
                    )

                tmp_manifest_path = commits_dir / f".tmp-{my_attempt_id}.json"
                gen1_manifest = CommitManifest(
                    version=1,
                    attempt_id=my_attempt_id,
                    snapshot=my_snapshot,
                    parent_snapshot=None,
                    store_id=intent.store_id,
                    schema_version=actual_uv,
                    sha256=gen1_sha256,
                    bytes=gen1_bytes,
                    created_at=utc_now_iso(),
                    writer_id=_make_writer_id(my_attempt_id),
                )
                write_file_exclusive_and_sync(
                    tmp_manifest_path,
                    canonical_json_bytes(gen1_manifest.to_dict()),
                    mode=0o600,
                )

                outcome, _winning = _reconcile_commit_slot_publication(
                    store_dir=store_dir,
                    target_version=1,
                    expected_store_id=intent.store_id,
                    attempt_id=my_attempt_id,
                    snapshot_name=my_snapshot,
                    tmp_manifest_path=tmp_manifest_path,
                    target_manifest_path=gen1_receipt_path,
                    staged_snapshot_path=final_snap_path,
                    sync_dir_fn=sync_dir_fn,
                    link_fn=do_gen1_link,
                )
                if outcome == "foreign_win":
                    if os.path.lexists(desc_path):
                        adopted_after_lock = True
                    elif not exist_ok:
                        raise StoreAlreadyExistsError(
                            f"Concurrent initializer already published generation 1 at {store_dir}."
                        )
                    else:
                        _adopt_gen1_baseline(
                            store_dir,
                            intent=intent,
                            sync_file_fn=sync_file_fn,
                            sync_dir_fn=sync_dir_fn,
                        )

            # Step 5: Publish fsqlite.json strictly LAST via F9 create-only link().
            if not adopted_after_lock:
                descriptor = StoreDescriptor(
                    format="f2.0",
                    store_id=intent.store_id,
                    engine="snapshot",
                    durability=intent.durability,
                    blobs_mode=intent.blobs_mode,
                    app_id=APP_ID,
                    created_at=intent.created_at,
                )
                desc_bytes = canonical_json_bytes(descriptor.to_dict())
                linked_desc, _ = canonical_publish_create_only(
                    store_dir,
                    "fsqlite.json",
                    desc_bytes,
                    temp_prefix="fsqlite.json.tmp",
                    mode=0o600,
                    unlink_tmp_on_eexist=True,
                    sync_dir_fn=sync_dir_fn,
                    link_fn=link_fn,
                )
                if linked_desc:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(store_dir / "init.intent.json")
                    sync_dir_fn(store_dir)
                else:
                    sync_dir_fn(store_dir)
                    read_store_descriptor(store_dir)
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(store_dir / "init.intent.json")
                    sync_dir_fn(store_dir)
                    adopted_after_lock = True

    if adopted_after_lock:
        return _adopt_published_snapshot_store_for_init(
            store_dir,
            durability=dur,
            blobs_mode=bmode,
            schema_version=schema_version,
            exist_ok=exist_ok,
            allow_qualified_shared=allow_qualified_shared,
            allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
            freshness_qualified=freshness_qualified,
            mount_info=req_mount,
            mount_resolver=mount_resolver,
            sync_file_fn=sync_file_fn,
            sync_dir_fn=sync_dir_fn,
            link_fn=link_fn,
            discover_head_fn=discover_head_fn,
        )

    final_descriptor = read_store_descriptor(store_dir)
    discover = discover_snapshot_head if discover_head_fn is None else discover_head_fn
    head = discover(store_dir)
    return SnapshotStore(
        path=store_dir,
        descriptor=final_descriptor,
        mount=req_mount,
        schema_version=schema_version,
        allow_qualified_shared=allow_qualified_shared,
        allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
        freshness_qualified=freshness_qualified,
        mount_resolver=mount_resolver,
        sync_file_fn=sync_file_fn,
        sync_dir_fn=sync_dir_fn,
        link_fn=link_fn,
        discover_head_fn=discover_head_fn,
        initial_head=head,
    )


def open_snapshot_store(
    path: Path | str,
    *,
    schema_version: int | None = None,
    allow_qualified_shared: bool = False,
    allow_unverified_snapshot_cache: bool = False,
    freshness_qualified: bool = True,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sync_file_fn: Callable[[Path], None] = sync_file,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
    link_fn: Callable[[Path, Path], None] | None = None,
    discover_head_fn: Callable[[Path], int] | None = None,
) -> SnapshotStore:
    """Open an existing f2.0 ``snapshot`` store strictly read-only without upgrading format or schema."""
    check_process_not_forked()
    if schema_version is not None and (
        not is_exact_int(schema_version) or not (INT32_MIN <= schema_version <= INT32_MAX)
    ):
        raise InvalidArgumentError(
            f"schema_version must be a 32-bit signed integer or None, got {schema_version!r}."
        )

    store_dir = Path(path)
    descriptor = read_store_descriptor(store_dir)
    if descriptor.engine != "snapshot":
        raise StoreConfigConflictError(
            f"Expected snapshot store at {store_dir}, found engine={descriptor.engine!r}."
        )

    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver
    mount_info = resolve_fn(store_dir)
    _check_snapshot_mount_admission(
        mount_info,
        durability=descriptor.durability,
        allow_qualified_shared=allow_qualified_shared,
        allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
    )

    store = SnapshotStore(
        path=store_dir,
        descriptor=descriptor,
        mount=mount_info,
        schema_version=schema_version,
        allow_qualified_shared=allow_qualified_shared,
        allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
        freshness_qualified=freshness_qualified,
        mount_resolver=mount_resolver,
        sync_file_fn=sync_file_fn,
        sync_dir_fn=sync_dir_fn,
        link_fn=link_fn,
        discover_head_fn=discover_head_fn,
    )

    # Structural read-only verification on open (ZERO writes, works on 0555/0444 trees, enforces A13 & F6).
    manifest, snap_path = store._resolve_head_with_revalidation_for_read(use_cached_first=False)
    with open_frozen_snapshot_readonly(snap_path) as conn:
        verify_fsqlite_meta_indexed(conn, descriptor)
        app_id = read_pragma_int(conn, "application_id")
        if app_id != APP_ID:
            raise CorruptStoreError(
                f"HEAD snapshot {manifest.snapshot} application_id mismatch: "
                f"expected {APP_ID}, got {app_id}."
            )
        uv = read_pragma_int(conn, "user_version")
        if uv != manifest.schema_version:
            raise CorruptStoreError(
                f"HEAD snapshot {manifest.snapshot} PRAGMA user_version {uv} disagrees with "
                f"manifest schema_version {manifest.schema_version}."
            )
        if schema_version is not None and uv > schema_version:
            raise NewerSchemaError(
                f"Store PRAGMA user_version ({uv}) exceeds handle schema_version "
                f"ceiling ({schema_version}).",
                details={"user_version": uv, "schema_version": schema_version},
            )

    return store


def open_or_create_snapshot_store(
    path: Path | str,
    *,
    durability: str = "authoritative",
    blobs_mode: str = "none",
    schema_version: int | None = 0,
    allow_qualified_shared: bool = False,
    allow_unverified_snapshot_cache: bool = False,
    freshness_qualified: bool = True,
    init_lock_timeout_ms: int = DEFAULT_INIT_LOCK_TIMEOUT_MS,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sync_file_fn: Callable[[Path], None] = sync_file,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
    link_fn: Callable[[Path, Path], None] | None = None,
    discover_head_fn: Callable[[Path], int] | None = None,
) -> SnapshotStore:
    """Idempotently open or create an f2.0 ``snapshot`` store (``init_snapshot_store(..., exist_ok=True)``)."""
    return init_snapshot_store(
        path,
        durability=durability,
        blobs_mode=blobs_mode,
        schema_version=schema_version,
        allow_qualified_shared=allow_qualified_shared,
        allow_unverified_snapshot_cache=allow_unverified_snapshot_cache,
        freshness_qualified=freshness_qualified,
        exist_ok=True,
        init_lock_timeout_ms=init_lock_timeout_ms,
        mount_resolver=mount_resolver,
        sync_file_fn=sync_file_fn,
        sync_dir_fn=sync_dir_fn,
        link_fn=link_fn,
        discover_head_fn=discover_head_fn,
    )


__all__ = [
    "DEFAULT_SNAPSHOT_WRITE_RETRY_MAX",
    "FSQLITE_INBOX_APPLIED_DDL",
    "SnapshotStore",
    "init_snapshot_store",
    "open_or_create_snapshot_store",
    "open_snapshot_store",
    "validate_commit_receipt",
]
