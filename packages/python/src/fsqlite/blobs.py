"""Phase 2B Hybrid Blobs: CacheBlobs, CasBlobs, and ProjectionManifest.

Implements ``docs/format-spec.md#hybrid-blobs-contract``:
- ``CacheBlobs`` (``blobs/cache/<shard>/<key>``): rebuildable cache blobs with strict
  regex validation, ``0600`` staging in ``blobs/.tmp-<uuid>``, atomic ``os.replace``,
  and ``O_NOFOLLOW`` symlink rejection.
- ``CasBlobs`` (``blobs/cas/<h[0:2]>/<sha256>``): authoritative content-addressed blobs
  enforcing ``blobs_mode == "cas"`` + ``durability == "authoritative"`` (``E12``),
  transactional ``fsqlite_blob_refs`` registration, the explicit ``blobs/.tmp-<uuid>``
  same-filesystem staging exception with dual-path ``link()`` / ``EEXIST`` durability
  barriers (``A6``, ``F9``), and temp retention strictly until after SQLite commit (``A5``).
- ``ProjectionManifest`` (``fsqlite_source_manifest``): lossless 5-field
  ``(dev, ino, ctime_ns, size_bytes, mtime_ns)`` identity storage with 8-byte unsigned
  big-endian ``BLOB`` encoding for ``dev``/``ino`` (``F8``), verified pre-read
  source-filesystem clock lower bound excluding arbitrary neighbor ``mtime``s (``F7``),
  persistent ``racy`` flag (``C16``, ``E9``), pre/post ``stat`` stability retry loop
  (``A27``), POSIX relative paths, and no-follow symlinks.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from fsqlite.durability import (
    LINK_UNSUPPORTED_ERRNOS,
    sync_dir,
    sync_fd,
    sync_file,
    write_file_exclusive_and_sync,
)
from fsqlite.errors import (
    CommitOutcomeUnknownError,
    CorruptStoreError,
    InvalidArgumentError,
    IoError,
    WriteConflictError,
)
from fsqlite.json_strict import (
    StoreDescriptor,
    is_exact_int,
    is_safe_single_segment,
    new_uuidv4,
    utc_now_iso,
)
from fsqlite.recognize import read_store_descriptor
from fsqlite.wal import LocalStore, ReadTx, Tx

T = TypeVar("T")

# ---------------------------------------------------------------------------
# Normative constants & strict validation patterns
# ---------------------------------------------------------------------------

UINT64_MIN: int = 0
UINT64_MAX: int = (1 << 64) - 1
INT64_MIN: int = -(1 << 63)
INT64_MAX: int = (1 << 63) - 1

DEFAULT_CLOCK_GRANULARITY_NS: int = 1_000_000_000  # 1 second
DEFAULT_MAX_FILE_RETRIES: int = 3

HEX_SHARD_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{2}\Z")
SHA256_STRICT_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}\Z")
CACHE_KEY_RE: re.Pattern[str] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,199}\Z")
SQL_IDENT_RE: re.Pattern[str] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")

_RESERVED_INTERNAL_TABLES: frozenset[str] = frozenset(
    {
        "fsqlite_meta",
        "fsqlite_revision",
        "fsqlite_blob_refs",
        "fsqlite_source_manifest",
        "fsqlite_inbox_applied",
    }
)

_FSQLITE_BLOB_REFS_DDL: str = """
CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
    PRIMARY KEY (table_name, column_name)
);
"""

FSQLITE_SOURCE_MANIFEST_DDL: str = """
CREATE TABLE IF NOT EXISTS fsqlite_source_manifest (
    rel_path TEXT PRIMARY KEY,
    dev BLOB NOT NULL CHECK (TYPEOF(dev) = 'blob' AND LENGTH(dev) = 8),
    ino BLOB NOT NULL CHECK (TYPEOF(ino) = 'blob' AND LENGTH(ino) = 8),
    ctime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    mtime_ns INTEGER NOT NULL,
    content_sha256 TEXT NOT NULL CHECK (TYPEOF(content_sha256) = 'text' AND LENGTH(content_sha256) = 64),
    indexed_at TEXT NOT NULL,
    racy INTEGER NOT NULL DEFAULT 1 CHECK (racy IN (0, 1))
);
"""

_CLOCK_PROBE_PREFIX: str = ".fsqlite-clock-"
_READ_CHUNK_BYTES: int = 65_536


# ---------------------------------------------------------------------------
# Shared validation & low-level POSIX file helpers
# ---------------------------------------------------------------------------


def validate_shard(shard: str) -> str:
    """Validate a 2-character lowercase hex shard segment (``^[0-9a-f]{2}$``)."""
    if not isinstance(shard, str) or HEX_SHARD_RE.fullmatch(shard) is None:
        raise InvalidArgumentError(
            f"Invalid blob shard {shard!r}; expected 2 lowercase hex characters (^[0-9a-f]{{2}}$)."
        )
    return shard


def validate_cache_key(key: str) -> str:
    """Validate a ``CacheBlobs`` key against ``^[a-z0-9][a-z0-9._-]{0,199}$`` with no ``..``."""
    if (
        not isinstance(key, str)
        or CACHE_KEY_RE.fullmatch(key) is None
        or ".." in key
        or not is_safe_single_segment(key)
    ):
        raise InvalidArgumentError(
            f"Invalid CacheBlobs key {key!r}; must match ^[a-z0-9][a-z0-9._-]{{0,199}}$ "
            "and must not contain '..' or path separators."
        )
    return key


def derive_cache_shard(key: str) -> str:
    """Return default 2-hex shard ``sha256(key)[:2]`` for validated *key*."""
    validated = validate_cache_key(key)
    return hashlib.sha256(validated.encode("utf-8")).hexdigest()[:2]


def validate_sha256_hex(sha256: str) -> str:
    """Validate a lowercase 64-character hex SHA-256 digest string."""
    if not isinstance(sha256, str) or SHA256_STRICT_RE.fullmatch(sha256) is None:
        raise InvalidArgumentError(
            f"Invalid SHA-256 digest {sha256!r}; expected 64 lowercase hexadecimal characters."
        )
    return sha256


def _validate_sql_identifier(name: str, *, kind: str) -> str:
    if not isinstance(name, str) or SQL_IDENT_RE.fullmatch(name) is None:
        raise InvalidArgumentError(
            f"Invalid SQL {kind} identifier {name!r}; expected ^[A-Za-z_][A-Za-z0-9_]{{0,127}}$."
        )
    return name


def _normalize_bytes(data: bytes | bytearray | memoryview) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise InvalidArgumentError(f"Blob payload must be bytes-like, got {type(data).__name__}.")
    return bytes(data)


def _ensure_real_dir_0700(
    dir_path: Path,
    *,
    sync_parent: bool,
    sync_dir_fn: Callable[[Path], None],
) -> bool:
    """Ensure *dir_path* is an existing non-symlink directory (``0700``), syncing parent if created."""
    try:
        os.mkdir(dir_path, 0o700)
    except FileExistsError:
        try:
            st = os.lstat(dir_path)
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to lstat directory {dir_path}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise CorruptStoreError(
                f"Expected regular non-symlink directory, found non-directory/symlink: {dir_path}"
            ) from None
        return False
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to create directory {dir_path}: {exc}") from exc

    if sync_parent:
        sync_dir_fn(dir_path.parent)
    return True


def _assert_not_symlink_if_exists(path: Path) -> bool:
    """Return True if *path* exists as a real directory; False if absent; raise CorruptStoreError if symlink/non-dir."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to lstat {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise CorruptStoreError(
            f"Expected regular non-symlink directory, found non-directory/symlink: {path}"
        )
    return True


def _write_exclusive_file(
    path: Path,
    data: bytes,
    *,
    mode: int = 0o600,
    durable: bool,
    sync_fd_fn: Callable[[int], None],
) -> None:
    """Create *path* via ``O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW``, write all bytes, optionally sync, and close."""
    if durable:
        write_file_exclusive_and_sync(path, data, mode=mode, sync_fd_fn=sync_fd_fn)
        return

    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags, mode)
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stage exclusive file {path}: {exc}") from exc

    closed = False
    try:
        view = memoryview(data)
        written = 0
        total = len(view)
        while written < total:
            n = os.write(fd, view[written:])
            if n <= 0:
                raise IoError(f"Short write (0 bytes) while writing {path}.")
            written += n
        closed = True
        os.close(fd)
    except IoError:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise IoError.from_os_error(exc, f"Failed writing or closing {path}: {exc}") from exc


def _read_regular_file_nofollow(path: Path) -> bytes:
    """Open *path* with ``O_RDONLY | O_NOFOLLOW``, verify regular file, and read complete bytes.

    - Re-raises ``FileNotFoundError`` when absent.
    - Raises ``CorruptStoreError`` for symlinks (``ELOOP``), directories (``EISDIR``), or non-regular files.
    - Raises ``IoError`` for OS/hardware errors.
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
            raise CorruptStoreError(f"Expected regular file, got non-regular file: {path}")

        chunks: list[bytes] = []
        while True:
            try:
                chunk = os.read(fd, _READ_CHUNK_BYTES)
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to read {path}: {exc}") from exc
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _hash_regular_file_nofollow(path: Path) -> tuple[str, int]:
    """Stream-hash *path* via ``O_RDONLY | O_NOFOLLOW``; returns ``(sha256_hex, byte_len)``.

    - Re-raises ``FileNotFoundError`` when absent.
    - Raises ``CorruptStoreError`` for symlinks, directories, or non-regular files.
    - Raises ``IoError`` for OS/hardware errors.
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
            raise CorruptStoreError(f"Expected regular file, got non-regular file: {path}")

        hasher = hashlib.sha256()
        total = 0
        while True:
            try:
                chunk = os.read(fd, _READ_CHUNK_BYTES)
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
# 1. CacheBlobs (blobs/cache/<shard>/<key>)
# ---------------------------------------------------------------------------


class CacheBlobs:
    """Rebuildable, non-authoritative cache blobs stored under ``blobs/cache/<shard>/<key>``.

    - ``shard`` MUST match ``^[0-9a-f]{2}$`` (defaults to ``sha256(key)[:2]``).
    - ``key`` MUST match ``^[a-z0-9][a-z0-9._-]{0,199}$`` with no ``..`` or separators.
    - Stages writes strictly in ``blobs/.tmp-<uuid>`` (``0600``) and atomically publishes
      via ``os.replace(tmp, target)``.
    - Missing blobs are treated as cache misses (``get() -> None``), while symlinks or
      non-regular targets fail closed with ``CorruptStoreError`` via ``O_NOFOLLOW``.
    """

    def __init__(
        self,
        store_dir: Path | str,
        *,
        sync_fd_fn: Callable[[int], None] | None = None,
        sync_dir_fn: Callable[[Path], None] | None = None,
    ) -> None:
        self._store_dir: Path = Path(store_dir)
        self._sync_fd: Callable[[int], None] = sync_fd if sync_fd_fn is None else sync_fd_fn
        self._sync_dir: Callable[[Path], None] = sync_dir if sync_dir_fn is None else sync_dir_fn

    @property
    def store_dir(self) -> Path:
        return self._store_dir

    def _resolve_shard_and_key(self, key: str, shard: str | None) -> tuple[str, str]:
        validated_key = validate_cache_key(key)
        resolved_shard = (
            derive_cache_shard(validated_key) if shard is None else validate_shard(shard)
        )
        return resolved_shard, validated_key

    def path_for(self, key: str, *, shard: str | None = None) -> Path:
        """Return canonical target path ``<store_dir>/blobs/cache/<shard>/<key>``."""
        resolved_shard, validated_key = self._resolve_shard_and_key(key, shard)
        return self._store_dir / "blobs" / "cache" / resolved_shard / validated_key

    def put(
        self,
        key: str,
        data: bytes,
        *,
        shard: str | None = None,
        durable: bool = False,
    ) -> Path:
        """Atomically stage *data* in ``blobs/.tmp-<uuid>`` (``0600``) and publish via ``os.replace``."""
        if type(durable) is not bool:
            raise InvalidArgumentError(f"durable must be a bool, got {type(durable).__name__}.")
        payload = _normalize_bytes(data)
        resolved_shard, validated_key = self._resolve_shard_and_key(key, shard)

        blobs_dir = self._store_dir / "blobs"
        cache_dir = blobs_dir / "cache"
        shard_dir = cache_dir / resolved_shard
        target_path = shard_dir / validated_key

        _ensure_real_dir_0700(blobs_dir, sync_parent=durable, sync_dir_fn=self._sync_dir)
        _ensure_real_dir_0700(cache_dir, sync_parent=durable, sync_dir_fn=self._sync_dir)
        _ensure_real_dir_0700(shard_dir, sync_parent=durable, sync_dir_fn=self._sync_dir)

        tmp_path = blobs_dir / f".tmp-{new_uuidv4()}"
        try:
            _write_exclusive_file(
                tmp_path,
                payload,
                mode=0o600,
                durable=durable,
                sync_fd_fn=self._sync_fd,
            )
            os.replace(tmp_path, target_path)
        except (IoError, CorruptStoreError):
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise
        except OSError as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
            raise IoError.from_os_error(
                exc, f"Failed to publish cache blob {target_path}: {exc}"
            ) from exc

        if durable:
            self._sync_dir(shard_dir)
        return target_path

    def get(self, key: str, *, shard: str | None = None) -> bytes | None:
        """Read cache blob via ``O_NOFOLLOW``; returns ``None`` on cache miss, rejects symlinks."""
        resolved_shard, validated_key = self._resolve_shard_and_key(key, shard)
        blobs_dir = self._store_dir / "blobs"
        cache_dir = blobs_dir / "cache"
        shard_dir = cache_dir / resolved_shard

        if not _assert_not_symlink_if_exists(blobs_dir):
            return None
        if not _assert_not_symlink_if_exists(cache_dir):
            return None
        if not _assert_not_symlink_if_exists(shard_dir):
            return None

        target_path = shard_dir / validated_key
        try:
            return _read_regular_file_nofollow(target_path)
        except FileNotFoundError:
            return None

    def exists(self, key: str, *, shard: str | None = None) -> bool:
        """Return ``True`` iff ``blobs/cache/<shard>/<key>`` exists as a regular non-symlink file."""
        resolved_shard, validated_key = self._resolve_shard_and_key(key, shard)
        blobs_dir = self._store_dir / "blobs"
        cache_dir = blobs_dir / "cache"
        shard_dir = cache_dir / resolved_shard

        if not _assert_not_symlink_if_exists(blobs_dir):
            return False
        if not _assert_not_symlink_if_exists(cache_dir):
            return False
        if not _assert_not_symlink_if_exists(shard_dir):
            return False

        target_path = shard_dir / validated_key
        try:
            st = os.lstat(target_path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {target_path}: {exc}") from exc
        return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)

    def delete(self, key: str, *, shard: str | None = None, durable: bool = False) -> bool:
        """Delete a regular cache blob file; returns ``False`` on miss, rejects symlinks/directories."""
        if type(durable) is not bool:
            raise InvalidArgumentError(f"durable must be a bool, got {type(durable).__name__}.")
        resolved_shard, validated_key = self._resolve_shard_and_key(key, shard)
        blobs_dir = self._store_dir / "blobs"
        cache_dir = blobs_dir / "cache"
        shard_dir = cache_dir / resolved_shard

        if not _assert_not_symlink_if_exists(blobs_dir):
            return False
        if not _assert_not_symlink_if_exists(cache_dir):
            return False
        if not _assert_not_symlink_if_exists(shard_dir):
            return False

        target_path = shard_dir / validated_key
        try:
            st = os.lstat(target_path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {target_path}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise CorruptStoreError(
                f"Refusing to delete non-regular or symlink cache target: {target_path}"
            )

        try:
            os.unlink(target_path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to delete cache blob {target_path}: {exc}"
            ) from exc

        if durable:
            self._sync_dir(shard_dir)
        return True


# ---------------------------------------------------------------------------
# 2. CasBlobs (blobs/cas/<h[0:2]>/<sha256>)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class StagedCasBlob:
    """Handle to a durably published CAS blob retaining ``blobs/.tmp-<uuid>`` until post-commit."""

    sha256: str
    size_bytes: int
    path: Path
    tmp_path: Path
    deduplicated: bool
    _cleaned: bool = False

    def cleanup_temp(self) -> bool:
        """Unlink retained ``blobs/.tmp-<uuid>`` AFTER Step 3 SQLite commit completes (``A5``/``F9``)."""
        if self._cleaned:
            return False
        try:
            os.unlink(self.tmp_path)
            self._cleaned = True
            return True
        except FileNotFoundError:
            self._cleaned = True
            return False
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to unlink staged CAS temp file {self.tmp_path}: {exc}"
            ) from exc


class CasBlobs:
    """Authoritative content-addressed blobs under ``blobs/cas/<h[0:2]>/<sha256>``.

    Enforces:
    - ``blobs_mode == "cas"`` and ``durability == "authoritative"`` (``E12``).
    - Transactional ``fsqlite_blob_refs`` column registration validated against ``PRAGMA table_info``.
    - Explicit same-filesystem staging exception (``blobs/.tmp-<uuid>``), ``sync_fd``,
      create-only ``os.link()``, dual-path ``sync_dir(shard)`` + ``sync_dir(blobs/cas)``
      plus ``O_NOFOLLOW`` hash verification + ``sync_file(target)`` on ``EEXIST`` (``A6``, ``F9``).
    - Retention of ``blobs/.tmp-<uuid>`` until strictly after Step 3 SQLite commit (``A5``, ``F9``).
    """

    def __init__(
        self,
        store_dir: Path | str,
        *,
        sync_fd_fn: Callable[[int], None] | None = None,
        sync_file_fn: Callable[[Path], None] | None = None,
        sync_dir_fn: Callable[[Path], None] | None = None,
        link_fn: Callable[[Path, Path], None] | None = None,
    ) -> None:
        self._store_dir: Path = Path(store_dir)
        descriptor = read_store_descriptor(self._store_dir)
        if descriptor.durability != "authoritative" or descriptor.blobs_mode != "cas":
            raise InvalidArgumentError(
                "CasBlobs requires blobs_mode='cas' and durability='authoritative' "
                f"(got blobs_mode={descriptor.blobs_mode!r}, durability={descriptor.durability!r})."
            )
        self._descriptor: StoreDescriptor = descriptor
        self._sync_fd: Callable[[int], None] = sync_fd if sync_fd_fn is None else sync_fd_fn
        self._sync_file: Callable[[Path], None] = (
            sync_file if sync_file_fn is None else sync_file_fn
        )
        self._sync_dir: Callable[[Path], None] = sync_dir if sync_dir_fn is None else sync_dir_fn
        self._link: Callable[[Path, Path], None] = os.link if link_fn is None else link_fn

    @property
    def store_dir(self) -> Path:
        return self._store_dir

    @property
    def descriptor(self) -> StoreDescriptor:
        return self._descriptor

    def path_for(self, sha256: str) -> Path:
        """Return canonical CAS blob path ``<store_dir>/blobs/cas/<h[0:2]>/<sha256>``."""
        digest = validate_sha256_hex(sha256)
        return self._store_dir / "blobs" / "cas" / digest[:2] / digest

    def register_column(
        self,
        tx: Tx,
        table_name: str,
        column_name: str,
        *,
        nullable: bool | None = None,
    ) -> None:
        """Validate ``(table_name, column_name)`` and register it transactionally in ``fsqlite_blob_refs``."""
        tname = _validate_sql_identifier(table_name, kind="table")
        cname = _validate_sql_identifier(column_name, kind="column")
        if tname.lower().startswith("sqlite_") or tname.lower() in _RESERVED_INTERNAL_TABLES:
            raise InvalidArgumentError(
                f"Cannot register reserved SQLite/fsqlite internal table {tname!r} in fsqlite_blob_refs."
            )
        if nullable is not None and type(nullable) is not bool:
            raise InvalidArgumentError(
                f"nullable must be a bool or None, got {type(nullable).__name__}."
            )

        tbl_row = tx.fetchone(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?;",
            (tname,),
        )
        if tbl_row is None:
            raise InvalidArgumentError(f"Table {tname!r} does not exist.")

        col_rows = tx.fetchall(f'PRAGMA table_info("{tname}");')
        matched_col: tuple[Any, ...] | None = None
        for row in col_rows:
            if len(row) >= 4 and row[1] == cname:
                matched_col = row
                break
        if matched_col is None:
            raise InvalidArgumentError(f"Column {tname!r}.{cname!r} does not exist.")

        if nullable is None:
            nullable_int = 0 if bool(matched_col[3]) else 1
        else:
            nullable_int = 1 if nullable else 0

        tx.execute(_FSQLITE_BLOB_REFS_DDL)
        tx.execute(
            "INSERT INTO fsqlite_blob_refs (registry_version, table_name, column_name, nullable) "
            "VALUES (1, ?, ?, ?) "
            "ON CONFLICT(table_name, column_name) DO UPDATE SET "
            "registry_version = excluded.registry_version, "
            "nullable = excluded.nullable;",
            (tname, cname, nullable_int),
        )

    def unregister_column(self, tx: Tx, table_name: str, column_name: str) -> bool:
        """Remove ``(table_name, column_name)`` from ``fsqlite_blob_refs`` inside *tx*."""
        tname = _validate_sql_identifier(table_name, kind="table")
        cname = _validate_sql_identifier(column_name, kind="column")
        res = tx.execute(
            "DELETE FROM fsqlite_blob_refs WHERE table_name = ? AND column_name = ?;",
            (tname, cname),
        )
        return res.rowcount > 0

    def put_staged(self, data: bytes) -> StagedCasBlob:
        """Execute Steps 1 & 2 of the 3-step Write-Ahead CAS protocol (``A5``, ``A6``, ``F9``).

        Retains ``blobs/.tmp-<uuid>`` intact inside the returned ``StagedCasBlob`` until the
        caller invokes ``cleanup_temp()`` strictly AFTER Step 3 SQLite pointer commit succeeds.
        Preserves ``blobs/.tmp-<uuid>`` on any durability barrier failure.
        """
        payload = _normalize_bytes(data)
        digest = hashlib.sha256(payload).hexdigest()
        byte_len = len(payload)

        blobs_dir = self._store_dir / "blobs"
        trash_dir = blobs_dir / ".trash"
        cas_dir = blobs_dir / "cas"
        shard_dir = cas_dir / digest[:2]
        target_path = shard_dir / digest

        # Ensure directory chain exists (0700), syncing parent whenever creating any directory.
        _ensure_real_dir_0700(blobs_dir, sync_parent=True, sync_dir_fn=self._sync_dir)
        _ensure_real_dir_0700(trash_dir, sync_parent=True, sync_dir_fn=self._sync_dir)
        _ensure_real_dir_0700(cas_dir, sync_parent=True, sync_dir_fn=self._sync_dir)
        _ensure_real_dir_0700(shard_dir, sync_parent=True, sync_dir_fn=self._sync_dir)

        # Step 1: Same-filesystem staging exception in blobs/.tmp-<uuid> (0600) + sync_fd + close.
        tmp_path = blobs_dir / f".tmp-{new_uuidv4()}"
        write_file_exclusive_and_sync(tmp_path, payload, mode=0o600, sync_fd_fn=self._sync_fd)

        # Step 2: Create-only link() with full durability barriers on BOTH link and EEXIST paths.
        for _attempt in range(3):
            try:
                self._link(tmp_path, target_path)
            except FileExistsError:
                # EEXIST dedup path (A6): verify regular non-symlink file, exact bytes & SHA-256,
                # then unconditionally sync_file(target) + sync_dir(shard) + sync_dir(blobs/cas).
                try:
                    actual_digest, actual_len = _hash_regular_file_nofollow(target_path)
                except FileNotFoundError:
                    # Target disappeared between link EEXIST and open; retry link().
                    continue
                except CorruptStoreError:
                    # Confirmed non-publication of tmp_path; never overwrite corrupt target.
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_path)
                    raise

                if actual_len != byte_len or actual_digest != digest:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_path)
                    raise CorruptStoreError(
                        f"Existing CAS blob at {target_path} failed integrity check on dedup: "
                        f"expected ({byte_len}, {digest}), got ({actual_len}, {actual_digest})."
                    ) from None

                # Unconditional durability barriers BEFORE returning for Step 3 pointer commit.
                # If any barrier raises IoError, tmp_path is preserved as crash evidence (F9).
                self._sync_file(target_path)
                self._sync_dir(shard_dir)
                self._sync_dir(cas_dir)
                return StagedCasBlob(
                    sha256=digest,
                    size_bytes=byte_len,
                    path=target_path,
                    tmp_path=tmp_path,
                    deduplicated=True,
                )
            except OSError as exc:
                if exc.errno in LINK_UNSUPPORTED_ERRNOS:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_path)
                raise IoError.from_os_error(
                    exc, f"Create-only link({tmp_path}, {target_path}) failed: {exc}"
                ) from exc
            else:
                # New link path (F9): BOTH sync_dir(shard) AND sync_dir(blobs/cas) strictly
                # BEFORE Step 3; retain tmp_path until after Step 3 SQLite commit succeeds!
                self._sync_dir(shard_dir)
                self._sync_dir(cas_dir)
                return StagedCasBlob(
                    sha256=digest,
                    size_bytes=byte_len,
                    path=target_path,
                    tmp_path=tmp_path,
                    deduplicated=False,
                )

        raise IoError(f"Repeated EEXIST/ENOENT race while linking CAS blob {target_path}.")

    def put_and_commit(
        self,
        store: LocalStore,
        data: bytes,
        commit_fn: Callable[[Tx, str], T],
        *,
        bump_revision: bool = True,
    ) -> tuple[str, T]:
        """Stage & durably publish *data*, commit SQLite pointer via ``store.write``, then unlink temp."""
        if (
            store.descriptor.store_id != self._descriptor.store_id
            or store.blobs_mode != "cas"
            or store.durability != "authoritative"
        ):
            raise InvalidArgumentError(
                "CasBlobs.put_and_commit requires a matching authoritative blobs_mode='cas' LocalStore."
            )

        staged = self.put_staged(data)
        try:
            result = store.write(
                lambda tx: commit_fn(tx, staged.sha256),
                bump_revision=bump_revision,
            )
        except (IoError, CommitOutcomeUnknownError):
            # Indeterminate durability outcome: preserve blobs/.tmp-<uuid> as evidence (F9).
            raise
        except Exception:
            # Confirmed non-publication of Step 3 transaction: remove own temp file cleanly.
            with contextlib.suppress(IoError):
                staged.cleanup_temp()
            raise

        # Unlink blobs/.tmp-<uuid> strictly AFTER Step 3 SQLite commit succeeded (A5/F9).
        staged.cleanup_temp()
        return staged.sha256, result

    def exists(self, sha256: str) -> bool:
        """Return ``True`` iff ``blobs/cas/<h[0:2]>/<sha256>`` exists as a regular non-symlink file."""
        target = self.path_for(sha256)
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {target}: {exc}") from exc
        return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)

    def get(self, sha256: str, *, verify: bool = True) -> bytes:
        """Read CAS blob via ``O_NOFOLLOW``; verifies SHA-256 when ``verify=True``."""
        if type(verify) is not bool:
            raise InvalidArgumentError(f"verify must be a bool, got {type(verify).__name__}.")
        digest = validate_sha256_hex(sha256)
        target = self._store_dir / "blobs" / "cas" / digest[:2] / digest
        data = _read_regular_file_nofollow(target)
        if verify:
            actual = hashlib.sha256(data).hexdigest()
            if actual != digest:
                raise CorruptStoreError(
                    f"CAS blob SHA-256 mismatch for {target}: expected {digest}, got {actual}."
                )
        return data


# ---------------------------------------------------------------------------
# 3. ProjectionManifest (fsqlite_source_manifest)
# ---------------------------------------------------------------------------


def encode_u64_be(value: int) -> bytes:
    """Encode unsigned 64-bit integer ``[0, 2^64 - 1]`` to an exact 8-byte big-endian ``bytes``."""
    if not is_exact_int(value) or not (UINT64_MIN <= value <= UINT64_MAX):
        raise InvalidArgumentError(
            f"Value must be an unsigned 64-bit integer in [0, 2^64 - 1], got {value!r}."
        )
    return value.to_bytes(8, "big", signed=False)


def decode_u64_be(raw: bytes | bytearray | memoryview) -> int:
    """Decode an exact 8-byte big-endian ``BLOB`` into an unsigned 64-bit integer ``[0, 2^64 - 1]``."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise InvalidArgumentError(
            f"Expected 8-byte bytes-like object for u64 decode, got {type(raw).__name__}."
        )
    buf = bytes(raw)
    if len(buf) != 8:
        raise InvalidArgumentError(
            f"Expected exactly 8 bytes for big-endian u64 decode, got {len(buf)} bytes."
        )
    return int.from_bytes(buf, "big", signed=False)


def normalize_rel_path(
    source_root: Path | str,
    file_path: Path | str,
    *,
    follow_symlinks: bool = False,
) -> str:
    """Normalize *file_path* relative to *source_root* as a safe POSIX ``/``-separated path.

    Rejects leading ``/``, ``..``, ``.``, backslashes, NUL bytes, paths outside *source_root*,
    and symlinks (unless ``follow_symlinks=True``, in which case escaping symlinks are still rejected).
    """
    if not isinstance(source_root, (Path, str)):
        raise InvalidArgumentError(
            f"source_root must be Path or str, got {type(source_root).__name__}."
        )
    if not isinstance(file_path, (Path, str)):
        raise InvalidArgumentError(
            f"file_path must be Path or str, got {type(file_path).__name__}."
        )
    if type(follow_symlinks) is not bool:
        raise InvalidArgumentError(
            f"follow_symlinks must be a bool, got {type(follow_symlinks).__name__}."
        )

    raw_root = os.fspath(source_root)
    raw_file = os.fspath(file_path)
    if "\x00" in raw_root or "\x00" in raw_file:
        raise InvalidArgumentError("NUL byte is forbidden in source_root or file_path.")
    if not raw_file:
        raise InvalidArgumentError("file_path must be non-empty.")

    try:
        root_abs = Path(os.path.abspath(raw_root))
        root_real = Path(os.path.realpath(raw_root))
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to resolve source_root {source_root}: {exc}"
        ) from exc

    file_obj = Path(raw_file)
    if ".." in file_obj.parts:
        raise InvalidArgumentError(
            f"Parent traversal ('..') is forbidden in file_path: {raw_file!r}."
        )

    if file_obj.is_absolute():
        if "\\" in raw_file:
            raise InvalidArgumentError(
                f"Backslash separator is forbidden in file_path: {raw_file!r}."
            )
        rel_obj: Path | None = None
        for base in (root_abs, root_real):
            try:
                rel_obj = file_obj.relative_to(base)
                break
            except ValueError:
                continue
        if rel_obj is None:
            raise InvalidArgumentError(
                f"Path {raw_file!r} is outside source_root {raw_root!r} (leading '/' rejected)."
            )
        parts = rel_obj.parts
    else:
        if raw_file.startswith(("/", "\\")) or "\\" in raw_file:
            raise InvalidArgumentError(
                f"Relative path {raw_file!r} must use POSIX '/' separators with no leading slash."
            )
        raw_parts = raw_file.split("/")
        if any(seg in ("", ".", "..") for seg in raw_parts):
            raise InvalidArgumentError(
                f"Relative path {raw_file!r} contains empty, '.', or '..' segments."
            )
        parts = tuple(raw_parts)

    if not parts:
        raise InvalidArgumentError("file_path cannot resolve to source_root itself.")

    for seg in parts:
        if not is_safe_single_segment(seg):
            raise InvalidArgumentError(f"Unsafe path segment {seg!r} in {raw_file!r}.")

    # Walk each component under root_real via lstat() to reject symlinks / escapes.
    cur = root_real
    for seg in parts:
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            break
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {cur}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            if not follow_symlinks:
                raise InvalidArgumentError(
                    f"Symlink component rejected with follow_symlinks=False: {cur}"
                )
            try:
                target_real = Path(os.path.realpath(cur))
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to resolve symlink {cur}: {exc}") from exc
            if not target_real.is_relative_to(root_real):
                raise InvalidArgumentError(f"Symlink {cur} escapes source_root {root_real}.")

    # Final realpath containment check.
    try:
        final_real = Path(os.path.realpath(root_real.joinpath(*parts)))
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to resolve realpath for {file_path}: {exc}"
        ) from exc
    if final_real == root_real or not final_real.is_relative_to(root_real):
        raise InvalidArgumentError(f"Path {raw_file!r} escapes source_root {root_real}.")

    return "/".join(parts)


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    """Lossless row stored in ``fsqlite_source_manifest``."""

    rel_path: str
    dev: int
    ino: int
    ctime_ns: int
    size_bytes: int
    mtime_ns: int
    content_sha256: str
    indexed_at: str
    racy: int


@dataclass(frozen=True, slots=True)
class SyncStats:
    """Summary metrics returned by ``ProjectionManifest.sync_tree()``."""

    scanned: int
    indexed: int
    skipped: int
    deleted: int
    racy: int
    retries: int
    skipped_symlinks: int = 0


@dataclass(frozen=True, slots=True)
class _EncodedIdentity:
    dev_blob: bytes
    ino_blob: bytes
    ctime_ns: int
    size_bytes: int
    mtime_ns: int
    lossless: bool


def _encode_stat_identity(
    st_dev: int,
    st_ino: int,
    st_ctime_ns: int,
    st_size: int,
    st_mtime_ns: int,
) -> _EncodedIdentity:
    """Encode 5-field stat identity losslessly or fall back safely to sentinel no-skip values (``F8``)."""
    lossless = (
        is_exact_int(st_dev)
        and UINT64_MIN <= st_dev <= UINT64_MAX
        and is_exact_int(st_ino)
        and UINT64_MIN <= st_ino <= UINT64_MAX
        and is_exact_int(st_ctime_ns)
        and INT64_MIN <= st_ctime_ns <= INT64_MAX
        and is_exact_int(st_size)
        and 0 <= st_size <= INT64_MAX
        and is_exact_int(st_mtime_ns)
        and INT64_MIN <= st_mtime_ns <= INT64_MAX
    )
    if not lossless:
        return _EncodedIdentity(
            dev_blob=b"\x00" * 8,
            ino_blob=b"\x00" * 8,
            ctime_ns=0,
            size_bytes=0,
            mtime_ns=0,
            lossless=False,
        )
    return _EncodedIdentity(
        dev_blob=encode_u64_be(st_dev),
        ino_blob=encode_u64_be(st_ino),
        ctime_ns=st_ctime_ns,
        size_bytes=st_size,
        mtime_ns=st_mtime_ns,
        lossless=True,
    )


def _stat_tuple_from_result(st: os.stat_result) -> tuple[int, int, int, int, int]:
    return (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size, st.st_mtime_ns)


def _probe_directory_clock_ns(probe_dir: Path, *, expected_dev: int) -> int | None:
    """Sample verified source-filesystem clock via ephemeral probe file ONLY if on *expected_dev* (``F7``)."""
    try:
        dir_st = os.stat(probe_dir)
    except OSError:
        return None
    if not stat.S_ISDIR(dir_st.st_mode) or dir_st.st_dev != expected_dev:
        return None

    probe_path = probe_dir / f"{_CLOCK_PROBE_PREFIX}{new_uuidv4()}"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(probe_path), flags, 0o600)
    except OSError:
        return None

    closed = False
    try:
        fst = os.fstat(fd)
        if fst.st_dev != expected_dev:
            return None
        mtime_ns = fst.st_mtime_ns
        closed = True
        os.close(fd)
        return mtime_ns
    except OSError:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        return None
    finally:
        with contextlib.suppress(OSError):
            os.unlink(probe_path)


def _sample_verified_source_clock_ns(
    source_dev: int,
    *,
    source_root: Path,
    probe_dir: Path | None,
    probe_source_clock: bool,
    clock_sampler: Callable[[int], int | None] | None,
) -> int | None:
    """Obtain a verified pre-read source-mount clock lower bound, or ``None`` if unavailable (``F7``).

    NEVER uses local host wall time, NEVER uses an unrelated store mount's clock, and
    NEVER uses an arbitrary observed neighbor file's ``mtime``.
    """
    if clock_sampler is not None:
        sampled = clock_sampler(source_dev)
        if sampled is None:
            return None
        if not is_exact_int(sampled):
            raise InvalidArgumentError(
                f"clock_sampler must return an exact int or None, got {type(sampled).__name__}."
            )
        return sampled

    if probe_dir is not None:
        return _probe_directory_clock_ns(probe_dir, expected_dev=source_dev)

    if probe_source_clock:
        return _probe_directory_clock_ns(source_root, expected_dev=source_dev)

    return None


@dataclass(frozen=True, slots=True)
class _RawManifestRow:
    rel_path: str
    dev_blob: bytes
    ino_blob: bytes
    ctime_ns: int
    size_bytes: int
    mtime_ns: int
    content_sha256: str
    indexed_at: str
    racy: int


@dataclass(frozen=True, slots=True)
class _PendingIndexRecord:
    rel_path: str
    identity: _EncodedIdentity
    content_sha256: str
    racy: int
    data: bytes
    indexed_at: str


def _walk_source_tree(
    source_root: Path,
    *,
    follow_symlinks: bool,
) -> tuple[list[tuple[str, Path, os.stat_result]], int]:
    """Deterministically walk *source_root* collecting regular files; skips symlinks by default."""
    files: list[tuple[str, Path, os.stat_result]] = []
    skipped_symlinks = 0
    visited_dirs: set[tuple[int, int]] = set()

    root_st = os.stat(source_root)
    visited_dirs.add((root_st.st_dev, root_st.st_ino))

    def _visit_dir(current_dir: Path, rel_prefix: tuple[str, ...]) -> None:
        nonlocal skipped_symlinks
        try:
            entries = sorted(os.listdir(current_dir))
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to list {current_dir}: {exc}") from exc

        for name in entries:
            if name.startswith(_CLOCK_PROBE_PREFIX):
                continue
            entry_path = current_dir / name
            try:
                lst = os.lstat(entry_path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {entry_path}: {exc}") from exc

            if stat.S_ISLNK(lst.st_mode):
                if not follow_symlinks:
                    skipped_symlinks += 1
                    continue
                try:
                    st = os.stat(entry_path)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise IoError.from_os_error(
                        exc, f"Failed to stat symlink {entry_path}: {exc}"
                    ) from exc
                # Enforce containment even when follow_symlinks=True.
                target_real = Path(os.path.realpath(entry_path))
                if not target_real.is_relative_to(source_root):
                    skipped_symlinks += 1
                    continue
            else:
                st = lst

            if stat.S_ISDIR(st.st_mode):
                dir_key = (st.st_dev, st.st_ino)
                if dir_key in visited_dirs:
                    continue
                visited_dirs.add(dir_key)
                _visit_dir(entry_path, (*rel_prefix, name))
            elif stat.S_ISREG(st.st_mode):
                rel_path = normalize_rel_path(
                    source_root,
                    entry_path,
                    follow_symlinks=follow_symlinks,
                )
                files.append((rel_path, entry_path, st))

    _visit_dir(source_root, ())
    return files, skipped_symlinks


def _read_stable_file(
    rel_path: str,
    file_path: Path,
    *,
    source_root: Path,
    probe_dir: Path | None,
    probe_source_clock: bool,
    clock_granularity_ns: int,
    max_retries: int,
    follow_symlinks: bool,
    initial_dev_clocks: dict[int, int | None],
    clock_sampler: Callable[[int], int | None] | None,
    after_read_hook: Callable[[str, int], None] | None,
) -> tuple[_PendingIndexRecord | None, int]:
    """Execute the pre/post ``stat`` stability retry loop (``A27``, ``F7``, ``F8``).

    Returns ``(pending_record_or_None_if_deleted, retries_performed)``.
    Raises ``WriteConflictError`` if the file remains unstable past *max_retries*.
    """
    stat_fn = os.stat if follow_symlinks else os.lstat
    open_flags = os.O_RDONLY | (0 if follow_symlinks else getattr(os, "O_NOFOLLOW", 0))
    retries = 0

    for attempt in range(max_retries + 1):
        try:
            st1 = stat_fn(file_path)
        except FileNotFoundError:
            if attempt == 0:
                return None, retries
            # File disappeared mid-read; verify it stays absent cleanly.
            return None, retries
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to stat {file_path}: {exc}") from exc

        if not follow_symlinks and stat.S_ISLNK(st1.st_mode):
            raise InvalidArgumentError(f"Refusing to index symlink source file: {file_path}")
        if not stat.S_ISREG(st1.st_mode):
            raise InvalidArgumentError(f"Refusing to index non-regular source file: {file_path}")

        # Verified pre-read source-clock lower bound strictly BEFORE reading (F7).
        if attempt == 0 and st1.st_dev in initial_dev_clocks:
            source_now_ns = initial_dev_clocks[st1.st_dev]
        else:
            source_now_ns = _sample_verified_source_clock_ns(
                st1.st_dev,
                source_root=source_root,
                probe_dir=probe_dir,
                probe_source_clock=probe_source_clock,
                clock_sampler=clock_sampler,
            )
            if attempt == 0:
                initial_dev_clocks[st1.st_dev] = source_now_ns

        tuple1 = _stat_tuple_from_result(st1)

        try:
            fd = os.open(os.fspath(file_path), open_flags)
        except FileNotFoundError:
            retries += 1
            continue
        except OSError as exc:
            if not follow_symlinks and exc.errno in (errno.ELOOP, errno.EISDIR):
                raise InvalidArgumentError(
                    f"Refusing to open symlink or directory source file: {file_path}"
                ) from exc
            raise IoError.from_os_error(exc, f"Failed to open {file_path}: {exc}") from exc

        try:
            try:
                fst1 = os.fstat(fd)
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to fstat {file_path}: {exc}") from exc

            if not stat.S_ISREG(fst1.st_mode):
                raise InvalidArgumentError(f"Source file is not a regular file: {file_path}")
            if _stat_tuple_from_result(fst1) != tuple1:
                retries += 1
                continue

            chunks: list[bytes] = []
            hasher = hashlib.sha256()
            total_read = 0
            while True:
                try:
                    chunk = os.read(fd, _READ_CHUNK_BYTES)
                except OSError as exc:
                    raise IoError.from_os_error(exc, f"Failed to read {file_path}: {exc}") from exc
                if not chunk:
                    break
                chunks.append(chunk)
                hasher.update(chunk)
                total_read += len(chunk)

            if after_read_hook is not None:
                after_read_hook(rel_path, attempt)

            try:
                fst2 = os.fstat(fd)
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed post-read fstat {file_path}: {exc}"
                ) from exc
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

        try:
            st2 = stat_fn(file_path)
        except FileNotFoundError:
            retries += 1
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed post-read stat {file_path}: {exc}") from exc

        if not follow_symlinks and stat.S_ISLNK(st2.st_mode):
            raise InvalidArgumentError(f"Source file became symlink during read: {file_path}")

        tuple_fst2 = _stat_tuple_from_result(fst2)
        tuple2 = _stat_tuple_from_result(st2)
        if tuple1 == tuple_fst2 == tuple2 and total_read == st2.st_size:
            identity = _encode_stat_identity(*tuple2)
            if (
                identity.lossless
                and source_now_ns is not None
                and (source_now_ns - max(identity.mtime_ns, identity.ctime_ns))
                > clock_granularity_ns
            ):
                racy = 0
            else:
                racy = 1

            return (
                _PendingIndexRecord(
                    rel_path=rel_path,
                    identity=identity,
                    content_sha256=hasher.hexdigest(),
                    racy=racy,
                    data=b"".join(chunks),
                    indexed_at=utc_now_iso(),
                ),
                retries,
            )

        if attempt < max_retries:
            retries += 1

    raise WriteConflictError(
        f"Source file {rel_path!r} changed concurrently and remained unstable after "
        f"{max_retries} retries.",
        details={"rel_path": rel_path, "max_retries": max_retries},
    )


class ProjectionManifest:
    """Derived-index manifest coordinator for ``fsqlite_source_manifest`` (``A27``, ``C16``, ``E9``, ``F7``, ``F8``)."""

    SCHEMA_DDL: str = FSQLITE_SOURCE_MANIFEST_DDL

    @staticmethod
    def encode_u64_be(value: int) -> bytes:
        """Encode unsigned 64-bit integer ``[0, 2^64 - 1]`` to 8-byte big-endian ``bytes``."""
        return encode_u64_be(value)

    @staticmethod
    def decode_u64_be(raw: bytes | bytearray | memoryview) -> int:
        """Decode 8-byte big-endian ``BLOB`` to unsigned 64-bit integer ``[0, 2^64 - 1]``."""
        return decode_u64_be(raw)

    @staticmethod
    def normalize_rel_path(
        source_root: Path | str,
        file_path: Path | str,
        *,
        follow_symlinks: bool = False,
    ) -> str:
        """Normalize *file_path* relative to *source_root* as POSIX ``/`` path rejecting traversal/symlinks."""
        return normalize_rel_path(source_root, file_path, follow_symlinks=follow_symlinks)

    @staticmethod
    def ensure_schema(tx: Tx) -> None:
        """Create ``fsqlite_source_manifest`` table if it does not yet exist."""
        tx.execute(FSQLITE_SOURCE_MANIFEST_DDL)

    @staticmethod
    def upsert_entry(tx: Tx, entry: ManifestEntry) -> None:
        """Insert or update a lossless ``ManifestEntry`` in ``fsqlite_source_manifest``."""
        validate_sha256_hex(entry.content_sha256)
        if not is_exact_int(entry.racy) or entry.racy not in (0, 1):
            raise InvalidArgumentError(f"racy must be 0 or 1, got {entry.racy!r}.")
        if not is_exact_int(entry.size_bytes) or not (0 <= entry.size_bytes <= INT64_MAX):
            raise InvalidArgumentError(
                f"size_bytes must be an exact int in [0, 2^63 - 1], got {entry.size_bytes!r}."
            )
        if not is_exact_int(entry.ctime_ns) or not (INT64_MIN <= entry.ctime_ns <= INT64_MAX):
            raise InvalidArgumentError(
                f"ctime_ns must be an exact signed 64-bit int, got {entry.ctime_ns!r}."
            )
        if not is_exact_int(entry.mtime_ns) or not (INT64_MIN <= entry.mtime_ns <= INT64_MAX):
            raise InvalidArgumentError(
                f"mtime_ns must be an exact signed 64-bit int, got {entry.mtime_ns!r}."
            )

        dev_blob = encode_u64_be(entry.dev)
        ino_blob = encode_u64_be(entry.ino)
        tx.execute(FSQLITE_SOURCE_MANIFEST_DDL)
        tx.execute(
            "INSERT INTO fsqlite_source_manifest ("
            "rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, content_sha256, indexed_at, racy"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(rel_path) DO UPDATE SET "
            "dev = excluded.dev, "
            "ino = excluded.ino, "
            "ctime_ns = excluded.ctime_ns, "
            "size_bytes = excluded.size_bytes, "
            "mtime_ns = excluded.mtime_ns, "
            "content_sha256 = excluded.content_sha256, "
            "indexed_at = excluded.indexed_at, "
            "racy = excluded.racy;",
            (
                entry.rel_path,
                dev_blob,
                ino_blob,
                entry.ctime_ns,
                entry.size_bytes,
                entry.mtime_ns,
                entry.content_sha256,
                entry.indexed_at,
                entry.racy,
            ),
        )

    @staticmethod
    def get_entry(tx: ReadTx | Tx, rel_path: str) -> ManifestEntry | None:
        """Fetch a single lossless ``ManifestEntry`` by *rel_path*, or ``None`` if absent."""
        row = tx.fetchone(
            "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, "
            "content_sha256, indexed_at, racy "
            "FROM fsqlite_source_manifest WHERE rel_path = ?;",
            (rel_path,),
        )
        if row is None:
            return None
        return ManifestEntry(
            rel_path=str(row[0]),
            dev=decode_u64_be(row[1]),
            ino=decode_u64_be(row[2]),
            ctime_ns=int(row[3]),
            size_bytes=int(row[4]),
            mtime_ns=int(row[5]),
            content_sha256=str(row[6]),
            indexed_at=str(row[7]),
            racy=int(row[8]),
        )

    @staticmethod
    def list_entries(tx: ReadTx | Tx) -> list[ManifestEntry]:
        """Return all lossless ``ManifestEntry`` rows ordered by ``rel_path``."""
        rows = tx.fetchall(
            "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, "
            "content_sha256, indexed_at, racy "
            "FROM fsqlite_source_manifest ORDER BY rel_path ASC;"
        )
        return [
            ManifestEntry(
                rel_path=str(r[0]),
                dev=decode_u64_be(r[1]),
                ino=decode_u64_be(r[2]),
                ctime_ns=int(r[3]),
                size_bytes=int(r[4]),
                mtime_ns=int(r[5]),
                content_sha256=str(r[6]),
                indexed_at=str(r[7]),
                racy=int(r[8]),
            )
            for r in rows
        ]

    @staticmethod
    def sync_tree(
        store: LocalStore,
        source_root: Path | str,
        index_fn: Callable[[Tx, str, bytes, str], None],
        *,
        on_delete: Callable[[Tx, str], None] | None = None,
        probe_dir: Path | str | None = None,
        probe_source_clock: bool = True,
        clock_granularity_ns: int = DEFAULT_CLOCK_GRANULARITY_NS,
        max_retries: int = DEFAULT_MAX_FILE_RETRIES,
        follow_symlinks: bool = False,
        bump_revision: bool = True,
        clock_sampler: Callable[[int], int | None] | None = None,
        _after_read_hook: Callable[[str, int], None] | None = None,
    ) -> SyncStats:
        """Synchronize *source_root* into *store*'s ``fsqlite_source_manifest`` and derived tables.

        - Skips a file ONLY when ``racy == 0``, all 5 lossless fields
          ``(dev, ino, ctime_ns, size_bytes, mtime_ns)`` match exactly, AND a verified
          pre-read ``source_now_ns`` satisfies ``source_now_ns - max(mtime_ns, ctime_ns) > G``.
        - Unconditionally re-reads and re-hashes every ``racy == 1`` row even after time advances
          (``C16``), clearing ``racy = 0`` only after re-hashing with a verified pre-read source
          clock past granularity ``G`` (``F7``).
        - Runs the pre/post ``stat`` stability retry loop (``A27``) before committing all derived
          rows, manifest upserts, and deletions atomically in one ``store.write()`` transaction.
        """
        if type(probe_source_clock) is not bool:
            raise InvalidArgumentError(
                f"probe_source_clock must be a bool, got {type(probe_source_clock).__name__}."
            )
        if type(follow_symlinks) is not bool:
            raise InvalidArgumentError(
                f"follow_symlinks must be a bool, got {type(follow_symlinks).__name__}."
            )
        if not is_exact_int(clock_granularity_ns) or clock_granularity_ns < 0:
            raise InvalidArgumentError(
                f"clock_granularity_ns must be a non-negative integer, got {clock_granularity_ns!r}."
            )
        if not is_exact_int(max_retries) or max_retries < 0:
            raise InvalidArgumentError(
                f"max_retries must be a non-negative integer, got {max_retries!r}."
            )

        root_path = Path(source_root)
        try:
            root_st = os.stat(root_path)
        except FileNotFoundError as exc:
            raise InvalidArgumentError(f"source_root does not exist: {root_path}") from exc
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed to stat source_root {root_path}: {exc}"
            ) from exc
        if not stat.S_ISDIR(root_st.st_mode):
            raise InvalidArgumentError(f"source_root is not a directory: {root_path}")
        root_real = Path(os.path.realpath(root_path))

        resolved_probe_dir: Path | None = None
        if probe_dir is not None:
            resolved_probe_dir = Path(probe_dir)

        # 1. Load existing manifest rows in a read transaction (outside write lock).
        def _load_existing(rtx: ReadTx) -> tuple[bool, dict[str, _RawManifestRow]]:
            tbl = rtx.fetchone(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name = 'fsqlite_source_manifest';"
            )
            if tbl is None:
                return False, {}
            rows = rtx.fetchall(
                "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, "
                "content_sha256, indexed_at, racy FROM fsqlite_source_manifest;"
            )
            existing_map: dict[str, _RawManifestRow] = {}
            for r in rows:
                if (
                    isinstance(r[0], str)
                    and isinstance(r[1], bytes)
                    and len(r[1]) == 8
                    and isinstance(r[2], bytes)
                    and len(r[2]) == 8
                    and is_exact_int(r[3])
                    and is_exact_int(r[4])
                    and is_exact_int(r[5])
                    and isinstance(r[6], str)
                    and isinstance(r[7], str)
                    and is_exact_int(r[8])
                ):
                    existing_map[r[0]] = _RawManifestRow(
                        rel_path=r[0],
                        dev_blob=r[1],
                        ino_blob=r[2],
                        ctime_ns=r[3],
                        size_bytes=r[4],
                        mtime_ns=r[5],
                        content_sha256=r[6],
                        indexed_at=r[7],
                        racy=r[8],
                    )
            return True, existing_map

        table_exists, existing = store.read(_load_existing)

        # 2. Deterministically walk source_root (no-follow symlinks by default).
        discovered, skipped_symlinks = _walk_source_tree(
            root_real,
            follow_symlinks=follow_symlinks,
        )

        # 3. Evaluate lossless 5-tuple + racy + verified pre-read source clock per device.
        dev_clocks: dict[int, int | None] = {}
        present_rel_paths: set[str] = set()
        pending_updates: list[_PendingIndexRecord] = []
        skipped_count = 0
        total_retries = 0
        racy_count = 0

        for rel_path, entry_path, st in discovered:
            if st.st_dev not in dev_clocks:
                dev_clocks[st.st_dev] = _sample_verified_source_clock_ns(
                    st.st_dev,
                    source_root=root_real,
                    probe_dir=resolved_probe_dir,
                    probe_source_clock=probe_source_clock,
                    clock_sampler=clock_sampler,
                )
            source_now_ns = dev_clocks[st.st_dev]
            identity = _encode_stat_identity(*_stat_tuple_from_result(st))
            prev = existing.get(rel_path)

            can_skip = (
                prev is not None
                and prev.racy == 0
                and identity.lossless
                and prev.dev_blob == identity.dev_blob
                and prev.ino_blob == identity.ino_blob
                and prev.ctime_ns == identity.ctime_ns
                and prev.size_bytes == identity.size_bytes
                and prev.mtime_ns == identity.mtime_ns
                and source_now_ns is not None
                and (source_now_ns - max(identity.mtime_ns, identity.ctime_ns))
                > clock_granularity_ns
            )
            if can_skip:
                present_rel_paths.add(rel_path)
                skipped_count += 1
                continue

            record, file_retries = _read_stable_file(
                rel_path,
                entry_path,
                source_root=root_real,
                probe_dir=resolved_probe_dir,
                probe_source_clock=probe_source_clock,
                clock_granularity_ns=clock_granularity_ns,
                max_retries=max_retries,
                follow_symlinks=follow_symlinks,
                initial_dev_clocks=dev_clocks,
                clock_sampler=clock_sampler,
                after_read_hook=_after_read_hook,
            )
            total_retries += file_retries
            if record is None:
                continue
            present_rel_paths.add(rel_path)
            pending_updates.append(record)
            if record.racy == 1:
                racy_count += 1

        deleted_rel_paths = sorted(set(existing.keys()) - present_rel_paths)

        # 4. Atomically commit derived updates, manifest upserts, and deletions in ONE write tx.
        if (not table_exists) or pending_updates or deleted_rel_paths:

            def _commit_sync(tx: Tx) -> None:
                tx.execute(FSQLITE_SOURCE_MANIFEST_DDL)
                for rec in pending_updates:
                    index_fn(tx, rec.rel_path, rec.data, rec.content_sha256)
                    tx.execute(
                        "INSERT INTO fsqlite_source_manifest ("
                        "rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, "
                        "content_sha256, indexed_at, racy"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                        "ON CONFLICT(rel_path) DO UPDATE SET "
                        "dev = excluded.dev, "
                        "ino = excluded.ino, "
                        "ctime_ns = excluded.ctime_ns, "
                        "size_bytes = excluded.size_bytes, "
                        "mtime_ns = excluded.mtime_ns, "
                        "content_sha256 = excluded.content_sha256, "
                        "indexed_at = excluded.indexed_at, "
                        "racy = excluded.racy;",
                        (
                            rec.rel_path,
                            rec.identity.dev_blob,
                            rec.identity.ino_blob,
                            rec.identity.ctime_ns,
                            rec.identity.size_bytes,
                            rec.identity.mtime_ns,
                            rec.content_sha256,
                            rec.indexed_at,
                            rec.racy,
                        ),
                    )
                for rel_path in deleted_rel_paths:
                    if on_delete is not None:
                        on_delete(tx, rel_path)
                    tx.execute(
                        "DELETE FROM fsqlite_source_manifest WHERE rel_path = ?;",
                        (rel_path,),
                    )

            store.write(_commit_sync, bump_revision=bump_revision)

        return SyncStats(
            scanned=len(present_rel_paths),
            indexed=len(pending_updates),
            skipped=skipped_count,
            deleted=len(deleted_rel_paths),
            racy=racy_count,
            retries=total_retries,
            skipped_symlinks=skipped_symlinks,
        )


__all__ = [
    "CACHE_KEY_RE",
    "DEFAULT_CLOCK_GRANULARITY_NS",
    "DEFAULT_MAX_FILE_RETRIES",
    "FSQLITE_SOURCE_MANIFEST_DDL",
    "HEX_SHARD_RE",
    "INT64_MAX",
    "INT64_MIN",
    "SHA256_STRICT_RE",
    "SQL_IDENT_RE",
    "UINT64_MAX",
    "UINT64_MIN",
    "CacheBlobs",
    "CasBlobs",
    "ManifestEntry",
    "ProjectionManifest",
    "StagedCasBlob",
    "SyncStats",
    "decode_u64_be",
    "derive_cache_shard",
    "encode_u64_be",
    "normalize_rel_path",
    "validate_cache_key",
    "validate_sha256_hex",
    "validate_shard",
]
