"""Phase 2A LocalStore (WAL) engine, process connection registry, guarded Tx/ReadTx, compact, guest reads, and seal.

Implements ``docs/format-spec.md#wal-engine-contract`` and
``docs/format-spec.md#initialization-ownership-immutable-initintentjson-and-create-only-publication``.
"""

from __future__ import annotations

import contextlib
import errno
import os
import random
import sqlite3
import stat
import struct
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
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
)
from fsqlite.errors import (
    CorruptStoreError,
    GuestReadRequiresExportError,
    HandleOwnershipError,
    InvalidArgumentError,
    InvalidDescriptorError,
    IoError,
    LockTimeoutError,
    NewerSchemaError,
    NonLocalMountError,
    NotAStoreError,
    ReadOnlyTransactionError,
    StoreAlreadyExistsError,
    StoreConfigConflictError,
    StoreInFlightError,
    TransactionAbortedError,
    UnsupportedFormatError,
    UnsupportedSqliteVersionError,
    WriteConflictError,
)
from fsqlite.json_strict import (
    APP_ID,
    FORMAT_VERSION,
    INT32_MAX,
    INT32_MIN,
    MAX_DESCRIPTOR_BYTES,
    MAX_INTENT_BYTES,
    VALID_BLOBS_MODES,
    VALID_DURABILITIES,
    VALID_ENGINES,
    NonRegularFileError,
    StoreDescriptor,
    StrictJsonError,
    canonical_json_bytes,
    is_exact_int,
    is_valid_rfc3339_utc,
    is_valid_uuidv4,
    new_uuidv4,
    parse_descriptor_bytes,
    parse_json_strict_bytes,
    read_bounded_regular_file,
    utc_now_iso,
)
from fsqlite.mount import (
    MountInfo,
    admit_mount,
    mount_admission_action,
    resolve_mount,
    resolve_relocation,
)

T = TypeVar("T")

# ---------------------------------------------------------------------------
# Normative constants (docs/format-spec.md & docs/polyglot-guidelines.md)
# ---------------------------------------------------------------------------

MIN_SQLITE_VERSION: tuple[int, int, int] = (3, 51, 3)

DEFAULT_BUSY_TIMEOUT_MS: int = 5_000
DEFAULT_WAL_AUTOCHECKPOINT: int = 1_000
DEFAULT_JOURNAL_SIZE_LIMIT: int = 67_108_864  # 64 MiB soft target

DEFAULT_WRITE_ACQUIRE_BASE_MS: int = 10
DEFAULT_WRITE_ACQUIRE_CAP_MS: int = 250
DEFAULT_WRITE_ACQUIRE_DEADLINE_MS: int = 10_000
DEFAULT_WRITE_RETRY_MAX: int = 5

DEFAULT_INIT_LOCK_TIMEOUT_MS: int = 10_000
DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS: int = 30_000

SQLITE_HEADER_MAGIC: bytes = b"SQLite format 3\x00"
SQLITE_HEADER_BYTES: int = 100
_VALID_SQLITE_PAGE_SIZES: frozenset[int] = frozenset(
    {512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}
)

# SQLite primary and extended result codes.
_SQLITE_BUSY: int = 5
_SQLITE_LOCKED: int = 6
_SQLITE_READONLY: int = 8
_SQLITE_IOERR: int = 10
_SQLITE_CORRUPT: int = 11
_SQLITE_FULL: int = 13
_SQLITE_CANTOPEN: int = 14
_SQLITE_CONSTRAINT: int = 19
_SQLITE_NOTADB: int = 26

_SQLITE_IOERR_SHM_CODES: frozenset[int] = frozenset(
    {
        4618,  # SQLITE_IOERR_SHMOPEN
        4874,  # SQLITE_IOERR_SHMSIZE
        5130,  # SQLITE_IOERR_SHMLOCK
        5386,  # SQLITE_IOERR_SHMMAP
    }
)

# Forbidden leading SQL keywords inside guarded Tx and ReadTx (F5, F10, E13).
FORBIDDEN_TX_KEYWORDS: frozenset[str] = frozenset(
    {
        "ATTACH",
        "DETACH",
        "BEGIN",
        "COMMIT",
        "END",
        "ROLLBACK",
        "SAVEPOINT",
        "RELEASE",
    }
)

# Mutating leading SQL keywords rejected on ReadTx before execution (C9).
_READTX_MUTATING_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "REPLACE",
        "CREATE",
        "ALTER",
        "DROP",
        "VACUUM",
        "REINDEX",
        "ANALYZE",
    }
)

# Read-only inspection PRAGMAs permitted to take a parenthesized argument inside ReadTx.
_READTX_ALLOWED_ARG_PRAGMAS: frozenset[str] = frozenset(
    {
        "table_info",
        "table_xinfo",
        "table_list",
        "index_list",
        "index_info",
        "index_xinfo",
        "foreign_key_list",
        "foreign_key_check",
        "quick_check",
        "integrity_check",
        "collation_list",
        "function_list",
        "module_list",
        "pragma_list",
        "database_list",
        "compile_options",
        "stats",
    }
)

# Maintenance/mutating PRAGMAs rejected even without '=' or '(' on ReadTx.
_READTX_ALWAYS_FORBIDDEN_PRAGMAS: frozenset[str] = frozenset(
    {
        "optimize",
        "wal_checkpoint",
        "incremental_vacuum",
        "shrink_memory",
    }
)

INIT_INTENT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "format",
        "store_id",
        "engine",
        "durability",
        "blobs_mode",
        "app_id",
        "schema_version",
        "attempt_id",
        "created_at",
    }
)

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


# ---------------------------------------------------------------------------
# SQLite version admission (A14) and error classification
# ---------------------------------------------------------------------------


def check_sqlite_version(
    version_info: tuple[int, int, int] | None = None,
    *,
    attested_backport: bool = False,
) -> tuple[int, int, int]:
    """Verify linked SQLite version is ``>= 3.51.3`` (or caller explicitly attested a backport).

    Raises ``UnsupportedSqliteVersionError`` if below ``MIN_SQLITE_VERSION``.
    """
    raw = sqlite3.sqlite_version_info if version_info is None else version_info
    if len(raw) < 3 or not all(is_exact_int(part) and part >= 0 for part in raw[:3]):
        raise InvalidArgumentError(f"Invalid SQLite version tuple: {raw!r}.")
    resolved = (int(raw[0]), int(raw[1]), int(raw[2]))
    if not attested_backport and resolved < MIN_SQLITE_VERSION:
        ver_str = f"{resolved[0]}.{resolved[1]}.{resolved[2]}"
        min_str = f"{MIN_SQLITE_VERSION[0]}.{MIN_SQLITE_VERSION[1]}.{MIN_SQLITE_VERSION[2]}"
        raise UnsupportedSqliteVersionError(
            f"Linked SQLite {ver_str} is older than required minimum {min_str} for concurrent WAL.",
            details={"sqlite_version": ver_str, "required_min": min_str},
        )
    return resolved


def _sqlite_errcode(exc: sqlite3.Error) -> int | None:
    code = getattr(exc, "sqlite_errorcode", None)
    return int(code) if isinstance(code, int) else None


def _sqlite_primary_code(exc: sqlite3.Error) -> int | None:
    code = _sqlite_errcode(exc)
    return (code & 0xFF) if code is not None else None


def _is_sqlite_busy(exc: sqlite3.Error) -> bool:
    primary = _sqlite_primary_code(exc)
    if primary is not None:
        return primary == _SQLITE_BUSY
    msg = str(exc).lower()
    return "database is locked" in msg or "busy" in msg


def _is_sqlite_locked(exc: sqlite3.Error) -> bool:
    primary = _sqlite_primary_code(exc)
    if primary is not None:
        return primary == _SQLITE_LOCKED
    return "database table is locked" in str(exc).lower()


def _is_sqlite_readonly(exc: sqlite3.Error) -> bool:
    primary = _sqlite_primary_code(exc)
    if primary is not None:
        return primary == _SQLITE_READONLY
    return "readonly" in str(exc).lower()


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


def _is_sqlite_constraint(exc: sqlite3.Error) -> bool:
    primary = _sqlite_primary_code(exc)
    if primary is not None:
        return primary == _SQLITE_CONSTRAINT
    return isinstance(exc, sqlite3.IntegrityError)


def _is_guest_coordination_unavailable(exc: sqlite3.Error) -> bool:
    code = _sqlite_errcode(exc)
    primary = _sqlite_primary_code(exc)
    if primary in (_SQLITE_READONLY, _SQLITE_CANTOPEN):
        return True
    if code in _SQLITE_IOERR_SHM_CODES:
        return True
    msg = str(exc).lower()
    return "readonly" in msg or "unable to open database file" in msg


def _sqlite_error_details(exc: sqlite3.Error) -> dict[str, Any]:
    details: dict[str, Any] = {}
    code = _sqlite_errcode(exc)
    if code is not None:
        details["sqlite_errorcode"] = code
    name = getattr(exc, "sqlite_errorname", None)
    if isinstance(name, str):
        details["sqlite_errorname"] = name
    return details


# ---------------------------------------------------------------------------
# 100-byte SQLite header inspection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SqliteHeaderInfo:
    """Parsed fields from the 100-byte SQLite database file header."""

    page_size: int
    user_version: int
    application_id: int


def parse_sqlite_header_bytes(raw: bytes) -> SqliteHeaderInfo:
    """Validate and parse a 100-byte SQLite database header, raising ``CorruptStoreError`` on mismatch."""
    if len(raw) < SQLITE_HEADER_BYTES:
        raise CorruptStoreError(
            f"SQLite database file is truncated (< 100 bytes; got {len(raw)} bytes)."
        )
    if raw[:16] != SQLITE_HEADER_MAGIC:
        raise CorruptStoreError("Invalid SQLite database header magic bytes.")
    (raw_page_size,) = struct.unpack_from(">H", raw, 16)
    page_size = 65536 if raw_page_size == 1 else raw_page_size
    if page_size not in _VALID_SQLITE_PAGE_SIZES:
        raise CorruptStoreError(f"Invalid SQLite page size in header: {page_size}.")
    (user_version,) = struct.unpack_from(">i", raw, 60)
    (application_id,) = struct.unpack_from(">i", raw, 68)
    return SqliteHeaderInfo(
        page_size=page_size,
        user_version=user_version,
        application_id=application_id,
    )


def read_sqlite_header_readonly(db_path: Path | str) -> SqliteHeaderInfo:
    """Read strictly the first 100 bytes of *db_path* using ``O_RDONLY | O_NOFOLLOW``.

    Callers MUST NOT invoke this on an inode that is currently open in the process-wide
    connection registry (closing a raw fd on a live WAL inode drops POSIX ``fcntl`` locks).
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(db_path), flags)
    except FileNotFoundError as exc:
        raise CorruptStoreError(f"Missing SQLite database file: {db_path}") from exc
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise CorruptStoreError(
                f"SQLite database path is a symlink or directory, not a regular file: {db_path}"
            ) from exc
        raise IoError.from_os_error(exc, f"Failed to open {db_path}: {exc}") from exc

    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to fstat {db_path}: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise CorruptStoreError(f"SQLite database path is not a regular file: {db_path}")
        buf = bytearray()
        while len(buf) < SQLITE_HEADER_BYTES:
            try:
                chunk = os.read(fd, SQLITE_HEADER_BYTES - len(buf))
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to read header of {db_path}: {exc}"
                ) from exc
            if not chunk:
                break
            buf.extend(chunk)
        return parse_sqlite_header_bytes(bytes(buf))
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


# ---------------------------------------------------------------------------
# Immutable init.intent.json schema and parser
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InitIntent:
    """Validated immutable ``<store_dir>/init.intent.json`` initialization record."""

    format: Literal["f2.0"]
    store_id: str
    engine: Literal["wal", "snapshot"]
    durability: Literal["authoritative", "cache"]
    blobs_mode: Literal["none", "cache", "cas", "projection"]
    app_id: int
    schema_version: int | None
    attempt_id: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "store_id": self.store_id,
            "engine": self.engine,
            "durability": self.durability,
            "blobs_mode": self.blobs_mode,
            "app_id": self.app_id,
            "schema_version": self.schema_version,
            "attempt_id": self.attempt_id,
            "created_at": self.created_at,
        }


def parse_init_intent_bytes(raw: bytes) -> InitIntent:
    """Parse and strictly validate ``init.intent.json`` bytes against the f2.0 contract."""
    try:
        parsed = parse_json_strict_bytes(
            raw,
            max_bytes=MAX_INTENT_BYTES,
            schema_int_keys=frozenset({"app_id"}),
            nullable_schema_int_keys=frozenset({"schema_version"}),
            validate_payload_numbers=True,
        )
    except StrictJsonError as exc:
        raise CorruptStoreError(f"Malformed init.intent.json: {exc}") from exc

    if not isinstance(parsed, dict):
        raise CorruptStoreError("init.intent.json root value must be a JSON object.")

    keys = set(parsed.keys())
    unknown = sorted(keys - INIT_INTENT_REQUIRED_KEYS)
    if unknown:
        raise CorruptStoreError(f"Unknown keys in init.intent.json: {unknown}.")
    missing = sorted(INIT_INTENT_REQUIRED_KEYS - keys)
    if missing:
        raise CorruptStoreError(f"Missing required keys in init.intent.json: {missing}.")

    fmt = parsed["format"]
    if fmt != FORMAT_VERSION:
        raise CorruptStoreError(f"Invalid format in init.intent.json: {fmt!r}.")

    store_id = parsed["store_id"]
    if not isinstance(store_id, str) or not is_valid_uuidv4(store_id):
        raise CorruptStoreError(f"Invalid store_id in init.intent.json: {store_id!r}.")

    engine = parsed["engine"]
    if not isinstance(engine, str) or engine not in VALID_ENGINES:
        raise CorruptStoreError(f"Invalid engine in init.intent.json: {engine!r}.")

    durability = parsed["durability"]
    if not isinstance(durability, str) or durability not in VALID_DURABILITIES:
        raise CorruptStoreError(f"Invalid durability in init.intent.json: {durability!r}.")

    blobs_mode = parsed["blobs_mode"]
    if not isinstance(blobs_mode, str) or blobs_mode not in VALID_BLOBS_MODES:
        raise CorruptStoreError(f"Invalid blobs_mode in init.intent.json: {blobs_mode!r}.")

    if durability == "cache" and blobs_mode == "cas":
        raise CorruptStoreError(
            "Invalid init.intent.json: durability='cache' cannot be paired with blobs_mode='cas'."
        )

    app_id = parsed["app_id"]
    if type(app_id) is not int or app_id != APP_ID:
        raise CorruptStoreError(f"Invalid app_id in init.intent.json: {app_id!r}.")

    schema_version = parsed["schema_version"]
    if schema_version is not None and (
        type(schema_version) is not int or not (INT32_MIN <= schema_version <= INT32_MAX)
    ):
        raise CorruptStoreError(
            f"Invalid schema_version in init.intent.json (expected int32 or null): {schema_version!r}."
        )

    attempt_id = parsed["attempt_id"]
    if not isinstance(attempt_id, str) or not is_valid_uuidv4(attempt_id):
        raise CorruptStoreError(f"Invalid attempt_id in init.intent.json: {attempt_id!r}.")

    created_at = parsed["created_at"]
    if not isinstance(created_at, str) or not is_valid_rfc3339_utc(created_at):
        raise CorruptStoreError(f"Invalid created_at in init.intent.json: {created_at!r}.")

    return InitIntent(
        format="f2.0",
        store_id=store_id,
        engine=engine,  # type: ignore[arg-type]
        durability=durability,  # type: ignore[arg-type]
        blobs_mode=blobs_mode,  # type: ignore[arg-type]
        app_id=app_id,
        schema_version=schema_version,
        attempt_id=attempt_id,
        created_at=created_at,
    )


# ---------------------------------------------------------------------------
# Process-global connection registry and pre-lock post-fork() guard (C8, A26)
# ---------------------------------------------------------------------------


@dataclass
class RegistryEntry:
    """Process-wide WAL SQLite connection entry keyed by ``(st_dev, st_ino)``."""

    inode_key: tuple[int, int]
    conn: sqlite3.Connection
    lock: threading.Lock
    refcount: int
    owner_thread: int | None
    store_id: str
    path: Path
    db_path: Path
    durability: Literal["authoritative", "cache"]
    creator_pid: int
    retired: bool = False
    write_counter: int = 0
    reconnect_gen: int = 1


# Recorded atomically outside _REGISTRY_LOCK so post-fork() callers NEVER acquire
# an inherited mutex before failing closed with HandleOwnershipError.
_REGISTRY_CREATOR_PID: int | None = None
_REGISTRY_LOCK: threading.Lock = threading.Lock()
_CONNECTION_REGISTRY: dict[tuple[int, int], RegistryEntry] = {}


def check_process_not_forked() -> None:
    """Verify current PID matches registry ``creator_pid`` BEFORE acquiring any mutex.

    If the process-global connection registry was initialized or populated in a parent
    process before ``fork()``, fail closed immediately with ``HandleOwnershipError``
    without acquiring inherited locks, touching SQLite, or closing inherited fds.
    """
    creator = _REGISTRY_CREATOR_PID
    if creator is not None and os.getpid() != creator:
        raise HandleOwnershipError(
            "fsqlite connection registry cannot be used in a forked child process "
            f"(creator_pid={creator}, current_pid={os.getpid()}).",
            details={"creator_pid": creator, "current_pid": os.getpid()},
        )


def _mark_registry_initialized() -> int:
    """Record current PID as registry creator (caller already checked ``check_process_not_forked``)."""
    global _REGISTRY_CREATOR_PID
    pid = os.getpid()
    if _REGISTRY_CREATOR_PID is None:
        _REGISTRY_CREATOR_PID = pid
    elif pid != _REGISTRY_CREATOR_PID:
        raise HandleOwnershipError(
            "fsqlite connection registry cannot be used in a forked child process "
            f"(creator_pid={_REGISTRY_CREATOR_PID}, current_pid={pid}).",
            details={"creator_pid": _REGISTRY_CREATOR_PID, "current_pid": pid},
        )
    return pid


def get_registry_connection_for_inode(dev: int, ino: int) -> RegistryEntry | None:
    """Return active ``RegistryEntry`` for ``(st_dev, st_ino)``, or ``None`` if not open.

    Enforces ``check_process_not_forked()`` strictly BEFORE acquiring ``_REGISTRY_LOCK``.
    Used by ``recognize.py``, ``gc.py``, and ``open_wal_store()`` to reuse an open SQLite
    connection without performing raw ``open()``/``close()`` on a live WAL inode.
    """
    check_process_not_forked()
    with _REGISTRY_LOCK:
        entry = _CONNECTION_REGISTRY.get((dev, ino))
        if entry is not None and entry.retired:
            return None
        return entry


@contextlib.contextmanager
def borrow_registry_connection(
    dev: int,
    ino: int,
    *,
    blocking: bool = True,
) -> Iterator[RegistryEntry | None]:
    """Safely borrow an open ``RegistryEntry`` for ``(dev, ino)`` while pinning its refcount and lock.

    Yields ``None`` if no live connection is registered for ``(dev, ino)``.
    Prevents concurrent teardown while the caller inspects metadata on ``entry.conn``.
    """
    check_process_not_forked()
    with _REGISTRY_LOCK:
        entry = _CONNECTION_REGISTRY.get((dev, ino))
        if entry is None or entry.retired:
            entry = None
        else:
            entry.refcount += 1

    if entry is None:
        yield None
        return

    acquired = False
    try:
        acquired = entry.lock.acquire(blocking=blocking)
        if not acquired:
            raise HandleOwnershipError(
                "Connection is currently owned by an active callback in another thread."
            )
        if entry.retired:
            yield None
            return
        entry.owner_thread = threading.get_ident()
        try:
            yield entry
        finally:
            entry.owner_thread = None
    finally:
        if acquired:
            entry.lock.release()
        _release_registry_entry(entry)


def registry_inode_count() -> int:
    """Return number of live inode entries in the process-global connection registry."""
    check_process_not_forked()
    with _REGISTRY_LOCK:
        return len(_CONNECTION_REGISTRY)


def _retire_registry_entry(entry: RegistryEntry) -> None:
    """Immediately retire, evict from registry, and close a connection whose cleanup failed."""
    entry.retired = True
    with _REGISTRY_LOCK:
        if _CONNECTION_REGISTRY.get(entry.inode_key) is entry:
            del _CONNECTION_REGISTRY[entry.inode_key]
    with contextlib.suppress(Exception):
        entry.conn.close()


def _rollback_or_retire(entry: RegistryEntry) -> None:
    """Execute ``ROLLBACK`` if SQLite is still in a transaction; retire/close if unconfirmed (F3)."""
    if entry.retired:
        return
    try:
        in_tx = entry.conn.in_transaction
    except Exception:
        _retire_registry_entry(entry)
        return
    if not in_tx:
        return
    try:
        entry.conn.execute("ROLLBACK;")
    except Exception:
        _retire_registry_entry(entry)
        return
    try:
        still_in_tx = entry.conn.in_transaction
    except Exception:
        _retire_registry_entry(entry)
        return
    if still_in_tx:
        _retire_registry_entry(entry)


def _release_registry_entry(entry: RegistryEntry) -> None:
    """Decrement *entry* refcount, closing its connection strictly after any active callback finishes."""
    check_process_not_forked()
    should_close = False
    with _REGISTRY_LOCK:
        entry.refcount -= 1
        if entry.refcount <= 0:
            entry.refcount = 0
            if _CONNECTION_REGISTRY.get(entry.inode_key) is entry:
                del _CONNECTION_REGISTRY[entry.inode_key]
            should_close = True

    if should_close and not entry.retired:
        # Block teardown until any concurrent callback on another thread finishes (C8).
        entry.lock.acquire()
        try:
            if not entry.retired:
                entry.retired = True
                if entry.conn.in_transaction:
                    with contextlib.suppress(Exception):
                        entry.conn.execute("ROLLBACK;")
                with contextlib.suppress(Exception):
                    entry.conn.close()
        finally:
            entry.lock.release()


# ---------------------------------------------------------------------------
# Single-statement SQL scanner and guard (C3, C9, E2, E13, F5, F10)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _SqlToken:
    kind: Literal["word", "ident", "string", "semi", "eq", "lparen", "rparen", "dot", "other"]
    text: str


def _scan_sql_tokens(sql: str) -> list[_SqlToken]:
    """Lex SQLite SQL into structural tokens, skipping whitespace and ``--``/``/* */`` comments."""
    tokens: list[_SqlToken] = []
    n = len(sql)
    i = 0
    while i < n:
        ch = sql[i]
        # Whitespace
        if ch.isspace():
            i += 1
            continue
        # Line comment: -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue
        # Block comment: /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                raise InvalidArgumentError("Unterminated SQL block comment.")
            i = end + 2
            continue
        # Single-quoted string literal (handles '' escapes)
        if ch == "'":
            start = i
            i += 1
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(_SqlToken("string", sql[start:i]))
            continue
        # Double-quoted identifier (handles "" escapes)
        if ch == '"':
            start = i
            i += 1
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(_SqlToken("ident", sql[start:i]))
            continue
        # Backtick-quoted identifier (handles `` escapes)
        if ch == "`":
            start = i
            i += 1
            while i < n:
                if sql[i] == "`":
                    if i + 1 < n and sql[i + 1] == "`":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(_SqlToken("ident", sql[start:i]))
            continue
        # Bracket-quoted identifier: [...]
        if ch == "[":
            start = i
            end = sql.find("]", i + 1)
            i = n if end == -1 else end + 1
            tokens.append(_SqlToken("ident", sql[start:i]))
            continue
        # Hex blob literal: X'...' / x'...'
        if ch in ("X", "x") and i + 1 < n and sql[i + 1] == "'":
            start = i
            i += 2
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            tokens.append(_SqlToken("string", sql[start:i]))
            continue
        # Statement separator & punctuation
        if ch == ";":
            tokens.append(_SqlToken("semi", ";"))
            i += 1
            continue
        if ch == "=":
            tokens.append(_SqlToken("eq", "="))
            i += 1
            continue
        if ch == "(":
            tokens.append(_SqlToken("lparen", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(_SqlToken("rparen", ")"))
            i += 1
            continue
        if ch == ".":
            tokens.append(_SqlToken("dot", "."))
            i += 1
            continue
        # Unquoted SQL keyword / identifier
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in ("_", "$")):
                i += 1
            tokens.append(_SqlToken("word", sql[start:i]))
            continue
        # Other punctuation / numbers / operators
        tokens.append(_SqlToken("other", ch))
        i += 1
    return tokens


def _unquote_ident(tok: _SqlToken) -> str:
    text = tok.text
    if tok.kind == "ident" and len(text) >= 2:
        if text[0] == '"' and text[-1] == '"':
            return text[1:-1].replace('""', '"')
        if text[0] == "`" and text[-1] == "`":
            return text[1:-1].replace("``", "`")
        if text[0] == "[" and text[-1] == "]":
            return text[1:-1]
    return text


def _check_readtx_pragma(tokens: list[_SqlToken]) -> None:
    """Reject any mutating or query_only-escaping PRAGMA inside ``ReadTx``."""
    # tokens[0] is PRAGMA; strip optional trailing semicolon.
    body = tokens[1:-1] if tokens and tokens[-1].kind == "semi" else tokens[1:]
    if not body:
        raise ReadOnlyTransactionError("Incomplete PRAGMA statement inside read-only transaction.")

    # Extract pragma name (handling optional schema prefix: PRAGMA main.name ...).
    idx = 0
    if len(body) >= 3 and body[1].kind == "dot":
        idx = 2
    if idx >= len(body):
        raise ReadOnlyTransactionError("Malformed PRAGMA statement inside read-only transaction.")
    pragma_name = _unquote_ident(body[idx]).lower()
    rest = body[idx + 1 :]

    if pragma_name in _READTX_ALWAYS_FORBIDDEN_PRAGMAS:
        raise ReadOnlyTransactionError(
            f"Mutating/maintenance PRAGMA {pragma_name!r} is forbidden inside ReadTx."
        )
    # Any PRAGMA assignment form (`PRAGMA x = ...`) mutates connection or DB state.
    if any(tok.kind == "eq" for tok in rest):
        raise ReadOnlyTransactionError(
            f"Mutating PRAGMA {pragma_name!r} assignment is forbidden inside ReadTx."
        )
    # Parenthesized form `PRAGMA name(arg)` is allowed ONLY for pure inspection pragmas.
    if any(tok.kind == "lparen" for tok in rest) and pragma_name not in _READTX_ALLOWED_ARG_PRAGMAS:
        raise ReadOnlyTransactionError(
            f"Mutating PRAGMA {pragma_name!r}(...) call is forbidden inside ReadTx."
        )


def _is_create_trigger(tokens: list[_SqlToken]) -> bool:
    if len(tokens) < 2 or tokens[0].kind != "word" or tokens[0].text.upper() != "CREATE":
        return False
    if tokens[1].kind == "word" and tokens[1].text.upper() == "TRIGGER":
        return True
    return (
        len(tokens) >= 3
        and tokens[1].kind == "word"
        and tokens[1].text.upper() in ("TEMP", "TEMPORARY")
        and tokens[2].kind == "word"
        and tokens[2].text.upper() == "TRIGGER"
    )


def _assert_single_statement(tokens: list[_SqlToken]) -> None:
    """Reject multi-statement SQL while allowing semicolons inside a single ``CREATE TRIGGER`` body."""
    if tokens[0].kind == "semi":
        raise InvalidArgumentError("Empty leading SQL statement before semicolon.")

    if not _is_create_trigger(tokens):
        for pos, tok in enumerate(tokens):
            if tok.kind == "semi" and pos != len(tokens) - 1:
                raise InvalidArgumentError(
                    "Multi-statement SQL is forbidden inside guarded transactions."
                )
        return

    # Single CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN <stmt>; ... END [;]
    in_body = False
    body_ended = False
    paren_depth = 0
    case_depth = 0
    n = len(tokens)

    for pos, tok in enumerate(tokens):
        if body_ended:
            if tok.kind == "semi" and pos == n - 1:
                return
            raise InvalidArgumentError(
                "Multi-statement SQL is forbidden inside guarded transactions."
            )

        if tok.kind == "lparen":
            paren_depth += 1
            continue
        if tok.kind == "rparen":
            if paren_depth > 0:
                paren_depth -= 1
            continue

        if not in_body:
            if tok.kind == "semi":
                raise InvalidArgumentError(
                    "Multi-statement SQL is forbidden inside guarded transactions."
                )
            if paren_depth == 0 and tok.kind == "word" and tok.text.upper() == "BEGIN":
                in_body = True
            continue

        # Inside trigger BEGIN ... END body: semicolons separate trigger-body statements.
        if tok.kind == "word":
            upper = tok.text.upper()
            if upper == "CASE":
                case_depth += 1
            elif upper == "END":
                if case_depth > 0:
                    case_depth -= 1
                elif paren_depth == 0:
                    in_body = False
                    body_ended = True


def validate_guarded_sql(sql: str, *, read_only: bool = False) -> str:
    """Validate a single guarded SQL statement BEFORE execution on SQLite.

    - Rejects non-string SQL, NUL bytes, empty SQL, and multi-statement SQL with
      ``InvalidArgumentError``.
    - Rejects forbidden transaction-control and attachment keywords (``ATTACH``,
      ``DETACH``, ``BEGIN``, ``COMMIT``, ``END``, ``ROLLBACK``, ``SAVEPOINT``,
      ``RELEASE``) with ``InvalidArgumentError``.
    - When ``read_only=True``, rejects mutating DML/DDL keywords and mutating ``PRAGMA``
      statements (including ``PRAGMA query_only = OFF``) with ``ReadOnlyTransactionError``.

    Returns the uppercase leading SQL keyword (or ``""`` if statement starts with non-word).
    """
    if not isinstance(sql, str):
        raise InvalidArgumentError(f"SQL statement must be a str, got {type(sql).__name__}.")
    if "\x00" in sql:
        raise InvalidArgumentError("NUL byte is forbidden inside guarded SQL statements.")

    tokens = _scan_sql_tokens(sql)
    if not tokens:
        raise InvalidArgumentError("Empty SQL statement is forbidden inside guarded transactions.")

    _assert_single_statement(tokens)

    leading = tokens[0].text.upper() if tokens[0].kind == "word" else ""
    if leading in FORBIDDEN_TX_KEYWORDS:
        raise InvalidArgumentError(
            f"SQL statement starting with {leading!r} is forbidden inside guarded transactions."
        )

    if read_only:
        if leading in _READTX_MUTATING_KEYWORDS:
            raise ReadOnlyTransactionError(
                f"Mutating SQL statement {leading!r} is forbidden inside ReadTx."
            )
        if leading == "PRAGMA":
            _check_readtx_pragma(tokens)

    return leading


# ---------------------------------------------------------------------------
# Guarded QueryResult, ReadTx, and Tx (no raw connection/cursor, no executescript)
# ---------------------------------------------------------------------------


class QueryResult:
    """Eagerly materialized result of one guarded SQL statement.

    Holds ZERO references to the underlying ``sqlite3.Connection`` or ``sqlite3.Cursor``.
    """

    __slots__ = ("_index", "_rows", "description", "lastrowid", "rowcount")

    def __init__(
        self,
        rows: list[tuple[Any, ...]],
        *,
        rowcount: int,
        lastrowid: int | None,
        description: tuple[Any, ...] | None,
    ) -> None:
        self._rows: list[tuple[Any, ...]] = rows
        self._index: int = 0
        self.rowcount: int = rowcount
        self.lastrowid: int | None = lastrowid
        self.description: tuple[Any, ...] | None = description

    def fetchone(self) -> tuple[Any, ...] | None:
        if self._index >= len(self._rows):
            return None
        row = self._rows[self._index]
        self._index += 1
        return row

    def fetchmany(self, size: int = 1) -> list[tuple[Any, ...]]:
        if size <= 0 or self._index >= len(self._rows):
            return []
        end = min(len(self._rows), self._index + size)
        batch = self._rows[self._index : end]
        self._index = end
        return batch

    def fetchall(self) -> list[tuple[Any, ...]]:
        if self._index >= len(self._rows):
            return []
        remaining = self._rows[self._index :]
        self._index = len(self._rows)
        return remaining

    def scalar(self) -> Any:
        row = self.fetchone()
        if row is None or len(row) == 0:
            return None
        return row[0]

    def __iter__(self) -> Iterator[tuple[Any, ...]]:
        return iter(self.fetchall())

    def __len__(self) -> int:
        return len(self._rows)

    def __getitem__(self, index: int) -> tuple[Any, ...]:
        return self._rows[index]


class ReadTx:
    """Guarded read-only transaction handle passed to ``read(fn)`` and ``read_only_guest()``.

    - Never exposes the raw ``sqlite3.Connection`` or ``sqlite3.Cursor``.
    - Exposes NO ``executescript()`` API.
    - Enforces whole-callback thread ownership (``HandleOwnershipError``).
    - Checks ``conn.in_transaction`` BEFORE every statement AND on any SQL/iteration error
      (``E2``), permanently invalidating itself on SQLite automatic rollback.
    - Converts SQLite read-only errors into ``ReadOnlyTransactionError`` (``C9``).
    """

    __slots__ = ("_closed", "_conn", "_creator_pid", "_invalidated", "_owner_thread")

    def __init__(self, conn: sqlite3.Connection, *, owner_thread: int) -> None:
        self._conn: sqlite3.Connection = conn
        self._owner_thread: int = owner_thread
        self._creator_pid: int = os.getpid()
        self._invalidated: bool = False
        self._closed: bool = False

    def _assert_active(self) -> None:
        if os.getpid() != self._creator_pid:
            raise HandleOwnershipError(
                "ReadTx handle cannot be used across fork().",
                details={"creator_pid": self._creator_pid, "current_pid": os.getpid()},
            )
        check_process_not_forked()
        if threading.get_ident() != self._owner_thread:
            raise HandleOwnershipError(
                "ReadTx handle is owned exclusively by the invoking callback thread."
            )
        if self._closed or self._invalidated:
            raise TransactionAbortedError(
                "ReadTx handle has been invalidated or closed; cannot execute SQL."
            )
        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned read transaction; ReadTx permanently invalidated."
            )

    def execute(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> QueryResult:
        """Validate and execute one read-only SQL statement, returning a materialized ``QueryResult``."""
        self._assert_active()
        validate_guarded_sql(sql, read_only=True)
        # Re-verify transaction active right before SQLite execution.
        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned read transaction before execution."
            )

        cursor = self._conn.cursor()
        try:
            cursor.execute(sql, params)
            rows = cursor.fetchall() if cursor.description is not None else []
            result = QueryResult(
                rows,
                rowcount=cursor.rowcount,
                lastrowid=cursor.lastrowid,
                description=cursor.description,
            )
        except sqlite3.Error as exc:
            if not self._conn.in_transaction:
                self._invalidated = True
            if _is_sqlite_readonly(exc):
                raise ReadOnlyTransactionError(
                    f"Mutating SQL rejected inside ReadTx: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            if _is_sqlite_ioerr(exc):
                raise IoError(
                    f"SQLite I/O error inside ReadTx: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            if _is_sqlite_corrupt(exc):
                raise CorruptStoreError(
                    f"SQLite corruption detected inside ReadTx: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            raise
        finally:
            with contextlib.suppress(Exception):
                cursor.close()

        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned read transaction during statement execution."
            )
        return result

    def fetchone(
        self, sql: str, params: Sequence[Any] | dict[str, Any] = ()
    ) -> tuple[Any, ...] | None:
        return self.execute(sql, params).fetchone()

    def fetchall(
        self, sql: str, params: Sequence[Any] | dict[str, Any] = ()
    ) -> list[tuple[Any, ...]]:
        return self.execute(sql, params).fetchall()

    def scalar(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> Any:
        return self.execute(sql, params).scalar()


class Tx:
    """Guarded write transaction handle passed to ``write(fn)`` and ``write_retryable(fn)``.

    - Never exposes the raw ``sqlite3.Connection`` or ``sqlite3.Cursor``.
    - Exposes NO ``executescript()`` API.
    - Enforces whole-callback thread ownership (``HandleOwnershipError``).
    - Checks ``conn.in_transaction`` BEFORE every statement AND immediately on any SQL
      error (``C3``, ``E13``), permanently invalidating itself if SQLite rolled back the
      owned transaction (e.g. ``INSERT OR ROLLBACK`` or ``RAISE(ROLLBACK)`` trigger).
    """

    __slots__ = ("_closed", "_conn", "_creator_pid", "_invalidated", "_owner_thread")

    def __init__(self, conn: sqlite3.Connection, *, owner_thread: int) -> None:
        self._conn: sqlite3.Connection = conn
        self._owner_thread: int = owner_thread
        self._creator_pid: int = os.getpid()
        self._invalidated: bool = False
        self._closed: bool = False

    def _assert_active(self) -> None:
        if os.getpid() != self._creator_pid:
            raise HandleOwnershipError(
                "Tx handle cannot be used across fork().",
                details={"creator_pid": self._creator_pid, "current_pid": os.getpid()},
            )
        check_process_not_forked()
        if threading.get_ident() != self._owner_thread:
            raise HandleOwnershipError(
                "Tx handle is owned exclusively by the invoking callback thread."
            )
        if self._closed or self._invalidated:
            raise TransactionAbortedError(
                "Tx handle has been permanently invalidated or closed; cannot execute SQL."
            )
        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned write transaction; Tx permanently invalidated."
            )

    def execute(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> QueryResult:
        """Validate and execute one SQL statement, returning a materialized ``QueryResult``."""
        self._assert_active()
        validate_guarded_sql(sql, read_only=False)
        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned write transaction before execution."
            )

        cursor = self._conn.cursor()
        try:
            cursor.execute(sql, params)
            rows = cursor.fetchall() if cursor.description is not None else []
            result = QueryResult(
                rows,
                rowcount=cursor.rowcount,
                lastrowid=cursor.lastrowid,
                description=cursor.description,
            )
        except sqlite3.Error:
            if not self._conn.in_transaction:
                self._invalidated = True
            raise
        finally:
            with contextlib.suppress(Exception):
                cursor.close()

        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned write transaction during statement execution."
            )
        return result

    def executemany(
        self,
        sql: str,
        seq_of_params: Sequence[Sequence[Any] | dict[str, Any]] | Iterator[Any],
    ) -> QueryResult:
        """Validate and execute one parameterized SQL statement over *seq_of_params*."""
        self._assert_active()
        validate_guarded_sql(sql, read_only=False)
        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned write transaction before executemany."
            )

        cursor = self._conn.cursor()
        try:
            cursor.executemany(sql, seq_of_params)
            result = QueryResult(
                [],
                rowcount=cursor.rowcount,
                lastrowid=cursor.lastrowid,
                description=cursor.description,
            )
        except sqlite3.Error:
            if not self._conn.in_transaction:
                self._invalidated = True
            raise
        finally:
            with contextlib.suppress(Exception):
                cursor.close()

        if not self._conn.in_transaction:
            self._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the owned write transaction during executemany."
            )
        return result

    def fetchone(
        self, sql: str, params: Sequence[Any] | dict[str, Any] = ()
    ) -> tuple[Any, ...] | None:
        return self.execute(sql, params).fetchone()

    def fetchall(
        self, sql: str, params: Sequence[Any] | dict[str, Any] = ()
    ) -> list[tuple[Any, ...]]:
        return self.execute(sql, params).fetchall()

    def scalar(self, sql: str, params: Sequence[Any] | dict[str, Any] = ()) -> Any:
        return self.execute(sql, params).scalar()


# ---------------------------------------------------------------------------
# Structured operation results matching conformance/schemas/cli-envelopes.json
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CheckpointResult:
    """Result of ``PRAGMA wal_checkpoint(TRUNCATE)``."""

    busy: int
    log: int
    checkpointed: int

    def to_dict(self) -> dict[str, int]:
        return {
            "busy": self.busy,
            "log": self.log,
            "checkpointed": self.checkpointed,
        }


@dataclass(frozen=True, slots=True)
class CompactResult:
    """Result of ``LocalStore.compact(vacuum=...)`` matching ``cli-envelopes.json``."""

    vacuum: bool
    optimize_ran: bool
    checkpoint: CheckpointResult
    checkpoint_complete: bool
    db_bytes: int
    wal_bytes: int
    epoch_rotated: bool
    vacuum_state: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "vacuum": self.vacuum,
            "optimize_ran": self.optimize_ran,
            "checkpoint": self.checkpoint.to_dict(),
            "checkpoint_complete": self.checkpoint_complete,
            "db_bytes": self.db_bytes,
            "wal_bytes": self.wal_bytes,
            "epoch_rotated": self.epoch_rotated,
            "vacuum_state": self.vacuum_state,
        }


@dataclass(frozen=True, slots=True)
class SealResult:
    """Result of ``LocalStore.seal(dest)`` matching ``cli-envelopes.json``."""

    dest: str
    export_scope: Literal["database-only"]
    has_external_blobs: bool
    bytes: int
    foreign_key_violations: int
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "dest": self.dest,
            "export_scope": self.export_scope,
            "has_external_blobs": self.has_external_blobs,
            "bytes": self.bytes,
            "foreign_key_violations": self.foreign_key_violations,
            "warnings": list(self.warnings),
        }


# ---------------------------------------------------------------------------
# Internal SQLite setup and verification helpers
# ---------------------------------------------------------------------------


def _enable_defensive_mode(conn: sqlite3.Connection) -> None:
    setconfig = getattr(conn, "setconfig", None)
    defensive = getattr(sqlite3, "SQLITE_DBCONFIG_DEFENSIVE", None)
    if callable(setconfig) and isinstance(defensive, int):
        setconfig(defensive, True)


def _apply_wal_pragmas(
    conn: sqlite3.Connection,
    *,
    durability: Literal["authoritative", "cache"],
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    in_memory: bool = False,
) -> None:
    """Apply the normative f2.0 WAL PRAGMA profile immediately on open."""
    _enable_defensive_mode(conn)
    if not in_memory:
        row = conn.execute("PRAGMA journal_mode = WAL;").fetchone()
        mode = str(row[0]).lower() if row and row[0] is not None else ""
        if mode != "wal":
            raise IoError(f"Failed to enable SQLite WAL journal_mode (got {mode!r}).")

    sync_mode = "FULL" if durability == "authoritative" else "NORMAL"
    conn.execute(f"PRAGMA synchronous = {sync_mode};")
    if not in_memory and sys.platform == "darwin" and durability == "authoritative":
        conn.execute("PRAGMA fullfsync = ON;")
    conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms};")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    if not in_memory:
        conn.execute(f"PRAGMA wal_autocheckpoint = {DEFAULT_WAL_AUTOCHECKPOINT};")
        conn.execute(f"PRAGMA journal_size_limit = {DEFAULT_JOURNAL_SIZE_LIMIT};")


def _read_user_version(conn: sqlite3.Connection) -> int:
    cur = conn.execute("PRAGMA user_version;")
    try:
        row = cur.fetchone()
    finally:
        cur.close()
    if row is None or not is_exact_int(row[0]):
        raise CorruptStoreError("Failed to read PRAGMA user_version.")
    return int(row[0])


def _read_revision_tuple(conn: sqlite3.Connection) -> tuple[str, int, int]:
    cur = conn.execute("SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;")
    try:
        row = cur.fetchone()
    finally:
        cur.close()
    if row is None:
        raise CorruptStoreError("fsqlite_revision row id=1 is missing.")
    epoch, rev, vac_state = row[0], row[1], row[2]
    if not isinstance(epoch, str) or not is_valid_uuidv4(epoch):
        raise CorruptStoreError(f"Invalid fsqlite_revision.epoch (expected UUIDv4): {epoch!r}.")
    if not is_exact_int(rev) or rev < 0:
        raise CorruptStoreError(f"Invalid fsqlite_revision.revision: {rev!r}.")
    if not is_exact_int(vac_state) or vac_state not in (0, 1):
        raise CorruptStoreError(f"Invalid fsqlite_revision.vacuum_state: {vac_state!r}.")
    return (epoch, rev, vac_state)


def _verify_wal_database_metadata(
    conn: sqlite3.Connection,
    *,
    expected_store_id: str,
    expected_blobs_mode: str,
    expected_schema_version: int | None = None,
    require_exact_schema_version: bool = False,
    require_quick_check: bool = False,
) -> int:
    """Verify ``application_id``, ``fsqlite_meta``, ``fsqlite_revision``, and ``user_version``.

    Returns observed ``PRAGMA user_version``.
    """
    try:
        app_row = conn.execute("PRAGMA application_id;").fetchone()
        if app_row is None or int(app_row[0]) != APP_ID:
            got = app_row[0] if app_row else None
            raise CorruptStoreError(
                f"SQLite PRAGMA application_id mismatch: expected {APP_ID}, got {got!r}."
            )

        if require_quick_check:
            qc_rows = conn.execute("PRAGMA quick_check;").fetchall()
            if qc_rows != [("ok",)]:
                raise CorruptStoreError(f"SQLite PRAGMA quick_check failed: {qc_rows!r}.")

        meta_rows = conn.execute("SELECT key, value FROM fsqlite_meta;").fetchall()
        meta: dict[str, str] = {}
        for k, v in meta_rows:
            if not isinstance(k, str) or not isinstance(v, str):
                raise CorruptStoreError("Invalid non-text row in fsqlite_meta.")
            meta[k] = v

        expected_meta = {
            "format": FORMAT_VERSION,
            "store_id": expected_store_id,
            "engine": "wal",
            "blobs_mode": expected_blobs_mode,
        }
        for key, expected_val in expected_meta.items():
            actual_val = meta.get(key)
            if actual_val != expected_val:
                raise CorruptStoreError(
                    f"fsqlite_meta[{key!r}] mismatch: expected {expected_val!r}, got {actual_val!r}."
                )

        _read_revision_tuple(conn)

        if expected_blobs_mode == "cas":
            tbl_row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_blob_refs';"
            ).fetchone()
            if tbl_row is None:
                raise CorruptStoreError(
                    "Missing required fsqlite_blob_refs table for blobs_mode='cas'."
                )

        user_version = _read_user_version(conn)
    except (CorruptStoreError, NewerSchemaError, IoError):
        raise
    except sqlite3.Error as exc:
        if _is_sqlite_corrupt(exc):
            raise CorruptStoreError(
                f"Store metadata verification failed: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        if _is_sqlite_readonly(exc) or _is_sqlite_busy(exc) or _is_sqlite_locked(exc):
            raise
        if _is_sqlite_ioerr(exc):
            if _sqlite_errcode(exc) in _SQLITE_IOERR_SHM_CODES:
                raise
            raise IoError(
                f"SQLite I/O error verifying store metadata: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise CorruptStoreError(
            f"Store metadata verification failed: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc

    if expected_schema_version is not None:
        if require_exact_schema_version:
            if user_version != expected_schema_version:
                raise CorruptStoreError(
                    f"Baseline PRAGMA user_version {user_version} disagrees with "
                    f"init.intent.json schema_version {expected_schema_version}."
                )
        elif user_version > expected_schema_version:
            raise NewerSchemaError(
                f"Store PRAGMA user_version ({user_version}) exceeds handle schema_version "
                f"ceiling ({expected_schema_version}).",
                details={
                    "user_version": user_version,
                    "schema_version": expected_schema_version,
                },
            )

    return user_version


def _validate_init_options(
    *,
    durability: str,
    blobs_mode: str,
    schema_version: int | None,
    busy_timeout_ms: int,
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
    if not is_exact_int(busy_timeout_ms) or busy_timeout_ms < 0:
        raise InvalidArgumentError(
            f"busy_timeout_ms must be a non-negative integer, got {busy_timeout_ms!r}."
        )
    return (durability, blobs_mode)  # type: ignore[return-value]


def _ensure_dir_tree_0700(
    target_dir: Path,
    *,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> None:
    """Create *target_dir* (and any missing parents) with mode ``0o700``, syncing parents."""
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


def _has_init_or_baseline_markers(store_dir: Path) -> bool:
    """Return True iff *store_dir* contains initialization markers or orphaned baseline artifacts."""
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

    if (store_dir / "locks" / "init.lock").exists():
        return True

    for subdir in ("commits", "snapshots"):
        sub = store_dir / subdir
        if sub.is_dir():
            try:
                sub_entries = os.listdir(sub)
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to list {sub}: {exc}") from exc
            for entry in sub_entries:
                if entry.startswith(".tmp-") or entry.endswith((".json", ".sqlite")):
                    return True
    return False


def _has_orphaned_baseline_artifacts(store_dir: Path) -> bool:
    """Check for pre-existing orphaned baseline artifacts when both fsqlite.json and init.intent.json are absent."""
    if os.path.lexists(store_dir / "data.sqlite"):
        return True
    if os.path.lexists(store_dir / "commits"):
        return True
    return bool(os.path.lexists(store_dir / "snapshots"))


def _precreate_blob_dirs(
    store_dir: Path,
    blobs_mode: str,
    *,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> None:
    """Pre-create and durably sync ``blobs/`` subdirectories when ``blobs_mode`` is ``cas`` or ``cache`` (B5)."""
    if blobs_mode not in ("cas", "cache"):
        return
    blobs_dir = store_dir / "blobs"
    ensure_dir_0700(blobs_dir, sync_parent=True, sync_dir_fn=sync_dir_fn)
    sync_dir_fn(store_dir)
    ensure_dir_0700(blobs_dir / ".trash", sync_parent=True, sync_dir_fn=sync_dir_fn)
    leaf = "cas" if blobs_mode == "cas" else "cache"
    ensure_dir_0700(blobs_dir / leaf, sync_parent=True, sync_dir_fn=sync_dir_fn)
    sync_dir_fn(blobs_dir)


def _create_staged_wal_database(
    tmp_db_path: Path,
    *,
    intent: InitIntent,
    durability: Literal["authoritative", "cache"],
) -> None:
    """Build a fresh f2.0 WAL SQLite database at *tmp_db_path* (mode ``0o600``) and close cleanly."""
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(tmp_db_path), flags, 0o600)
        os.close(fd)
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to pre-create staged WAL database {tmp_db_path}: {exc}"
        ) from exc

    conn = sqlite3.connect(os.fspath(tmp_db_path), isolation_level=None)
    try:
        _apply_wal_pragmas(conn, durability=durability, busy_timeout_ms=DEFAULT_BUSY_TIMEOUT_MS)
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
                    ("engine", "wal"),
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
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                with contextlib.suppress(Exception):
                    conn.execute("ROLLBACK;")
            raise
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    except sqlite3.Error as exc:
        raise IoError(
            f"Failed to initialize staged WAL SQLite database {tmp_db_path}: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc
    finally:
        with contextlib.suppress(Exception):
            conn.close()


def _adopt_existing_wal_database(
    data_path: Path,
    *,
    intent: InitIntent,
    durability: Literal["authoritative", "cache"],
    sync_file_fn: Callable[[Path], None] = sync_file,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> None:
    """Verify an existing ``data.sqlite`` during crash-recovery adoption and execute durability barriers."""
    header = read_sqlite_header_readonly(data_path)
    if header.application_id != APP_ID:
        raise CorruptStoreError(
            f"Adopted data.sqlite header application_id mismatch: expected {APP_ID}, got {header.application_id}."
        )

    conn = sqlite3.connect(os.fspath(data_path), isolation_level=None)
    try:
        _apply_wal_pragmas(conn, durability=durability, busy_timeout_ms=DEFAULT_BUSY_TIMEOUT_MS)
        _verify_wal_database_metadata(
            conn,
            expected_store_id=intent.store_id,
            expected_blobs_mode=intent.blobs_mode,
            expected_schema_version=intent.schema_version,
            require_exact_schema_version=(intent.schema_version is not None),
            require_quick_check=True,
        )
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        with contextlib.suppress(Exception):
            conn.close()

    sync_file_fn(data_path)
    sync_dir_fn(data_path.parent)


def _read_descriptor_from_dir(store_dir: Path) -> StoreDescriptor:
    """Read and parse ``<store_dir>/fsqlite.json`` following exact f2.0 error classification order."""
    desc_path = store_dir / "fsqlite.json"
    try:
        raw, _ = read_bounded_regular_file(desc_path, max_bytes=MAX_DESCRIPTOR_BYTES)
    except FileNotFoundError:
        if _has_init_or_baseline_markers(store_dir):
            raise StoreInFlightError(
                f"Store initialization is in-flight at {store_dir} (fsqlite.json absent)."
            ) from None
        raise NotAStoreError(
            f"Directory is not an fsqlite store (missing fsqlite.json): {store_dir}"
        ) from None
    except (NonRegularFileError, StrictJsonError) as exc:
        raise InvalidDescriptorError(f"Invalid fsqlite.json at {desc_path}: {exc}") from exc
    return parse_descriptor_bytes(raw)


def _open_or_reuse_registry_entry(
    effective_dir: Path,
    *,
    descriptor: StoreDescriptor,
    schema_version: int | None,
    busy_timeout_ms: int,
    mount_info: MountInfo | None,
    mount_resolver: Callable[[Path], MountInfo] | None,
    sqlite_version_override: tuple[int, int, int] | None,
    attested_backport: bool,
) -> tuple[RegistryEntry, MountInfo]:
    """Reuse an open process-registry connection for ``data.sqlite`` or admit & open a fresh one."""
    check_process_not_forked()
    data_path = effective_dir / "data.sqlite"
    try:
        st = os.lstat(data_path)
    except FileNotFoundError as exc:
        raise CorruptStoreError(f"WAL store missing required data.sqlite: {data_path}") from exc
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to lstat {data_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CorruptStoreError(f"WAL data.sqlite is not a regular file: {data_path}")

    inode_key = (st.st_dev, st.st_ino)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver

    # Fast path: reuse already-admitted in-process registry connection (ZERO raw open/close!).
    with _REGISTRY_LOCK:
        _mark_registry_initialized()
        existing = _CONNECTION_REGISTRY.get(inode_key)
        if existing is not None and not existing.retired:
            existing.refcount += 1
        else:
            existing = None

    if existing is not None:
        resolved_mount = mount_info if mount_info is not None else resolve_fn(effective_dir)
        # Verify store_id & schema ceiling against the live connection under its lock.
        try:
            if existing.store_id != descriptor.store_id:
                raise CorruptStoreError(
                    f"Registry store_id {existing.store_id!r} disagrees with descriptor {descriptor.store_id!r}."
                )
            if existing.owner_thread == threading.get_ident():
                raise HandleOwnershipError(
                    "Cannot re-entrantly open the same WAL store from inside an active transaction callback."
                )
            with existing.lock:
                existing.owner_thread = threading.get_ident()
                try:
                    _verify_wal_database_metadata(
                        existing.conn,
                        expected_store_id=descriptor.store_id,
                        expected_blobs_mode=descriptor.blobs_mode,
                        expected_schema_version=schema_version,
                    )
                finally:
                    existing.owner_thread = None
        except sqlite3.Error as exc:
            _release_registry_entry(existing)
            raise IoError(
                f"SQLite error verifying existing registry connection: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        except Exception:
            _release_registry_entry(existing)
            raise
        return (existing, resolved_mount)

    # Cold open path: enforce mount locality and SQLite >= 3.51.3 BEFORE opening SQLite!
    resolved_mount = mount_info if mount_info is not None else resolve_fn(effective_dir)
    if not admit_mount(resolved_mount, engine="wal", durability=descriptor.durability):
        raise NonLocalMountError(
            f"Mount {resolved_mount.mount_point!r} (fstype={resolved_mount.fstype!r}, "
            f"local_locks={resolved_mount.local_locks}, persistent={resolved_mount.persistent}) "
            f"cannot admit wal store with durability={descriptor.durability!r}."
        )
    check_sqlite_version(sqlite_version_override, attested_backport=attested_backport)

    # Verify 100-byte SQLite header before SQLite creates any -wal/-shm sidecars.
    header = read_sqlite_header_readonly(data_path)
    if header.application_id != APP_ID:
        raise CorruptStoreError(
            f"data.sqlite header application_id mismatch: expected {APP_ID}, got {header.application_id}."
        )

    conn = sqlite3.connect(os.fspath(data_path), isolation_level=None, check_same_thread=False)
    try:
        _apply_wal_pragmas(
            conn,
            durability=descriptor.durability,
            busy_timeout_ms=busy_timeout_ms,
            in_memory=False,
        )
        _verify_wal_database_metadata(
            conn,
            expected_store_id=descriptor.store_id,
            expected_blobs_mode=descriptor.blobs_mode,
            expected_schema_version=schema_version,
        )
    except sqlite3.Error as exc:
        with contextlib.suppress(Exception):
            conn.close()
        if _is_sqlite_corrupt(exc):
            raise CorruptStoreError(
                f"SQLite corruption opening WAL store: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc
        raise IoError(
            f"SQLite error opening WAL store: {exc}",
            details=_sqlite_error_details(exc),
        ) from exc
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        raise

    with _REGISTRY_LOCK:
        pid = _mark_registry_initialized()
        raced = _CONNECTION_REGISTRY.get(inode_key)
        if raced is not None and not raced.retired:
            raced.refcount += 1
            entry = raced
            close_extra = True
        else:
            entry = RegistryEntry(
                inode_key=inode_key,
                conn=conn,
                lock=threading.Lock(),
                refcount=1,
                owner_thread=None,
                store_id=descriptor.store_id,
                path=effective_dir,
                db_path=data_path,
                durability=descriptor.durability,
                creator_pid=pid,
            )
            _CONNECTION_REGISTRY[inode_key] = entry
            close_extra = False

    if close_extra:
        # Safe: same linked libsqlite3 coordinates deferred close via unixInodeInfo.
        with contextlib.suppress(Exception):
            conn.close()

    return (entry, resolved_mount)


def _open_memory_cache_store(
    *,
    requested_path: Path,
    mount_info: MountInfo,
    blobs_mode: Literal["none", "cache", "cas", "projection"],
    schema_version: int | None,
    busy_timeout_ms: int,
) -> LocalStore:
    """Create a process-private ``:memory:`` fallback cache store (``allow_memory_fallback=True``)."""
    check_process_not_forked()
    with _REGISTRY_LOCK:
        pid = _mark_registry_initialized()

    store_id = new_uuidv4()
    created_at = utc_now_iso()
    descriptor = StoreDescriptor(
        format="f2.0",
        store_id=store_id,
        engine="wal",
        durability="cache",
        blobs_mode=blobs_mode,
        app_id=APP_ID,
        created_at=created_at,
    )
    conn = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    try:
        _apply_wal_pragmas(
            conn,
            durability="cache",
            busy_timeout_ms=busy_timeout_ms,
            in_memory=True,
        )
        conn.execute(f"PRAGMA application_id = {APP_ID};")
        if schema_version is not None:
            conn.execute(f"PRAGMA user_version = {schema_version};")
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute(_FSQLITE_META_DDL)
        conn.executemany(
            "INSERT INTO fsqlite_meta (key, value) VALUES (?, ?);",
            [
                ("format", FORMAT_VERSION),
                ("store_id", store_id),
                ("engine", "wal"),
                ("blobs_mode", blobs_mode),
            ],
        )
        conn.execute(_FSQLITE_REVISION_DDL)
        conn.execute(
            "INSERT INTO fsqlite_revision (id, epoch, revision, vacuum_state) VALUES (1, ?, 0, 0);",
            (new_uuidv4(),),
        )
        conn.execute("COMMIT;")
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        raise

    entry = RegistryEntry(
        inode_key=(-1, id(conn)),
        conn=conn,
        lock=threading.Lock(),
        refcount=1,
        owner_thread=None,
        store_id=store_id,
        path=Path(":memory:"),
        db_path=Path(":memory:"),
        durability="cache",
        creator_pid=pid,
    )
    return LocalStore(
        path=requested_path,
        effective_path=":memory:",
        relocated=True,
        sharing_scope="process-memory",
        descriptor=descriptor,
        mount=mount_info,
        entry=entry,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
        mount_resolver=None,
        sqlite_version_override=None,
        attested_backport=False,
    )


# ---------------------------------------------------------------------------
# LocalStore (WAL engine)
# ---------------------------------------------------------------------------


class LocalStore:
    """Hardened f2.0 local SQLite WAL store handle.

    Owns all transaction boundaries (``read``, ``write``, ``write_retryable``), enforces
    per-transaction ``PRAGMA user_version <= schema_version``, guards against post-``fork()``
    and cross-thread handle misuse, maintains ``fsqlite_revision`` for ``cached_projection``,
    and provides ``compact()``, ``read_only_guest()``, and ``seal()``.
    """

    def __init__(
        self,
        *,
        path: Path,
        effective_path: Path | str,
        relocated: bool,
        sharing_scope: Literal["shared-local", "process-private-disk", "process-memory"],
        descriptor: StoreDescriptor,
        mount: MountInfo,
        entry: RegistryEntry,
        schema_version: int | None,
        busy_timeout_ms: int,
        mount_resolver: Callable[[Path], MountInfo] | None,
        sqlite_version_override: tuple[int, int, int] | None,
        attested_backport: bool,
        write_acquire_deadline_ms: int = DEFAULT_WRITE_ACQUIRE_DEADLINE_MS,
    ) -> None:
        self._path: Path = path
        self._effective_path: Path | str = effective_path
        self._relocated: bool = relocated
        self._sharing_scope: Literal["shared-local", "process-private-disk", "process-memory"] = (
            sharing_scope
        )
        self._descriptor: StoreDescriptor = descriptor
        self._mount: MountInfo = mount
        self._entry: RegistryEntry = entry
        self._schema_version: int | None = schema_version
        self._busy_timeout_ms: int = busy_timeout_ms
        self._mount_resolver: Callable[[Path], MountInfo] | None = mount_resolver
        self._sqlite_version_override: tuple[int, int, int] | None = sqlite_version_override
        self._attested_backport: bool = attested_backport
        self._write_acquire_deadline_ms: int = write_acquire_deadline_ms
        self._creator_pid: int = os.getpid()
        self._closed: bool = False
        self._projection_cache: dict[str, tuple[str, int, Any]] = {}

    @property
    def path(self) -> Path:
        return self._path

    @property
    def effective_path(self) -> Path | str:
        return self._effective_path

    @property
    def relocated(self) -> bool:
        return self._relocated

    @property
    def sharing_scope(self) -> Literal["shared-local", "process-private-disk", "process-memory"]:
        return self._sharing_scope

    @property
    def descriptor(self) -> StoreDescriptor:
        return self._descriptor

    @property
    def store_id(self) -> str:
        return self._descriptor.store_id

    @property
    def engine(self) -> Literal["wal"]:
        return "wal"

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

    def _check_handle_usable_pre_lock(self) -> None:
        """Enforce post-``fork()`` rejection BEFORE acquiring any mutex or touching SQLite."""
        if os.getpid() != self._creator_pid:
            raise HandleOwnershipError(
                "LocalStore handle cannot be used across fork() "
                f"(creator_pid={self._creator_pid}, current_pid={os.getpid()}).",
                details={"creator_pid": self._creator_pid, "current_pid": os.getpid()},
            )
        check_process_not_forked()
        if self._closed:
            raise HandleOwnershipError("LocalStore handle has already been closed.")

    def _ensure_live_entry(self) -> RegistryEntry:
        """Return live ``RegistryEntry``, reopening cleanly if a prior failed rollback retired it."""
        entry = self._entry
        if not entry.retired:
            return entry
        if self._sharing_scope == "process-memory":
            raise HandleOwnershipError(
                "In-memory LocalStore connection was retired after unconfirmed rollback."
            )
        assert isinstance(self._effective_path, Path)
        fresh, resolved_mount = _open_or_reuse_registry_entry(
            self._effective_path,
            descriptor=self._descriptor,
            schema_version=self._schema_version,
            busy_timeout_ms=self._busy_timeout_ms,
            mount_info=self._mount,
            mount_resolver=self._mount_resolver,
            sqlite_version_override=self._sqlite_version_override,
            attested_backport=self._attested_backport,
        )
        fresh.reconnect_gen = entry.reconnect_gen + 1
        self._entry = fresh
        self._mount = resolved_mount
        self._projection_cache.clear()
        return fresh

    def _acquire_callback_lock(self, entry: RegistryEntry) -> int:
        """Claim exclusive whole-callback thread ownership immediately or fail closed."""
        if not entry.lock.acquire(blocking=False):
            raise HandleOwnershipError(
                "Connection is currently owned by an active callback in another thread "
                "or a re-entrant call."
            )
        tid = threading.get_ident()
        entry.owner_thread = tid
        return tid

    # ------------------------------------------------------------------
    # Guarded read transactions (C9, E2, F5, A13)
    # ------------------------------------------------------------------

    def read(self, fn: Callable[[ReadTx], T]) -> T:
        """Execute *fn(read_tx)* inside an enforced read-only ``BEGIN DEFERRED`` transaction."""
        self._check_handle_usable_pre_lock()
        entry = self._ensure_live_entry()
        tid = self._acquire_callback_lock(entry)
        conn = entry.conn
        query_only_set = False
        rtx: ReadTx | None = None
        try:
            if entry.retired:
                raise HandleOwnershipError("Store connection was retired before read started.")
            try:
                conn.execute("PRAGMA query_only = ON;")
                query_only_set = True
                conn.execute("BEGIN DEFERRED;")
                if self._schema_version is not None:
                    uv = _read_user_version(conn)
                    if uv > self._schema_version:
                        raise NewerSchemaError(
                            f"Store PRAGMA user_version ({uv}) exceeds handle schema_version "
                            f"ceiling ({self._schema_version}).",
                            details={
                                "user_version": uv,
                                "schema_version": self._schema_version,
                            },
                        )
            except (NewerSchemaError, CorruptStoreError, IoError):
                raise
            except sqlite3.Error as exc:
                if _is_sqlite_ioerr(exc):
                    raise IoError(
                        f"SQLite I/O error starting read transaction: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                if _is_sqlite_corrupt(exc):
                    raise CorruptStoreError(
                        f"SQLite corruption starting read transaction: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                raise

            rtx = ReadTx(conn, owner_thread=tid)
            result = fn(rtx)

            # E2: Post-callback / pre-return ownership verification.
            if rtx._invalidated or not conn.in_transaction:
                rtx._invalidated = True
                raise TransactionAbortedError(
                    "SQLite terminated the read transaction before callback returned."
                )
            return result
        finally:
            if rtx is not None:
                rtx._closed = True
            _rollback_or_retire(entry)
            if query_only_set and not entry.retired:
                try:
                    conn.execute("PRAGMA query_only = OFF;")
                except Exception:
                    _retire_registry_entry(entry)
            entry.owner_thread = None
            entry.lock.release()

    def read_latest(self, fn: Callable[[ReadTx], T]) -> T:
        """Execute a latest consistent read (identical to ``read()`` on local WAL)."""
        return self.read(fn)

    # ------------------------------------------------------------------
    # Guarded single-invocation write & opt-in write_retryable (A12, C3, F3)
    # ------------------------------------------------------------------

    def write(
        self,
        fn: Callable[[Tx], T],
        *,
        bump_revision: bool = True,
        acquire_deadline_ms: int | None = None,
    ) -> T:
        """Execute *fn(tx)* AT MOST ONCE inside ``BEGIN IMMEDIATE ... COMMIT`` (A12).

        Retries ``BEGIN IMMEDIATE`` acquisition on ``SQLITE_BUSY`` ONLY before invoking *fn*.
        Never retries ``SQLITE_LOCKED``, callback exceptions, or failed commits.
        """
        self._check_handle_usable_pre_lock()
        if type(bump_revision) is not bool:
            raise InvalidArgumentError(
                f"bump_revision must be a bool, got {type(bump_revision).__name__}."
            )
        deadline_ms = (
            self._write_acquire_deadline_ms if acquire_deadline_ms is None else acquire_deadline_ms
        )
        if not is_exact_int(deadline_ms) or deadline_ms < 0:
            raise InvalidArgumentError(
                f"acquire_deadline_ms must be a non-negative integer, got {deadline_ms!r}."
            )

        entry = self._ensure_live_entry()
        tid = self._acquire_callback_lock(entry)
        conn = entry.conn
        committed = False
        tx: Tx | None = None
        try:
            if entry.retired:
                raise HandleOwnershipError("Store connection was retired before write started.")

            # Step 1: Acquire BEGIN IMMEDIATE (retry SQLITE_BUSY only BEFORE invoking fn).
            deadline = time.monotonic() + (deadline_ms / 1000.0)
            attempt = 0
            while True:
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    break
                except sqlite3.Error as exc:
                    if _is_sqlite_locked(exc):
                        # NEVER retry SQLITE_LOCKED.
                        _rollback_or_retire(entry)
                        raise
                    if _is_sqlite_busy(exc):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise LockTimeoutError(
                                f"Timed out after {deadline_ms}ms acquiring SQLite BEGIN IMMEDIATE lock.",
                                details=_sqlite_error_details(exc),
                            ) from exc
                        cap_ms = min(
                            DEFAULT_WRITE_ACQUIRE_CAP_MS,
                            DEFAULT_WRITE_ACQUIRE_BASE_MS * (2 ** min(attempt, 10)),
                        )
                        sleep_s = min(remaining, random.uniform(0.0, cap_ms / 1000.0))
                        attempt += 1
                        if sleep_s > 0:
                            time.sleep(sleep_s)
                        continue
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error acquiring write transaction: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    if _is_sqlite_corrupt(exc):
                        raise CorruptStoreError(
                            f"SQLite corruption acquiring write transaction: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

            # Step 2: Verify per-transaction schema ceiling BEFORE invoking fn (A13).
            if self._schema_version is not None:
                uv = _read_user_version(conn)
                if uv > self._schema_version:
                    raise NewerSchemaError(
                        f"Store PRAGMA user_version ({uv}) exceeds handle schema_version "
                        f"ceiling ({self._schema_version}).",
                        details={"user_version": uv, "schema_version": self._schema_version},
                    )

            # Step 3: Invoke fn(tx) ONCE.
            tx = Tx(conn, owner_thread=tid)
            try:
                result = fn(tx)
            except sqlite3.Error as exc:
                if _is_sqlite_locked(exc):
                    raise
                if _is_sqlite_busy(exc):
                    raise WriteConflictError(
                        f"SQLite write conflict during transaction callback: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                if _is_sqlite_ioerr(exc):
                    raise IoError(
                        f"SQLite I/O error during transaction callback: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                if _is_sqlite_corrupt(exc):
                    raise CorruptStoreError(
                        f"SQLite corruption during transaction callback: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                raise

            # Step 4: Final pre-commit ownership check BEFORE revision bump & COMMIT (C3, E13).
            if tx._invalidated or not conn.in_transaction:
                tx._invalidated = True
                raise TransactionAbortedError(
                    "SQLite terminated the write transaction before commit; zero changes committed."
                )
            tx._closed = True

            # Step 5: Optional revision bump + COMMIT with mandatory F3 rollback on failure.
            try:
                if bump_revision:
                    cur = conn.execute(
                        "UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;"
                    )
                    try:
                        rc = cur.rowcount
                    finally:
                        cur.close()
                    if rc != 1:
                        raise CorruptStoreError(
                            "fsqlite_revision row id=1 is missing during revision bump."
                        )
                conn.execute("COMMIT;")
                committed = True
                entry.write_counter += 1
            except sqlite3.Error as exc:
                # F3: Immediately execute ROLLBACK if active (retiring connection if unconfirmed),
                # preserve and re-raise constraint errors distinctly, NEVER retry!
                _rollback_or_retire(entry)
                if _is_sqlite_locked(exc):
                    raise
                if _is_sqlite_busy(exc):
                    raise WriteConflictError(
                        f"SQLite write conflict during commit: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                if _is_sqlite_ioerr(exc):
                    raise IoError(
                        f"SQLite I/O error during commit: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                if _is_sqlite_corrupt(exc):
                    raise CorruptStoreError(
                        f"SQLite corruption during commit: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                raise

            return result
        finally:
            if tx is not None:
                tx._closed = True
            if not committed and not entry.retired:
                _rollback_or_retire(entry)
            entry.owner_thread = None
            entry.lock.release()

    def write_retryable(
        self,
        fn: Callable[[Tx], T],
        *,
        max_retries: int = DEFAULT_WRITE_RETRY_MAX,
        bump_revision: bool = True,
        acquire_deadline_ms: int | None = None,
    ) -> T:
        """Opt-in replay-safe write retrying ONLY ``WriteConflictError`` (A12, F3).

        Caller guarantees *fn* is pure/idempotent (no irreversible external side effects).
        NEVER retries constraint errors (including deferred ``SQLITE_CONSTRAINT_FOREIGNKEY``),
        ``SQLITE_LOCKED``, ``NewerSchemaError``, ``TransactionAbortedError``, or ``LockTimeoutError``.
        """
        self._check_handle_usable_pre_lock()
        if not is_exact_int(max_retries) or max_retries < 0:
            raise InvalidArgumentError(
                f"max_retries must be a non-negative integer, got {max_retries!r}."
            )

        attempt = 0
        while True:
            try:
                return self.write(
                    fn,
                    bump_revision=bump_revision,
                    acquire_deadline_ms=acquire_deadline_ms,
                )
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
    # Built-in fsqlite_revision counter and cached_projection (A15, C7)
    # ------------------------------------------------------------------

    def revision(self) -> tuple[str, int, int]:
        """Return current ``(epoch, revision, vacuum_state)`` from ``fsqlite_revision``."""

        def _read_rev(rtx: ReadTx) -> tuple[str, int, int]:
            row = rtx.fetchone(
                "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;"
            )
            if row is None:
                raise CorruptStoreError("fsqlite_revision row id=1 is missing.")
            epoch, rev, vac_state = row[0], row[1], row[2]
            if not isinstance(epoch, str) or not is_valid_uuidv4(epoch):
                raise CorruptStoreError(f"Invalid fsqlite_revision.epoch: {epoch!r}.")
            if not is_exact_int(rev) or rev < 0:
                raise CorruptStoreError(f"Invalid fsqlite_revision.revision: {rev!r}.")
            if not is_exact_int(vac_state) or vac_state not in (0, 1):
                raise CorruptStoreError(f"Invalid fsqlite_revision.vacuum_state: {vac_state!r}.")
            return (epoch, rev, vac_state)

        return self.read(_read_rev)

    def cached_projection(self, key: str, fn: Callable[[ReadTx], T]) -> T:
        """Compute or return cached projection keyed by ``(key, epoch, revision)`` in ONE read tx.

        - Reads BOTH ``(epoch, revision, vacuum_state)`` and projected rows inside a single
          ``BEGIN DEFERRED`` snapshot (``A15``).
        - Whenever ``vacuum_state != 0``, completely bypasses cache fills and reuse (``C7``).
        - Projections MUST use vacuum-invariant columns only (never implicit ``rowid``).
        """
        if not isinstance(key, str) or not key:
            raise InvalidArgumentError("cached_projection key must be a non-empty string.")

        def _load_in_single_tx(rtx: ReadTx) -> T:
            row = rtx.fetchone(
                "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;"
            )
            if row is None:
                raise CorruptStoreError("fsqlite_revision row id=1 is missing.")
            epoch, rev, vac_state = row[0], row[1], row[2]
            if not isinstance(epoch, str) or not is_valid_uuidv4(epoch):
                raise CorruptStoreError(f"Invalid fsqlite_revision.epoch: {epoch!r}.")
            if not is_exact_int(rev) or rev < 0:
                raise CorruptStoreError(f"Invalid fsqlite_revision.revision: {rev!r}.")
            if not is_exact_int(vac_state) or vac_state not in (0, 1):
                raise CorruptStoreError(f"Invalid fsqlite_revision.vacuum_state: {vac_state!r}.")

            # C7: Bypass both reuse AND fill while vacuum_state != 0.
            if vac_state != 0:
                self._projection_cache.pop(key, None)
                return fn(rtx)

            cached = self._projection_cache.get(key)
            if cached is not None and cached[0] == epoch and cached[1] == rev:
                return cached[2]

            value = fn(rtx)
            if not rtx._invalidated and rtx._conn.in_transaction:
                self._projection_cache[key] = (epoch, rev, value)
            return value

        return self.read(_load_in_single_tx)

    # ------------------------------------------------------------------
    # Online compaction: compact(vacuum=False) (A15, A20, B7, C7)
    # ------------------------------------------------------------------

    def compact(
        self,
        *,
        vacuum: bool = False,
        lock_timeout_ms: int = DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
        _before_vacuum_hook: Callable[[], None] | None = None,
    ) -> CompactResult:
        """Execute online WAL maintenance under advisory ``locks/maintenance.lock/``.

        1. Runs ``PRAGMA optimize;`` strictly BEFORE ``PRAGMA wal_checkpoint(TRUNCATE);``.
        2. Inspects and reports ``(busy, log, checkpointed)`` and ``checkpoint_complete``.
        3. When ``vacuum=True`` (or recovering from ``vacuum_state == 1``):
           - Atomically commits ``vacuum_state = 1``, pre-VACUUM ``epoch`` UUIDv4 rotation,
             and ``revision + 1``.
           - Executes ``VACUUM;``.
           - Atomically commits ``vacuum_state = 0``, post-VACUUM ``epoch`` UUIDv4 rotation,
             and ``revision + 1``.
           - Executes a second ``PRAGMA wal_checkpoint(TRUNCATE);``.
        """
        self._check_handle_usable_pre_lock()
        if type(vacuum) is not bool:
            raise InvalidArgumentError(f"vacuum must be a bool, got {type(vacuum).__name__}.")
        if not is_exact_int(lock_timeout_ms) or lock_timeout_ms < 0:
            raise InvalidArgumentError(
                f"lock_timeout_ms must be a non-negative integer, got {lock_timeout_ms!r}."
            )

        if self._sharing_scope == "process-memory":
            return self._compact_locked(
                vacuum=vacuum,
                in_memory=True,
                before_vacuum_hook=_before_vacuum_hook,
            )

        assert isinstance(self._effective_path, Path)
        maint_lock = DirLock(
            self._effective_path / "locks",
            "maintenance",
            local_locks=self._mount.local_locks,
            timeout_ms=lock_timeout_ms,
            purpose="compact",
        )
        with maint_lock:
            return self._compact_locked(
                vacuum=vacuum,
                in_memory=False,
                before_vacuum_hook=_before_vacuum_hook,
            )

    def _run_truncate_checkpoint(self, conn: sqlite3.Connection) -> CheckpointResult:
        cur = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        try:
            row = cur.fetchone()
        finally:
            cur.close()
        if row is None or len(row) < 3:
            raise IoError("PRAGMA wal_checkpoint(TRUNCATE) returned no status tuple.")
        busy, log, checkpointed = int(row[0]), int(row[1]), int(row[2])
        if busy < 0 or log < 0 or checkpointed < 0:
            raise CorruptStoreError(
                f"Database is not in WAL mode during checkpoint: ({busy}, {log}, {checkpointed})."
            )
        return CheckpointResult(busy=busy, log=log, checkpointed=checkpointed)

    def _compact_locked(
        self,
        *,
        vacuum: bool,
        in_memory: bool,
        before_vacuum_hook: Callable[[], None] | None,
    ) -> CompactResult:
        entry = self._ensure_live_entry()
        self._acquire_callback_lock(entry)
        conn = entry.conn
        try:
            if entry.retired:
                raise HandleOwnershipError("Store connection was retired before compact started.")

            if self._schema_version is not None:
                uv = _read_user_version(conn)
                if uv > self._schema_version:
                    raise NewerSchemaError(
                        f"Store PRAGMA user_version ({uv}) exceeds handle schema_version "
                        f"ceiling ({self._schema_version}).",
                        details={"user_version": uv, "schema_version": self._schema_version},
                    )

            # Step 2: PRAGMA optimize STRICTLY BEFORE checkpointing (A20).
            try:
                conn.execute("PRAGMA optimize;")
            except sqlite3.Error as exc:
                if _is_sqlite_ioerr(exc):
                    raise IoError(
                        f"SQLite I/O error during PRAGMA optimize: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                raise
            optimize_ran = True

            # Step 3: PRAGMA wal_checkpoint(TRUNCATE) (B7).
            if in_memory:
                checkpoint = CheckpointResult(busy=0, log=0, checkpointed=0)
            else:
                try:
                    checkpoint = self._run_truncate_checkpoint(conn)
                except sqlite3.Error as exc:
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error during WAL checkpoint: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

            _, _, current_vac_state = _read_revision_tuple(conn)
            should_vacuum = vacuum or (current_vac_state != 0)
            epoch_rotated = False
            final_vac_state = current_vac_state

            if should_vacuum:
                # 4a: Crash-safe pre-VACUUM state (vacuum_state = 1, fresh epoch, revision + 1).
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute(
                        "UPDATE fsqlite_revision "
                        "SET epoch = ?, revision = revision + 1, vacuum_state = 1 "
                        "WHERE id = 1;",
                        (new_uuidv4(),),
                    )
                    conn.execute("COMMIT;")
                except sqlite3.Error as exc:
                    _rollback_or_retire(entry)
                    if _is_sqlite_busy(exc):
                        raise WriteConflictError(
                            f"Write conflict setting pre-VACUUM state: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error setting pre-VACUUM state: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

                epoch_rotated = True
                final_vac_state = 1
                self._projection_cache.clear()

                # Test hook for deterministic mid-VACUUM crash simulation (leaves vacuum_state=1).
                if before_vacuum_hook is not None:
                    before_vacuum_hook()

                # 4b: Execute VACUUM outside any transaction.
                try:
                    conn.execute("VACUUM;")
                except sqlite3.Error as exc:
                    # Preserve vacuum_state = 1 on disk so caches remain safely bypassed!
                    if _is_sqlite_busy(exc):
                        raise WriteConflictError(
                            f"SQLite busy conflict during VACUUM (vacuum_state remains 1): {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error during VACUUM (vacuum_state remains 1): {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

                # 4c: Post-VACUUM window-closing invalidation (vacuum_state = 0, second epoch, revision + 1).
                try:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute(
                        "UPDATE fsqlite_revision "
                        "SET epoch = ?, revision = revision + 1, vacuum_state = 0 "
                        "WHERE id = 1;",
                        (new_uuidv4(),),
                    )
                    conn.execute("COMMIT;")
                except sqlite3.Error as exc:
                    _rollback_or_retire(entry)
                    if _is_sqlite_busy(exc):
                        raise WriteConflictError(
                            f"Write conflict resetting post-VACUUM state: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    if _is_sqlite_ioerr(exc):
                        raise IoError(
                            f"SQLite I/O error resetting post-VACUUM state: {exc}",
                            details=_sqlite_error_details(exc),
                        ) from exc
                    raise

                final_vac_state = 0
                self._projection_cache.clear()

                # 4d: Second TRUNCATE checkpoint reclaiming WAL frames generated by VACUUM.
                if not in_memory:
                    try:
                        checkpoint = self._run_truncate_checkpoint(conn)
                    except sqlite3.Error as exc:
                        if _is_sqlite_ioerr(exc):
                            raise IoError(
                                f"SQLite I/O error during post-VACUUM WAL checkpoint: {exc}",
                                details=_sqlite_error_details(exc),
                            ) from exc
                        raise

            # Measure file sizes via stat() only (NEVER raw open/close on data.sqlite!).
            if in_memory:
                db_bytes = 0
                wal_bytes = 0
            else:
                try:
                    db_bytes = os.stat(entry.db_path).st_size
                except OSError as exc:
                    raise IoError.from_os_error(
                        exc, f"Failed to stat {entry.db_path} after compact: {exc}"
                    ) from exc
                wal_path = Path(f"{entry.db_path}-wal")
                try:
                    wal_bytes = os.stat(wal_path).st_size
                except FileNotFoundError:
                    wal_bytes = 0
                except OSError as exc:
                    raise IoError.from_os_error(
                        exc, f"Failed to stat {wal_path} after compact: {exc}"
                    ) from exc

            checkpoint_complete = checkpoint.busy == 0 and checkpoint.checkpointed == checkpoint.log
            return CompactResult(
                vacuum=should_vacuum,
                optimize_ran=optimize_ran,
                checkpoint=checkpoint,
                checkpoint_complete=checkpoint_complete,
                db_bytes=db_bytes,
                wal_bytes=wal_bytes,
                epoch_rotated=epoch_rotated,
                vacuum_state=final_vac_state,
            )
        finally:
            entry.owner_thread = None
            entry.lock.release()

    # ------------------------------------------------------------------
    # Read-only guest view on this store (A3)
    # ------------------------------------------------------------------

    def read_only_guest(self, fn: Callable[[ReadTx], T], *, frozen: bool = False) -> T:
        """Execute a coordinated read-only guest transaction against this store."""
        self._check_handle_usable_pre_lock()
        if self._sharing_scope == "process-memory":
            return self.read(fn)
        assert isinstance(self._effective_path, Path)
        return read_only_guest(
            self._effective_path,
            fn,
            frozen=frozen,
            schema_version=self._schema_version,
            busy_timeout_ms=self._busy_timeout_ms,
            mount_resolver=self._mount_resolver,
            sqlite_version_override=self._sqlite_version_override,
            attested_backport=self._attested_backport,
        )

    # ------------------------------------------------------------------
    # Atomic database-only immutable export: seal(dest) (A5, A10, A13)
    # ------------------------------------------------------------------

    def seal(
        self,
        dest: Path | str,
        *,
        sync_file_fn: Callable[[Path], None] = sync_file,
        sync_dir_fn: Callable[[Path], None] = sync_dir,
    ) -> SealResult:
        """Export a standalone ``0600`` ``DELETE``-journal SQLite database to *dest*.

        - Fails closed if *dest* already exists or resolves inside the store directory
          (walking every ancestor up to and including filesystem root ``/``).
        - Stages inside a ``0700`` sibling directory using a pre-created ``0600`` file
          before ``VACUUM INTO`` so there is zero ``0644`` exposure window.
        - Publishes via create-only ``link()`` with ``sync_dir(dest_parent)`` strictly
          before removing staging files.
        """
        self._check_handle_usable_pre_lock()
        dest_path = Path(os.path.abspath(os.fspath(dest)))

        # Verify dest does not exist via lstat (catches dangling symlinks too!).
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

        # Verify dest does not resolve inside store_dir (walk EVERY ancestor including '/').
        forbidden_inodes: set[tuple[int, int]] = set()
        if self._sharing_scope != "process-memory":
            assert isinstance(self._effective_path, Path)
            try:
                eff_st = os.stat(os.path.realpath(self._effective_path))
                forbidden_inodes.add((eff_st.st_dev, eff_st.st_ino))
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to stat store directory {self._effective_path}: {exc}"
                ) from exc
            if self._path != self._effective_path:
                with contextlib.suppress(OSError):
                    req_st = os.stat(os.path.realpath(self._path))
                    forbidden_inodes.add((req_st.st_dev, req_st.st_ino))

        if forbidden_inodes:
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
                    raise IoError.from_os_error(
                        exc, f"Failed to stat ancestor {cur}: {exc}"
                    ) from exc
                if (cur_st.st_dev, cur_st.st_ino) in forbidden_inodes:
                    raise InvalidArgumentError(
                        f"Seal destination {dest_path} resolves inside store directory {self._effective_path}."
                    )
                if cur.parent == cur:
                    break
                cur = cur.parent

        entry = self._ensure_live_entry()
        self._acquire_callback_lock(entry)
        conn = entry.conn
        staging_dir: Path | None = None
        staged_file: Path | None = None
        linked = False
        try:
            if entry.retired:
                raise HandleOwnershipError("Store connection was retired before seal started.")

            source_uv = _read_user_version(conn)
            if self._schema_version is not None and source_uv > self._schema_version:
                raise NewerSchemaError(
                    f"Store PRAGMA user_version ({source_uv}) exceeds handle schema_version "
                    f"ceiling ({self._schema_version}).",
                    details={"user_version": source_uv, "schema_version": self._schema_version},
                )

            # Create owner-only 0700 sibling staging directory and pre-create 0600 file.
            staging_dir = dest_parent / f".fsqlite-seal-{new_uuidv4()}"
            try:
                os.mkdir(staging_dir, 0o700)
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to create seal staging directory {staging_dir}: {exc}"
                ) from exc

            staged_file = staging_dir / "sealed.sqlite"
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(os.fspath(staged_file), flags, 0o600)
                os.close(fd)
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to pre-create 0600 staged seal file {staged_file}: {exc}"
                ) from exc

            try:
                conn.execute("VACUUM INTO ?;", (os.fspath(staged_file),))
            except sqlite3.Error as exc:
                if _is_sqlite_busy(exc):
                    raise WriteConflictError(
                        f"SQLite busy conflict during seal VACUUM INTO: {exc}",
                        details=_sqlite_error_details(exc),
                    ) from exc
                raise IoError(
                    f"VACUUM INTO failed during seal(): {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc

            # Enforce 0600 permissions before publishing out of 0700 staging directory.
            try:
                os.chmod(staged_file, 0o600)
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to enforce 0600 permissions on {staged_file}: {exc}"
                ) from exc

            # Verify standalone DELETE-journal export integrity, header metadata, and FK check.
            verify_uri = f"file:{quote(os.fspath(staged_file), safe='/')}?mode=ro"
            vconn = sqlite3.connect(verify_uri, uri=True, isolation_level=None)
            try:
                jm_row = vconn.execute("PRAGMA journal_mode;").fetchone()
                jm = str(jm_row[0]).lower() if jm_row and jm_row[0] is not None else ""
                if jm != "delete":
                    raise CorruptStoreError(
                        f"Sealed export expected journal_mode='delete', got {jm!r}."
                    )
                app_row = vconn.execute("PRAGMA application_id;").fetchone()
                if app_row is None or int(app_row[0]) != APP_ID:
                    raise CorruptStoreError(
                        f"Sealed export application_id mismatch: got {app_row!r}."
                    )
                export_uv = _read_user_version(vconn)
                if export_uv != source_uv:
                    raise CorruptStoreError(
                        f"Sealed export user_version {export_uv} disagrees with source {source_uv}."
                    )
                qc_rows = vconn.execute("PRAGMA quick_check;").fetchall()
                if qc_rows != [("ok",)]:
                    raise CorruptStoreError(
                        f"Sealed export PRAGMA quick_check failed: {qc_rows!r}."
                    )
                fk_rows = vconn.execute("PRAGMA foreign_key_check;").fetchall()
                fk_violations = len(fk_rows)
            except (CorruptStoreError, IoError):
                raise
            except sqlite3.Error as exc:
                raise IoError(
                    f"Failed verifying sealed export {staged_file}: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            finally:
                with contextlib.suppress(Exception):
                    vconn.close()

            sync_file_fn(staged_file)

            # Create-only publication via link() (never overwriting an existing dest).
            try:
                os.link(staged_file, dest_path)
                linked = True
            except FileExistsError as exc:
                raise InvalidArgumentError(f"Seal destination already exists: {dest_path}") from exc
            except OSError as exc:
                raise IoError.from_os_error(
                    exc,
                    f"Failed to publish sealed export via link({staged_file}, {dest_path}): {exc}",
                ) from exc

            # F9: sync_dir(dest_parent) strictly BEFORE unlinking staged temp file!
            sync_dir_fn(dest_parent)

            try:
                os.unlink(staged_file)
                staged_file = None
                os.rmdir(staging_dir)
                staging_dir = None
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to remove seal staging directory after publish: {exc}"
                ) from exc

            sync_dir_fn(dest_parent)

            try:
                exported_bytes = os.stat(dest_path).st_size
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to stat sealed export {dest_path}: {exc}"
                ) from exc

            has_external_blobs = self._descriptor.blobs_mode == "cas"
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
            # Clean up staging files ONLY if publication did not happen (if sync_dir failed
            # after link(), preserve staged evidence per F9!).
            if not linked:
                if staged_file is not None:
                    with contextlib.suppress(OSError):
                        os.unlink(staged_file)
                if staging_dir is not None:
                    with contextlib.suppress(OSError):
                        os.rmdir(staging_dir)
            entry.owner_thread = None
            entry.lock.release()

    # ------------------------------------------------------------------
    # Handle teardown
    # ------------------------------------------------------------------

    def close(self) -> None:
        """Close this store handle, releasing its registry reference safely."""
        if os.getpid() != self._creator_pid:
            raise HandleOwnershipError(
                "LocalStore.close() cannot be called in a forked child process.",
                details={"creator_pid": self._creator_pid, "current_pid": os.getpid()},
            )
        check_process_not_forked()
        if self._closed:
            return
        if self._entry.owner_thread == threading.get_ident():
            raise HandleOwnershipError(
                "Cannot close LocalStore handle from inside an active transaction callback."
            )
        self._closed = True
        self._projection_cache.clear()
        _release_registry_entry(self._entry)

    def __enter__(self) -> LocalStore:
        self._check_handle_usable_pre_lock()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Public store initialization, open, and guest read entry points
# ---------------------------------------------------------------------------


def _adopt_published_store_for_init(
    requested_path: Path,
    effective_dir: Path,
    *,
    relocated: bool,
    sharing_scope: Literal["shared-local", "process-private-disk", "process-memory"],
    durability: Literal["authoritative", "cache"],
    blobs_mode: Literal["none", "cache", "cas", "projection"],
    schema_version: int | None,
    exist_ok: bool,
    busy_timeout_ms: int,
    effective_mount: MountInfo,
    mount_resolver: Callable[[Path], MountInfo] | None,
    sqlite_version_override: tuple[int, int, int] | None,
    attested_backport: bool,
    write_acquire_deadline_ms: int,
    sync_dir_fn: Callable[[Path], None],
) -> LocalStore:
    """Step 1 handler when ``fsqlite.json`` already exists on disk (B2, C4, D2, A4)."""
    if not exist_ok:
        raise StoreAlreadyExistsError(f"Store already exists at {effective_dir}.")

    descriptor = _read_descriptor_from_dir(effective_dir)
    if (
        descriptor.engine != "wal"
        or descriptor.durability != durability
        or descriptor.blobs_mode != blobs_mode
        or descriptor.app_id != APP_ID
    ):
        raise StoreConfigConflictError(
            "Requested options conflict with existing fsqlite.json descriptor "
            f"(existing: engine={descriptor.engine!r}, durability={descriptor.durability!r}, "
            f"blobs_mode={descriptor.blobs_mode!r}; requested: engine='wal', "
            f"durability={durability!r}, blobs_mode={blobs_mode!r})."
        )

    entry, resolved_mount = _open_or_reuse_registry_entry(
        effective_dir,
        descriptor=descriptor,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
        mount_info=effective_mount,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
    )
    try:
        # C4/D2: Mandatory adoption directory durability barrier BEFORE returning success!
        sync_dir_fn(effective_dir)
    except Exception:
        _release_registry_entry(entry)
        raise

    return LocalStore(
        path=requested_path,
        effective_path=effective_dir,
        relocated=relocated,
        sharing_scope=sharing_scope,
        descriptor=descriptor,
        mount=resolved_mount,
        entry=entry,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
        write_acquire_deadline_ms=write_acquire_deadline_ms,
    )


def init_wal_store(
    path: Path | str,
    *,
    durability: str = "authoritative",
    blobs_mode: str = "none",
    schema_version: int | None = 0,
    allow_private_fallback: bool = False,
    allow_memory_fallback: bool = False,
    exist_ok: bool = False,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    init_lock_timeout_ms: int = DEFAULT_INIT_LOCK_TIMEOUT_MS,
    write_acquire_deadline_ms: int = DEFAULT_WRITE_ACQUIRE_DEADLINE_MS,
    env: dict[str, str] | None = None,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
    sync_file_fn: Callable[[Path], None] = sync_file,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
    link_fn: Callable[[Path, Path], None] | None = None,
) -> LocalStore:
    """Initialize (or compatibly adopt when ``exist_ok=True``) an f2.0 ``wal`` store.

    Enforces:
    - Pre-lock post-``fork()`` guard (``A26``)
    - Pre-step rejection of ``durability="cache"`` + ``blobs_mode="cas"`` (``E12``)
    - Mount locality / cache relocation (``A16``, ``A21``) & SQLite ``>= 3.51.3`` (``A14``)
    - Advisory ``locks/init.lock/`` with immediate post-lock ``fsqlite.json`` re-check (``B2``)
    - Immutable ``init.intent.json`` create-only publication and adoption ``sync_dir`` barrier (``C4``, ``E3``, ``F9``)
    - Pre-creation of ``blobs/`` subtree (``B5``)
    - Create-only ``data.sqlite`` publication (``F9``)
    - Create-only ``fsqlite.json`` published strictly LAST, then ``init.intent.json`` cleanup (``F9``)
    """
    check_process_not_forked()

    # Pre-step caller option validation BEFORE touching disk.
    dur, bmode = _validate_init_options(
        durability=durability,
        blobs_mode=blobs_mode,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
    )
    check_sqlite_version(sqlite_version_override, attested_backport=attested_backport)

    req_path = Path(path)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver
    req_mount = resolve_fn(req_path)
    action = mount_admission_action(req_mount, engine="wal", durability=dur)

    if action == "refuse":
        raise NonLocalMountError(
            f"Mount {req_mount.mount_point!r} (fstype={req_mount.fstype!r}, "
            f"local_locks={req_mount.local_locks}, persistent={req_mount.persistent}) "
            f"cannot admit wal store with durability={dur!r}."
        )

    if action == "relocate":
        reloc = resolve_relocation(
            req_path,
            req_mount,
            engine="wal",
            durability=dur,
            allow_private_fallback=allow_private_fallback,
            allow_memory_fallback=allow_memory_fallback,
            env=env,
            mount_resolver=resolve_fn,
            create_dirs=True,
        )
        if reloc.sharing_scope == "process-memory":
            return _open_memory_cache_store(
                requested_path=req_path,
                mount_info=req_mount,
                blobs_mode=bmode,
                schema_version=schema_version,
                busy_timeout_ms=busy_timeout_ms,
            )
        effective_dir = Path(reloc.effective_path)
        effective_mount = resolve_fn(effective_dir)
        relocated = reloc.relocated
        sharing_scope = reloc.sharing_scope
    else:
        effective_dir = req_path
        effective_mount = req_mount
        relocated = False
        sharing_scope = "shared-local"

    # Step 1: Fast pre-check for existing fsqlite.json before taking init lock.
    desc_path = effective_dir / "fsqlite.json"
    if os.path.lexists(desc_path):
        return _adopt_published_store_for_init(
            req_path,
            effective_dir,
            relocated=relocated,
            sharing_scope=sharing_scope,
            durability=dur,
            blobs_mode=bmode,
            schema_version=schema_version,
            exist_ok=exist_ok,
            busy_timeout_ms=busy_timeout_ms,
            effective_mount=effective_mount,
            mount_resolver=mount_resolver,
            sqlite_version_override=sqlite_version_override,
            attested_backport=attested_backport,
            write_acquire_deadline_ms=write_acquire_deadline_ms,
            sync_dir_fn=sync_dir_fn,
        )

    # Step 2: Ensure <store_dir> (0700) and acquire advisory locks/init.lock/.
    _ensure_dir_tree_0700(effective_dir, sync_dir_fn=sync_dir_fn)
    init_lock = DirLock(
        effective_dir / "locks",
        "init",
        local_locks=effective_mount.local_locks,
        timeout_ms=init_lock_timeout_ms,
        purpose="init",
        sync_dir_fn=sync_dir_fn,
    )

    adopted_after_lock = False
    with init_lock:
        # Mandatory immediate post-lock re-check of fsqlite.json (B2).
        if os.path.lexists(desc_path):
            adopted_after_lock = True
        else:
            intent = _load_or_publish_init_intent(
                effective_dir,
                durability=dur,
                blobs_mode=bmode,
                schema_version=schema_version,
                exist_ok=exist_ok,
                sync_dir_fn=sync_dir_fn,
                link_fn=link_fn,
            )

            # Step 4: Pre-create blobs/ directories (B5) and publish/adopt data.sqlite (F9).
            _precreate_blob_dirs(effective_dir, intent.blobs_mode, sync_dir_fn=sync_dir_fn)

            data_path = effective_dir / "data.sqlite"
            if os.path.lexists(data_path):
                _adopt_existing_wal_database(
                    data_path,
                    intent=intent,
                    durability=dur,
                    sync_file_fn=sync_file_fn,
                    sync_dir_fn=sync_dir_fn,
                )
            else:
                tmp_db_path = effective_dir / f"data.sqlite.tmp.{new_uuidv4()}"
                _create_staged_wal_database(tmp_db_path, intent=intent, durability=dur)
                sync_file_fn(tmp_db_path)
                do_link: Callable[[Path, Path], None] = os.link if link_fn is None else link_fn
                try:
                    do_link(tmp_db_path, data_path)
                except FileExistsError:
                    try:
                        os.unlink(tmp_db_path)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        raise IoError.from_os_error(
                            exc, f"Failed to unlink {tmp_db_path} after EEXIST: {exc}"
                        ) from exc
                    if os.path.lexists(desc_path):
                        adopted_after_lock = True
                    elif not exist_ok:
                        raise StoreAlreadyExistsError(
                            f"Concurrent initializer already published data.sqlite at {effective_dir}."
                        ) from None
                    else:
                        _adopt_existing_wal_database(
                            data_path,
                            intent=intent,
                            durability=dur,
                            sync_file_fn=sync_file_fn,
                            sync_dir_fn=sync_dir_fn,
                        )
                except OSError as exc:
                    if exc.errno in LINK_UNSUPPORTED_ERRNOS:
                        with contextlib.suppress(OSError):
                            os.unlink(tmp_db_path)
                    raise IoError.from_os_error(
                        exc, f"Create-only link({tmp_db_path}, {data_path}) failed: {exc}"
                    ) from exc
                else:
                    # F9: sync_dir(<store_dir>) STRICTLY BEFORE unlinking tmp_db_path!
                    sync_dir_fn(effective_dir)
                    try:
                        os.unlink(tmp_db_path)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        raise IoError.from_os_error(
                            exc, f"Failed to unlink {tmp_db_path} after durable publish: {exc}"
                        ) from exc

            # Step 5: Publish fsqlite.json strictly LAST via create-only link() (F9).
            if not adopted_after_lock:
                descriptor = StoreDescriptor(
                    format="f2.0",
                    store_id=intent.store_id,
                    engine="wal",
                    durability=intent.durability,
                    blobs_mode=intent.blobs_mode,
                    app_id=APP_ID,
                    created_at=intent.created_at,
                )
                desc_bytes = canonical_json_bytes(descriptor.to_dict())
                linked_desc, _ = canonical_publish_create_only(
                    effective_dir,
                    "fsqlite.json",
                    desc_bytes,
                    temp_prefix="fsqlite.json.tmp",
                    mode=0o600,
                    unlink_tmp_on_eexist=True,
                    sync_dir_fn=sync_dir_fn,
                    link_fn=link_fn,
                )
                if linked_desc:
                    # fsqlite.json is already durably synced via canonical_publish_create_only.
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(effective_dir / "init.intent.json")
                    sync_dir_fn(effective_dir)
                else:
                    # EEXIST racing winner: sync winning fsqlite.json, verify, then clean intent.
                    sync_dir_fn(effective_dir)
                    _read_descriptor_from_dir(effective_dir)
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(effective_dir / "init.intent.json")
                    sync_dir_fn(effective_dir)
                    adopted_after_lock = True

    if adopted_after_lock:
        return _adopt_published_store_for_init(
            req_path,
            effective_dir,
            relocated=relocated,
            sharing_scope=sharing_scope,
            durability=dur,
            blobs_mode=bmode,
            schema_version=schema_version,
            exist_ok=exist_ok,
            busy_timeout_ms=busy_timeout_ms,
            effective_mount=effective_mount,
            mount_resolver=mount_resolver,
            sqlite_version_override=sqlite_version_override,
            attested_backport=attested_backport,
            write_acquire_deadline_ms=write_acquire_deadline_ms,
            sync_dir_fn=sync_dir_fn,
        )

    final_descriptor = _read_descriptor_from_dir(effective_dir)
    entry, resolved_mount = _open_or_reuse_registry_entry(
        effective_dir,
        descriptor=final_descriptor,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
        mount_info=effective_mount,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
    )
    return LocalStore(
        path=req_path,
        effective_path=effective_dir,
        relocated=relocated,
        sharing_scope=sharing_scope,
        descriptor=final_descriptor,
        mount=resolved_mount,
        entry=entry,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
        write_acquire_deadline_ms=write_acquire_deadline_ms,
    )


def _adopt_init_intent(
    store_dir: Path,
    *,
    durability: Literal["authoritative", "cache"],
    blobs_mode: Literal["none", "cache", "cas", "projection"],
    schema_version: int | None,
    exist_ok: bool,
    sync_dir_fn: Callable[[Path], None],
) -> InitIntent:
    """Strictly parse existing ``init.intent.json``, validate compatibility, and execute ``sync_dir``."""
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
        intent.engine != "wal"
        or intent.durability != durability
        or intent.blobs_mode != blobs_mode
        or intent.app_id != APP_ID
        or intent.schema_version != schema_version
    ):
        raise StoreConfigConflictError(
            "Requested options conflict with existing init.intent.json "
            f"(intent: engine={intent.engine!r}, durability={intent.durability!r}, "
            f"blobs_mode={intent.blobs_mode!r}, schema_version={intent.schema_version!r}; "
            f"requested: engine='wal', durability={durability!r}, blobs_mode={blobs_mode!r}, "
            f"schema_version={schema_version!r})."
        )

    # E3: Mandatory sync_dir(<store_dir>) BEFORE creating or modifying any shared payload!
    sync_dir_fn(store_dir)
    return intent


def _load_or_publish_init_intent(
    store_dir: Path,
    *,
    durability: Literal["authoritative", "cache"],
    blobs_mode: Literal["none", "cache", "cas", "projection"],
    schema_version: int | None,
    exist_ok: bool,
    sync_dir_fn: Callable[[Path], None],
    link_fn: Callable[[Path, Path], None] | None,
) -> InitIntent:
    """Inspect or publish immutable ``<store_dir>/init.intent.json`` via create-only ``link()``."""
    intent_path = store_dir / "init.intent.json"
    if os.path.lexists(intent_path):
        return _adopt_init_intent(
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
        engine="wal",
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
    return _adopt_init_intent(
        store_dir,
        durability=durability,
        blobs_mode=blobs_mode,
        schema_version=schema_version,
        exist_ok=exist_ok,
        sync_dir_fn=sync_dir_fn,
    )


def open_wal_store(
    path: Path | str,
    *,
    schema_version: int | None = None,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    write_acquire_deadline_ms: int = DEFAULT_WRITE_ACQUIRE_DEADLINE_MS,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
) -> LocalStore:
    """Open an existing f2.0 ``wal`` store without upgrading format or caller schema."""
    check_process_not_forked()
    if schema_version is not None and (
        not is_exact_int(schema_version) or not (INT32_MIN <= schema_version <= INT32_MAX)
    ):
        raise InvalidArgumentError(
            f"schema_version must be a 32-bit signed integer or None, got {schema_version!r}."
        )
    if not is_exact_int(busy_timeout_ms) or busy_timeout_ms < 0:
        raise InvalidArgumentError(
            f"busy_timeout_ms must be a non-negative integer, got {busy_timeout_ms!r}."
        )

    store_dir = Path(path)
    try:
        st = os.stat(store_dir)
    except FileNotFoundError as exc:
        raise NotAStoreError(f"Store path does not exist: {store_dir}") from exc
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to inspect {store_dir}: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise NotAStoreError(f"Store path is not a directory: {store_dir}")

    descriptor = _read_descriptor_from_dir(store_dir)
    if descriptor.engine != "wal":
        raise StoreConfigConflictError(
            f"Expected wal store at {store_dir}, found engine={descriptor.engine!r}."
        )

    entry, resolved_mount = _open_or_reuse_registry_entry(
        store_dir,
        descriptor=descriptor,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
        mount_info=None,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
    )
    return LocalStore(
        path=store_dir,
        effective_path=store_dir,
        relocated=False,
        sharing_scope="shared-local",
        descriptor=descriptor,
        mount=resolved_mount,
        entry=entry,
        schema_version=schema_version,
        busy_timeout_ms=busy_timeout_ms,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
        write_acquire_deadline_ms=write_acquire_deadline_ms,
    )


def open_or_create_wal_store(
    path: Path | str,
    *,
    durability: str = "authoritative",
    blobs_mode: str = "none",
    schema_version: int | None = 0,
    allow_private_fallback: bool = False,
    allow_memory_fallback: bool = False,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    init_lock_timeout_ms: int = DEFAULT_INIT_LOCK_TIMEOUT_MS,
    write_acquire_deadline_ms: int = DEFAULT_WRITE_ACQUIRE_DEADLINE_MS,
    env: dict[str, str] | None = None,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
) -> LocalStore:
    """Idempotently open or create an f2.0 ``wal`` store (alias for ``init_wal_store(..., exist_ok=True)``)."""
    return init_wal_store(
        path,
        durability=durability,
        blobs_mode=blobs_mode,
        schema_version=schema_version,
        allow_private_fallback=allow_private_fallback,
        allow_memory_fallback=allow_memory_fallback,
        exist_ok=True,
        busy_timeout_ms=busy_timeout_ms,
        init_lock_timeout_ms=init_lock_timeout_ms,
        write_acquire_deadline_ms=write_acquire_deadline_ms,
        env=env,
        mount_resolver=mount_resolver,
        sqlite_version_override=sqlite_version_override,
        attested_backport=attested_backport,
    )


def read_only_guest(
    path: Path | str,
    fn: Callable[[ReadTx], T],
    *,
    frozen: bool = False,
    schema_version: int | None = None,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
) -> T:
    """Execute a strictly read-only guest callback *fn(read_tx)* against *path* (A3).

    - Always enforces ``check_process_not_forked()``, mount locality, and SQLite ``>= 3.51.3``.
    - Uses ``mode=ro&immutable=1`` ONLY when ``frozen=True`` (explicitly certified frozen media
      such as a ``seal()`` export).
    - On a live WAL store (``frozen=False``), NEVER uses ``immutable=1`` and NEVER copies raw
      ``data.sqlite`` + ``-wal`` files. Uses SQLite-coordinated ``mode=ro`` transactions and
      fails closed with ``GuestReadRequiresExportError`` if coordinated WAL reads are unavailable
      (for example, inside a strictly read-only ``0555`` directory where ``-shm`` cannot be created).
    """
    check_process_not_forked()
    if type(frozen) is not bool:
        raise InvalidArgumentError(f"frozen must be a bool, got {type(frozen).__name__}.")
    if schema_version is not None and (
        not is_exact_int(schema_version) or not (INT32_MIN <= schema_version <= INT32_MAX)
    ):
        raise InvalidArgumentError(
            f"schema_version must be a 32-bit signed integer or None, got {schema_version!r}."
        )
    if not is_exact_int(busy_timeout_ms) or busy_timeout_ms < 0:
        raise InvalidArgumentError(
            f"busy_timeout_ms must be a non-negative integer, got {busy_timeout_ms!r}."
        )

    check_sqlite_version(sqlite_version_override, attested_backport=attested_backport)

    target = Path(path)
    try:
        st = os.stat(target)
    except FileNotFoundError as exc:
        raise NotAStoreError(f"Target path does not exist: {target}") from exc
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to inspect {target}: {exc}") from exc

    descriptor: StoreDescriptor | None = None
    if stat.S_ISDIR(st.st_mode):
        descriptor = _read_descriptor_from_dir(target)
        if descriptor.engine != "wal":
            raise StoreConfigConflictError(
                f"Expected wal store at {target}, found engine={descriptor.engine!r}."
            )
        db_path = target / "data.sqlite"
        try:
            db_st = os.lstat(db_path)
        except FileNotFoundError as exc:
            raise CorruptStoreError(f"WAL store missing required data.sqlite: {db_path}") from exc
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {db_path}: {exc}") from exc
        if stat.S_ISLNK(db_st.st_mode) or not stat.S_ISREG(db_st.st_mode):
            raise CorruptStoreError(f"WAL data.sqlite is not a regular file: {db_path}")

        if not frozen:
            resolve_fn = resolve_mount if mount_resolver is None else mount_resolver
            mount_info = resolve_fn(target)
            if not admit_mount(mount_info, engine="wal", durability=descriptor.durability):
                raise NonLocalMountError(
                    f"Mount {mount_info.mount_point!r} (fstype={mount_info.fstype!r}) "
                    "cannot admit live WAL guest read."
                )
    elif stat.S_ISREG(st.st_mode):
        if not frozen:
            raise NotAStoreError(
                f"Live WAL guest reads require a store directory (pass frozen=True for a sealed file): {target}"
            )
        db_path = target
    else:
        raise NotAStoreError(
            f"Target path is neither a store directory nor a frozen file: {target}"
        )

    resolved_db = os.path.realpath(db_path)
    encoded = quote(resolved_db, safe="/")
    uri = f"file:{encoded}?mode=ro&immutable=1" if frozen else f"file:{encoded}?mode=ro"

    conn: sqlite3.Connection | None = None
    rtx: ReadTx | None = None
    try:
        try:
            conn = sqlite3.connect(uri, uri=True, isolation_level=None)
            _enable_defensive_mode(conn)
            conn.execute(f"PRAGMA busy_timeout = {busy_timeout_ms};")
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("BEGIN DEFERRED;")
            if descriptor is not None:
                _verify_wal_database_metadata(
                    conn,
                    expected_store_id=descriptor.store_id,
                    expected_blobs_mode=descriptor.blobs_mode,
                    expected_schema_version=schema_version,
                )
            elif schema_version is not None:
                uv = _read_user_version(conn)
                if uv > schema_version:
                    raise NewerSchemaError(
                        f"Frozen export PRAGMA user_version ({uv}) exceeds handle schema_version "
                        f"ceiling ({schema_version}).",
                        details={"user_version": uv, "schema_version": schema_version},
                    )
        except (
            GuestReadRequiresExportError,
            NewerSchemaError,
            CorruptStoreError,
            IoError,
            UnsupportedFormatError,
            InvalidDescriptorError,
        ):
            raise
        except sqlite3.Error as exc:
            if not frozen and _is_guest_coordination_unavailable(exc):
                raise GuestReadRequiresExportError(
                    "Coordinated SQLite WAL read is unavailable on this read-only store; "
                    f"produce a frozen export via seal(dest) first ({exc}).",
                    details=_sqlite_error_details(exc),
                ) from exc
            if _is_sqlite_corrupt(exc):
                raise CorruptStoreError(
                    f"SQLite corruption detected opening guest read: {exc}",
                    details=_sqlite_error_details(exc),
                ) from exc
            raise IoError(
                f"Failed to open SQLite read-only guest connection: {exc}",
                details=_sqlite_error_details(exc),
            ) from exc

        rtx = ReadTx(conn, owner_thread=threading.get_ident())
        result = fn(rtx)
        if rtx._invalidated or not conn.in_transaction:
            rtx._invalidated = True
            raise TransactionAbortedError(
                "SQLite terminated the guest read transaction before callback returned."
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


__all__ = [
    "DEFAULT_BUSY_TIMEOUT_MS",
    "DEFAULT_INIT_LOCK_TIMEOUT_MS",
    "DEFAULT_JOURNAL_SIZE_LIMIT",
    "DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS",
    "DEFAULT_WAL_AUTOCHECKPOINT",
    "DEFAULT_WRITE_ACQUIRE_BASE_MS",
    "DEFAULT_WRITE_ACQUIRE_CAP_MS",
    "DEFAULT_WRITE_ACQUIRE_DEADLINE_MS",
    "DEFAULT_WRITE_RETRY_MAX",
    "FORBIDDEN_TX_KEYWORDS",
    "INIT_INTENT_REQUIRED_KEYS",
    "MIN_SQLITE_VERSION",
    "SQLITE_HEADER_BYTES",
    "SQLITE_HEADER_MAGIC",
    "CheckpointResult",
    "CompactResult",
    "InitIntent",
    "LocalStore",
    "QueryResult",
    "ReadTx",
    "RegistryEntry",
    "SealResult",
    "SqliteHeaderInfo",
    "Tx",
    "borrow_registry_connection",
    "check_process_not_forked",
    "check_sqlite_version",
    "get_registry_connection_for_inode",
    "init_wal_store",
    "open_or_create_wal_store",
    "open_wal_store",
    "parse_init_intent_bytes",
    "parse_sqlite_header_bytes",
    "read_only_guest",
    "read_sqlite_header_readonly",
    "registry_inode_count",
    "validate_guarded_sql",
]
