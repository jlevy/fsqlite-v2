"""Canonical fsqlite f2.0 error hierarchy and CLI error serialization.

Matches ``conformance/schemas/error-taxonomy.json`` and
``conformance/schemas/cli-envelopes.json``.
"""

from __future__ import annotations

from typing import Any, ClassVar


class FsqliteError(Exception):
    """Base typed exception for all canonical fsqlite f2.0 errors."""

    code: ClassVar[str] = "IO_ERROR"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    retryable_in_write_retryable: ClassVar[bool] = False
    default_message: ClassVar[str] = "fsqlite error."

    def __init__(
        self,
        message: str | None = None,
        *,
        details: dict[str, Any] | None = None,
    ) -> None:
        resolved_message = (
            message.strip()
            if isinstance(message, str) and message.strip()
            else self.default_message
        )
        super().__init__(resolved_message)
        self.message: str = resolved_message
        self.details: dict[str, Any] = dict(details) if details is not None else {}

    @property
    def name(self) -> str:
        """Canonical PascalCase library error name."""
        return type(self).__name__

    def to_dict(self) -> dict[str, Any]:
        """Serialize to the exact 4-key CLI error object in ``cli-envelopes.json``."""
        return {
            "code": self.code,
            "name": self.name,
            "message": self.message,
            "details": dict(self.details),
        }


# ---------------------------------------------------------------------------
# Operational errors (CLI exit code 1, envelope_state="error")
# ---------------------------------------------------------------------------


class NonLocalMountError(FsqliteError):
    code: ClassVar[str] = "NON_LOCAL_MOUNT"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Target mount does not satisfy fsqlite durability and locality requirements."
    )


class UnsupportedSqliteVersionError(FsqliteError):
    code: ClassVar[str] = "UNSUPPORTED_SQLITE_VERSION"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Linked SQLite version is older than required minimum 3.51.3 for concurrent WAL."
    )


class NewerSchemaError(FsqliteError):
    code: ClassVar[str] = "NEWER_SCHEMA"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Store PRAGMA user_version exceeds handle schema_version ceiling."
    )


class StoreAlreadyExistsError(FsqliteError):
    code: ClassVar[str] = "STORE_ALREADY_EXISTS"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Store already exists or is already initializing at target path."
    )


class StoreConfigConflictError(FsqliteError):
    code: ClassVar[str] = "STORE_CONFIG_CONFLICT"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Requested store options conflict with existing store descriptor or init intent."
    )


class WriteConflictError(FsqliteError):
    code: ClassVar[str] = "WRITE_CONFLICT"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    retryable_in_write_retryable: ClassVar[bool] = True
    default_message: ClassVar[str] = "Concurrent write conflict prevented transaction publication."


class CommitOutcomeUnknownError(FsqliteError):
    code: ClassVar[str] = "COMMIT_OUTCOME_UNKNOWN"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Snapshot CAS commit outcome is indeterminate; all files preserved."
    )

    def __init__(
        self,
        message: str | None = None,
        *,
        attempt_id: str,
        version: int | None = None,
        target_version: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        if version is None and target_version is None:
            raise ValueError("CommitOutcomeUnknownError requires version (or target_version)")
        if version is not None and target_version is not None and version != target_version:
            raise ValueError("version and target_version must match when both are provided")
        resolved_version = version if version is not None else target_version
        assert resolved_version is not None
        if type(resolved_version) is not int or not (1 <= resolved_version <= 999_999_999_999):
            raise ValueError(
                f"version must be an integer in 1..999999999999, got {resolved_version!r}"
            )
        merged_details: dict[str, Any] = dict(details) if details is not None else {}
        merged_details["attempt_id"] = attempt_id
        merged_details["version"] = resolved_version
        self.attempt_id: str = attempt_id
        self.version: int = resolved_version
        self.target_version: int = resolved_version
        super().__init__(message, details=merged_details)


class TransactionAbortedError(FsqliteError):
    code: ClassVar[str] = "TRANSACTION_ABORTED"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "SQLite terminated the owned transaction; handle permanently invalidated."
    )


class ReadOnlyTransactionError(FsqliteError):
    code: ClassVar[str] = "READ_ONLY_TRANSACTION"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Mutating SQL statement attempted inside a read-only transaction."
    )


class QuiescenceRequiredError(FsqliteError):
    code: ClassVar[str] = "QUIESCENCE_REQUIRED"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Destructive garbage collection requires explicit quiescent=True (--quiescent)."
    )


class GuestReadRequiresExportError(FsqliteError):
    code: ClassVar[str] = "GUEST_READ_REQUIRES_EXPORT"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Coordinated read-only guest read is unavailable on a live WAL store; export via seal()."
    )


class LockTimeoutError(FsqliteError):
    code: ClassVar[str] = "LOCK_TIMEOUT"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = "Lock acquisition exceeded caller deadline."


class HandleOwnershipError(FsqliteError):
    code: ClassVar[str] = "HANDLE_OWNERSHIP_VIOLATION"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = (
        "Store handle or connection registry used across fork() or unauthorized thread."
    )


class InvalidArgumentError(FsqliteError):
    code: ClassVar[str] = "INVALID_ARGUMENT"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = "Invalid fsqlite argument or option combination."


class IoError(FsqliteError):
    code: ClassVar[str] = "IO_ERROR"
    exit_code: ClassVar[int] = 1
    envelope_state: ClassVar[str] = "error"
    default_message: ClassVar[str] = "Filesystem or SQLite I/O error."

    @classmethod
    def from_os_error(cls, exc: OSError, message: str | None = None) -> IoError:
        """Wrap an OS error while preserving errno metadata."""
        details: dict[str, Any] = {}
        if exc.errno is not None:
            details["errno"] = exc.errno
        msg = message if message else str(exc) or cls.default_message
        return cls(msg, details=details)


# ---------------------------------------------------------------------------
# Recognition errors (CLI exit codes 2, 3, 4)
# ---------------------------------------------------------------------------


class StoreInFlightError(FsqliteError):
    code: ClassVar[str] = "STORE_IN_FLIGHT"
    exit_code: ClassVar[int] = 2
    envelope_state: ClassVar[str] = "in-flight"
    default_message: ClassVar[str] = (
        "Store initialization is in-flight or incomplete (fsqlite.json absent)."
    )


class CorruptStoreError(FsqliteError):
    code: ClassVar[str] = "CORRUPT_STORE"
    exit_code: ClassVar[int] = 3
    envelope_state: ClassVar[str] = "corrupt"
    default_message: ClassVar[str] = "Store failed structural or deep integrity verification."


class NotAStoreError(FsqliteError):
    code: ClassVar[str] = "NOT_A_STORE"
    exit_code: ClassVar[int] = 4
    envelope_state: ClassVar[str] = "not-a-store"
    default_message: ClassVar[str] = "Target path is not an fsqlite store."


class InvalidDescriptorError(FsqliteError):
    code: ClassVar[str] = "INVALID_DESCRIPTOR"
    exit_code: ClassVar[int] = 4
    envelope_state: ClassVar[str] = "invalid"
    default_message: ClassVar[str] = "fsqlite.json descriptor is invalid."


class UnsupportedFormatError(FsqliteError):
    code: ClassVar[str] = "UNSUPPORTED_FORMAT"
    exit_code: ClassVar[int] = 4
    envelope_state: ClassVar[str] = "unsupported"
    default_message: ClassVar[str] = "Store declares an unsupported fsqlite format version."

    def __init__(
        self,
        message: str | None = None,
        *,
        format: str | None = None,
        format_version: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        if format is not None and format_version is not None and format != format_version:
            raise ValueError("format and format_version must match when both are provided")
        merged_details: dict[str, Any] = dict(details) if details is not None else {}
        resolved_format = (
            format
            if format is not None
            else format_version
            if format_version is not None
            else merged_details.get("format")
        )
        if not isinstance(resolved_format, str):
            raise ValueError("UnsupportedFormatError requires a string format value")
        merged_details["format"] = resolved_format
        self.format_version: str = resolved_format
        super().__init__(
            message or f"Unsupported fsqlite store format: {resolved_format!r}.",
            details=merged_details,
        )


ERROR_REGISTRY: dict[str, type[FsqliteError]] = {
    cls.code: cls
    for cls in (
        NonLocalMountError,
        UnsupportedSqliteVersionError,
        NewerSchemaError,
        StoreAlreadyExistsError,
        StoreConfigConflictError,
        WriteConflictError,
        CommitOutcomeUnknownError,
        TransactionAbortedError,
        ReadOnlyTransactionError,
        QuiescenceRequiredError,
        GuestReadRequiresExportError,
        LockTimeoutError,
        HandleOwnershipError,
        InvalidArgumentError,
        IoError,
        CorruptStoreError,
        StoreInFlightError,
        InvalidDescriptorError,
        UnsupportedFormatError,
        NotAStoreError,
    )
}

__all__ = [
    "ERROR_REGISTRY",
    "CommitOutcomeUnknownError",
    "CorruptStoreError",
    "FsqliteError",
    "GuestReadRequiresExportError",
    "HandleOwnershipError",
    "InvalidArgumentError",
    "InvalidDescriptorError",
    "IoError",
    "LockTimeoutError",
    "NewerSchemaError",
    "NonLocalMountError",
    "NotAStoreError",
    "QuiescenceRequiredError",
    "ReadOnlyTransactionError",
    "StoreAlreadyExistsError",
    "StoreConfigConflictError",
    "StoreInFlightError",
    "TransactionAbortedError",
    "UnsupportedFormatError",
    "UnsupportedSqliteVersionError",
    "WriteConflictError",
]
