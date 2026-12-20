//! Canonical `fsqlite` `f2.0` error hierarchy and CLI error serialization.
//!
//! Matches `conformance/schemas/error-taxonomy.json` and
//! `conformance/schemas/cli-envelopes.json`.

use std::fmt;

use serde_json::{Map, Value};

/// Convenience result alias returning [`FsqliteError`].
pub type Result<T> = std::result::Result<T, FsqliteError>;

/// Canonical `f2.0` error discriminator covering all 20 normative error types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    // Operational errors (CLI exit code 1, envelope_state = "error")
    NonLocalMount,
    UnsupportedSqliteVersion,
    NewerSchema,
    StoreAlreadyExists,
    StoreConfigConflict,
    WriteConflict,
    CommitOutcomeUnknown,
    TransactionAborted,
    ReadOnlyTransaction,
    QuiescenceRequired,
    GuestReadRequiresExport,
    LockTimeout,
    HandleOwnershipViolation,
    InvalidArgument,
    IoError,
    // Recognition errors (CLI exit codes 2, 3, 4)
    CorruptStore,
    StoreInFlight,
    InvalidDescriptor,
    UnsupportedFormat,
    NotAStore,
}

/// Static taxonomy metadata for a single canonical `f2.0` error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorMetadata {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub name: &'static str,
    pub exit_code: i32,
    pub envelope_state: &'static str,
    pub retryable_in_write_retryable: bool,
    pub default_message: &'static str,
}

/// Complete static registry of all 20 canonical `f2.0` error definitions.
pub const ERROR_REGISTRY: [ErrorMetadata; 20] = [
    ErrorMetadata {
        kind: ErrorKind::NonLocalMount,
        code: "NON_LOCAL_MOUNT",
        name: "NonLocalMountError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Target mount does not satisfy fsqlite durability and locality requirements.",
    },
    ErrorMetadata {
        kind: ErrorKind::UnsupportedSqliteVersion,
        code: "UNSUPPORTED_SQLITE_VERSION",
        name: "UnsupportedSqliteVersionError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Linked SQLite version is older than required minimum 3.51.3 for concurrent WAL.",
    },
    ErrorMetadata {
        kind: ErrorKind::NewerSchema,
        code: "NEWER_SCHEMA",
        name: "NewerSchemaError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Store PRAGMA user_version exceeds handle schema_version ceiling.",
    },
    ErrorMetadata {
        kind: ErrorKind::StoreAlreadyExists,
        code: "STORE_ALREADY_EXISTS",
        name: "StoreAlreadyExistsError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Store already exists or is already initializing at target path.",
    },
    ErrorMetadata {
        kind: ErrorKind::StoreConfigConflict,
        code: "STORE_CONFIG_CONFLICT",
        name: "StoreConfigConflictError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Requested store options conflict with existing store descriptor or init intent.",
    },
    ErrorMetadata {
        kind: ErrorKind::WriteConflict,
        code: "WRITE_CONFLICT",
        name: "WriteConflictError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: true,
        default_message: "Concurrent write conflict prevented transaction publication.",
    },
    ErrorMetadata {
        kind: ErrorKind::CommitOutcomeUnknown,
        code: "COMMIT_OUTCOME_UNKNOWN",
        name: "CommitOutcomeUnknownError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Snapshot CAS commit outcome is indeterminate; all files preserved.",
    },
    ErrorMetadata {
        kind: ErrorKind::TransactionAborted,
        code: "TRANSACTION_ABORTED",
        name: "TransactionAbortedError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "SQLite terminated the owned transaction; handle permanently invalidated.",
    },
    ErrorMetadata {
        kind: ErrorKind::ReadOnlyTransaction,
        code: "READ_ONLY_TRANSACTION",
        name: "ReadOnlyTransactionError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Mutating SQL statement attempted inside a read-only transaction.",
    },
    ErrorMetadata {
        kind: ErrorKind::QuiescenceRequired,
        code: "QUIESCENCE_REQUIRED",
        name: "QuiescenceRequiredError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Destructive garbage collection requires explicit quiescent=True (--quiescent).",
    },
    ErrorMetadata {
        kind: ErrorKind::GuestReadRequiresExport,
        code: "GUEST_READ_REQUIRES_EXPORT",
        name: "GuestReadRequiresExportError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Coordinated read-only guest read is unavailable on a live WAL store; export via seal().",
    },
    ErrorMetadata {
        kind: ErrorKind::LockTimeout,
        code: "LOCK_TIMEOUT",
        name: "LockTimeoutError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Lock acquisition exceeded caller deadline.",
    },
    ErrorMetadata {
        kind: ErrorKind::HandleOwnershipViolation,
        code: "HANDLE_OWNERSHIP_VIOLATION",
        name: "HandleOwnershipError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Store handle or connection registry used across fork() or unauthorized thread.",
    },
    ErrorMetadata {
        kind: ErrorKind::InvalidArgument,
        code: "INVALID_ARGUMENT",
        name: "InvalidArgumentError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Invalid fsqlite argument or option combination.",
    },
    ErrorMetadata {
        kind: ErrorKind::IoError,
        code: "IO_ERROR",
        name: "IoError",
        exit_code: 1,
        envelope_state: "error",
        retryable_in_write_retryable: false,
        default_message: "Filesystem or SQLite I/O error.",
    },
    ErrorMetadata {
        kind: ErrorKind::CorruptStore,
        code: "CORRUPT_STORE",
        name: "CorruptStoreError",
        exit_code: 3,
        envelope_state: "corrupt",
        retryable_in_write_retryable: false,
        default_message: "Store failed structural or deep integrity verification.",
    },
    ErrorMetadata {
        kind: ErrorKind::StoreInFlight,
        code: "STORE_IN_FLIGHT",
        name: "StoreInFlightError",
        exit_code: 2,
        envelope_state: "in-flight",
        retryable_in_write_retryable: false,
        default_message: "Store initialization is in-flight or incomplete (fsqlite.json absent).",
    },
    ErrorMetadata {
        kind: ErrorKind::InvalidDescriptor,
        code: "INVALID_DESCRIPTOR",
        name: "InvalidDescriptorError",
        exit_code: 4,
        envelope_state: "invalid",
        retryable_in_write_retryable: false,
        default_message: "fsqlite.json descriptor is invalid.",
    },
    ErrorMetadata {
        kind: ErrorKind::UnsupportedFormat,
        code: "UNSUPPORTED_FORMAT",
        name: "UnsupportedFormatError",
        exit_code: 4,
        envelope_state: "unsupported",
        retryable_in_write_retryable: false,
        default_message: "Store declares an unsupported fsqlite format version.",
    },
    ErrorMetadata {
        kind: ErrorKind::NotAStore,
        code: "NOT_A_STORE",
        name: "NotAStoreError",
        exit_code: 4,
        envelope_state: "not-a-store",
        retryable_in_write_retryable: false,
        default_message: "Target path is not an fsqlite store.",
    },
];

impl ErrorKind {
    /// Return the static taxonomy metadata for this error kind.
    #[must_use]
    pub const fn metadata(self) -> &'static ErrorMetadata {
        let idx = match self {
            Self::NonLocalMount => 0,
            Self::UnsupportedSqliteVersion => 1,
            Self::NewerSchema => 2,
            Self::StoreAlreadyExists => 3,
            Self::StoreConfigConflict => 4,
            Self::WriteConflict => 5,
            Self::CommitOutcomeUnknown => 6,
            Self::TransactionAborted => 7,
            Self::ReadOnlyTransaction => 8,
            Self::QuiescenceRequired => 9,
            Self::GuestReadRequiresExport => 10,
            Self::LockTimeout => 11,
            Self::HandleOwnershipViolation => 12,
            Self::InvalidArgument => 13,
            Self::IoError => 14,
            Self::CorruptStore => 15,
            Self::StoreInFlight => 16,
            Self::InvalidDescriptor => 17,
            Self::UnsupportedFormat => 18,
            Self::NotAStore => 19,
        };
        &ERROR_REGISTRY[idx]
    }

    /// Look up an [`ErrorKind`] by its canonical `UPPER_SNAKE_CASE` JSON code.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        ERROR_REGISTRY
            .iter()
            .find(|meta| meta.code == code)
            .map(|meta| meta.kind)
    }
}

/// Canonical `fsqlite` `f2.0` error carrying full CLI envelope metadata and structured details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsqliteError {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub name: &'static str,
    pub exit_code: i32,
    pub envelope_state: &'static str,
    pub message: String,
    pub details: Map<String, Value>,
}

impl FsqliteError {
    /// Construct an error for `kind`, falling back to the kind's default message if blank.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        let meta = kind.metadata();
        let raw = message.into();
        let trimmed = raw.trim();
        let resolved_message = if trimmed.is_empty() {
            meta.default_message.to_owned()
        } else {
            trimmed.to_owned()
        };
        Self {
            kind,
            code: meta.code,
            name: meta.name,
            exit_code: meta.exit_code,
            envelope_state: meta.envelope_state,
            message: resolved_message,
            details: Map::new(),
        }
    }

    /// Replace the structured `details` map on this error.
    #[must_use]
    pub fn with_details(mut self, details: Map<String, Value>) -> Self {
        self.details = details;
        self
    }

    /// Insert a single structured detail entry on this error.
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: Value) -> Self {
        self.details.insert(key.into(), value);
        self
    }

    /// Return whether `write_retryable()` is permitted to retry this error.
    #[must_use]
    pub const fn retryable_in_write_retryable(&self) -> bool {
        self.kind.metadata().retryable_in_write_retryable
    }

    /// Return the preserved OS `errno` from `details["errno"]`, if present.
    #[must_use]
    pub fn raw_os_errno(&self) -> Option<i32> {
        self.details
            .get("errno")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok())
    }

    /// Serialize to the exact 4-key CLI error object (`code`, `name`, `message`, `details`)
    /// defined in `conformance/schemas/cli-envelopes.json`.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(4);
        obj.insert("code".to_owned(), Value::String(self.code.to_owned()));
        obj.insert("name".to_owned(), Value::String(self.name.to_owned()));
        obj.insert("message".to_owned(), Value::String(self.message.clone()));
        obj.insert("details".to_owned(), Value::Object(self.details.clone()));
        Value::Object(obj)
    }

    // -----------------------------------------------------------------------
    // Canonical operational error constructors (exit code 1)
    // -----------------------------------------------------------------------

    #[must_use]
    pub fn non_local_mount(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NonLocalMount, message)
    }

    #[must_use]
    pub fn unsupported_sqlite_version(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::UnsupportedSqliteVersion, message)
    }

    #[must_use]
    pub fn newer_schema(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NewerSchema, message)
    }

    #[must_use]
    pub fn store_already_exists(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::StoreAlreadyExists, message)
    }

    #[must_use]
    pub fn store_config_conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::StoreConfigConflict, message)
    }

    #[must_use]
    pub fn write_conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::WriteConflict, message)
    }

    /// Construct a `COMMIT_OUTCOME_UNKNOWN` error carrying mandatory `attempt_id` and `version`
    /// fields in `details`.
    ///
    /// # Panics
    ///
    /// Panics if `version` is outside `1..=999_999_999_999`.
    #[must_use]
    pub fn commit_outcome_unknown(
        message: impl Into<String>,
        attempt_id: impl Into<String>,
        version: u64,
    ) -> Self {
        assert!(
            (1..=999_999_999_999).contains(&version),
            "version must be in 1..=999_999_999_999, got {version}"
        );
        Self::new(ErrorKind::CommitOutcomeUnknown, message)
            .with_detail("attempt_id", Value::String(attempt_id.into()))
            .with_detail("version", Value::Number(version.into()))
    }

    #[must_use]
    pub fn transaction_aborted(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::TransactionAborted, message)
    }

    #[must_use]
    pub fn read_only_transaction(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::ReadOnlyTransaction, message)
    }

    #[must_use]
    pub fn quiescence_required(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::QuiescenceRequired, message)
    }

    #[must_use]
    pub fn guest_read_requires_export(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::GuestReadRequiresExport, message)
    }

    #[must_use]
    pub fn lock_timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::LockTimeout, message)
    }

    #[must_use]
    pub fn handle_ownership_violation(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::HandleOwnershipViolation, message)
    }

    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidArgument, message)
    }

    #[must_use]
    pub fn io_error(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::IoError, message)
    }

    /// Wrap a [`std::io::Error`] into [`ErrorKind::IoError`], preserving `raw_os_error()` in
    /// `details["errno"]`.
    #[must_use]
    pub fn from_io_error(err: std::io::Error, context: impl AsRef<str>) -> Self {
        let ctx = context.as_ref().trim();
        let message = if ctx.is_empty() {
            err.to_string()
        } else {
            format!("{ctx}: {err}")
        };
        let mut out = Self::io_error(message);
        if let Some(code) = err.raw_os_error() {
            out = out.with_detail("errno", Value::Number(code.into()));
        }
        out
    }

    /// Wrap a raw OS `errno` value into [`ErrorKind::IoError`] with `details["errno"]`.
    #[must_use]
    pub fn from_errno(errno: i32, context: impl AsRef<str>) -> Self {
        Self::from_io_error(std::io::Error::from_raw_os_error(errno), context)
    }

    // -----------------------------------------------------------------------
    // Canonical recognition error constructors (exit codes 2, 3, 4)
    // -----------------------------------------------------------------------

    #[must_use]
    pub fn corrupt_store(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::CorruptStore, message)
    }

    #[must_use]
    pub fn store_in_flight(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::StoreInFlight, message)
    }

    #[must_use]
    pub fn invalid_descriptor(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidDescriptor, message)
    }

    /// Construct an `UNSUPPORTED_FORMAT` error carrying mandatory `format` in `details`.
    #[must_use]
    pub fn unsupported_format(message: impl Into<String>, format: impl Into<String>) -> Self {
        let fmt_str = format.into();
        let raw_msg = message.into();
        let resolved_msg = if raw_msg.trim().is_empty() {
            format!("Unsupported fsqlite store format: '{fmt_str}'.")
        } else {
            raw_msg
        };
        Self::new(ErrorKind::UnsupportedFormat, resolved_msg)
            .with_detail("format", Value::String(fmt_str))
    }

    #[must_use]
    pub fn not_a_store(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotAStore, message)
    }
}

impl fmt::Display for FsqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.name, self.code, self.message)
    }
}

impl std::error::Error for FsqliteError {}
