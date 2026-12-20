/**
 * Canonical fsqlite f2.0 error hierarchy and CLI error serialization.
 *
 * Matches `conformance/schemas/error-taxonomy.json` and
 * `conformance/schemas/cli-envelopes.json`.
 */

export type EnvelopeState =
  "error" | "in-flight" | "corrupt" | "not-a-store" | "invalid" | "unsupported";

export interface FsqliteErrorDict {
  code: string;
  name: string;
  message: string;
  details: Record<string, unknown>;
}

export interface FsqliteErrorConstructor {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  new (...args: any[]): FsqliteError;
  readonly code: string;
  readonly errorName: string;
  readonly exitCode: number;
  readonly envelopeState: EnvelopeState;
  readonly retryableInWriteRetryable: boolean;
  readonly defaultMessage: string;
}

export class FsqliteError extends Error {
  static readonly code: string = "IO_ERROR";
  static readonly errorName: string = "FsqliteError";
  static readonly exitCode: number = 1;
  static readonly envelopeState: EnvelopeState = "error";
  static readonly retryableInWriteRetryable: boolean = false;
  static readonly defaultMessage: string = "fsqlite error.";

  readonly code: string;
  readonly errorName: string;
  readonly exitCode: number;
  readonly envelopeState: EnvelopeState;
  readonly retryableInWriteRetryable: boolean;
  readonly details: Record<string, unknown>;

  constructor(message?: string | null, details?: Record<string, unknown> | null) {
    const ctor = new.target as unknown as typeof FsqliteError;
    const resolvedMessage =
      typeof message === "string" && message.trim().length > 0
        ? message.trim()
        : ctor.defaultMessage;
    super(resolvedMessage);
    Object.setPrototypeOf(this, new.target.prototype);

    this.code = ctor.code;
    this.errorName = ctor.errorName;
    this.name = ctor.errorName;
    this.exitCode = ctor.exitCode;
    this.envelopeState = ctor.envelopeState;
    this.retryableInWriteRetryable = ctor.retryableInWriteRetryable;
    this.details = details ? { ...details } : {};
  }

  /**
   * Serialize to the exact 4-key CLI error object in `conformance/schemas/cli-envelopes.json`.
   */
  toDict(): FsqliteErrorDict {
    return {
      code: this.code,
      name: this.errorName,
      message: this.message,
      details: { ...this.details },
    };
  }
}

// ---------------------------------------------------------------------------
// Operational errors (CLI exit code 1, envelopeState="error")
// ---------------------------------------------------------------------------

export class NonLocalMountError extends FsqliteError {
  static override readonly code = "NON_LOCAL_MOUNT";
  static override readonly errorName = "NonLocalMountError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Target mount does not satisfy fsqlite durability and locality requirements.";
}

export class UnsupportedSqliteVersionError extends FsqliteError {
  static override readonly code = "UNSUPPORTED_SQLITE_VERSION";
  static override readonly errorName = "UnsupportedSqliteVersionError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Linked SQLite version is older than required minimum 3.51.3 for concurrent WAL.";
}

export class NewerSchemaError extends FsqliteError {
  static override readonly code = "NEWER_SCHEMA";
  static override readonly errorName = "NewerSchemaError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Store PRAGMA user_version exceeds handle schema_version ceiling.";
}

export class StoreAlreadyExistsError extends FsqliteError {
  static override readonly code = "STORE_ALREADY_EXISTS";
  static override readonly errorName = "StoreAlreadyExistsError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Store already exists or is already initializing at target path.";
}

export class StoreConfigConflictError extends FsqliteError {
  static override readonly code = "STORE_CONFIG_CONFLICT";
  static override readonly errorName = "StoreConfigConflictError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Requested store options conflict with existing store descriptor or init intent.";
}

export class WriteConflictError extends FsqliteError {
  static override readonly code = "WRITE_CONFLICT";
  static override readonly errorName = "WriteConflictError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = true;
  static override readonly defaultMessage =
    "Concurrent write conflict prevented transaction publication.";
}

export interface CommitOutcomeUnknownOptions {
  attemptId?: string;
  attempt_id?: string;
  version?: number;
  targetVersion?: number;
  target_version?: number;
  details?: Record<string, unknown> | null;
}

export class CommitOutcomeUnknownError extends FsqliteError {
  static override readonly code = "COMMIT_OUTCOME_UNKNOWN";
  static override readonly errorName = "CommitOutcomeUnknownError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Snapshot CAS commit outcome is indeterminate; all files preserved.";

  readonly attemptId: string;
  readonly version: number;
  readonly targetVersion: number;

  constructor(message: string | null | undefined, options: CommitOutcomeUnknownOptions) {
    const attemptId = options.attemptId ?? options.attempt_id;
    if (typeof attemptId !== "string" || attemptId.length === 0) {
      throw new RangeError("CommitOutcomeUnknownError requires a non-empty string attemptId");
    }

    const v1 = options.version;
    const v2 = options.targetVersion ?? options.target_version;
    if (v1 === undefined && v2 === undefined) {
      throw new RangeError("CommitOutcomeUnknownError requires version (or targetVersion)");
    }
    if (v1 !== undefined && v2 !== undefined && v1 !== v2) {
      throw new RangeError("version and targetVersion must match when both are provided");
    }
    const resolvedVersion = v1 !== undefined ? v1 : (v2 as number);
    if (
      typeof resolvedVersion !== "number" ||
      !Number.isSafeInteger(resolvedVersion) ||
      resolvedVersion < 1 ||
      resolvedVersion > 999_999_999_999
    ) {
      throw new RangeError(
        `version must be an integer in 1..999999999999, got ${String(resolvedVersion)}`,
      );
    }

    const mergedDetails: Record<string, unknown> = options.details ? { ...options.details } : {};
    mergedDetails["attempt_id"] = attemptId;
    mergedDetails["version"] = resolvedVersion;

    super(message, mergedDetails);
    this.attemptId = attemptId;
    this.version = resolvedVersion;
    this.targetVersion = resolvedVersion;
  }
}

export class TransactionAbortedError extends FsqliteError {
  static override readonly code = "TRANSACTION_ABORTED";
  static override readonly errorName = "TransactionAbortedError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "SQLite terminated the owned transaction; handle permanently invalidated.";
}

export class ReadOnlyTransactionError extends FsqliteError {
  static override readonly code = "READ_ONLY_TRANSACTION";
  static override readonly errorName = "ReadOnlyTransactionError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Mutating SQL statement attempted inside a read-only transaction.";
}

export class QuiescenceRequiredError extends FsqliteError {
  static override readonly code = "QUIESCENCE_REQUIRED";
  static override readonly errorName = "QuiescenceRequiredError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Destructive garbage collection requires explicit quiescent=true (--quiescent).";
}

export class GuestReadRequiresExportError extends FsqliteError {
  static override readonly code = "GUEST_READ_REQUIRES_EXPORT";
  static override readonly errorName = "GuestReadRequiresExportError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Coordinated read-only guest read is unavailable on a live WAL store; export via seal().";
}

export class LockTimeoutError extends FsqliteError {
  static override readonly code = "LOCK_TIMEOUT";
  static override readonly errorName = "LockTimeoutError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage = "Lock acquisition exceeded caller deadline.";
}

export class HandleOwnershipError extends FsqliteError {
  static override readonly code = "HANDLE_OWNERSHIP_VIOLATION";
  static override readonly errorName = "HandleOwnershipError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Store handle or connection registry used across fork() or unauthorized thread.";
}

export class InvalidArgumentError extends FsqliteError {
  static override readonly code = "INVALID_ARGUMENT";
  static override readonly errorName = "InvalidArgumentError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage = "Invalid fsqlite argument or option combination.";
}

export class IoError extends FsqliteError {
  static override readonly code = "IO_ERROR";
  static override readonly errorName = "IoError";
  static override readonly exitCode = 1;
  static override readonly envelopeState: EnvelopeState = "error";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage = "Filesystem or SQLite I/O error.";

  /**
   * Wrap a Node.js OS/filesystem error while preserving errno/code/syscall metadata.
   */
  static fromNodeError(err: unknown, context?: string): IoError {
    if (err instanceof IoError) {
      if (context && context.trim().length > 0) {
        return new IoError(`${context.trim()}: ${err.message}`, err.details);
      }
      return err;
    }

    const details: Record<string, unknown> = {};
    let baseMessage = "";

    if (err instanceof Error) {
      baseMessage = err.message;
      const nodeErr = err as NodeJS.ErrnoException;
      if (typeof nodeErr.errno === "number" && Number.isFinite(nodeErr.errno)) {
        details["errno"] = nodeErr.errno;
      }
      if (typeof nodeErr.code === "string" && nodeErr.code.length > 0) {
        details["errno_code"] = nodeErr.code;
      }
      if (typeof nodeErr.syscall === "string" && nodeErr.syscall.length > 0) {
        details["syscall"] = nodeErr.syscall;
      }
      if (typeof nodeErr.path === "string" && nodeErr.path.length > 0) {
        details["path"] = nodeErr.path;
      }
    } else if (typeof err === "object" && err !== null) {
      const rec = err as Record<string, unknown>;
      if (typeof rec["message"] === "string") {
        baseMessage = rec["message"];
      }
      if (typeof rec["errno"] === "number" && Number.isFinite(rec["errno"])) {
        details["errno"] = rec["errno"];
      }
      if (typeof rec["code"] === "string" && rec["code"].length > 0) {
        details["errno_code"] = rec["code"];
      }
      if (typeof rec["syscall"] === "string" && rec["syscall"].length > 0) {
        details["syscall"] = rec["syscall"];
      }
      if (typeof rec["path"] === "string" && rec["path"].length > 0) {
        details["path"] = rec["path"];
      }
    } else if (err !== undefined && err !== null) {
      baseMessage = String(err);
    }

    const ctx = typeof context === "string" ? context.trim() : "";
    let resolvedMessage: string;
    if (ctx && baseMessage) {
      resolvedMessage = `${ctx}: ${baseMessage}`;
    } else if (ctx) {
      resolvedMessage = ctx;
    } else if (baseMessage) {
      resolvedMessage = baseMessage;
    } else {
      resolvedMessage = IoError.defaultMessage;
    }

    return new IoError(resolvedMessage, details);
  }
}

// ---------------------------------------------------------------------------
// Recognition errors (CLI exit codes 2, 3, 4)
// ---------------------------------------------------------------------------

export class StoreInFlightError extends FsqliteError {
  static override readonly code = "STORE_IN_FLIGHT";
  static override readonly errorName = "StoreInFlightError";
  static override readonly exitCode = 2;
  static override readonly envelopeState: EnvelopeState = "in-flight";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Store initialization is in-flight or incomplete (fsqlite.json absent).";
}

export class CorruptStoreError extends FsqliteError {
  static override readonly code = "CORRUPT_STORE";
  static override readonly errorName = "CorruptStoreError";
  static override readonly exitCode = 3;
  static override readonly envelopeState: EnvelopeState = "corrupt";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage =
    "Store failed structural or deep integrity verification.";
}

export class NotAStoreError extends FsqliteError {
  static override readonly code = "NOT_A_STORE";
  static override readonly errorName = "NotAStoreError";
  static override readonly exitCode = 4;
  static override readonly envelopeState: EnvelopeState = "not-a-store";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage = "Target path is not an fsqlite store.";
}

export class InvalidDescriptorError extends FsqliteError {
  static override readonly code = "INVALID_DESCRIPTOR";
  static override readonly errorName = "InvalidDescriptorError";
  static override readonly exitCode = 4;
  static override readonly envelopeState: EnvelopeState = "invalid";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage = "fsqlite.json descriptor is invalid.";
}

export interface UnsupportedFormatOptions {
  format?: string;
  formatVersion?: string;
  details?: Record<string, unknown> | null;
}

export class UnsupportedFormatError extends FsqliteError {
  static override readonly code = "UNSUPPORTED_FORMAT";
  static override readonly errorName = "UnsupportedFormatError";
  static override readonly exitCode = 4;
  static override readonly envelopeState: EnvelopeState = "unsupported";
  static override readonly retryableInWriteRetryable = false;
  static override readonly defaultMessage = "Store declares an unsupported fsqlite format version.";

  readonly formatVersion: string;

  constructor(message: string | null | undefined, options: UnsupportedFormatOptions | string) {
    const opts: UnsupportedFormatOptions =
      typeof options === "string" ? { format: options } : options;
    if (
      opts.format !== undefined &&
      opts.formatVersion !== undefined &&
      opts.format !== opts.formatVersion
    ) {
      throw new RangeError("format and formatVersion must match when both are provided");
    }

    const mergedDetails: Record<string, unknown> = opts.details ? { ...opts.details } : {};
    const detailFormat =
      typeof mergedDetails["format"] === "string" ? mergedDetails["format"] : undefined;
    const resolvedFormat = opts.format ?? opts.formatVersion ?? detailFormat;
    if (typeof resolvedFormat !== "string") {
      throw new RangeError("UnsupportedFormatError requires a string format value");
    }

    mergedDetails["format"] = resolvedFormat;
    super(
      message ?? `Unsupported fsqlite store format: ${JSON.stringify(resolvedFormat)}.`,
      mergedDetails,
    );
    this.formatVersion = resolvedFormat;
  }
}

export const ERROR_REGISTRY: Readonly<Record<string, FsqliteErrorConstructor>> = Object.freeze({
  [NonLocalMountError.code]: NonLocalMountError,
  [UnsupportedSqliteVersionError.code]: UnsupportedSqliteVersionError,
  [NewerSchemaError.code]: NewerSchemaError,
  [StoreAlreadyExistsError.code]: StoreAlreadyExistsError,
  [StoreConfigConflictError.code]: StoreConfigConflictError,
  [WriteConflictError.code]: WriteConflictError,
  [CommitOutcomeUnknownError.code]: CommitOutcomeUnknownError,
  [TransactionAbortedError.code]: TransactionAbortedError,
  [ReadOnlyTransactionError.code]: ReadOnlyTransactionError,
  [QuiescenceRequiredError.code]: QuiescenceRequiredError,
  [GuestReadRequiresExportError.code]: GuestReadRequiresExportError,
  [LockTimeoutError.code]: LockTimeoutError,
  [HandleOwnershipError.code]: HandleOwnershipError,
  [InvalidArgumentError.code]: InvalidArgumentError,
  [IoError.code]: IoError,
  [CorruptStoreError.code]: CorruptStoreError,
  [StoreInFlightError.code]: StoreInFlightError,
  [InvalidDescriptorError.code]: InvalidDescriptorError,
  [UnsupportedFormatError.code]: UnsupportedFormatError,
  [NotAStoreError.code]: NotAStoreError,
});
