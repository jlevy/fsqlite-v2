/**
 * Phase 2A LocalStore (WAL) engine, process connection registry, guarded Tx/ReadTx,
 * compact, read-only guest reads, and atomic seal export (f2.0).
 *
 * Implements `docs/format-spec.md#wal-engine-contract` and
 * `docs/format-spec.md#initialization-ownership-immutable-initintentjson-and-create-only-publication`.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  SQLInputValue,
  SQLOutputValue,
  StatementColumnMetadata,
  StatementSync,
} from "node:sqlite";

import { DirLock } from "./dirlock.js";
import {
  LINK_UNSUPPORTED_CODES,
  canonicalPublishCreateOnly,
  ensureDir0700,
  getDarwinDurabilityMetadata,
  syncDir as defaultSyncDir,
  syncFile as defaultSyncFile,
} from "./durability.js";
import type { DarwinDurabilityMetadata } from "./durability.js";
import {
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
} from "./errors.js";
import {
  APP_ID,
  FORMAT_VERSION,
  INT32_MAX,
  INT32_MIN,
  MAX_DESCRIPTOR_BYTES,
  MAX_INTENT_BYTES,
  NonRegularFileError,
  StoreDescriptor,
  StrictJsonError,
  VALID_BLOBS_MODES,
  VALID_DURABILITIES,
  VALID_ENGINES,
  canonicalJsonBytes,
  isExactInt,
  isValidRfc3339Utc,
  isValidUuidv4,
  newUuidv4,
  parseDescriptorBytes,
  parseJsonStrictBytes,
  readBoundedRegularFile,
  utcNowIso,
} from "./json-strict.js";
import type { StoreBlobsMode, StoreDurability, StoreEngine } from "./json-strict.js";
import { admitMount, mountAdmissionAction, resolveMount, resolveRelocation } from "./mount.js";
import type { MountInfo, SharingScope } from "./mount.js";

// ---------------------------------------------------------------------------
// Normative constants
// ---------------------------------------------------------------------------

export type SqliteVersionTuple = readonly [number, number, number];

export const MIN_SQLITE_VERSION: SqliteVersionTuple = Object.freeze([3, 51, 3] as const);

export const DEFAULT_BUSY_TIMEOUT_MS = 5_000;
export const DEFAULT_WAL_AUTOCHECKPOINT = 1_000;
export const DEFAULT_JOURNAL_SIZE_LIMIT = 67_108_864; // 64 MiB soft target

export const DEFAULT_WRITE_ACQUIRE_BASE_MS = 10;
export const DEFAULT_WRITE_ACQUIRE_CAP_MS = 250;
export const DEFAULT_WRITE_ACQUIRE_DEADLINE_MS = 10_000;
export const DEFAULT_WRITE_RETRY_MAX = 5;

export const DEFAULT_INIT_LOCK_TIMEOUT_MS = 10_000;
export const DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS = 30_000;

export const SQLITE_HEADER_MAGIC: Readonly<Buffer> = Buffer.from("SQLite format 3\0", "ascii");
export const SQLITE_HEADER_BYTES = 100;

const VALID_SQLITE_PAGE_SIZES: ReadonlySet<number> = new Set([
  512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
]);

// SQLite primary and extended result codes.
const SQLITE_BUSY = 5;
const SQLITE_LOCKED = 6;
const SQLITE_READONLY = 8;
const SQLITE_IOERR = 10;
const SQLITE_CORRUPT = 11;
const SQLITE_FULL = 13;
const SQLITE_CANTOPEN = 14;
const SQLITE_CONSTRAINT = 19;
const SQLITE_NOTADB = 26;

const SQLITE_IOERR_SHM_CODES: ReadonlySet<number> = new Set([
  4618, // SQLITE_IOERR_SHMOPEN
  4874, // SQLITE_IOERR_SHMSIZE
  5130, // SQLITE_IOERR_SHMLOCK
  5386, // SQLITE_IOERR_SHMMAP
]);

// Forbidden leading SQL keywords inside guarded Tx and ReadTx (F5, F10, E13).
export const FORBIDDEN_TX_KEYWORDS: ReadonlySet<string> = new Set([
  "ATTACH",
  "DETACH",
  "BEGIN",
  "COMMIT",
  "END",
  "ROLLBACK",
  "SAVEPOINT",
  "RELEASE",
]);

// Mutating leading SQL keywords rejected on ReadTx before execution (C9).
const READTX_MUTATING_KEYWORDS: ReadonlySet<string> = new Set([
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
]);

// Read-only inspection PRAGMAs permitted to take a parenthesized argument inside ReadTx.
const READTX_ALLOWED_ARG_PRAGMAS: ReadonlySet<string> = new Set([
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
]);

// Maintenance/mutating PRAGMAs rejected even without '=' or '(' on ReadTx.
const READTX_ALWAYS_FORBIDDEN_PRAGMAS: ReadonlySet<string> = new Set([
  "optimize",
  "wal_checkpoint",
  "incremental_vacuum",
  "shrink_memory",
]);

export const INIT_INTENT_REQUIRED_KEYS: ReadonlySet<string> = new Set([
  "format",
  "store_id",
  "engine",
  "durability",
  "blobs_mode",
  "app_id",
  "schema_version",
  "attempt_id",
  "created_at",
]);

const FSQLITE_META_DDL = `
CREATE TABLE IF NOT EXISTS fsqlite_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
`;

const FSQLITE_REVISION_DDL = `
CREATE TABLE IF NOT EXISTS fsqlite_revision (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0,
    vacuum_state INTEGER NOT NULL DEFAULT 0 CHECK (vacuum_state IN (0, 1))
);
`;

const FSQLITE_BLOB_REFS_DDL = `
CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
    PRIMARY KEY (table_name, column_name)
);
`;

const SLEEP_INT32 = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  const rounded = Math.ceil(ms);
  if (rounded > 0) {
    Atomics.wait(SLEEP_INT32, 0, 0, rounded);
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function pathLexists(targetPath: string): boolean {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return false;
    }
    throw IoError.fromNodeError(err, `Failed to lstat ${targetPath}`);
  }
}

// ---------------------------------------------------------------------------
// SQLite version admission (A14), URI encoding, and error classification
// ---------------------------------------------------------------------------

interface SqliteNativeError extends Error {
  code?: string;
  errcode?: number;
  errstr?: string;
}

let cachedSqliteVersion: { tuple: SqliteVersionTuple; versionString: string } | null = null;

/**
 * Query and cache the linked `node:sqlite` SQLite version via `SELECT sqlite_version()`.
 */
export function getSqliteVersion(): { tuple: SqliteVersionTuple; versionString: string } {
  if (cachedSqliteVersion !== null) {
    return cachedSqliteVersion;
  }
  const db = new DatabaseSync(":memory:");
  try {
    const stmt = db.prepare("SELECT sqlite_version() AS v;");
    const row = stmt.get() as Record<string, unknown> | undefined;
    const verStr = typeof row?.["v"] === "string" ? row["v"].trim() : "";
    const parts = verStr.split(".");
    if (parts.length < 3) {
      throw new IoError(`Unexpected sqlite_version() format: ${JSON.stringify(verStr)}`);
    }
    const major = Number.parseInt(parts[0] ?? "", 10);
    const minor = Number.parseInt(parts[1] ?? "", 10);
    const patch = Number.parseInt(parts[2] ?? "", 10);
    if (
      !Number.isSafeInteger(major) ||
      !Number.isSafeInteger(minor) ||
      !Number.isSafeInteger(patch) ||
      major < 0 ||
      minor < 0 ||
      patch < 0
    ) {
      throw new IoError(`Invalid numeric sqlite_version() components: ${JSON.stringify(verStr)}`);
    }
    cachedSqliteVersion = {
      tuple: Object.freeze([major, minor, patch] as const),
      versionString: verStr,
    };
    return cachedSqliteVersion;
  } finally {
    try {
      db.close();
    } catch {
      // Suppress close error on in-memory probe connection.
    }
  }
}

function compareVersionTuples(a: SqliteVersionTuple, b: SqliteVersionTuple): number {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
  if (a[2] !== b[2]) return a[2] < b[2] ? -1 : 1;
  return 0;
}

export interface CheckSqliteVersionOptions {
  attestedBackport?: boolean;
}

/**
 * Verify linked SQLite version is `>= 3.51.3` (or caller explicitly attested a backport).
 *
 * Throws `UnsupportedSqliteVersionError` if below `MIN_SQLITE_VERSION` (`A14`).
 */
export function checkSqliteVersion(
  versionOverride?: readonly number[] | null,
  options?: CheckSqliteVersionOptions,
): SqliteVersionTuple {
  const attestedBackport = options?.attestedBackport ?? false;
  const raw: readonly number[] =
    versionOverride === undefined || versionOverride === null
      ? getSqliteVersion().tuple
      : versionOverride;

  if (
    !Array.isArray(raw) ||
    raw.length < 3 ||
    !isExactInt(raw[0]) ||
    !isExactInt(raw[1]) ||
    !isExactInt(raw[2]) ||
    raw[0] < 0 ||
    raw[1] < 0 ||
    raw[2] < 0
  ) {
    throw new InvalidArgumentError(`Invalid SQLite version tuple: ${JSON.stringify(raw)}.`);
  }

  const resolved: SqliteVersionTuple = Object.freeze([raw[0], raw[1], raw[2]] as const);
  if (!attestedBackport && compareVersionTuples(resolved, MIN_SQLITE_VERSION) < 0) {
    const verStr = `${resolved[0]}.${resolved[1]}.${resolved[2]}`;
    const minStr = `${MIN_SQLITE_VERSION[0]}.${MIN_SQLITE_VERSION[1]}.${MIN_SQLITE_VERSION[2]}`;
    throw new UnsupportedSqliteVersionError(
      `Linked SQLite ${verStr} is older than required minimum ${minStr} for concurrent WAL.`,
      { sqlite_version: verStr, required_min: minStr },
    );
  }
  return resolved;
}

export function isSqliteError(err: unknown): err is SqliteNativeError {
  if (!(err instanceof Error)) {
    return false;
  }
  const e = err as SqliteNativeError;
  return e.code === "ERR_SQLITE_ERROR" || typeof e.errcode === "number";
}

export function sqliteErrcode(err: unknown): number | null {
  if (typeof err === "object" && err !== null) {
    const code = (err as SqliteNativeError).errcode;
    if (typeof code === "number" && Number.isInteger(code)) {
      return code;
    }
  }
  return null;
}

export function sqlitePrimaryCode(err: unknown): number | null {
  const code = sqliteErrcode(err);
  return code !== null ? code & 0xff : null;
}

export function sqliteErrorDetails(err: unknown): Record<string, unknown> {
  const details: Record<string, unknown> = {};
  const code = sqliteErrcode(err);
  if (code !== null) {
    details["sqlite_errorcode"] = code;
  }
  if (typeof err === "object" && err !== null) {
    const errstr = (err as SqliteNativeError).errstr;
    if (typeof errstr === "string" && errstr.length > 0) {
      details["sqlite_errorname"] = errstr;
    }
  }
  return details;
}

export function isSqliteBusy(err: unknown): boolean {
  const primary = sqlitePrimaryCode(err);
  if (primary !== null) {
    return primary === SQLITE_BUSY;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("database is locked") || msg.includes("busy");
}

export function isSqliteLocked(err: unknown): boolean {
  const primary = sqlitePrimaryCode(err);
  if (primary !== null) {
    return primary === SQLITE_LOCKED;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("database table is locked");
}

export function isSqliteReadonly(err: unknown): boolean {
  const primary = sqlitePrimaryCode(err);
  if (primary !== null) {
    return primary === SQLITE_READONLY;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("readonly");
}

export function isSqliteIoerr(err: unknown): boolean {
  const primary = sqlitePrimaryCode(err);
  if (primary !== null) {
    return primary === SQLITE_IOERR || primary === SQLITE_FULL;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("disk i/o error") || msg.includes("database or disk is full");
}

export function isSqliteCorrupt(err: unknown): boolean {
  const primary = sqlitePrimaryCode(err);
  if (primary !== null) {
    return primary === SQLITE_CORRUPT || primary === SQLITE_NOTADB;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("malformed") || msg.includes("not a database");
}

export function isSqliteConstraint(err: unknown): boolean {
  const primary = sqlitePrimaryCode(err);
  if (primary !== null) {
    return primary === SQLITE_CONSTRAINT;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("constraint failed");
}

export function isGuestCoordinationUnavailable(err: unknown): boolean {
  const code = sqliteErrcode(err);
  const primary = sqlitePrimaryCode(err);
  if (primary === SQLITE_READONLY || primary === SQLITE_CANTOPEN) {
    return true;
  }
  if (code !== null && SQLITE_IOERR_SHM_CODES.has(code)) {
    return true;
  }
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return msg.includes("readonly") || msg.includes("unable to open database file");
}

/**
 * Encode an absolute POSIX path as an RFC 3986 SQLite `file:` URI.
 */
export function toSqliteFileUri(filePath: string, query: string): string {
  const encodedPath = filePath
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");
  return `file:${encodedPath}?${query}`;
}

/**
 * Check whether `conn` currently owns an open SQLite transaction (`sqlite3_get_autocommit() == 0`).
 *
 * Uses `DatabaseSync.isTransaction` directly on Node 24+ and falls back cleanly on Node 22.
 */
export function isDatabaseInTransaction(conn: DatabaseSync): boolean {
  const maybeProp = (conn as unknown as { isTransaction?: unknown }).isTransaction;
  if (typeof maybeProp === "boolean") {
    return maybeProp;
  }
  // Node 22 fallback when `isTransaction` getter is unavailable.
  try {
    conn.exec("BEGIN DEFERRED;");
  } catch (err) {
    const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
    if (msg.includes("within a transaction")) {
      return true;
    }
    throw err;
  }
  try {
    conn.exec("ROLLBACK;");
  } catch {
    // Suppress probe rollback error.
  }
  return false;
}

export function enableDefensiveMode(conn: DatabaseSync): void {
  const maybeEnable = (conn as unknown as { enableDefensive?: (active: boolean) => void })
    .enableDefensive;
  if (typeof maybeEnable === "function") {
    maybeEnable.call(conn, true);
  }
}

export function openSqliteDatabase(
  location: string,
  options?: { readOnly?: boolean; timeout?: number },
): DatabaseSync {
  const db = new DatabaseSync(location, {
    readOnly: options?.readOnly ?? false,
    allowExtension: false,
    enableForeignKeyConstraints: true,
    enableDoubleQuotedStringLiterals: false,
    defensive: true,
    timeout: options?.timeout ?? 0,
  });
  enableDefensiveMode(db);
  return db;
}

// ---------------------------------------------------------------------------
// 100-byte SQLite header inspection (shared with recognize.ts & snapshot.ts)
// ---------------------------------------------------------------------------

export interface SqliteHeaderInfo {
  readonly pageSize: number;
  readonly userVersion: number;
  readonly applicationId: number;
}

/**
 * Validate and parse a 100-byte SQLite database header, throwing `CorruptStoreError` on mismatch.
 */
export function parseSqliteHeaderBytes(raw: Buffer | Uint8Array): SqliteHeaderInfo {
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.byteLength < SQLITE_HEADER_BYTES) {
    throw new CorruptStoreError(
      `SQLite database file is truncated (< 100 bytes; got ${buf.byteLength} bytes).`,
    );
  }
  if (!buf.subarray(0, 16).equals(SQLITE_HEADER_MAGIC)) {
    throw new CorruptStoreError("Invalid SQLite database header magic bytes.");
  }
  const rawPageSize = buf.readUInt16BE(16);
  const pageSize = rawPageSize === 1 ? 65536 : rawPageSize;
  if (!VALID_SQLITE_PAGE_SIZES.has(pageSize)) {
    throw new CorruptStoreError(`Invalid SQLite page size in header: ${pageSize}.`);
  }
  const userVersion = buf.readInt32BE(60);
  const applicationId = buf.readInt32BE(68);
  return Object.freeze({ pageSize, userVersion, applicationId });
}

/**
 * Read strictly the first 100 bytes of `dbPath` using `O_RDONLY | O_NOFOLLOW`.
 *
 * Callers MUST NOT invoke this on an inode currently open in the process-wide
 * connection registry (closing a raw fd on a live WAL inode drops POSIX `fcntl` locks).
 */
export function readSqliteHeaderReadonly(dbPath: string): SqliteHeaderInfo {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(dbPath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      throw new CorruptStoreError(`Missing SQLite database file: ${dbPath}`);
    }
    if (code === "ELOOP" || code === "EISDIR") {
      throw new CorruptStoreError(
        `SQLite database path is a symlink or directory, not a regular file: ${dbPath}`,
      );
    }
    throw IoError.fromNodeError(err, `Failed to open ${dbPath}`);
  }

  try {
    let st: fs.Stats;
    try {
      st = fs.fstatSync(fd);
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to fstat ${dbPath}`);
    }
    if (!st.isFile()) {
      throw new CorruptStoreError(`SQLite database path is not a regular file: ${dbPath}`);
    }

    const buf = Buffer.allocUnsafe(SQLITE_HEADER_BYTES);
    let offset = 0;
    while (offset < SQLITE_HEADER_BYTES) {
      let n: number;
      try {
        n = fs.readSync(fd, buf, offset, SQLITE_HEADER_BYTES - offset, null);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to read header of ${dbPath}`);
      }
      if (n === 0) {
        break;
      }
      offset += n;
    }
    return parseSqliteHeaderBytes(buf.subarray(0, offset));
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // Suppress secondary close error.
    }
  }
}

// ---------------------------------------------------------------------------
// Immutable init.intent.json schema and parser
// ---------------------------------------------------------------------------

export interface InitIntentDict {
  format: "f2.0";
  store_id: string;
  engine: StoreEngine;
  durability: StoreDurability;
  blobs_mode: StoreBlobsMode;
  app_id: number;
  schema_version: number | null;
  attempt_id: string;
  created_at: string;
}

export class InitIntent {
  readonly format: "f2.0";
  readonly store_id: string;
  readonly engine: StoreEngine;
  readonly durability: StoreDurability;
  readonly blobs_mode: StoreBlobsMode;
  readonly app_id: number;
  readonly schema_version: number | null;
  readonly attempt_id: string;
  readonly created_at: string;

  constructor(fields: InitIntentDict) {
    this.format = fields.format;
    this.store_id = fields.store_id;
    this.engine = fields.engine;
    this.durability = fields.durability;
    this.blobs_mode = fields.blobs_mode;
    this.app_id = fields.app_id;
    this.schema_version = fields.schema_version;
    this.attempt_id = fields.attempt_id;
    this.created_at = fields.created_at;
    Object.freeze(this);
  }

  toDict(): InitIntentDict {
    return {
      format: this.format,
      store_id: this.store_id,
      engine: this.engine,
      durability: this.durability,
      blobs_mode: this.blobs_mode,
      app_id: this.app_id,
      schema_version: this.schema_version,
      attempt_id: this.attempt_id,
      created_at: this.created_at,
    };
  }
}

/**
 * Parse and strictly validate `init.intent.json` bytes against the f2.0 contract.
 */
export function parseInitIntentBytes(raw: Buffer | Uint8Array): InitIntent {
  let parsed: unknown;
  try {
    parsed = parseJsonStrictBytes(raw, {
      maxBytes: MAX_INTENT_BYTES,
      schemaIntKeys: new Set(["app_id"]),
      nullableSchemaIntKeys: new Set(["schema_version"]),
      validatePayloadNumbers: true,
    });
  } catch (err) {
    if (err instanceof StrictJsonError) {
      throw new CorruptStoreError(`Malformed init.intent.json: ${err.message}`);
    }
    throw err;
  }

  if (!isPlainRecord(parsed)) {
    throw new CorruptStoreError("init.intent.json root value must be a JSON object.");
  }

  const keys = Object.keys(parsed);
  const keySet = new Set(keys);
  const unknown = keys.filter((k) => !INIT_INTENT_REQUIRED_KEYS.has(k)).sort();
  if (unknown.length > 0) {
    throw new CorruptStoreError(`Unknown keys in init.intent.json: [${unknown.join(", ")}].`);
  }
  const missing = Array.from(INIT_INTENT_REQUIRED_KEYS)
    .filter((k) => !keySet.has(k))
    .sort();
  if (missing.length > 0) {
    throw new CorruptStoreError(
      `Missing required keys in init.intent.json: [${missing.join(", ")}].`,
    );
  }

  const fmt = parsed["format"];
  if (fmt !== FORMAT_VERSION) {
    throw new CorruptStoreError(`Invalid format in init.intent.json: ${JSON.stringify(fmt)}.`);
  }

  const storeId = parsed["store_id"];
  if (!isValidUuidv4(storeId)) {
    throw new CorruptStoreError(
      `Invalid store_id in init.intent.json: ${JSON.stringify(storeId)}.`,
    );
  }

  const engine = parsed["engine"];
  if (typeof engine !== "string" || !VALID_ENGINES.has(engine)) {
    throw new CorruptStoreError(`Invalid engine in init.intent.json: ${JSON.stringify(engine)}.`);
  }

  const durability = parsed["durability"];
  if (typeof durability !== "string" || !VALID_DURABILITIES.has(durability)) {
    throw new CorruptStoreError(
      `Invalid durability in init.intent.json: ${JSON.stringify(durability)}.`,
    );
  }

  const blobsMode = parsed["blobs_mode"];
  if (typeof blobsMode !== "string" || !VALID_BLOBS_MODES.has(blobsMode)) {
    throw new CorruptStoreError(
      `Invalid blobs_mode in init.intent.json: ${JSON.stringify(blobsMode)}.`,
    );
  }

  if (durability === "cache" && blobsMode === "cas") {
    throw new CorruptStoreError(
      "Invalid init.intent.json: durability='cache' cannot be paired with blobs_mode='cas'.",
    );
  }

  const appId = parsed["app_id"];
  if (!isExactInt(appId) || appId !== APP_ID) {
    throw new CorruptStoreError(`Invalid app_id in init.intent.json: ${JSON.stringify(appId)}.`);
  }

  const schemaVersion = parsed["schema_version"];
  if (
    schemaVersion !== null &&
    (!isExactInt(schemaVersion) || schemaVersion < INT32_MIN || schemaVersion > INT32_MAX)
  ) {
    throw new CorruptStoreError(
      `Invalid schema_version in init.intent.json (expected int32 or null): ${JSON.stringify(schemaVersion)}.`,
    );
  }

  const attemptId = parsed["attempt_id"];
  if (!isValidUuidv4(attemptId)) {
    throw new CorruptStoreError(
      `Invalid attempt_id in init.intent.json: ${JSON.stringify(attemptId)}.`,
    );
  }

  const createdAt = parsed["created_at"];
  if (!isValidRfc3339Utc(createdAt)) {
    throw new CorruptStoreError(
      `Invalid created_at in init.intent.json: ${JSON.stringify(createdAt)}.`,
    );
  }

  return new InitIntent({
    format: FORMAT_VERSION,
    store_id: storeId,
    engine: engine as StoreEngine,
    durability: durability as StoreDurability,
    blobs_mode: blobsMode as StoreBlobsMode,
    app_id: appId,
    schema_version: schemaVersion,
    attempt_id: attemptId,
    created_at: createdAt,
  });
}

const COMMIT_NAME_RE = /^([0-9]{12})\.json$/;
const SNAPSHOT_NAME_RE =
  /^([0-9]{12})-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.sqlite$/;

/**
 * Return `true` iff `storeDir` contains initialization markers or orphaned baseline artifacts.
 */
export function hasInitOrBaselineMarkers(storeDir: string): boolean {
  let topEntries: string[];
  try {
    topEntries = fs.readdirSync(storeDir).sort();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return false;
    }
    throw IoError.fromNodeError(err, `Failed to list ${storeDir}`);
  }

  for (const name of topEntries) {
    if (name === "init.intent.json" || name === "data.sqlite") {
      return true;
    }
    if (
      name.startsWith("init.intent.json.tmp.") ||
      name.startsWith("fsqlite.json.tmp.") ||
      name.startsWith("data.sqlite.tmp.")
    ) {
      return true;
    }
  }

  const initLock = path.join(storeDir, "locks", "init.lock");
  try {
    fs.lstatSync(initLock);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && code !== "ENOTDIR") {
      throw IoError.fromNodeError(err, `Failed to inspect ${initLock}`);
    }
  }

  for (const subdir of ["commits", "snapshots"] as const) {
    const sub = path.join(storeDir, subdir);
    let subSt: fs.Stats;
    try {
      subSt = fs.lstatSync(sub);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to inspect ${sub}`);
    }
    if (subSt.isDirectory()) {
      let subEntries: string[];
      try {
        subEntries = fs.readdirSync(sub);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to list ${sub}`);
      }
      for (const entry of subEntries) {
        if (entry.startsWith(".tmp-")) {
          return true;
        }
        if (subdir === "commits" && COMMIT_NAME_RE.test(entry)) {
          return true;
        }
        if (subdir === "snapshots" && (SNAPSHOT_NAME_RE.test(entry) || entry.endsWith(".sqlite"))) {
          return true;
        }
      }
    }
  }

  return false;
}

/**
 * Execute Steps 1 & 2 of the normative f2.0 store recognition sequence.
 */
export function readStoreDescriptor(storeDir: string): StoreDescriptor {
  let st: fs.Stats;
  try {
    st = fs.statSync(storeDir);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      throw new NotAStoreError(`Path does not exist: ${storeDir}`);
    }
    if (code === "ENOTDIR") {
      throw new NotAStoreError(`Path is not a directory: ${storeDir}`);
    }
    throw IoError.fromNodeError(err, `Failed to stat ${storeDir}`);
  }
  if (!st.isDirectory()) {
    throw new NotAStoreError(`Path is not a directory: ${storeDir}`);
  }

  const descPath = path.join(storeDir, "fsqlite.json");
  let raw: Buffer;
  try {
    raw = readBoundedRegularFile(descPath, MAX_DESCRIPTOR_BYTES);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      if (hasInitOrBaselineMarkers(storeDir)) {
        throw new StoreInFlightError(
          `Store initialization is in-flight at ${storeDir} (fsqlite.json absent).`,
        );
      }
      throw new NotAStoreError(
        `Directory is not an fsqlite store (missing fsqlite.json): ${storeDir}`,
      );
    }
    if (err instanceof NonRegularFileError || err instanceof StrictJsonError) {
      throw new InvalidDescriptorError(`Invalid fsqlite.json at ${descPath}: ${err.message}`);
    }
    throw err;
  }

  return parseDescriptorBytes(raw);
}

// ---------------------------------------------------------------------------
// Process-global connection registry and post-fork() guard (C8, A26)
// ---------------------------------------------------------------------------

export interface RegistryEntry {
  readonly inodeKey: string;
  readonly dev: bigint;
  readonly ino: bigint;
  readonly conn: DatabaseSync;
  refcount: number;
  inCallback: boolean;
  readonly storeId: string;
  readonly path: string;
  readonly dbPath: string;
  readonly durability: StoreDurability;
  readonly creatorPid: number;
  retired: boolean;
  writeCounter: number;
  reconnectGen: number;
}

let registryCreatorPid: number | null = null;
const connectionRegistry = new Map<string, RegistryEntry>();

function makeInodeKey(dev: number | bigint, ino: number | bigint): string {
  return `${dev.toString()}:${ino.toString()}`;
}

/**
 * Verify current PID matches registry `creatorPid` BEFORE touching SQLite or closing fds (`C8`).
 */
export function checkProcessNotForked(): void {
  const creator = registryCreatorPid;
  if (creator !== null && process.pid !== creator) {
    throw new HandleOwnershipError(
      `fsqlite connection registry cannot be used in a forked child process ` +
        `(creator_pid=${creator}, current_pid=${process.pid}).`,
      { creator_pid: creator, current_pid: process.pid },
    );
  }
}

function markRegistryInitialized(): number {
  const pid = process.pid;
  if (registryCreatorPid === null) {
    registryCreatorPid = pid;
  } else if (pid !== registryCreatorPid) {
    throw new HandleOwnershipError(
      `fsqlite connection registry cannot be used in a forked child process ` +
        `(creator_pid=${registryCreatorPid}, current_pid=${pid}).`,
      { creator_pid: registryCreatorPid, current_pid: pid },
    );
  }
  return pid;
}

/**
 * Return active `RegistryEntry` for `(dev, ino)`, or `null` if not currently open.
 */
export function getRegistryConnectionForInode(
  dev: number | bigint,
  ino: number | bigint,
): RegistryEntry | null {
  checkProcessNotForked();
  const entry = connectionRegistry.get(makeInodeKey(dev, ino));
  if (!entry || entry.retired) {
    return null;
  }
  return entry;
}

/**
 * Safely borrow an open `RegistryEntry` for `(dev, ino)` while pinning its refcount and ownership.
 *
 * Passes `null` to `fn` if no live connection is registered for `(dev, ino)`.
 * Exported for `recognize.ts` and `gc.ts` so they never raw-open/close a live WAL inode.
 */
export function borrowRegistryConnection<T>(
  dev: number | bigint,
  ino: number | bigint,
  fn: (entry: RegistryEntry | null) => T,
): T {
  checkProcessNotForked();
  const key = makeInodeKey(dev, ino);
  const existing = connectionRegistry.get(key);
  if (!existing || existing.retired) {
    return fn(null);
  }
  existing.refcount += 1;
  let acquired = false;
  try {
    if (existing.inCallback) {
      throw new HandleOwnershipError(
        "Connection is currently owned by an active callback or re-entrant call.",
      );
    }
    if (existing.retired) {
      return fn(null);
    }
    existing.inCallback = true;
    acquired = true;
    return fn(existing);
  } finally {
    if (acquired) {
      existing.inCallback = false;
    }
    releaseRegistryEntry(existing);
  }
}

/**
 * Return the number of live inode entries in the process-global connection registry.
 */
export function registryInodeCount(): number {
  checkProcessNotForked();
  return connectionRegistry.size;
}

function retireRegistryEntry(entry: RegistryEntry): void {
  entry.retired = true;
  if (connectionRegistry.get(entry.inodeKey) === entry) {
    connectionRegistry.delete(entry.inodeKey);
  }
  try {
    if (entry.conn.isOpen) {
      entry.conn.close();
    }
  } catch {
    // Best-effort close on retired connection.
  }
}

function rollbackOrRetire(entry: RegistryEntry): void {
  if (entry.retired) {
    return;
  }
  let inTx: boolean;
  try {
    inTx = isDatabaseInTransaction(entry.conn);
  } catch {
    retireRegistryEntry(entry);
    return;
  }
  if (!inTx) {
    return;
  }
  try {
    entry.conn.exec("ROLLBACK;");
  } catch {
    retireRegistryEntry(entry);
    return;
  }
  try {
    if (isDatabaseInTransaction(entry.conn)) {
      retireRegistryEntry(entry);
    }
  } catch {
    retireRegistryEntry(entry);
  }
}

function releaseRegistryEntry(entry: RegistryEntry): void {
  checkProcessNotForked();
  entry.refcount -= 1;
  let shouldClose = false;
  if (entry.refcount <= 0) {
    entry.refcount = 0;
    if (connectionRegistry.get(entry.inodeKey) === entry) {
      connectionRegistry.delete(entry.inodeKey);
    }
    shouldClose = true;
  }
  if (shouldClose && !entry.retired) {
    entry.retired = true;
    try {
      if (entry.conn.isOpen && isDatabaseInTransaction(entry.conn)) {
        entry.conn.exec("ROLLBACK;");
      }
    } catch {
      // Best-effort rollback on teardown.
    }
    try {
      if (entry.conn.isOpen) {
        entry.conn.close();
      }
    } catch {
      // Best-effort close on teardown.
    }
  }
}

// ---------------------------------------------------------------------------
// Single-statement SQL scanner and guard (C3, C9, E2, E13, F5, F10)
// ---------------------------------------------------------------------------

type SqlTokenKind =
  "word" | "ident" | "string" | "semi" | "eq" | "lparen" | "rparen" | "dot" | "other";

interface SqlToken {
  readonly kind: SqlTokenKind;
  readonly text: string;
}

const ASCII_ALPHA_RE = /^[A-Za-z_]$/;
const ASCII_ALNUM_WORD_RE = /^[A-Za-z0-9_$]$/;
const WHITESPACE_RE = /^\s$/;

function scanSqlTokens(sql: string): SqlToken[] {
  const tokens: SqlToken[] = [];
  const n = sql.length;
  let i = 0;

  while (i < n) {
    const ch = sql[i] as string;
    if (WHITESPACE_RE.test(ch)) {
      i += 1;
      continue;
    }
    // Line comment: -- ... \n
    if (ch === "-" && i + 1 < n && sql[i + 1] === "-") {
      i += 2;
      while (i < n && sql[i] !== "\n") {
        i += 1;
      }
      continue;
    }
    // Block comment: /* ... */
    if (ch === "/" && i + 1 < n && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      if (end === -1) {
        throw new InvalidArgumentError("Unterminated SQL block comment.");
      }
      i = end + 2;
      continue;
    }
    // Single-quoted string literal (handles '' escapes)
    if (ch === "'") {
      const start = i;
      i += 1;
      while (i < n) {
        if (sql[i] === "'") {
          if (i + 1 < n && sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ kind: "string", text: sql.slice(start, i) });
      continue;
    }
    // Double-quoted identifier (handles "" escapes)
    if (ch === '"') {
      const start = i;
      i += 1;
      while (i < n) {
        if (sql[i] === '"') {
          if (i + 1 < n && sql[i + 1] === '"') {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ kind: "ident", text: sql.slice(start, i) });
      continue;
    }
    // Backtick-quoted identifier (handles `` escapes)
    if (ch === "`") {
      const start = i;
      i += 1;
      while (i < n) {
        if (sql[i] === "`") {
          if (i + 1 < n && sql[i + 1] === "`") {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ kind: "ident", text: sql.slice(start, i) });
      continue;
    }
    // Bracket-quoted identifier: [...]
    if (ch === "[") {
      const start = i;
      const end = sql.indexOf("]", i + 1);
      i = end === -1 ? n : end + 1;
      tokens.push({ kind: "ident", text: sql.slice(start, i) });
      continue;
    }
    // Hex blob literal: X'...' / x'...'
    if ((ch === "X" || ch === "x") && i + 1 < n && sql[i + 1] === "'") {
      const start = i;
      i += 2;
      while (i < n) {
        if (sql[i] === "'") {
          if (i + 1 < n && sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i += 1;
          break;
        }
        i += 1;
      }
      tokens.push({ kind: "string", text: sql.slice(start, i) });
      continue;
    }
    // Punctuation
    if (ch === ";") {
      tokens.push({ kind: "semi", text: ";" });
      i += 1;
      continue;
    }
    if (ch === "=") {
      tokens.push({ kind: "eq", text: "=" });
      i += 1;
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "lparen", text: "(" });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen", text: ")" });
      i += 1;
      continue;
    }
    if (ch === ".") {
      tokens.push({ kind: "dot", text: "." });
      i += 1;
      continue;
    }
    // Unquoted SQL keyword / identifier
    if (ASCII_ALPHA_RE.test(ch) || ch.charCodeAt(0) >= 0x80) {
      const start = i;
      i += 1;
      while (
        i < n &&
        (ASCII_ALNUM_WORD_RE.test(sql[i] as string) || (sql[i] as string).charCodeAt(0) >= 0x80)
      ) {
        i += 1;
      }
      tokens.push({ kind: "word", text: sql.slice(start, i) });
      continue;
    }
    tokens.push({ kind: "other", text: ch });
    i += 1;
  }

  return tokens;
}

function unquoteIdent(tok: SqlToken): string {
  const text = tok.text;
  if (tok.kind === "ident" && text.length >= 2) {
    if (text.startsWith('"') && text.endsWith('"')) {
      return text.slice(1, -1).replace(/""/g, '"');
    }
    if (text.startsWith("`") && text.endsWith("`")) {
      return text.slice(1, -1).replace(/``/g, "`");
    }
    if (text.startsWith("[") && text.endsWith("]")) {
      return text.slice(1, -1);
    }
  }
  return text;
}

function checkReadtxPragma(tokens: readonly SqlToken[]): void {
  const last = tokens[tokens.length - 1];
  const body = last?.kind === "semi" ? tokens.slice(1, -1) : tokens.slice(1);
  if (body.length === 0) {
    throw new ReadOnlyTransactionError("Incomplete PRAGMA statement inside read-only transaction.");
  }

  let idx = 0;
  if (body.length >= 3 && body[1]?.kind === "dot") {
    idx = 2;
  }
  const nameTok = body[idx];
  if (!nameTok) {
    throw new ReadOnlyTransactionError("Malformed PRAGMA statement inside read-only transaction.");
  }
  const pragmaName = unquoteIdent(nameTok).toLowerCase();
  const rest = body.slice(idx + 1);

  if (READTX_ALWAYS_FORBIDDEN_PRAGMAS.has(pragmaName)) {
    throw new ReadOnlyTransactionError(
      `Mutating/maintenance PRAGMA ${JSON.stringify(pragmaName)} is forbidden inside ReadTx.`,
    );
  }
  if (rest.some((tok) => tok.kind === "eq")) {
    throw new ReadOnlyTransactionError(
      `Mutating PRAGMA ${JSON.stringify(pragmaName)} assignment is forbidden inside ReadTx.`,
    );
  }
  if (rest.some((tok) => tok.kind === "lparen") && !READTX_ALLOWED_ARG_PRAGMAS.has(pragmaName)) {
    throw new ReadOnlyTransactionError(
      `Mutating PRAGMA ${JSON.stringify(pragmaName)}(...) call is forbidden inside ReadTx.`,
    );
  }
}

function isCreateTrigger(tokens: readonly SqlToken[]): boolean {
  const t0 = tokens[0];
  const t1 = tokens[1];
  const t2 = tokens[2];
  if (!t0 || !t1 || t0.kind !== "word" || t0.text.toUpperCase() !== "CREATE") {
    return false;
  }
  if (t1.kind === "word" && t1.text.toUpperCase() === "TRIGGER") {
    return true;
  }
  return (
    t2 !== undefined &&
    t1.kind === "word" &&
    (t1.text.toUpperCase() === "TEMP" || t1.text.toUpperCase() === "TEMPORARY") &&
    t2.kind === "word" &&
    t2.text.toUpperCase() === "TRIGGER"
  );
}

function assertSingleStatement(tokens: readonly SqlToken[]): void {
  if (tokens[0]?.kind === "semi") {
    throw new InvalidArgumentError("Empty leading SQL statement before semicolon.");
  }

  if (!isCreateTrigger(tokens)) {
    for (let pos = 0; pos < tokens.length; pos += 1) {
      if (tokens[pos]?.kind === "semi" && pos !== tokens.length - 1) {
        throw new InvalidArgumentError(
          "Multi-statement SQL is forbidden inside guarded transactions.",
        );
      }
    }
    return;
  }

  // Single CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN <stmt>; ... END [;]
  let inBody = false;
  let bodyEnded = false;
  let parenDepth = 0;
  let caseDepth = 0;
  const n = tokens.length;

  for (let pos = 0; pos < n; pos += 1) {
    const tok = tokens[pos] as SqlToken;
    if (bodyEnded) {
      if (tok.kind === "semi" && pos === n - 1) {
        return;
      }
      throw new InvalidArgumentError(
        "Multi-statement SQL is forbidden inside guarded transactions.",
      );
    }

    if (tok.kind === "lparen") {
      parenDepth += 1;
      continue;
    }
    if (tok.kind === "rparen") {
      if (parenDepth > 0) {
        parenDepth -= 1;
      }
      continue;
    }

    if (!inBody) {
      if (tok.kind === "semi") {
        throw new InvalidArgumentError(
          "Multi-statement SQL is forbidden inside guarded transactions.",
        );
      }
      if (parenDepth === 0 && tok.kind === "word" && tok.text.toUpperCase() === "BEGIN") {
        inBody = true;
      }
      continue;
    }

    if (tok.kind === "word") {
      const upper = tok.text.toUpperCase();
      if (upper === "CASE") {
        caseDepth += 1;
      } else if (upper === "END") {
        if (caseDepth > 0) {
          caseDepth -= 1;
        } else if (parenDepth === 0) {
          inBody = false;
          bodyEnded = true;
        }
      }
    }
  }
}

export interface ValidateGuardedSqlOptions {
  readOnly?: boolean;
}

/**
 * Validate a single guarded SQL statement BEFORE execution on SQLite (`F5`, `F10`, `E13`, `C9`).
 *
 * Compatible with Node 22+ without requiring `setAuthorizer`.
 * Returns the uppercase leading SQL keyword (or `""` if the statement starts with a non-word).
 */
export function validateGuardedSql(sql: string, options?: ValidateGuardedSqlOptions): string {
  if (typeof sql !== "string") {
    throw new InvalidArgumentError(`SQL statement must be a string, got ${typeof sql}.`);
  }
  if (sql.includes("\x00")) {
    throw new InvalidArgumentError("NUL byte is forbidden inside guarded SQL statements.");
  }

  const tokens = scanSqlTokens(sql);
  if (tokens.length === 0) {
    throw new InvalidArgumentError("Empty SQL statement is forbidden inside guarded transactions.");
  }

  assertSingleStatement(tokens);

  const first = tokens[0] as SqlToken;
  const leading = first.kind === "word" ? first.text.toUpperCase() : "";
  if (FORBIDDEN_TX_KEYWORDS.has(leading)) {
    throw new InvalidArgumentError(
      `SQL statement starting with ${JSON.stringify(leading)} is forbidden inside guarded transactions.`,
    );
  }

  if (options?.readOnly === true) {
    if (READTX_MUTATING_KEYWORDS.has(leading)) {
      throw new ReadOnlyTransactionError(
        `Mutating SQL statement ${JSON.stringify(leading)} is forbidden inside ReadTx.`,
      );
    }
    if (leading === "PRAGMA") {
      checkReadtxPragma(tokens);
    }
  }

  return leading;
}

// ---------------------------------------------------------------------------
// Guarded QueryResult, ReadTx, and Tx (no raw DatabaseSync, no .exec())
// ---------------------------------------------------------------------------

export type SqlParams = readonly SQLInputValue[] | Record<string, SQLInputValue>;
export type SqlRow = readonly SQLOutputValue[];

export interface ExecuteOptions {
  readBigInts?: boolean;
}

export interface QueryResultInit {
  rowcount: number;
  lastrowid: number | bigint | null;
  columns: readonly StatementColumnMetadata[];
}

/**
 * Eagerly materialized result of one guarded SQL statement.
 *
 * Holds ZERO references to the underlying `DatabaseSync` or `StatementSync`.
 */
export class QueryResult implements Iterable<SqlRow> {
  private readonly _rows: SqlRow[];
  private _index = 0;
  readonly rowcount: number;
  readonly lastrowid: number | bigint | null;
  readonly columns: readonly StatementColumnMetadata[];

  constructor(rows: SqlRow[], init: QueryResultInit) {
    this._rows = rows;
    this.rowcount = init.rowcount;
    this.lastrowid = init.lastrowid;
    this.columns = Object.freeze([...init.columns]);
  }

  get length(): number {
    return this._rows.length;
  }

  fetchone(): SqlRow | null {
    if (this._index >= this._rows.length) {
      return null;
    }
    const row = this._rows[this._index] as SqlRow;
    this._index += 1;
    return row;
  }

  fetchmany(size = 1): SqlRow[] {
    if (size <= 0 || this._index >= this._rows.length) {
      return [];
    }
    const end = Math.min(this._rows.length, this._index + size);
    const batch = this._rows.slice(this._index, end);
    this._index = end;
    return batch;
  }

  fetchall(): SqlRow[] {
    if (this._index >= this._rows.length) {
      return [];
    }
    const remaining = this._rows.slice(this._index);
    this._index = this._rows.length;
    return remaining;
  }

  scalar(): SQLOutputValue | null {
    const row = this.fetchone();
    if (row === null || row.length === 0) {
      return null;
    }
    return row[0] ?? null;
  }

  [Symbol.iterator](): Iterator<SqlRow> {
    return this.fetchall()[Symbol.iterator]();
  }
}

function callStmtAll(stmt: StatementSync, params?: SqlParams): unknown[] {
  if (params === undefined) {
    return stmt.all();
  }
  if (Array.isArray(params)) {
    return stmt.all(...(params as SQLInputValue[]));
  }
  return stmt.all(params as Record<string, SQLInputValue>);
}

function callStmtRun(
  stmt: StatementSync,
  params?: SqlParams,
): { changes: number | bigint; lastInsertRowid: number | bigint } {
  if (params === undefined) {
    return stmt.run();
  }
  if (Array.isArray(params)) {
    return stmt.run(...(params as SQLInputValue[]));
  }
  return stmt.run(params as Record<string, SQLInputValue>);
}

function executePreparedStatement(
  conn: DatabaseSync,
  sql: string,
  params?: SqlParams,
  options?: ExecuteOptions,
): QueryResult {
  const stmt = conn.prepare(sql);
  if (options?.readBigInts === true) {
    stmt.setReadBigInts(true);
  }

  const cols: StatementColumnMetadata[] = typeof stmt.columns === "function" ? stmt.columns() : [];

  if (cols.length > 0) {
    const hasSetReturnArrays = typeof stmt.setReturnArrays === "function";
    if (hasSetReturnArrays) {
      stmt.setReturnArrays(true);
    }
    const rawRows = callStmtAll(stmt, params);
    const rows: SqlRow[] = hasSetReturnArrays
      ? (rawRows as SqlRow[])
      : (rawRows as Record<string, SQLOutputValue>[]).map((obj) =>
          cols.map((c) => obj[c.name] ?? null),
        );
    return new QueryResult(rows, {
      rowcount: -1,
      lastrowid: null,
      columns: cols,
    });
  }

  const info = callStmtRun(stmt, params);
  return new QueryResult([], {
    rowcount: Number(info.changes),
    lastrowid: info.lastInsertRowid,
    columns: cols,
  });
}

/**
 * Guarded read-only transaction handle passed to `read(fn)` and `readOnlyGuest()`.
 *
 * - Never exposes raw `DatabaseSync` or `.exec()`.
 * - Checks `isDatabaseInTransaction` pre-statement, on error, and post-statement (`E2`).
 * - Converts SQLite read-only errors into `ReadOnlyTransactionError` (`C9`).
 * - Supports `{ readBigInts: true }` and `executeBigInt(...)` for lossless 64-bit integers (`F8`).
 */
export class ReadTx {
  private readonly _conn: DatabaseSync;
  private readonly _creatorPid: number;
  private _invalidated = false;
  private _closed = false;

  constructor(conn: DatabaseSync) {
    this._conn = conn;
    this._creatorPid = process.pid;
  }

  /** @internal */
  _isInvalidated(): boolean {
    return this._invalidated;
  }

  /** @internal */
  _markInvalidated(): void {
    this._invalidated = true;
  }

  /** @internal */
  _markClosed(): void {
    this._closed = true;
  }

  /** @internal */
  _isConnInTransaction(): boolean {
    return isDatabaseInTransaction(this._conn);
  }

  private _assertActive(): void {
    if (process.pid !== this._creatorPid) {
      throw new HandleOwnershipError("ReadTx handle cannot be used across fork().", {
        creator_pid: this._creatorPid,
        current_pid: process.pid,
      });
    }
    checkProcessNotForked();
    if (this._closed || this._invalidated) {
      throw new TransactionAbortedError(
        "ReadTx handle has been invalidated or closed; cannot execute SQL.",
      );
    }
    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned read transaction; ReadTx permanently invalidated.",
      );
    }
  }

  execute(sql: string, params?: SqlParams, options?: ExecuteOptions): QueryResult {
    this._assertActive();
    validateGuardedSql(sql, { readOnly: true });
    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned read transaction before execution.",
      );
    }

    let result: QueryResult;
    try {
      result = executePreparedStatement(this._conn, sql, params, options);
    } catch (err) {
      if (!isDatabaseInTransaction(this._conn)) {
        this._invalidated = true;
      }
      if (isSqliteError(err)) {
        if (isSqliteReadonly(err)) {
          throw new ReadOnlyTransactionError(
            `Mutating SQL rejected inside ReadTx: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        if (isSqliteIoerr(err)) {
          throw new IoError(
            `SQLite I/O error inside ReadTx: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        if (isSqliteCorrupt(err)) {
          throw new CorruptStoreError(
            `SQLite corruption detected inside ReadTx: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
      }
      throw err;
    }

    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned read transaction during statement execution.",
      );
    }
    return result;
  }

  executeBigInt(sql: string, params?: SqlParams): QueryResult {
    return this.execute(sql, params, { readBigInts: true });
  }

  fetchone(sql: string, params?: SqlParams, options?: ExecuteOptions): SqlRow | null {
    return this.execute(sql, params, options).fetchone();
  }

  fetchall(sql: string, params?: SqlParams, options?: ExecuteOptions): SqlRow[] {
    return this.execute(sql, params, options).fetchall();
  }

  scalar(sql: string, params?: SqlParams, options?: ExecuteOptions): SQLOutputValue | null {
    return this.execute(sql, params, options).scalar();
  }
}

/**
 * Guarded write transaction handle passed to `write(fn)` and `writeRetryable(fn)`.
 *
 * - Never exposes raw `DatabaseSync` or `.exec()`.
 * - Checks `isDatabaseInTransaction` BEFORE every statement and immediately on SQL error (`C3`, `E13`),
 *   permanently invalidating itself if SQLite rolled back the owned transaction (e.g. `OR ROLLBACK`
 *   or `RAISE(ROLLBACK)` trigger).
 */
export class Tx {
  private readonly _conn: DatabaseSync;
  private readonly _creatorPid: number;
  private _invalidated = false;
  private _closed = false;

  constructor(conn: DatabaseSync) {
    this._conn = conn;
    this._creatorPid = process.pid;
  }

  /** @internal */
  _isInvalidated(): boolean {
    return this._invalidated;
  }

  /** @internal */
  _markInvalidated(): void {
    this._invalidated = true;
  }

  /** @internal */
  _markClosed(): void {
    this._closed = true;
  }

  /** @internal */
  _isConnInTransaction(): boolean {
    return isDatabaseInTransaction(this._conn);
  }

  private _assertActive(): void {
    if (process.pid !== this._creatorPid) {
      throw new HandleOwnershipError("Tx handle cannot be used across fork().", {
        creator_pid: this._creatorPid,
        current_pid: process.pid,
      });
    }
    checkProcessNotForked();
    if (this._closed || this._invalidated) {
      throw new TransactionAbortedError(
        "Tx handle has been permanently invalidated or closed; cannot execute SQL.",
      );
    }
    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned write transaction; Tx permanently invalidated.",
      );
    }
  }

  execute(sql: string, params?: SqlParams, options?: ExecuteOptions): QueryResult {
    this._assertActive();
    validateGuardedSql(sql, { readOnly: false });
    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned write transaction before execution.",
      );
    }

    let result: QueryResult;
    try {
      result = executePreparedStatement(this._conn, sql, params, options);
    } catch (err) {
      if (!isDatabaseInTransaction(this._conn)) {
        this._invalidated = true;
      }
      throw err;
    }

    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned write transaction during statement execution.",
      );
    }
    return result;
  }

  executeBigInt(sql: string, params?: SqlParams): QueryResult {
    return this.execute(sql, params, { readBigInts: true });
  }

  executemany(sql: string, seqOfParams: Iterable<SqlParams>): QueryResult {
    this._assertActive();
    validateGuardedSql(sql, { readOnly: false });
    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned write transaction before executemany.",
      );
    }

    const stmt = this._conn.prepare(sql);
    const cols: StatementColumnMetadata[] =
      typeof stmt.columns === "function" ? stmt.columns() : [];
    let totalChanges = 0;
    let lastRowid: number | bigint | null = null;
    try {
      for (const params of seqOfParams) {
        const info = callStmtRun(stmt, params);
        totalChanges += Number(info.changes);
        lastRowid = info.lastInsertRowid;
      }
    } catch (err) {
      if (!isDatabaseInTransaction(this._conn)) {
        this._invalidated = true;
      }
      throw err;
    }

    if (!isDatabaseInTransaction(this._conn)) {
      this._invalidated = true;
      throw new TransactionAbortedError(
        "SQLite terminated the owned write transaction during executemany.",
      );
    }
    return new QueryResult([], {
      rowcount: totalChanges,
      lastrowid: lastRowid,
      columns: cols,
    });
  }

  fetchone(sql: string, params?: SqlParams, options?: ExecuteOptions): SqlRow | null {
    return this.execute(sql, params, options).fetchone();
  }

  fetchall(sql: string, params?: SqlParams, options?: ExecuteOptions): SqlRow[] {
    return this.execute(sql, params, options).fetchall();
  }

  scalar(sql: string, params?: SqlParams, options?: ExecuteOptions): SQLOutputValue | null {
    return this.execute(sql, params, options).scalar();
  }
}

// ---------------------------------------------------------------------------
// Structured operation results matching conformance/schemas/cli-envelopes.json
// ---------------------------------------------------------------------------

export interface RevisionState {
  readonly epoch: string;
  readonly revision: number;
  readonly vacuum_state: number;
}

export interface CheckpointResultDict {
  busy: number;
  log: number;
  checkpointed: number;
}

export class CheckpointResult {
  readonly busy: number;
  readonly log: number;
  readonly checkpointed: number;

  constructor(fields: CheckpointResultDict) {
    this.busy = fields.busy;
    this.log = fields.log;
    this.checkpointed = fields.checkpointed;
    Object.freeze(this);
  }

  toDict(): CheckpointResultDict {
    return {
      busy: this.busy,
      log: this.log,
      checkpointed: this.checkpointed,
    };
  }
}

export interface CompactResultDict {
  vacuum: boolean;
  optimize_ran: boolean;
  checkpoint: CheckpointResultDict;
  checkpoint_complete: boolean;
  db_bytes: number;
  wal_bytes: number;
  epoch_rotated: boolean;
  vacuum_state: number;
}

export class CompactResult {
  readonly vacuum: boolean;
  readonly optimize_ran: boolean;
  readonly checkpoint: CheckpointResult;
  readonly checkpoint_complete: boolean;
  readonly db_bytes: number;
  readonly wal_bytes: number;
  readonly epoch_rotated: boolean;
  readonly vacuum_state: number;

  constructor(fields: {
    vacuum: boolean;
    optimize_ran: boolean;
    checkpoint: CheckpointResult;
    checkpoint_complete: boolean;
    db_bytes: number;
    wal_bytes: number;
    epoch_rotated: boolean;
    vacuum_state: number;
  }) {
    this.vacuum = fields.vacuum;
    this.optimize_ran = fields.optimize_ran;
    this.checkpoint = fields.checkpoint;
    this.checkpoint_complete = fields.checkpoint_complete;
    this.db_bytes = fields.db_bytes;
    this.wal_bytes = fields.wal_bytes;
    this.epoch_rotated = fields.epoch_rotated;
    this.vacuum_state = fields.vacuum_state;
    Object.freeze(this);
  }

  toDict(): CompactResultDict {
    return {
      vacuum: this.vacuum,
      optimize_ran: this.optimize_ran,
      checkpoint: this.checkpoint.toDict(),
      checkpoint_complete: this.checkpoint_complete,
      db_bytes: this.db_bytes,
      wal_bytes: this.wal_bytes,
      epoch_rotated: this.epoch_rotated,
      vacuum_state: this.vacuum_state,
    };
  }
}

export interface SealResultDict {
  dest: string;
  export_scope: "database-only";
  has_external_blobs: boolean;
  bytes: number;
  foreign_key_violations: number;
  warnings: string[];
}

export class SealResult {
  readonly dest: string;
  readonly export_scope: "database-only";
  readonly has_external_blobs: boolean;
  readonly bytes: number;
  readonly foreign_key_violations: number;
  readonly warnings: readonly string[];

  constructor(fields: {
    dest: string;
    export_scope: "database-only";
    has_external_blobs: boolean;
    bytes: number;
    foreign_key_violations: number;
    warnings: readonly string[];
  }) {
    this.dest = fields.dest;
    this.export_scope = fields.export_scope;
    this.has_external_blobs = fields.has_external_blobs;
    this.bytes = fields.bytes;
    this.foreign_key_violations = fields.foreign_key_violations;
    this.warnings = Object.freeze([...fields.warnings]);
    Object.freeze(this);
  }

  toDict(): SealResultDict {
    return {
      dest: this.dest,
      export_scope: this.export_scope,
      has_external_blobs: this.has_external_blobs,
      bytes: this.bytes,
      foreign_key_violations: this.foreign_key_violations,
      warnings: [...this.warnings],
    };
  }
}

// ---------------------------------------------------------------------------
// Internal SQLite setup and verification helpers
// ---------------------------------------------------------------------------

function querySingleRow(conn: DatabaseSync, sql: string, params?: SqlParams): SqlRow | null {
  return executePreparedStatement(conn, sql, params).fetchone();
}

function queryAllRows(conn: DatabaseSync, sql: string, params?: SqlParams): SqlRow[] {
  return executePreparedStatement(conn, sql, params).fetchall();
}

function applyWalPragmas(
  conn: DatabaseSync,
  options: {
    durability: StoreDurability;
    busyTimeoutMs?: number;
    inMemory?: boolean;
  },
): void {
  const busyTimeoutMs = options.busyTimeoutMs ?? DEFAULT_BUSY_TIMEOUT_MS;
  const inMemory = options.inMemory ?? false;

  enableDefensiveMode(conn);
  if (!inMemory) {
    const row = querySingleRow(conn, "PRAGMA journal_mode = WAL;");
    const mode = row && row[0] !== null && row[0] !== undefined ? String(row[0]).toLowerCase() : "";
    if (mode !== "wal") {
      throw new IoError(`Failed to enable SQLite WAL journal_mode (got ${JSON.stringify(mode)}).`);
    }
  }

  const syncMode = options.durability === "authoritative" ? "FULL" : "NORMAL";
  conn.exec(`PRAGMA synchronous = ${syncMode};`);
  if (!inMemory && process.platform === "darwin" && options.durability === "authoritative") {
    conn.exec("PRAGMA fullfsync = ON;");
  }
  conn.exec(`PRAGMA busy_timeout = ${busyTimeoutMs};`);
  conn.exec("PRAGMA foreign_keys = ON;");
  conn.exec("PRAGMA temp_store = MEMORY;");
  if (!inMemory) {
    conn.exec(`PRAGMA wal_autocheckpoint = ${DEFAULT_WAL_AUTOCHECKPOINT};`);
    conn.exec(`PRAGMA journal_size_limit = ${DEFAULT_JOURNAL_SIZE_LIMIT};`);
  }
}

function readUserVersion(conn: DatabaseSync): number {
  const row = querySingleRow(conn, "PRAGMA user_version;");
  if (!row || !isExactInt(row[0])) {
    throw new CorruptStoreError("Failed to read PRAGMA user_version.");
  }
  return row[0];
}

function readRevisionState(conn: DatabaseSync): RevisionState {
  const row = querySingleRow(
    conn,
    "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;",
  );
  if (!row) {
    throw new CorruptStoreError("fsqlite_revision row id=1 is missing.");
  }
  const epoch = row[0];
  const rev = row[1];
  const vacState = row[2];
  if (!isValidUuidv4(epoch)) {
    throw new CorruptStoreError(
      `Invalid fsqlite_revision.epoch (expected UUIDv4): ${JSON.stringify(epoch)}.`,
    );
  }
  if (!isExactInt(rev) || rev < 0) {
    throw new CorruptStoreError(`Invalid fsqlite_revision.revision: ${JSON.stringify(rev)}.`);
  }
  if (!isExactInt(vacState) || (vacState !== 0 && vacState !== 1)) {
    throw new CorruptStoreError(
      `Invalid fsqlite_revision.vacuum_state: ${JSON.stringify(vacState)}.`,
    );
  }
  return Object.freeze({ epoch, revision: rev, vacuum_state: vacState });
}

function verifyWalDatabaseMetadata(
  conn: DatabaseSync,
  options: {
    expectedStoreId: string;
    expectedBlobsMode: StoreBlobsMode;
    expectedSchemaVersion?: number | null;
    requireExactSchemaVersion?: boolean;
    requireQuickCheck?: boolean;
  },
): number {
  let userVersion: number;
  try {
    const appRow = querySingleRow(conn, "PRAGMA application_id;");
    if (!appRow || !isExactInt(appRow[0]) || appRow[0] !== APP_ID) {
      throw new CorruptStoreError(
        `SQLite PRAGMA application_id mismatch: expected ${APP_ID}, got ${JSON.stringify(appRow?.[0] ?? null)}.`,
      );
    }

    if (options.requireQuickCheck === true) {
      const qcRows = queryAllRows(conn, "PRAGMA quick_check;");
      if (qcRows.length !== 1 || qcRows[0]?.length !== 1 || qcRows[0][0] !== "ok") {
        throw new CorruptStoreError(`SQLite PRAGMA quick_check failed: ${JSON.stringify(qcRows)}.`);
      }
    }

    const metaRows = queryAllRows(conn, "SELECT key, value FROM fsqlite_meta;");
    const meta = new Map<string, string>();
    for (const row of metaRows) {
      if (typeof row[0] !== "string" || typeof row[1] !== "string") {
        throw new CorruptStoreError("Invalid non-text row in fsqlite_meta.");
      }
      meta.set(row[0], row[1]);
    }

    const expectedMeta: ReadonlyArray<readonly [string, string]> = [
      ["format", FORMAT_VERSION],
      ["store_id", options.expectedStoreId],
      ["engine", "wal"],
      ["blobs_mode", options.expectedBlobsMode],
    ];
    for (const [key, expectedVal] of expectedMeta) {
      const actualVal = meta.get(key);
      if (actualVal !== expectedVal) {
        throw new CorruptStoreError(
          `fsqlite_meta[${JSON.stringify(key)}] mismatch: expected ${JSON.stringify(expectedVal)}, got ${JSON.stringify(actualVal ?? null)}.`,
        );
      }
    }

    readRevisionState(conn);

    if (options.expectedBlobsMode === "cas") {
      const tblRow = querySingleRow(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_blob_refs';",
      );
      if (!tblRow) {
        throw new CorruptStoreError(
          "Missing required fsqlite_blob_refs table for blobs_mode='cas'.",
        );
      }
    }

    userVersion = readUserVersion(conn);
  } catch (err) {
    if (
      err instanceof CorruptStoreError ||
      err instanceof NewerSchemaError ||
      err instanceof IoError
    ) {
      throw err;
    }
    if (isSqliteError(err)) {
      if (isSqliteCorrupt(err)) {
        throw new CorruptStoreError(
          `Store metadata verification failed: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      if (isSqliteReadonly(err) || isSqliteBusy(err) || isSqliteLocked(err)) {
        throw err;
      }
      if (isSqliteIoerr(err)) {
        const code = sqliteErrcode(err);
        if (code !== null && SQLITE_IOERR_SHM_CODES.has(code)) {
          throw err;
        }
        throw new IoError(
          `SQLite I/O error verifying store metadata: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new CorruptStoreError(
        `Store metadata verification failed: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  }

  const expectedSchema = options.expectedSchemaVersion ?? null;
  if (expectedSchema !== null) {
    if (options.requireExactSchemaVersion === true) {
      if (userVersion !== expectedSchema) {
        throw new CorruptStoreError(
          `Baseline PRAGMA user_version ${userVersion} disagrees with init.intent.json schema_version ${expectedSchema}.`,
        );
      }
    } else if (userVersion > expectedSchema) {
      throw new NewerSchemaError(
        `Store PRAGMA user_version (${userVersion}) exceeds handle schema_version ceiling (${expectedSchema}).`,
        { user_version: userVersion, schema_version: expectedSchema },
      );
    }
  }

  return userVersion;
}

function validateInitOptions(options: {
  durability: string;
  blobsMode: string;
  schemaVersion: number | null;
  busyTimeoutMs: number;
}): { durability: StoreDurability; blobsMode: StoreBlobsMode } {
  const { durability, blobsMode, schemaVersion, busyTimeoutMs } = options;
  if (typeof durability !== "string" || !VALID_DURABILITIES.has(durability)) {
    throw new InvalidArgumentError(
      `Invalid durability ${JSON.stringify(durability)}; expected 'authoritative' or 'cache'.`,
    );
  }
  if (typeof blobsMode !== "string" || !VALID_BLOBS_MODES.has(blobsMode)) {
    throw new InvalidArgumentError(
      `Invalid blobs_mode ${JSON.stringify(blobsMode)}; expected one of [cache, cas, none, projection].`,
    );
  }
  // E12: Forbidden cross-field combination must fail closed BEFORE any filesystem I/O.
  if (durability === "cache" && blobsMode === "cas") {
    throw new InvalidArgumentError(
      "Invalid f2.0 option combination: durability='cache' cannot be paired with blobs_mode='cas'.",
    );
  }
  if (
    schemaVersion !== null &&
    (!isExactInt(schemaVersion) || schemaVersion < INT32_MIN || schemaVersion > INT32_MAX)
  ) {
    throw new InvalidArgumentError(
      `schemaVersion must be a 32-bit signed integer or null, got ${String(schemaVersion)}.`,
    );
  }
  if (!isExactInt(busyTimeoutMs) || busyTimeoutMs < 0) {
    throw new InvalidArgumentError(
      `busyTimeoutMs must be a non-negative integer, got ${String(busyTimeoutMs)}.`,
    );
  }
  return {
    durability: durability as StoreDurability,
    blobsMode: blobsMode as StoreBlobsMode,
  };
}

function ensureDirTree0700(targetDir: string, syncDirFn: (dirPath: string) => void): void {
  const resolved = path.resolve(targetDir);
  try {
    const st = fs.statSync(resolved);
    if (!st.isDirectory()) {
      throw new InvalidArgumentError(`Store path exists and is not a directory: ${targetDir}`);
    }
    return;
  } catch (err) {
    if (err instanceof InvalidArgumentError) {
      throw err;
    }
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw IoError.fromNodeError(err, `Failed to stat ${targetDir}`);
    }
  }

  const missing: string[] = [];
  let cur = resolved;
  while (true) {
    try {
      const st = fs.statSync(cur);
      if (!st.isDirectory()) {
        throw new InvalidArgumentError(`Ancestor path is not a directory: ${cur}`);
      }
      break;
    } catch (err) {
      if (err instanceof InvalidArgumentError) {
        throw err;
      }
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        const parent = path.dirname(cur);
        if (parent === cur) {
          throw new IoError(`No existing ancestor directory for ${targetDir}.`);
        }
        missing.push(cur);
        cur = parent;
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to stat ancestor ${cur}`);
    }
  }

  for (let i = missing.length - 1; i >= 0; i -= 1) {
    ensureDir0700(missing[i] as string, { syncParent: true, syncDirFn });
  }
}

function hasOrphanedBaselineArtifacts(storeDir: string): boolean {
  return (
    pathLexists(path.join(storeDir, "data.sqlite")) ||
    pathLexists(path.join(storeDir, "commits")) ||
    pathLexists(path.join(storeDir, "snapshots"))
  );
}

function precreateBlobDirs(
  storeDir: string,
  blobsMode: StoreBlobsMode,
  syncDirFn: (dirPath: string) => void,
): void {
  if (blobsMode !== "cas" && blobsMode !== "cache") {
    return;
  }
  const blobsDir = path.join(storeDir, "blobs");
  ensureDir0700(blobsDir, { syncParent: true, syncDirFn });
  syncDirFn(storeDir);
  ensureDir0700(path.join(blobsDir, ".trash"), { syncParent: true, syncDirFn });
  const leaf = blobsMode === "cas" ? "cas" : "cache";
  ensureDir0700(path.join(blobsDir, leaf), { syncParent: true, syncDirFn });
  syncDirFn(blobsDir);
}

function createStagedWalDatabase(
  tmpDbPath: string,
  intent: InitIntent,
  durability: StoreDurability,
): void {
  const flags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);
  try {
    const fd = fs.openSync(tmpDbPath, flags, 0o600);
    fs.closeSync(fd);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to pre-create staged WAL database ${tmpDbPath}`);
  }

  const conn = openSqliteDatabase(tmpDbPath);
  try {
    applyWalPragmas(conn, { durability, busyTimeoutMs: DEFAULT_BUSY_TIMEOUT_MS });
    conn.exec(`PRAGMA application_id = ${APP_ID};`);
    if (intent.schema_version !== null) {
      conn.exec(`PRAGMA user_version = ${intent.schema_version};`);
    }

    conn.exec("BEGIN IMMEDIATE;");
    try {
      conn.exec(FSQLITE_META_DDL);
      const insertMeta = conn.prepare("INSERT INTO fsqlite_meta (key, value) VALUES (?, ?);");
      insertMeta.run("format", FORMAT_VERSION);
      insertMeta.run("store_id", intent.store_id);
      insertMeta.run("engine", "wal");
      insertMeta.run("blobs_mode", intent.blobs_mode);

      conn.exec(FSQLITE_REVISION_DDL);
      conn
        .prepare(
          "INSERT INTO fsqlite_revision (id, epoch, revision, vacuum_state) VALUES (1, ?, 0, 0);",
        )
        .run(newUuidv4());

      if (intent.blobs_mode === "cas") {
        conn.exec(FSQLITE_BLOB_REFS_DDL);
      }
      conn.exec("COMMIT;");
    } catch (err) {
      if (isDatabaseInTransaction(conn)) {
        try {
          conn.exec("ROLLBACK;");
        } catch {
          // Suppress rollback error.
        }
      }
      throw err;
    }

    querySingleRow(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
  } catch (err) {
    if (err instanceof IoError || err instanceof CorruptStoreError) {
      throw err;
    }
    if (isSqliteError(err)) {
      throw new IoError(
        `Failed to initialize staged WAL SQLite database ${tmpDbPath}: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  } finally {
    try {
      if (conn.isOpen) {
        conn.close();
      }
    } catch {
      // Suppress close error.
    }
  }
}

function adoptExistingWalDatabase(
  dataPath: string,
  options: {
    intent: InitIntent;
    durability: StoreDurability;
    syncFileFn: (filePath: string) => void;
    syncDirFn: (dirPath: string) => void;
  },
): void {
  const header = readSqliteHeaderReadonly(dataPath);
  if (header.applicationId !== APP_ID) {
    throw new CorruptStoreError(
      `Adopted data.sqlite header application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
    );
  }

  const conn = openSqliteDatabase(dataPath);
  try {
    applyWalPragmas(conn, {
      durability: options.durability,
      busyTimeoutMs: DEFAULT_BUSY_TIMEOUT_MS,
    });
    verifyWalDatabaseMetadata(conn, {
      expectedStoreId: options.intent.store_id,
      expectedBlobsMode: options.intent.blobs_mode,
      expectedSchemaVersion: options.intent.schema_version,
      requireExactSchemaVersion: options.intent.schema_version !== null,
      requireQuickCheck: true,
    });
    querySingleRow(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
  } finally {
    try {
      if (conn.isOpen) {
        conn.close();
      }
    } catch {
      // Suppress close error.
    }
  }

  options.syncFileFn(dataPath);
  options.syncDirFn(path.dirname(dataPath));
}

function openOrReuseRegistryEntry(
  effectiveDir: string,
  options: {
    descriptor: StoreDescriptor;
    schemaVersion: number | null;
    busyTimeoutMs: number;
    mountInfo: MountInfo | null;
    mountResolver?: (targetPath: string) => MountInfo;
    sqliteVersionOverride?: readonly number[] | null;
    attestedBackport: boolean;
  },
): { entry: RegistryEntry; mount: MountInfo } {
  checkProcessNotForked();
  const dataPath = path.join(effectiveDir, "data.sqlite");
  let st: fs.BigIntStats;
  try {
    st = fs.lstatSync(dataPath, { bigint: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new CorruptStoreError(`WAL store missing required data.sqlite: ${dataPath}`);
    }
    throw IoError.fromNodeError(err, `Failed to lstat ${dataPath}`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new CorruptStoreError(`WAL data.sqlite is not a regular file: ${dataPath}`);
  }

  const inodeKey = makeInodeKey(st.dev, st.ino);
  const resolveFn = options.mountResolver ?? ((p: string) => resolveMount(p));

  markRegistryInitialized();
  const existing = connectionRegistry.get(inodeKey);
  if (existing && !existing.retired) {
    existing.refcount += 1;
    const resolvedMount = options.mountInfo ?? resolveFn(effectiveDir);
    try {
      if (existing.storeId !== options.descriptor.store_id) {
        throw new CorruptStoreError(
          `Registry store_id ${JSON.stringify(existing.storeId)} disagrees with descriptor ${JSON.stringify(options.descriptor.store_id)}.`,
        );
      }
      if (existing.inCallback) {
        throw new HandleOwnershipError(
          "Cannot re-entrantly open the same WAL store from inside an active transaction callback.",
        );
      }
      existing.inCallback = true;
      try {
        verifyWalDatabaseMetadata(existing.conn, {
          expectedStoreId: options.descriptor.store_id,
          expectedBlobsMode: options.descriptor.blobs_mode,
          expectedSchemaVersion: options.schemaVersion,
        });
      } finally {
        existing.inCallback = false;
      }
    } catch (err) {
      releaseRegistryEntry(existing);
      if (isSqliteError(err)) {
        throw new IoError(
          `SQLite error verifying existing registry connection: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw err;
    }
    return { entry: existing, mount: resolvedMount };
  }

  // Cold open path: enforce mount locality and SQLite >= 3.51.3 BEFORE opening SQLite!
  const resolvedMount = options.mountInfo ?? resolveFn(effectiveDir);
  if (!admitMount(resolvedMount, { engine: "wal", durability: options.descriptor.durability })) {
    throw new NonLocalMountError(
      `Mount ${JSON.stringify(resolvedMount.mountPoint)} (fstype=${JSON.stringify(resolvedMount.fstype)}, ` +
        `local_locks=${resolvedMount.localLocks}, persistent=${resolvedMount.persistent}) ` +
        `cannot admit wal store with durability=${JSON.stringify(options.descriptor.durability)}.`,
    );
  }
  checkSqliteVersion(options.sqliteVersionOverride, {
    attestedBackport: options.attestedBackport,
  });

  // Verify 100-byte SQLite header before SQLite creates any -wal/-shm sidecars.
  const header = readSqliteHeaderReadonly(dataPath);
  if (header.applicationId !== APP_ID) {
    throw new CorruptStoreError(
      `data.sqlite header application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
    );
  }

  const conn = openSqliteDatabase(dataPath);
  try {
    applyWalPragmas(conn, {
      durability: options.descriptor.durability,
      busyTimeoutMs: options.busyTimeoutMs,
      inMemory: false,
    });
    verifyWalDatabaseMetadata(conn, {
      expectedStoreId: options.descriptor.store_id,
      expectedBlobsMode: options.descriptor.blobs_mode,
      expectedSchemaVersion: options.schemaVersion,
    });
  } catch (err) {
    try {
      if (conn.isOpen) {
        conn.close();
      }
    } catch {
      // Suppress close error.
    }
    if (isSqliteError(err)) {
      if (isSqliteCorrupt(err)) {
        throw new CorruptStoreError(
          `SQLite corruption opening WAL store: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new IoError(`SQLite error opening WAL store: ${err.message}`, sqliteErrorDetails(err));
    }
    throw err;
  }

  const pid = markRegistryInitialized();
  const entry: RegistryEntry = {
    inodeKey,
    dev: st.dev,
    ino: st.ino,
    conn,
    refcount: 1,
    inCallback: false,
    storeId: options.descriptor.store_id,
    path: effectiveDir,
    dbPath: dataPath,
    durability: options.descriptor.durability,
    creatorPid: pid,
    retired: false,
    writeCounter: 0,
    reconnectGen: 1,
  };
  connectionRegistry.set(inodeKey, entry);
  return { entry, mount: resolvedMount };
}

let memoryStoreCounter = 0n;

function openMemoryCacheStore(options: {
  requestedPath: string;
  mountInfo: MountInfo;
  blobsMode: StoreBlobsMode;
  schemaVersion: number | null;
  busyTimeoutMs: number;
  writeAcquireDeadlineMs: number;
}): LocalStore {
  checkProcessNotForked();
  const pid = markRegistryInitialized();
  const storeId = newUuidv4();
  const createdAt = utcNowIso();
  const descriptor = new StoreDescriptor({
    format: FORMAT_VERSION,
    store_id: storeId,
    engine: "wal",
    durability: "cache",
    blobs_mode: options.blobsMode,
    app_id: APP_ID,
    created_at: createdAt,
  });

  const conn = openSqliteDatabase(":memory:");
  try {
    applyWalPragmas(conn, {
      durability: "cache",
      busyTimeoutMs: options.busyTimeoutMs,
      inMemory: true,
    });
    conn.exec(`PRAGMA application_id = ${APP_ID};`);
    if (options.schemaVersion !== null) {
      conn.exec(`PRAGMA user_version = ${options.schemaVersion};`);
    }
    conn.exec("BEGIN IMMEDIATE;");
    conn.exec(FSQLITE_META_DDL);
    const insertMeta = conn.prepare("INSERT INTO fsqlite_meta (key, value) VALUES (?, ?);");
    insertMeta.run("format", FORMAT_VERSION);
    insertMeta.run("store_id", storeId);
    insertMeta.run("engine", "wal");
    insertMeta.run("blobs_mode", options.blobsMode);
    conn.exec(FSQLITE_REVISION_DDL);
    conn
      .prepare(
        "INSERT INTO fsqlite_revision (id, epoch, revision, vacuum_state) VALUES (1, ?, 0, 0);",
      )
      .run(newUuidv4());
    conn.exec("COMMIT;");
  } catch (err) {
    try {
      if (conn.isOpen) {
        conn.close();
      }
    } catch {
      // Suppress close error.
    }
    throw err;
  }

  memoryStoreCounter += 1n;
  const entry: RegistryEntry = {
    inodeKey: `memory:${memoryStoreCounter.toString()}`,
    dev: -1n,
    ino: memoryStoreCounter,
    conn,
    refcount: 1,
    inCallback: false,
    storeId,
    path: ":memory:",
    dbPath: ":memory:",
    durability: "cache",
    creatorPid: pid,
    retired: false,
    writeCounter: 0,
    reconnectGen: 1,
  };

  return new LocalStore({
    path: options.requestedPath,
    effectivePath: ":memory:",
    relocated: true,
    sharingScope: "process-memory",
    descriptor,
    mount: options.mountInfo,
    entry,
    schemaVersion: options.schemaVersion,
    busyTimeoutMs: options.busyTimeoutMs,
    mountResolver: undefined,
    sqliteVersionOverride: null,
    attestedBackport: false,
    writeAcquireDeadlineMs: options.writeAcquireDeadlineMs,
  });
}

// ---------------------------------------------------------------------------
// LocalStore (WAL engine)
// ---------------------------------------------------------------------------

export interface WriteOptions {
  bumpRevision?: boolean;
  acquireDeadlineMs?: number;
}

export interface WriteRetryableOptions extends WriteOptions {
  maxRetries?: number;
}

export interface CompactOptions {
  vacuum?: boolean;
  lockTimeoutMs?: number;
  _beforeVacuumHook?: () => void;
}

export interface SealOptions {
  syncFileFn?: (filePath: string) => void;
  syncDirFn?: (dirPath: string) => void;
}

export interface ReadOnlyGuestOptions {
  frozen?: boolean;
  schemaVersion?: number | null;
  busyTimeoutMs?: number;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
}

interface LocalStoreInit {
  path: string;
  effectivePath: string;
  relocated: boolean;
  sharingScope: SharingScope;
  descriptor: StoreDescriptor;
  mount: MountInfo;
  entry: RegistryEntry;
  schemaVersion: number | null;
  busyTimeoutMs: number;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride: readonly number[] | null;
  attestedBackport: boolean;
  writeAcquireDeadlineMs: number;
}

/**
 * Hardened f2.0 local SQLite WAL store handle.
 *
 * Owns all transaction boundaries (`read`, `write`, `writeRetryable`), enforces
 * per-transaction `PRAGMA user_version <= schemaVersion`, guards against post-`fork()`
 * and re-entrant misuse, maintains `fsqlite_revision` for `cachedProjection`,
 * and provides `compact()`, `readOnlyGuest()`, and `seal()`.
 */
export class LocalStore {
  readonly path: string;
  readonly effectivePath: string;
  readonly relocated: boolean;
  readonly sharingScope: SharingScope;
  readonly descriptor: StoreDescriptor;
  readonly schemaVersion: number | null;
  readonly darwinDurabilityMetadata: DarwinDurabilityMetadata;

  private _mount: MountInfo;
  private _entry: RegistryEntry;
  private readonly _busyTimeoutMs: number;
  private readonly _mountResolver: ((targetPath: string) => MountInfo) | undefined;
  private readonly _sqliteVersionOverride: readonly number[] | null;
  private readonly _attestedBackport: boolean;
  private readonly _writeAcquireDeadlineMs: number;
  private readonly _creatorPid: number;
  private _closed = false;
  private readonly _projectionCache = new Map<
    string,
    { epoch: string; revision: number; value: unknown }
  >();

  constructor(init: LocalStoreInit) {
    this.path = init.path;
    this.effectivePath = init.effectivePath;
    this.relocated = init.relocated;
    this.sharingScope = init.sharingScope;
    this.descriptor = init.descriptor;
    this._mount = init.mount;
    this._entry = init.entry;
    this.schemaVersion = init.schemaVersion;
    this._busyTimeoutMs = init.busyTimeoutMs;
    this._mountResolver = init.mountResolver;
    this._sqliteVersionOverride = init.sqliteVersionOverride;
    this._attestedBackport = init.attestedBackport;
    this._writeAcquireDeadlineMs = init.writeAcquireDeadlineMs;
    this._creatorPid = process.pid;
    this.darwinDurabilityMetadata = getDarwinDurabilityMetadata();
  }

  get storeId(): string {
    return this.descriptor.store_id;
  }

  get engine(): "wal" {
    return "wal";
  }

  get durability(): StoreDurability {
    return this.descriptor.durability;
  }

  get blobsMode(): StoreBlobsMode {
    return this.descriptor.blobs_mode;
  }

  get mount(): MountInfo {
    return this._mount;
  }

  get closed(): boolean {
    return this._closed;
  }

  private _checkHandleUsablePreLock(): void {
    if (process.pid !== this._creatorPid) {
      throw new HandleOwnershipError(
        `LocalStore handle cannot be used across fork() ` +
          `(creator_pid=${this._creatorPid}, current_pid=${process.pid}).`,
        { creator_pid: this._creatorPid, current_pid: process.pid },
      );
    }
    checkProcessNotForked();
    if (this._closed) {
      throw new HandleOwnershipError("LocalStore handle has already been closed.");
    }
  }

  private _ensureLiveEntry(): RegistryEntry {
    const entry = this._entry;
    if (!entry.retired) {
      return entry;
    }
    if (this.sharingScope === "process-memory") {
      throw new HandleOwnershipError(
        "In-memory LocalStore connection was retired after unconfirmed rollback.",
      );
    }
    const { entry: fresh, mount: resolvedMount } = openOrReuseRegistryEntry(this.effectivePath, {
      descriptor: this.descriptor,
      schemaVersion: this.schemaVersion,
      busyTimeoutMs: this._busyTimeoutMs,
      mountInfo: this._mount,
      mountResolver: this._mountResolver,
      sqliteVersionOverride: this._sqliteVersionOverride,
      attestedBackport: this._attestedBackport,
    });
    fresh.reconnectGen = entry.reconnectGen + 1;
    this._entry = fresh;
    this._mount = resolvedMount;
    this._projectionCache.clear();
    return fresh;
  }

  private _acquireCallbackLock(entry: RegistryEntry): void {
    if (entry.inCallback) {
      throw new HandleOwnershipError(
        "Connection is currently owned by an active callback or re-entrant call.",
      );
    }
    entry.inCallback = true;
  }

  // ------------------------------------------------------------------
  // Guarded read transactions (C9, E2, F5, A13)
  // ------------------------------------------------------------------

  read<T>(fn: (rtx: ReadTx) => T): T {
    this._checkHandleUsablePreLock();
    const entry = this._ensureLiveEntry();
    this._acquireCallbackLock(entry);
    const conn = entry.conn;
    let queryOnlySet = false;
    let rtx: ReadTx | null = null;
    try {
      if (entry.retired) {
        throw new HandleOwnershipError("Store connection was retired before read started.");
      }
      try {
        conn.exec("PRAGMA query_only = ON;");
        queryOnlySet = true;
        conn.exec("BEGIN DEFERRED;");
        if (this.schemaVersion !== null) {
          const uv = readUserVersion(conn);
          if (uv > this.schemaVersion) {
            throw new NewerSchemaError(
              `Store PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${this.schemaVersion}).`,
              { user_version: uv, schema_version: this.schemaVersion },
            );
          }
        }
      } catch (err) {
        if (
          err instanceof NewerSchemaError ||
          err instanceof CorruptStoreError ||
          err instanceof IoError
        ) {
          throw err;
        }
        if (isSqliteError(err)) {
          if (isSqliteIoerr(err)) {
            throw new IoError(
              `SQLite I/O error starting read transaction: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          if (isSqliteCorrupt(err)) {
            throw new CorruptStoreError(
              `SQLite corruption starting read transaction: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
        }
        throw err;
      }

      rtx = new ReadTx(conn);
      const result = fn(rtx);

      // E2: Post-callback / pre-return ownership verification.
      if (rtx._isInvalidated() || !isDatabaseInTransaction(conn)) {
        rtx._markInvalidated();
        throw new TransactionAbortedError(
          "SQLite terminated the read transaction before callback returned.",
        );
      }
      return result;
    } finally {
      if (rtx !== null) {
        rtx._markClosed();
      }
      rollbackOrRetire(entry);
      if (queryOnlySet && !entry.retired) {
        try {
          conn.exec("PRAGMA query_only = OFF;");
        } catch {
          retireRegistryEntry(entry);
        }
      }
      entry.inCallback = false;
    }
  }

  readLatest<T>(fn: (rtx: ReadTx) => T): T {
    return this.read(fn);
  }

  // ------------------------------------------------------------------
  // Guarded single-invocation write & opt-in writeRetryable (A12, C3, F3)
  // ------------------------------------------------------------------

  write<T>(fn: (tx: Tx) => T, options?: WriteOptions): T {
    this._checkHandleUsablePreLock();
    const bumpRevision = options?.bumpRevision ?? true;
    if (typeof bumpRevision !== "boolean") {
      throw new InvalidArgumentError(`bumpRevision must be a boolean, got ${typeof bumpRevision}.`);
    }
    const deadlineMs = options?.acquireDeadlineMs ?? this._writeAcquireDeadlineMs;
    if (!isExactInt(deadlineMs) || deadlineMs < 0) {
      throw new InvalidArgumentError(
        `acquireDeadlineMs must be a non-negative integer, got ${String(deadlineMs)}.`,
      );
    }

    const entry = this._ensureLiveEntry();
    this._acquireCallbackLock(entry);
    const conn = entry.conn;
    let committed = false;
    let tx: Tx | null = null;
    try {
      if (entry.retired) {
        throw new HandleOwnershipError("Store connection was retired before write started.");
      }

      // Step 1: Acquire BEGIN IMMEDIATE (retry SQLITE_BUSY only BEFORE invoking fn).
      const deadline = performance.now() + deadlineMs;
      let attempt = 0;
      while (true) {
        try {
          conn.exec("BEGIN IMMEDIATE;");
          break;
        } catch (err) {
          if (isSqliteError(err)) {
            if (isSqliteLocked(err)) {
              rollbackOrRetire(entry);
              throw err;
            }
            if (isSqliteBusy(err)) {
              const remaining = deadline - performance.now();
              if (remaining <= 0) {
                throw new LockTimeoutError(
                  `Timed out after ${deadlineMs}ms acquiring SQLite BEGIN IMMEDIATE lock.`,
                  sqliteErrorDetails(err),
                );
              }
              const capMs = Math.min(
                DEFAULT_WRITE_ACQUIRE_CAP_MS,
                DEFAULT_WRITE_ACQUIRE_BASE_MS * 2 ** Math.min(attempt, 10),
              );
              const sleepMs = Math.min(remaining, Math.random() * capMs);
              attempt += 1;
              if (sleepMs > 0) {
                sleepSyncMs(sleepMs);
              }
              continue;
            }
            if (isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error acquiring write transaction: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            if (isSqliteCorrupt(err)) {
              throw new CorruptStoreError(
                `SQLite corruption acquiring write transaction: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
          }
          throw err;
        }
      }

      // Step 2: Verify per-transaction schema ceiling BEFORE invoking fn (A13).
      if (this.schemaVersion !== null) {
        const uv = readUserVersion(conn);
        if (uv > this.schemaVersion) {
          throw new NewerSchemaError(
            `Store PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${this.schemaVersion}).`,
            { user_version: uv, schema_version: this.schemaVersion },
          );
        }
      }

      // Step 3: Invoke fn(tx) AT MOST ONCE (A12).
      tx = new Tx(conn);
      let result: T;
      try {
        result = fn(tx);
      } catch (err) {
        if (isSqliteError(err)) {
          if (isSqliteLocked(err)) {
            throw err;
          }
          if (isSqliteBusy(err)) {
            throw new WriteConflictError(
              `SQLite write conflict during transaction callback: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          if (isSqliteIoerr(err)) {
            throw new IoError(
              `SQLite I/O error during transaction callback: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          if (isSqliteCorrupt(err)) {
            throw new CorruptStoreError(
              `SQLite corruption during transaction callback: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
        }
        throw err;
      }

      // Step 4: Final pre-commit ownership check BEFORE revision bump & COMMIT (C3, E13).
      if (tx._isInvalidated() || !isDatabaseInTransaction(conn)) {
        tx._markInvalidated();
        throw new TransactionAbortedError(
          "SQLite terminated the write transaction before commit; zero changes committed.",
        );
      }
      tx._markClosed();

      // Step 5: Optional revision bump + COMMIT with mandatory F3 rollback on failure.
      try {
        if (bumpRevision) {
          const info = conn
            .prepare("UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;")
            .run();
          if (Number(info.changes) !== 1) {
            throw new CorruptStoreError(
              "fsqlite_revision row id=1 is missing during revision bump.",
            );
          }
        }
        conn.exec("COMMIT;");
        committed = true;
        entry.writeCounter += 1;
      } catch (err) {
        // F3: Immediately execute ROLLBACK if active (retiring connection if unconfirmed),
        // preserve and re-raise constraint errors distinctly, NEVER retry!
        rollbackOrRetire(entry);
        if (err instanceof CorruptStoreError) {
          throw err;
        }
        if (isSqliteError(err)) {
          if (isSqliteLocked(err)) {
            throw err;
          }
          if (isSqliteBusy(err)) {
            throw new WriteConflictError(
              `SQLite write conflict during commit: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          if (isSqliteIoerr(err)) {
            throw new IoError(
              `SQLite I/O error during commit: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          if (isSqliteCorrupt(err)) {
            throw new CorruptStoreError(
              `SQLite corruption during commit: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
        }
        throw err;
      }

      return result;
    } finally {
      if (tx !== null) {
        tx._markClosed();
      }
      if (!committed && !entry.retired) {
        rollbackOrRetire(entry);
      }
      entry.inCallback = false;
    }
  }

  writeRetryable<T>(fn: (tx: Tx) => T, options?: WriteRetryableOptions): T {
    this._checkHandleUsablePreLock();
    const maxRetries = options?.maxRetries ?? DEFAULT_WRITE_RETRY_MAX;
    if (!isExactInt(maxRetries) || maxRetries < 0) {
      throw new InvalidArgumentError(
        `maxRetries must be a non-negative integer, got ${String(maxRetries)}.`,
      );
    }

    let attempt = 0;
    while (true) {
      try {
        return this.write(fn, {
          bumpRevision: options?.bumpRevision,
          acquireDeadlineMs: options?.acquireDeadlineMs,
        });
      } catch (err) {
        if (!(err instanceof WriteConflictError) || attempt >= maxRetries) {
          throw err;
        }
        const capMs = Math.min(
          DEFAULT_WRITE_ACQUIRE_CAP_MS,
          DEFAULT_WRITE_ACQUIRE_BASE_MS * 2 ** Math.min(attempt, 10),
        );
        const sleepMs = Math.random() * capMs;
        attempt += 1;
        if (sleepMs > 0) {
          sleepSyncMs(sleepMs);
        }
      }
    }
  }

  // ------------------------------------------------------------------
  // Built-in fsqlite_revision counter and cachedProjection (A15, C7)
  // ------------------------------------------------------------------

  revision(): RevisionState {
    return this.read((rtx) => {
      const row = rtx.fetchone(
        "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;",
      );
      if (!row) {
        throw new CorruptStoreError("fsqlite_revision row id=1 is missing.");
      }
      const epoch = row[0];
      const rev = row[1];
      const vacState = row[2];
      if (!isValidUuidv4(epoch)) {
        throw new CorruptStoreError(`Invalid fsqlite_revision.epoch: ${JSON.stringify(epoch)}.`);
      }
      if (!isExactInt(rev) || rev < 0) {
        throw new CorruptStoreError(`Invalid fsqlite_revision.revision: ${JSON.stringify(rev)}.`);
      }
      if (!isExactInt(vacState) || (vacState !== 0 && vacState !== 1)) {
        throw new CorruptStoreError(
          `Invalid fsqlite_revision.vacuum_state: ${JSON.stringify(vacState)}.`,
        );
      }
      return Object.freeze({ epoch, revision: rev, vacuum_state: vacState });
    });
  }

  /**
   * Compute or return a cached projection keyed by `(key, epoch, revision)` in ONE read tx (`A15`).
   *
   * Whenever `vacuum_state !== 0`, completely bypasses both cache hits and cache fills (`C7`).
   */
  cachedProjection<T>(key: string, fn: (rtx: ReadTx) => T): T {
    if (typeof key !== "string" || key.length === 0) {
      throw new InvalidArgumentError("cachedProjection key must be a non-empty string.");
    }

    return this.read((rtx) => {
      const row = rtx.fetchone(
        "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;",
      );
      if (!row) {
        throw new CorruptStoreError("fsqlite_revision row id=1 is missing.");
      }
      const epoch = row[0];
      const rev = row[1];
      const vacState = row[2];
      if (!isValidUuidv4(epoch)) {
        throw new CorruptStoreError(`Invalid fsqlite_revision.epoch: ${JSON.stringify(epoch)}.`);
      }
      if (!isExactInt(rev) || rev < 0) {
        throw new CorruptStoreError(`Invalid fsqlite_revision.revision: ${JSON.stringify(rev)}.`);
      }
      if (!isExactInt(vacState) || (vacState !== 0 && vacState !== 1)) {
        throw new CorruptStoreError(
          `Invalid fsqlite_revision.vacuum_state: ${JSON.stringify(vacState)}.`,
        );
      }

      // C7: Bypass both reuse AND fill while vacuum_state != 0.
      if (vacState !== 0) {
        this._projectionCache.delete(key);
        return fn(rtx);
      }

      const cached = this._projectionCache.get(key);
      if (cached !== undefined && cached.epoch === epoch && cached.revision === rev) {
        return cached.value as T;
      }

      const value = fn(rtx);
      if (!rtx._isInvalidated() && rtx._isConnInTransaction()) {
        this._projectionCache.set(key, { epoch, revision: rev, value });
      }
      return value;
    });
  }

  // ------------------------------------------------------------------
  // Online compaction: compact({ vacuum = false }) (A15, A20, B7, C7)
  // ------------------------------------------------------------------

  compact(options?: CompactOptions): CompactResult {
    this._checkHandleUsablePreLock();
    const vacuum = options?.vacuum ?? false;
    if (typeof vacuum !== "boolean") {
      throw new InvalidArgumentError(`vacuum must be a boolean, got ${typeof vacuum}.`);
    }
    const lockTimeoutMs = options?.lockTimeoutMs ?? DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS;
    if (!isExactInt(lockTimeoutMs) || lockTimeoutMs < 0) {
      throw new InvalidArgumentError(
        `lockTimeoutMs must be a non-negative integer, got ${String(lockTimeoutMs)}.`,
      );
    }

    if (this.sharingScope === "process-memory") {
      return this._compactLocked({
        vacuum,
        inMemory: true,
        beforeVacuumHook: options?._beforeVacuumHook,
      });
    }

    const maintLock = new DirLock(path.join(this.effectivePath, "locks"), "maintenance", {
      localLocks: this._mount.localLocks,
      timeoutMs: lockTimeoutMs,
      purpose: "compact",
    });
    return maintLock.withLock(() =>
      this._compactLocked({
        vacuum,
        inMemory: false,
        beforeVacuumHook: options?._beforeVacuumHook,
      }),
    );
  }

  private _runTruncateCheckpoint(conn: DatabaseSync): CheckpointResult {
    const row = querySingleRow(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
    if (!row || row.length < 3) {
      throw new IoError("PRAGMA wal_checkpoint(TRUNCATE) returned no status tuple.");
    }
    const busy = Number(row[0]);
    const log = Number(row[1]);
    const checkpointed = Number(row[2]);
    if (busy < 0 || log < 0 || checkpointed < 0) {
      throw new CorruptStoreError(
        `Database is not in WAL mode during checkpoint: (${busy}, ${log}, ${checkpointed}).`,
      );
    }
    return new CheckpointResult({ busy, log, checkpointed });
  }

  private _compactLocked(options: {
    vacuum: boolean;
    inMemory: boolean;
    beforeVacuumHook?: () => void;
  }): CompactResult {
    const entry = this._ensureLiveEntry();
    this._acquireCallbackLock(entry);
    const conn = entry.conn;
    try {
      if (entry.retired) {
        throw new HandleOwnershipError("Store connection was retired before compact started.");
      }

      if (this.schemaVersion !== null) {
        const uv = readUserVersion(conn);
        if (uv > this.schemaVersion) {
          throw new NewerSchemaError(
            `Store PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${this.schemaVersion}).`,
            { user_version: uv, schema_version: this.schemaVersion },
          );
        }
      }

      // Step 2: PRAGMA optimize; STRICTLY BEFORE PRAGMA wal_checkpoint(TRUNCATE); (A20).
      try {
        conn.exec("PRAGMA optimize;");
      } catch (err) {
        if (isSqliteError(err) && isSqliteIoerr(err)) {
          throw new IoError(
            `SQLite I/O error during PRAGMA optimize: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw err;
      }
      const optimizeRan = true;

      // Step 3: PRAGMA wal_checkpoint(TRUNCATE); (B7).
      let checkpoint: CheckpointResult;
      if (options.inMemory) {
        checkpoint = new CheckpointResult({ busy: 0, log: 0, checkpointed: 0 });
      } else {
        try {
          checkpoint = this._runTruncateCheckpoint(conn);
        } catch (err) {
          if (isSqliteError(err) && isSqliteIoerr(err)) {
            throw new IoError(
              `SQLite I/O error during WAL checkpoint: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          throw err;
        }
      }

      const currentState = readRevisionState(conn);
      const shouldVacuum = options.vacuum || currentState.vacuum_state !== 0;
      let epochRotated = false;
      let finalVacState = currentState.vacuum_state;

      if (shouldVacuum) {
        // 4a: Crash-safe pre-VACUUM state (vacuum_state = 1, fresh epoch, revision + 1).
        try {
          conn.exec("BEGIN IMMEDIATE;");
          conn
            .prepare(
              "UPDATE fsqlite_revision " +
                "SET epoch = ?, revision = revision + 1, vacuum_state = 1 " +
                "WHERE id = 1;",
            )
            .run(newUuidv4());
          conn.exec("COMMIT;");
        } catch (err) {
          rollbackOrRetire(entry);
          if (isSqliteError(err)) {
            if (isSqliteBusy(err)) {
              throw new WriteConflictError(
                `Write conflict setting pre-VACUUM state: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            if (isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error setting pre-VACUUM state: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
          }
          throw err;
        }

        epochRotated = true;
        finalVacState = 1;
        this._projectionCache.clear();

        if (options.beforeVacuumHook) {
          options.beforeVacuumHook();
        }

        // 4b: Execute VACUUM; outside any transaction (if it fails, vacuum_state remains 1!).
        try {
          conn.exec("VACUUM;");
        } catch (err) {
          if (isSqliteError(err)) {
            if (isSqliteBusy(err)) {
              throw new WriteConflictError(
                `SQLite busy conflict during VACUUM (vacuum_state remains 1): ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            if (isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error during VACUUM (vacuum_state remains 1): ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
          }
          throw err;
        }

        // 4c: Post-VACUUM window-closing invalidation (vacuum_state = 0, second epoch, revision + 1).
        try {
          conn.exec("BEGIN IMMEDIATE;");
          conn
            .prepare(
              "UPDATE fsqlite_revision " +
                "SET epoch = ?, revision = revision + 1, vacuum_state = 0 " +
                "WHERE id = 1;",
            )
            .run(newUuidv4());
          conn.exec("COMMIT;");
        } catch (err) {
          rollbackOrRetire(entry);
          if (isSqliteError(err)) {
            if (isSqliteBusy(err)) {
              throw new WriteConflictError(
                `Write conflict resetting post-VACUUM state: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            if (isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error resetting post-VACUUM state: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
          }
          throw err;
        }

        finalVacState = 0;
        this._projectionCache.clear();

        // 4d: Second TRUNCATE checkpoint reclaiming WAL frames generated by VACUUM.
        if (!options.inMemory) {
          try {
            checkpoint = this._runTruncateCheckpoint(conn);
          } catch (err) {
            if (isSqliteError(err) && isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error during post-VACUUM WAL checkpoint: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            throw err;
          }
        }
      }

      // Measure file sizes via statSync ONLY (NEVER raw open/close on live data.sqlite!).
      let dbBytes = 0;
      let walBytes = 0;
      if (!options.inMemory) {
        try {
          dbBytes = fs.statSync(entry.dbPath).size;
        } catch (err) {
          throw IoError.fromNodeError(err, `Failed to stat ${entry.dbPath} after compact`);
        }
        const walPath = `${entry.dbPath}-wal`;
        try {
          walBytes = fs.statSync(walPath).size;
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw IoError.fromNodeError(err, `Failed to stat ${walPath} after compact`);
          }
          walBytes = 0;
        }
      }

      const checkpointComplete =
        checkpoint.busy === 0 && checkpoint.checkpointed === checkpoint.log;
      return new CompactResult({
        vacuum: shouldVacuum,
        optimize_ran: optimizeRan,
        checkpoint,
        checkpoint_complete: checkpointComplete,
        db_bytes: dbBytes,
        wal_bytes: walBytes,
        epoch_rotated: epochRotated,
        vacuum_state: finalVacState,
      });
    } finally {
      entry.inCallback = false;
    }
  }

  // ------------------------------------------------------------------
  // Read-only guest view on this store (A3)
  // ------------------------------------------------------------------

  readOnlyGuest<T>(fn: (rtx: ReadTx) => T, options?: { frozen?: boolean }): T {
    this._checkHandleUsablePreLock();
    if (this.sharingScope === "process-memory") {
      return this.read(fn);
    }
    return readOnlyGuest(this.effectivePath, fn, {
      frozen: options?.frozen ?? false,
      schemaVersion: this.schemaVersion,
      busyTimeoutMs: this._busyTimeoutMs,
      mountResolver: this._mountResolver,
      sqliteVersionOverride: this._sqliteVersionOverride,
      attestedBackport: this._attestedBackport,
    });
  }

  // ------------------------------------------------------------------
  // Atomic database-only immutable export: seal(dest) (A5, A10, A13)
  // ------------------------------------------------------------------

  seal(dest: string, options?: SealOptions): SealResult {
    this._checkHandleUsablePreLock();
    const doSyncFile = options?.syncFileFn ?? defaultSyncFile;
    const doSyncDir = options?.syncDirFn ?? defaultSyncDir;
    const destPath = path.resolve(dest);

    // Reject existing dest via lstatSync (catches dangling symlinks too!).
    let destExists = false;
    try {
      fs.lstatSync(destPath);
      destExists = true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(err, `Failed to inspect seal destination ${destPath}`);
      }
    }
    if (destExists) {
      throw new InvalidArgumentError(`Seal destination already exists: ${destPath}`);
    }

    const destParent = path.dirname(destPath);
    let parentSt: fs.Stats;
    try {
      parentSt = fs.statSync(destParent);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new InvalidArgumentError(
          `Seal destination parent directory does not exist: ${destParent}`,
        );
      }
      throw IoError.fromNodeError(err, `Failed to inspect seal destination parent ${destParent}`);
    }
    if (!parentSt.isDirectory()) {
      throw new InvalidArgumentError(`Seal destination parent is not a directory: ${destParent}`);
    }

    // Verify dest does not resolve inside storeDir (walk EVERY ancestor up to '/').
    const forbiddenInodes = new Set<string>();
    if (this.sharingScope !== "process-memory") {
      try {
        const effSt = fs.statSync(fs.realpathSync(this.effectivePath), { bigint: true });
        forbiddenInodes.add(makeInodeKey(effSt.dev, effSt.ino));
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to stat store directory ${this.effectivePath}`);
      }
      if (this.path !== this.effectivePath) {
        try {
          const reqSt = fs.statSync(fs.realpathSync(this.path), { bigint: true });
          forbiddenInodes.add(makeInodeKey(reqSt.dev, reqSt.ino));
        } catch {
          // Requested path may be unmounted/relocated.
        }
      }
    }

    if (forbiddenInodes.size > 0) {
      let cur: string;
      try {
        cur = fs.realpathSync(destParent);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to resolve realpath of ${destParent}`);
      }
      while (true) {
        let curSt: fs.BigIntStats;
        try {
          curSt = fs.statSync(cur, { bigint: true });
        } catch (err) {
          throw IoError.fromNodeError(err, `Failed to stat ancestor ${cur}`);
        }
        if (forbiddenInodes.has(makeInodeKey(curSt.dev, curSt.ino))) {
          throw new InvalidArgumentError(
            `Seal destination ${destPath} resolves inside store directory ${this.effectivePath}.`,
          );
        }
        const parent = path.dirname(cur);
        if (parent === cur) {
          break;
        }
        cur = parent;
      }
    }

    const entry = this._ensureLiveEntry();
    this._acquireCallbackLock(entry);
    const conn = entry.conn;
    let stagingDir: string | null = null;
    let stagedFile: string | null = null;
    let linked = false;

    try {
      if (entry.retired) {
        throw new HandleOwnershipError("Store connection was retired before seal started.");
      }

      const sourceUv = readUserVersion(conn);
      if (this.schemaVersion !== null && sourceUv > this.schemaVersion) {
        throw new NewerSchemaError(
          `Store PRAGMA user_version (${sourceUv}) exceeds handle schema_version ceiling (${this.schemaVersion}).`,
          { user_version: sourceUv, schema_version: this.schemaVersion },
        );
      }

      // Create owner-only 0700 sibling staging directory and pre-create 0600 file.
      stagingDir = path.join(destParent, `.fsqlite-seal-${newUuidv4()}`);
      try {
        fs.mkdirSync(stagingDir, { mode: 0o700 });
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to create seal staging directory ${stagingDir}`);
      }

      stagedFile = path.join(stagingDir, "sealed.sqlite");
      const openFlags =
        fs.constants.O_CREAT |
        fs.constants.O_EXCL |
        fs.constants.O_WRONLY |
        (fs.constants.O_NOFOLLOW ?? 0);
      try {
        const fd = fs.openSync(stagedFile, openFlags, 0o600);
        fs.closeSync(fd);
      } catch (err) {
        throw IoError.fromNodeError(
          err,
          `Failed to pre-create 0600 staged seal file ${stagedFile}`,
        );
      }

      try {
        conn.prepare("VACUUM INTO ?;").run(stagedFile);
      } catch (err) {
        if (isSqliteError(err)) {
          if (isSqliteBusy(err)) {
            throw new WriteConflictError(
              `SQLite busy conflict during seal VACUUM INTO: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          throw new IoError(
            `VACUUM INTO failed during seal(): ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw err;
      }

      try {
        fs.chmodSync(stagedFile, 0o600);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to enforce 0600 permissions on ${stagedFile}`);
      }

      // Verify standalone DELETE-journal export integrity, metadata, and FK check.
      const verifyUri = toSqliteFileUri(stagedFile, "mode=ro");
      const vconn = openSqliteDatabase(verifyUri, { readOnly: true });
      let fkViolations = 0;
      try {
        const jmRow = querySingleRow(vconn, "PRAGMA journal_mode;");
        const jm =
          jmRow && jmRow[0] !== null && jmRow[0] !== undefined
            ? String(jmRow[0]).toLowerCase()
            : "";
        if (jm !== "delete") {
          throw new CorruptStoreError(
            `Sealed export expected journal_mode='delete', got ${JSON.stringify(jm)}.`,
          );
        }
        const appRow = querySingleRow(vconn, "PRAGMA application_id;");
        if (!appRow || !isExactInt(appRow[0]) || appRow[0] !== APP_ID) {
          throw new CorruptStoreError(
            `Sealed export application_id mismatch: got ${JSON.stringify(appRow?.[0] ?? null)}.`,
          );
        }
        const exportUv = readUserVersion(vconn);
        if (exportUv !== sourceUv) {
          throw new CorruptStoreError(
            `Sealed export user_version ${exportUv} disagrees with source ${sourceUv}.`,
          );
        }
        const qcRows = queryAllRows(vconn, "PRAGMA quick_check;");
        if (qcRows.length !== 1 || qcRows[0]?.length !== 1 || qcRows[0][0] !== "ok") {
          throw new CorruptStoreError(
            `Sealed export PRAGMA quick_check failed: ${JSON.stringify(qcRows)}.`,
          );
        }
        const fkRows = queryAllRows(vconn, "PRAGMA foreign_key_check;");
        fkViolations = fkRows.length;
      } catch (err) {
        if (err instanceof CorruptStoreError || err instanceof IoError) {
          throw err;
        }
        if (isSqliteError(err)) {
          throw new IoError(
            `Failed verifying sealed export ${stagedFile}: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw err;
      } finally {
        try {
          if (vconn.isOpen) {
            vconn.close();
          }
        } catch {
          // Suppress close error.
        }
      }

      doSyncFile(stagedFile);

      // Create-only publication via link() (never overwriting an existing dest).
      try {
        fs.linkSync(stagedFile, destPath);
        linked = true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST") {
          throw new InvalidArgumentError(`Seal destination already exists: ${destPath}`);
        }
        throw IoError.fromNodeError(
          err,
          `Failed to publish sealed export via link(${stagedFile}, ${destPath})`,
        );
      }

      // F9: syncDir(destParent) strictly BEFORE unlinking staged temp file!
      doSyncDir(destParent);

      try {
        fs.unlinkSync(stagedFile);
        stagedFile = null;
        fs.rmdirSync(stagingDir);
        stagingDir = null;
      } catch (err) {
        throw IoError.fromNodeError(err, "Failed to remove seal staging directory after publish");
      }

      doSyncDir(destParent);

      let exportedBytes: number;
      try {
        exportedBytes = fs.statSync(destPath).size;
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to stat sealed export ${destPath}`);
      }

      const hasExternalBlobs = this.descriptor.blobs_mode === "cas";
      const warnings: readonly string[] = hasExternalBlobs
        ? [
            "Database-only export: this store uses blobs_mode='cas' and external " +
              "content-addressed blobs under blobs/cas/ are NOT bundled in the sealed file; " +
              "archive blobs/cas/ separately.",
          ]
        : [];

      return new SealResult({
        dest: destPath,
        export_scope: "database-only",
        has_external_blobs: hasExternalBlobs,
        bytes: exportedBytes,
        foreign_key_violations: fkViolations,
        warnings,
      });
    } finally {
      if (!linked) {
        if (stagedFile !== null) {
          try {
            fs.unlinkSync(stagedFile);
          } catch {
            // Best-effort cleanup.
          }
        }
        if (stagingDir !== null) {
          try {
            fs.rmdirSync(stagingDir);
          } catch {
            // Best-effort cleanup.
          }
        }
      }
      entry.inCallback = false;
    }
  }

  // ------------------------------------------------------------------
  // Handle teardown
  // ------------------------------------------------------------------

  close(): void {
    if (process.pid !== this._creatorPid) {
      throw new HandleOwnershipError(
        "LocalStore.close() cannot be called in a forked child process.",
        { creator_pid: this._creatorPid, current_pid: process.pid },
      );
    }
    checkProcessNotForked();
    if (this._closed) {
      return;
    }
    if (this._entry.inCallback) {
      throw new HandleOwnershipError(
        "Cannot close LocalStore handle from inside an active transaction callback.",
      );
    }
    this._closed = true;
    this._projectionCache.clear();
    releaseRegistryEntry(this._entry);
  }

  [Symbol.dispose](): void {
    this.close();
  }
}

// ---------------------------------------------------------------------------
// Public WAL store initialization, open, and guest read entry points
// ---------------------------------------------------------------------------

export interface InitWalStoreOptions {
  durability?: StoreDurability | string;
  blobsMode?: StoreBlobsMode | string;
  schemaVersion?: number | null;
  allowPrivateFallback?: boolean;
  allowMemoryFallback?: boolean;
  existOk?: boolean;
  busyTimeoutMs?: number;
  initLockTimeoutMs?: number;
  writeAcquireDeadlineMs?: number;
  env?: Readonly<Record<string, string | undefined>>;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
  syncFileFn?: (filePath: string) => void;
  syncDirFn?: (dirPath: string) => void;
  linkFn?: (existingPath: string, newPath: string) => void;
}

export interface OpenWalStoreOptions {
  schemaVersion?: number | null;
  busyTimeoutMs?: number;
  writeAcquireDeadlineMs?: number;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
}

function adoptPublishedStoreForInit(
  requestedPath: string,
  effectiveDir: string,
  options: {
    relocated: boolean;
    sharingScope: SharingScope;
    durability: StoreDurability;
    blobsMode: StoreBlobsMode;
    schemaVersion: number | null;
    existOk: boolean;
    busyTimeoutMs: number;
    effectiveMount: MountInfo;
    mountResolver?: (targetPath: string) => MountInfo;
    sqliteVersionOverride: readonly number[] | null;
    attestedBackport: boolean;
    writeAcquireDeadlineMs: number;
    syncDirFn: (dirPath: string) => void;
  },
): LocalStore {
  if (!options.existOk) {
    throw new StoreAlreadyExistsError(`Store already exists at ${effectiveDir}.`);
  }

  const descriptor = readStoreDescriptor(effectiveDir);
  if (
    descriptor.engine !== "wal" ||
    descriptor.durability !== options.durability ||
    descriptor.blobs_mode !== options.blobsMode ||
    descriptor.app_id !== APP_ID
  ) {
    throw new StoreConfigConflictError(
      "Requested options conflict with existing fsqlite.json descriptor " +
        `(existing: engine=${JSON.stringify(descriptor.engine)}, durability=${JSON.stringify(descriptor.durability)}, ` +
        `blobs_mode=${JSON.stringify(descriptor.blobs_mode)}; requested: engine='wal', ` +
        `durability=${JSON.stringify(options.durability)}, blobs_mode=${JSON.stringify(options.blobsMode)}).`,
    );
  }

  const { entry, mount: resolvedMount } = openOrReuseRegistryEntry(effectiveDir, {
    descriptor,
    schemaVersion: options.schemaVersion,
    busyTimeoutMs: options.busyTimeoutMs,
    mountInfo: options.effectiveMount,
    mountResolver: options.mountResolver,
    sqliteVersionOverride: options.sqliteVersionOverride,
    attestedBackport: options.attestedBackport,
  });

  try {
    // C4/D2: Mandatory adoption directory durability barrier BEFORE returning success!
    options.syncDirFn(effectiveDir);
  } catch (err) {
    releaseRegistryEntry(entry);
    throw err;
  }

  return new LocalStore({
    path: requestedPath,
    effectivePath: effectiveDir,
    relocated: options.relocated,
    sharingScope: options.sharingScope,
    descriptor,
    mount: resolvedMount,
    entry,
    schemaVersion: options.schemaVersion,
    busyTimeoutMs: options.busyTimeoutMs,
    mountResolver: options.mountResolver,
    sqliteVersionOverride: options.sqliteVersionOverride,
    attestedBackport: options.attestedBackport,
    writeAcquireDeadlineMs: options.writeAcquireDeadlineMs,
  });
}

function adoptInitIntent(
  storeDir: string,
  options: {
    durability: StoreDurability;
    blobsMode: StoreBlobsMode;
    schemaVersion: number | null;
    existOk: boolean;
    syncDirFn: (dirPath: string) => void;
  },
): InitIntent {
  const intentPath = path.join(storeDir, "init.intent.json");
  let raw: Buffer;
  try {
    raw = readBoundedRegularFile(intentPath, MAX_INTENT_BYTES);
  } catch (err) {
    if (err instanceof NonRegularFileError || err instanceof StrictJsonError) {
      throw new CorruptStoreError(`Invalid init.intent.json at ${intentPath}: ${err.message}`);
    }
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new CorruptStoreError(`Missing init.intent.json during adoption at ${intentPath}`);
    }
    throw err;
  }

  const intent = parseInitIntentBytes(raw);
  if (!options.existOk) {
    throw new StoreAlreadyExistsError(
      `Store initialization is already in progress at ${storeDir} (init.intent.json present).`,
    );
  }

  if (
    intent.engine !== "wal" ||
    intent.durability !== options.durability ||
    intent.blobs_mode !== options.blobsMode ||
    intent.app_id !== APP_ID ||
    intent.schema_version !== options.schemaVersion
  ) {
    throw new StoreConfigConflictError(
      "Requested options conflict with existing init.intent.json " +
        `(intent: engine=${JSON.stringify(intent.engine)}, durability=${JSON.stringify(intent.durability)}, ` +
        `blobs_mode=${JSON.stringify(intent.blobs_mode)}, schema_version=${String(intent.schema_version)}; ` +
        `requested: engine='wal', durability=${JSON.stringify(options.durability)}, ` +
        `blobs_mode=${JSON.stringify(options.blobsMode)}, schema_version=${String(options.schemaVersion)}).`,
    );
  }

  // E3: Mandatory syncDir(<storeDir>) BEFORE creating or modifying any shared payload!
  options.syncDirFn(storeDir);
  return intent;
}

function loadOrPublishInitIntent(
  storeDir: string,
  options: {
    durability: StoreDurability;
    blobsMode: StoreBlobsMode;
    schemaVersion: number | null;
    existOk: boolean;
    syncDirFn: (dirPath: string) => void;
    linkFn?: (existingPath: string, newPath: string) => void;
  },
): InitIntent {
  const intentPath = path.join(storeDir, "init.intent.json");
  if (pathLexists(intentPath)) {
    return adoptInitIntent(storeDir, options);
  }

  if (hasOrphanedBaselineArtifacts(storeDir)) {
    if (!options.existOk) {
      throw new StoreAlreadyExistsError(
        `Pre-existing baseline artifacts found in ${storeDir} without fsqlite.json.`,
      );
    }
    throw new CorruptStoreError(
      `Orphaned baseline artifacts found in ${storeDir} without fsqlite.json or init.intent.json.`,
    );
  }

  const freshIntent = new InitIntent({
    format: FORMAT_VERSION,
    store_id: newUuidv4(),
    engine: "wal",
    durability: options.durability,
    blobs_mode: options.blobsMode,
    app_id: APP_ID,
    schema_version: options.schemaVersion,
    attempt_id: newUuidv4(),
    created_at: utcNowIso(),
  });

  const intentBytes = canonicalJsonBytes(freshIntent.toDict());
  const { published } = canonicalPublishCreateOnly(storeDir, "init.intent.json", intentBytes, {
    tempPrefix: "init.intent.json.tmp",
    mode: 0o600,
    unlinkTmpOnEexist: true,
    syncDirFn: options.syncDirFn,
    linkFn: options.linkFn,
  });

  if (published) {
    return freshIntent;
  }
  return adoptInitIntent(storeDir, options);
}

/**
 * Initialize (or compatibly adopt when `existOk: true`) an f2.0 `wal` store.
 */
export function initWalStore(storePath: string, options?: InitWalStoreOptions): LocalStore {
  checkProcessNotForked();

  const durabilityInput = options?.durability ?? "authoritative";
  const blobsModeInput = options?.blobsMode ?? "none";
  const schemaVersion = options?.schemaVersion === undefined ? 0 : options.schemaVersion;
  const allowPrivateFallback = options?.allowPrivateFallback ?? false;
  const allowMemoryFallback = options?.allowMemoryFallback ?? false;
  const existOk = options?.existOk ?? false;
  const busyTimeoutMs = options?.busyTimeoutMs ?? DEFAULT_BUSY_TIMEOUT_MS;
  const initLockTimeoutMs = options?.initLockTimeoutMs ?? DEFAULT_INIT_LOCK_TIMEOUT_MS;
  const writeAcquireDeadlineMs =
    options?.writeAcquireDeadlineMs ?? DEFAULT_WRITE_ACQUIRE_DEADLINE_MS;
  const sqliteVersionOverride = options?.sqliteVersionOverride ?? null;
  const attestedBackport = options?.attestedBackport ?? false;
  const doSyncFile = options?.syncFileFn ?? defaultSyncFile;
  const doSyncDir = options?.syncDirFn ?? defaultSyncDir;
  const linkFn = options?.linkFn;
  const mountResolver = options?.mountResolver;

  // Pre-step option validation BEFORE touching disk (E12, A14).
  const { durability, blobsMode } = validateInitOptions({
    durability: durabilityInput,
    blobsMode: blobsModeInput,
    schemaVersion,
    busyTimeoutMs,
  });
  checkSqliteVersion(sqliteVersionOverride, { attestedBackport });

  const resolveFn = mountResolver ?? ((p: string) => resolveMount(p));
  const reqMount = resolveFn(storePath);
  const action = mountAdmissionAction(reqMount, { engine: "wal", durability });

  if (action === "refuse") {
    throw new NonLocalMountError(
      `Mount ${JSON.stringify(reqMount.mountPoint)} (fstype=${JSON.stringify(reqMount.fstype)}, ` +
        `local_locks=${reqMount.localLocks}, persistent=${reqMount.persistent}) ` +
        `cannot admit wal store with durability=${JSON.stringify(durability)}.`,
    );
  }

  let effectiveDir: string;
  let effectiveMount: MountInfo;
  let relocated: boolean;
  let sharingScope: SharingScope;

  if (action === "relocate") {
    const reloc = resolveRelocation(storePath, reqMount, {
      engine: "wal",
      durability,
      allowPrivateFallback,
      allowMemoryFallback,
      env: options?.env,
      mountResolver: resolveFn,
      createDirs: true,
    });
    if (reloc.sharingScope === "process-memory") {
      return openMemoryCacheStore({
        requestedPath: storePath,
        mountInfo: reqMount,
        blobsMode,
        schemaVersion,
        busyTimeoutMs,
        writeAcquireDeadlineMs,
      });
    }
    effectiveDir = reloc.effectivePath;
    effectiveMount = resolveFn(effectiveDir);
    relocated = reloc.relocated;
    sharingScope = reloc.sharingScope;
  } else {
    effectiveDir = storePath;
    effectiveMount = reqMount;
    relocated = false;
    sharingScope = "shared-local";
  }

  // Step 1: Fast pre-check for existing fsqlite.json before taking init lock.
  const descPath = path.join(effectiveDir, "fsqlite.json");
  if (pathLexists(descPath)) {
    return adoptPublishedStoreForInit(storePath, effectiveDir, {
      relocated,
      sharingScope,
      durability,
      blobsMode,
      schemaVersion,
      existOk,
      busyTimeoutMs,
      effectiveMount,
      mountResolver,
      sqliteVersionOverride,
      attestedBackport,
      writeAcquireDeadlineMs,
      syncDirFn: doSyncDir,
    });
  }

  // Step 2: Ensure <storeDir> (0700) and acquire advisory locks/init.lock/.
  ensureDirTree0700(effectiveDir, doSyncDir);
  const initLock = new DirLock(path.join(effectiveDir, "locks"), "init", {
    localLocks: effectiveMount.localLocks,
    timeoutMs: initLockTimeoutMs,
    purpose: "init",
    syncDirFn: doSyncDir,
  });

  let adoptedAfterLock = false;
  initLock.withLock(() => {
    // B2: Mandatory immediate post-lock re-check of fsqlite.json.
    if (pathLexists(descPath)) {
      adoptedAfterLock = true;
      return;
    }

    const intent = loadOrPublishInitIntent(effectiveDir, {
      durability,
      blobsMode,
      schemaVersion,
      existOk,
      syncDirFn: doSyncDir,
      linkFn,
    });

    // Step 4: Pre-create blobs/ directories (B5) and publish/adopt data.sqlite (F9).
    precreateBlobDirs(effectiveDir, intent.blobs_mode, doSyncDir);

    const dataPath = path.join(effectiveDir, "data.sqlite");
    if (pathLexists(dataPath)) {
      adoptExistingWalDatabase(dataPath, {
        intent,
        durability,
        syncFileFn: doSyncFile,
        syncDirFn: doSyncDir,
      });
    } else {
      const tmpDbPath = path.join(effectiveDir, `data.sqlite.tmp.${newUuidv4()}`);
      createStagedWalDatabase(tmpDbPath, intent, durability);
      doSyncFile(tmpDbPath);

      const doLink = linkFn ?? fs.linkSync;
      let linkedDb = false;
      try {
        doLink(tmpDbPath, dataPath);
        linkedDb = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "EEXIST") {
          try {
            fs.unlinkSync(tmpDbPath);
          } catch (unlinkErr) {
            if ((unlinkErr as NodeJS.ErrnoException).code !== "ENOENT") {
              throw IoError.fromNodeError(unlinkErr, `Failed to unlink ${tmpDbPath} after EEXIST`);
            }
          }
          if (pathLexists(descPath)) {
            adoptedAfterLock = true;
          } else if (!existOk) {
            throw new StoreAlreadyExistsError(
              `Concurrent initializer already published data.sqlite at ${effectiveDir}.`,
            );
          } else {
            adoptExistingWalDatabase(dataPath, {
              intent,
              durability,
              syncFileFn: doSyncFile,
              syncDirFn: doSyncDir,
            });
          }
        } else {
          if (typeof code === "string" && LINK_UNSUPPORTED_CODES.has(code)) {
            try {
              fs.unlinkSync(tmpDbPath);
            } catch {
              // Best-effort cleanup.
            }
          }
          throw IoError.fromNodeError(err, `Create-only link(${tmpDbPath}, ${dataPath}) failed`);
        }
      }

      if (linkedDb) {
        // F9: syncDir(<storeDir>) STRICTLY BEFORE unlinking tmpDbPath!
        doSyncDir(effectiveDir);
        try {
          fs.unlinkSync(tmpDbPath);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw IoError.fromNodeError(err, `Failed to unlink ${tmpDbPath} after durable publish`);
          }
        }
      }
    }

    // Step 5: Publish fsqlite.json strictly LAST via create-only link() (F9).
    if (!adoptedAfterLock) {
      const descriptor = new StoreDescriptor({
        format: FORMAT_VERSION,
        store_id: intent.store_id,
        engine: "wal",
        durability: intent.durability,
        blobs_mode: intent.blobs_mode,
        app_id: APP_ID,
        created_at: intent.created_at,
      });
      const descBytes = canonicalJsonBytes(descriptor.toDict());
      const { published } = canonicalPublishCreateOnly(effectiveDir, "fsqlite.json", descBytes, {
        tempPrefix: "fsqlite.json.tmp",
        mode: 0o600,
        unlinkTmpOnEexist: true,
        syncDirFn: doSyncDir,
        linkFn,
      });

      const intentPath = path.join(effectiveDir, "init.intent.json");
      if (published) {
        try {
          fs.unlinkSync(intentPath);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw IoError.fromNodeError(err, `Failed to unlink ${intentPath}`);
          }
        }
        doSyncDir(effectiveDir);
      } else {
        // EEXIST racing winner: sync winning fsqlite.json, verify, then clean intent.
        doSyncDir(effectiveDir);
        readStoreDescriptor(effectiveDir);
        try {
          fs.unlinkSync(intentPath);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw IoError.fromNodeError(err, `Failed to unlink ${intentPath}`);
          }
        }
        doSyncDir(effectiveDir);
        adoptedAfterLock = true;
      }
    }
  });

  if (adoptedAfterLock) {
    return adoptPublishedStoreForInit(storePath, effectiveDir, {
      relocated,
      sharingScope,
      durability,
      blobsMode,
      schemaVersion,
      existOk,
      busyTimeoutMs,
      effectiveMount,
      mountResolver,
      sqliteVersionOverride,
      attestedBackport,
      writeAcquireDeadlineMs,
      syncDirFn: doSyncDir,
    });
  }

  const finalDescriptor = readStoreDescriptor(effectiveDir);
  const { entry, mount: resolvedMount } = openOrReuseRegistryEntry(effectiveDir, {
    descriptor: finalDescriptor,
    schemaVersion,
    busyTimeoutMs,
    mountInfo: effectiveMount,
    mountResolver,
    sqliteVersionOverride,
    attestedBackport,
  });

  return new LocalStore({
    path: storePath,
    effectivePath: effectiveDir,
    relocated,
    sharingScope,
    descriptor: finalDescriptor,
    mount: resolvedMount,
    entry,
    schemaVersion,
    busyTimeoutMs,
    mountResolver,
    sqliteVersionOverride,
    attestedBackport,
    writeAcquireDeadlineMs,
  });
}

/**
 * Open an existing f2.0 `wal` store without upgrading format or caller schema.
 */
export function openWalStore(storePath: string, options?: OpenWalStoreOptions): LocalStore {
  checkProcessNotForked();
  const schemaVersion = options?.schemaVersion ?? null;
  const busyTimeoutMs = options?.busyTimeoutMs ?? DEFAULT_BUSY_TIMEOUT_MS;
  const writeAcquireDeadlineMs =
    options?.writeAcquireDeadlineMs ?? DEFAULT_WRITE_ACQUIRE_DEADLINE_MS;
  const sqliteVersionOverride = options?.sqliteVersionOverride ?? null;
  const attestedBackport = options?.attestedBackport ?? false;

  if (
    schemaVersion !== null &&
    (!isExactInt(schemaVersion) || schemaVersion < INT32_MIN || schemaVersion > INT32_MAX)
  ) {
    throw new InvalidArgumentError(
      `schemaVersion must be a 32-bit signed integer or null, got ${String(schemaVersion)}.`,
    );
  }
  if (!isExactInt(busyTimeoutMs) || busyTimeoutMs < 0) {
    throw new InvalidArgumentError(
      `busyTimeoutMs must be a non-negative integer, got ${String(busyTimeoutMs)}.`,
    );
  }

  const descriptor = readStoreDescriptor(storePath);
  if (descriptor.engine !== "wal") {
    throw new StoreConfigConflictError(
      `Expected wal store at ${storePath}, found engine=${JSON.stringify(descriptor.engine)}.`,
    );
  }

  const { entry, mount: resolvedMount } = openOrReuseRegistryEntry(storePath, {
    descriptor,
    schemaVersion,
    busyTimeoutMs,
    mountInfo: null,
    mountResolver: options?.mountResolver,
    sqliteVersionOverride,
    attestedBackport,
  });

  return new LocalStore({
    path: storePath,
    effectivePath: storePath,
    relocated: false,
    sharingScope: "shared-local",
    descriptor,
    mount: resolvedMount,
    entry,
    schemaVersion,
    busyTimeoutMs,
    mountResolver: options?.mountResolver,
    sqliteVersionOverride,
    attestedBackport,
    writeAcquireDeadlineMs,
  });
}

/**
 * Idempotently open or create an f2.0 `wal` store (`initWalStore(..., { existOk: true })`).
 */
export function openOrCreateWalStore(
  storePath: string,
  options?: Omit<InitWalStoreOptions, "existOk">,
): LocalStore {
  return initWalStore(storePath, { ...options, existOk: true });
}

/**
 * Execute a strictly read-only guest callback `fn(rtx)` against `targetPath` (`A3`).
 *
 * - Uses `mode=ro&immutable=1` strictly when `frozen === true`.
 * - On a live WAL store (`frozen === false`), uses SQLite-coordinated `mode=ro` transactions
 *   and fails closed with `GuestReadRequiresExportError` if coordinated WAL reads are unavailable
 *   (e.g. `0555` directory where `-shm` cannot be created/mapped).
 */
export function readOnlyGuest<T>(
  targetPath: string,
  fn: (rtx: ReadTx) => T,
  options?: ReadOnlyGuestOptions,
): T {
  checkProcessNotForked();
  const frozen = options?.frozen ?? false;
  if (typeof frozen !== "boolean") {
    throw new InvalidArgumentError(`frozen must be a boolean, got ${typeof frozen}.`);
  }
  const schemaVersion = options?.schemaVersion ?? null;
  if (
    schemaVersion !== null &&
    (!isExactInt(schemaVersion) || schemaVersion < INT32_MIN || schemaVersion > INT32_MAX)
  ) {
    throw new InvalidArgumentError(
      `schemaVersion must be a 32-bit signed integer or null, got ${String(schemaVersion)}.`,
    );
  }
  const busyTimeoutMs = options?.busyTimeoutMs ?? DEFAULT_BUSY_TIMEOUT_MS;
  if (!isExactInt(busyTimeoutMs) || busyTimeoutMs < 0) {
    throw new InvalidArgumentError(
      `busyTimeoutMs must be a non-negative integer, got ${String(busyTimeoutMs)}.`,
    );
  }

  checkSqliteVersion(options?.sqliteVersionOverride, {
    attestedBackport: options?.attestedBackport ?? false,
  });

  let st: fs.Stats;
  try {
    st = fs.statSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new NotAStoreError(`Target path does not exist: ${targetPath}`);
    }
    throw IoError.fromNodeError(err, `Failed to inspect ${targetPath}`);
  }

  let descriptor: StoreDescriptor | null = null;
  let dbPath: string;
  if (st.isDirectory()) {
    descriptor = readStoreDescriptor(targetPath);
    if (descriptor.engine !== "wal") {
      throw new StoreConfigConflictError(
        `Expected wal store at ${targetPath}, found engine=${JSON.stringify(descriptor.engine)}.`,
      );
    }
    dbPath = path.join(targetPath, "data.sqlite");
    let dbSt: fs.Stats;
    try {
      dbSt = fs.lstatSync(dbPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new CorruptStoreError(`WAL store missing required data.sqlite: ${dbPath}`);
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${dbPath}`);
    }
    if (dbSt.isSymbolicLink() || !dbSt.isFile()) {
      throw new CorruptStoreError(`WAL data.sqlite is not a regular file: ${dbPath}`);
    }

    if (!frozen) {
      const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
      const mountInfo = resolveFn(targetPath);
      if (!admitMount(mountInfo, { engine: "wal", durability: descriptor.durability })) {
        throw new NonLocalMountError(
          `Mount ${JSON.stringify(mountInfo.mountPoint)} (fstype=${JSON.stringify(mountInfo.fstype)}) ` +
            "cannot admit live WAL guest read.",
        );
      }
    }
  } else if (st.isFile()) {
    if (!frozen) {
      throw new NotAStoreError(
        `Live WAL guest reads require a store directory (pass { frozen: true } for a sealed file): ${targetPath}`,
      );
    }
    dbPath = targetPath;
  } else {
    throw new NotAStoreError(
      `Target path is neither a store directory nor a frozen file: ${targetPath}`,
    );
  }

  const resolvedDb = fs.realpathSync(dbPath);
  const uri = toSqliteFileUri(resolvedDb, frozen ? "mode=ro&immutable=1" : "mode=ro");

  let conn: DatabaseSync | null = null;
  let rtx: ReadTx | null = null;
  try {
    try {
      conn = openSqliteDatabase(uri, { readOnly: true });
      conn.exec(`PRAGMA busy_timeout = ${busyTimeoutMs};`);
      conn.exec("PRAGMA query_only = ON;");
      conn.exec("BEGIN DEFERRED;");
      if (descriptor !== null) {
        verifyWalDatabaseMetadata(conn, {
          expectedStoreId: descriptor.store_id,
          expectedBlobsMode: descriptor.blobs_mode,
          expectedSchemaVersion: schemaVersion,
        });
      } else if (schemaVersion !== null) {
        const uv = readUserVersion(conn);
        if (uv > schemaVersion) {
          throw new NewerSchemaError(
            `Frozen export PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${schemaVersion}).`,
            { user_version: uv, schema_version: schemaVersion },
          );
        }
      }
    } catch (err) {
      if (
        err instanceof GuestReadRequiresExportError ||
        err instanceof NewerSchemaError ||
        err instanceof CorruptStoreError ||
        err instanceof IoError ||
        err instanceof UnsupportedFormatError ||
        err instanceof InvalidDescriptorError
      ) {
        throw err;
      }
      if (isSqliteError(err)) {
        if (!frozen && isGuestCoordinationUnavailable(err)) {
          throw new GuestReadRequiresExportError(
            `Coordinated SQLite WAL read is unavailable on this read-only store; ` +
              `produce a frozen export via seal(dest) first (${err.message}).`,
            sqliteErrorDetails(err),
          );
        }
        if (isSqliteCorrupt(err)) {
          throw new CorruptStoreError(
            `SQLite corruption detected opening guest read: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw new IoError(
          `Failed to open SQLite read-only guest connection: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw err;
    }

    rtx = new ReadTx(conn);
    const result = fn(rtx);
    if (rtx._isInvalidated() || !isDatabaseInTransaction(conn)) {
      rtx._markInvalidated();
      throw new TransactionAbortedError(
        "SQLite terminated the guest read transaction before callback returned.",
      );
    }
    return result;
  } finally {
    if (rtx !== null) {
      rtx._markClosed();
    }
    if (conn !== null) {
      try {
        if (conn.isOpen && isDatabaseInTransaction(conn)) {
          conn.exec("ROLLBACK;");
        }
      } catch {
        // Suppress rollback error.
      }
      try {
        if (conn.isOpen) {
          conn.close();
        }
      } catch {
        // Suppress close error.
      }
    }
  }
}
