/**
 * Phase 2B SnapshotStore engine: lock-free CAS immutable SQLite snapshots (f2.0).
 *
 * Implements:
 * - `docs/format-spec.md#initialization-ownership-immutable-initintentjson-and-create-only-publication`
 * - `docs/format-spec.md#snapshot-engine-contract`
 * - Normative invariants: A1, A2, A3, A4, A7, A9, A12, A13, B2, B5, C3, C4, C5, D1, D2,
 *   E1, E2, E3, E8, E12, E13, F1, F2, F3, F4, F5, F6, F9, F10.
 */

import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { DatabaseSync } from "node:sqlite";

import { sha256RegularFile } from "./blobs.js";
import { DirLock } from "./dirlock.js";
import {
  LINK_UNSUPPORTED_CODES,
  canonicalPublishCreateOnly,
  ensureDir0700,
  getDarwinDurabilityMetadata,
  syncDir as defaultSyncDir,
  syncFile as defaultSyncFile,
  writeFileExclusiveAndSync,
} from "./durability.js";
import type { DarwinDurabilityMetadata } from "./durability.js";
import {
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
} from "./errors.js";
import {
  APP_ID,
  FORMAT_VERSION,
  INT32_MAX,
  INT32_MIN,
  MAX_INTENT_BYTES,
  MAX_MANIFEST_BYTES,
  NonRegularFileError,
  StoreDescriptor,
  StrictJsonError,
  VALID_BLOBS_MODES,
  VALID_DURABILITIES,
  canonicalJsonBytes,
  isExactInt,
  isSafeSingleSegment,
  isValidRfc3339Utc,
  isValidSha256,
  isValidUuidv4,
  newUuidv4,
  parseJsonStrictBytes,
  readBoundedRegularFile,
  utcNowIso,
} from "./json-strict.js";
import type { StoreBlobsMode, StoreDurability } from "./json-strict.js";
import { admitMount, resolveMount } from "./mount.js";
import type { MountInfo } from "./mount.js";
import {
  DEFAULT_INIT_LOCK_TIMEOUT_MS,
  DEFAULT_WRITE_ACQUIRE_BASE_MS,
  DEFAULT_WRITE_ACQUIRE_CAP_MS,
  InitIntent,
  ReadTx,
  SealResult,
  Tx,
  checkProcessNotForked,
  isDatabaseInTransaction,
  isSqliteCorrupt,
  isSqliteError,
  isSqliteIoerr,
  openSqliteDatabase,
  parseInitIntentBytes,
  parseSqliteHeaderBytes,
  readSqliteHeaderReadonly,
  readStoreDescriptor,
  sqliteErrorDetails,
  toSqliteFileUri,
} from "./wal.js";

// ---------------------------------------------------------------------------
// Normative constants & regexes
// ---------------------------------------------------------------------------

export const DEFAULT_SNAPSHOT_WRITE_RETRY_MAX = 8;
export const MAX_HEAD_REVALIDATIONS = 3;
export const MAX_SNAPSHOT_VERSION = 999_999_999_999;

export const COMMIT_FILENAME_RE = /^([0-9]{12})\.json$/;
export const SNAPSHOT_FILENAME_RE =
  /^([0-9]{12})-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.sqlite$/;

export const COMMIT_MANIFEST_REQUIRED_KEYS: ReadonlySet<string> = new Set([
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
]);

export const BLOB_REFS_REQUIRED_COLUMNS: ReadonlySet<string> = new Set([
  "registry_version",
  "table_name",
  "column_name",
  "nullable",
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

export const FSQLITE_INBOX_APPLIED_DDL = `
CREATE TABLE IF NOT EXISTS fsqlite_inbox_applied (
    envelope_id TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT '',
    applied_at_ms INTEGER NOT NULL DEFAULT 0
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

function formatVersion12(version: number): string {
  return String(version).padStart(12, "0");
}

function quoteSqlIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}

function makeWriterId(attemptId: string): string {
  const host = os.hostname() || "unknown-host";
  return `${host}:${process.pid}:${attemptId.slice(0, 8)}`;
}

// ---------------------------------------------------------------------------
// Commit Manifest Schema & Strictly Read-Only Snapshot Discovery
// ---------------------------------------------------------------------------

export interface CommitManifestDict {
  version: number;
  attempt_id: string;
  snapshot: string;
  parent_snapshot: string | null;
  store_id: string;
  schema_version: number;
  sha256: string;
  bytes: number;
  created_at: string;
  writer_id: string;
}

export class CommitManifest {
  readonly version: number;
  readonly attempt_id: string;
  readonly snapshot: string;
  readonly parent_snapshot: string | null;
  readonly store_id: string;
  readonly schema_version: number;
  readonly sha256: string;
  readonly bytes: number;
  readonly created_at: string;
  readonly writer_id: string;

  constructor(fields: CommitManifestDict) {
    this.version = fields.version;
    this.attempt_id = fields.attempt_id;
    this.snapshot = fields.snapshot;
    this.parent_snapshot = fields.parent_snapshot;
    this.store_id = fields.store_id;
    this.schema_version = fields.schema_version;
    this.sha256 = fields.sha256;
    this.bytes = fields.bytes;
    this.created_at = fields.created_at;
    this.writer_id = fields.writer_id;
    Object.freeze(this);
  }

  toDict(): CommitManifestDict {
    return {
      version: this.version,
      attempt_id: this.attempt_id,
      snapshot: this.snapshot,
      parent_snapshot: this.parent_snapshot,
      store_id: this.store_id,
      schema_version: this.schema_version,
      sha256: this.sha256,
      bytes: this.bytes,
      created_at: this.created_at,
      writer_id: this.writer_id,
    };
  }
}

export interface ParseCommitManifestOptions {
  expectedVersion?: number | null;
  expectedStoreId?: string | null;
}

/**
 * Strictly parse and validate `commits/<12-digit>.json` bytes (`F4` exact filename binding).
 */
export function parseCommitManifestBytes(
  raw: Buffer | Uint8Array,
  options?: ParseCommitManifestOptions,
): CommitManifest {
  let parsed: unknown;
  try {
    parsed = parseJsonStrictBytes(raw, {
      maxBytes: MAX_MANIFEST_BYTES,
      schemaIntKeys: new Set(["version", "schema_version", "bytes"]),
      validatePayloadNumbers: true,
    });
  } catch (err) {
    if (err instanceof StrictJsonError) {
      throw new CorruptStoreError(`Malformed commit manifest JSON: ${err.message}`);
    }
    throw err;
  }

  if (!isPlainRecord(parsed)) {
    throw new CorruptStoreError("Commit manifest root value must be a JSON object.");
  }

  const keys = Object.keys(parsed);
  const keySet = new Set(keys);
  const unknown = keys.filter((k) => !COMMIT_MANIFEST_REQUIRED_KEYS.has(k)).sort();
  if (unknown.length > 0) {
    throw new CorruptStoreError(`Unknown keys in commit manifest: [${unknown.join(", ")}].`);
  }
  const missing = Array.from(COMMIT_MANIFEST_REQUIRED_KEYS)
    .filter((k) => !keySet.has(k))
    .sort();
  if (missing.length > 0) {
    throw new CorruptStoreError(
      `Missing required keys in commit manifest: [${missing.join(", ")}].`,
    );
  }

  const version = parsed["version"];
  if (!isExactInt(version) || version < 1 || version > MAX_SNAPSHOT_VERSION) {
    throw new CorruptStoreError(`Invalid commit manifest version: ${JSON.stringify(version)}.`);
  }
  const expectedVersion = options?.expectedVersion ?? null;
  if (expectedVersion !== null && version !== expectedVersion) {
    throw new CorruptStoreError(
      `Commit manifest version ${version} disagrees with slot ${expectedVersion}.`,
    );
  }

  const attemptId = parsed["attempt_id"];
  if (!isValidUuidv4(attemptId)) {
    throw new CorruptStoreError(
      `Invalid commit manifest attempt_id: ${JSON.stringify(attemptId)}.`,
    );
  }

  // F4: Exact derived filename binding <12-digit-version>-<attempt_id>.sqlite.
  const snapshot = parsed["snapshot"];
  const expectedSnapshot = `${formatVersion12(version)}-${attemptId}.sqlite`;
  if (
    typeof snapshot !== "string" ||
    !isSafeSingleSegment(snapshot) ||
    !SNAPSHOT_FILENAME_RE.test(snapshot) ||
    snapshot !== expectedSnapshot
  ) {
    throw new CorruptStoreError(
      `Commit manifest snapshot ${JSON.stringify(snapshot)} fails exact derived binding ${JSON.stringify(expectedSnapshot)}.`,
    );
  }

  const parentSnapshot = parsed["parent_snapshot"];
  if (version === 1) {
    if (parentSnapshot !== null) {
      throw new CorruptStoreError(
        `Generation 1 commit manifest must have parent_snapshot=null, got ${JSON.stringify(parentSnapshot)}.`,
      );
    }
  } else {
    if (typeof parentSnapshot !== "string" || !isSafeSingleSegment(parentSnapshot)) {
      throw new CorruptStoreError(
        `Generation ${version} commit manifest has invalid parent_snapshot: ${JSON.stringify(parentSnapshot)}.`,
      );
    }
    const pm = SNAPSHOT_FILENAME_RE.exec(parentSnapshot);
    if (!pm || !pm[1]) {
      throw new CorruptStoreError(
        `Generation ${version} parent_snapshot does not match snapshot pattern: ${JSON.stringify(parentSnapshot)}.`,
      );
    }
    const parentVer = Number.parseInt(pm[1], 10);
    if (parentVer < 1 || parentVer >= version) {
      throw new CorruptStoreError(
        `Generation ${version} parent_snapshot version ${parentVer} must be in 1..${version - 1}.`,
      );
    }
  }

  const storeId = parsed["store_id"];
  if (!isValidUuidv4(storeId)) {
    throw new CorruptStoreError(`Invalid commit manifest store_id: ${JSON.stringify(storeId)}.`);
  }
  const expectedStoreId = options?.expectedStoreId ?? null;
  if (expectedStoreId !== null && storeId !== expectedStoreId) {
    throw new CorruptStoreError(
      `Commit manifest store_id ${JSON.stringify(storeId)} disagrees with descriptor ${JSON.stringify(expectedStoreId)}.`,
    );
  }

  const schemaVersion = parsed["schema_version"];
  if (!isExactInt(schemaVersion) || schemaVersion < INT32_MIN || schemaVersion > INT32_MAX) {
    throw new CorruptStoreError(
      `Invalid commit manifest schema_version (expected int32): ${JSON.stringify(schemaVersion)}.`,
    );
  }

  const sha256 = parsed["sha256"];
  if (!isValidSha256(sha256)) {
    throw new CorruptStoreError(`Invalid commit manifest sha256: ${JSON.stringify(sha256)}.`);
  }

  const byteLen = parsed["bytes"];
  if (!isExactInt(byteLen) || byteLen <= 0) {
    throw new CorruptStoreError(
      `Invalid commit manifest bytes (expected > 0): ${JSON.stringify(byteLen)}.`,
    );
  }

  const createdAt = parsed["created_at"];
  if (!isValidRfc3339Utc(createdAt)) {
    throw new CorruptStoreError(
      `Invalid commit manifest created_at: ${JSON.stringify(createdAt)}.`,
    );
  }

  const writerId = parsed["writer_id"];
  if (typeof writerId !== "string" || writerId.trim().length === 0) {
    throw new CorruptStoreError(`Invalid commit manifest writer_id: ${JSON.stringify(writerId)}.`);
  }

  return new CommitManifest({
    version,
    attempt_id: attemptId,
    snapshot,
    parent_snapshot: parentSnapshot as string | null,
    store_id: storeId,
    schema_version: schemaVersion,
    sha256,
    bytes: byteLen,
    created_at: createdAt,
    writer_id: writerId,
  });
}

/**
 * Strictly parse and validate a 10-key commit receipt including `F4` exact filename binding.
 */
export function validateCommitReceipt(
  raw: Buffer | Uint8Array,
  options: { expectedVersion: number; expectedStoreId: string },
): CommitManifest {
  return parseCommitManifestBytes(raw, {
    expectedVersion: options.expectedVersion,
    expectedStoreId: options.expectedStoreId,
  });
}

/**
 * Strictly read and validate `<storeDir>/commits/<12-digit-version>.json`.
 */
export function readCommitManifest(
  storeDir: string,
  version: number,
  options: { expectedStoreId: string },
): CommitManifest {
  const filename = `${formatVersion12(version)}.json`;
  const manifestPath = path.join(storeDir, "commits", filename);
  let raw: Buffer;
  try {
    raw = readBoundedRegularFile(manifestPath, MAX_MANIFEST_BYTES);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new CorruptStoreError(`Missing required commit receipt: ${filename}`);
    }
    if (err instanceof NonRegularFileError || err instanceof StrictJsonError) {
      throw new CorruptStoreError(`Invalid commit receipt ${manifestPath}: ${err.message}`);
    }
    throw err;
  }
  return parseCommitManifestBytes(raw, {
    expectedVersion: version,
    expectedStoreId: options.expectedStoreId,
  });
}

/**
 * Strictly read-only snapshot HEAD discovery with empty-readdir `A7` probe and forward `H+1` probes.
 */
export function discoverSnapshotHead(storeDir: string): number {
  const commitsDir = path.join(storeDir, "commits");
  const snapshotsDir = path.join(storeDir, "snapshots");

  for (const [reqDir, label] of [
    [commitsDir, "commits"],
    [snapshotsDir, "snapshots"],
  ] as const) {
    let st: fs.Stats;
    try {
      st = fs.lstatSync(reqDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new CorruptStoreError(
          `Snapshot store missing required ${label}/ directory: ${reqDir}`,
        );
      }
      throw IoError.fromNodeError(err, `Failed to stat ${reqDir}`);
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new CorruptStoreError(
        `Snapshot store ${label} path is not a regular directory: ${reqDir}`,
      );
    }
  }

  let entries: string[];
  try {
    entries = fs.readdirSync(commitsDir);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to list ${commitsDir}`);
  }

  let head = 0;
  for (const name of entries) {
    const m = COMMIT_FILENAME_RE.exec(name);
    if (m && m[1]) {
      const ver = Number.parseInt(m[1], 10);
      if (ver >= 1 && ver > head) {
        head = ver;
      }
    }
  }

  // A7: Empty cached readdir probe on generation 1.
  if (head === 0) {
    const gen1 = path.join(commitsDir, "000000000001.json");
    try {
      fs.statSync(gen1);
      head = 1;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(err, `Failed probing ${gen1}`);
      }
    }
  }

  // Forward freshness probe H + 1 until ENOENT.
  while (head >= 1) {
    const nxt = path.join(commitsDir, `${formatVersion12(head + 1)}.json`);
    try {
      fs.statSync(nxt);
      head += 1;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        break;
      }
      throw IoError.fromNodeError(err, `Failed probing ${nxt}`);
    }
  }

  if (head < 1) {
    throw new CorruptStoreError(`Snapshot store has no committed generations in ${commitsDir}.`);
  }
  return head;
}

/**
 * Validate complete gap-free `commits/1..head` receipts including `parent_snapshot` chain (`E8`).
 */
export function loadVerifiedReceiptChain(
  storeDir: string,
  head: number,
  options: { expectedStoreId: string },
): Map<number, CommitManifest> {
  const manifests = new Map<number, CommitManifest>();
  let prevSnapshot: string | null = null;

  for (let gen = 1; gen <= head; gen += 1) {
    const manifest = readCommitManifest(storeDir, gen, {
      expectedStoreId: options.expectedStoreId,
    });
    if (gen === 1) {
      if (manifest.parent_snapshot !== null) {
        throw new CorruptStoreError(
          `Generation 1 parent_snapshot must be null, got ${JSON.stringify(manifest.parent_snapshot)}.`,
        );
      }
    } else if (manifest.parent_snapshot !== prevSnapshot) {
      throw new CorruptStoreError(
        `Generation ${gen} parent_snapshot ${JSON.stringify(manifest.parent_snapshot)} does not chain ` +
          `to generation ${gen - 1} snapshot ${JSON.stringify(prevSnapshot)}.`,
      );
    }
    manifests.set(gen, manifest);
    prevSnapshot = manifest.snapshot;
  }

  return manifests;
}

// ---------------------------------------------------------------------------
// Shared SQLite structural & verification helpers
// ---------------------------------------------------------------------------

function querySingleArrayRow(
  conn: DatabaseSync,
  sql: string,
  params?: readonly (string | number | bigint | null | Uint8Array)[],
): unknown[] | null {
  const stmt = conn.prepare(sql);
  stmt.setReturnArrays(true);
  const rows = (params ? stmt.all(...params) : stmt.all()) as unknown as unknown[][];
  return rows.length > 0 ? (rows[0] ?? null) : null;
}

function queryAllArrayRows(
  conn: DatabaseSync,
  sql: string,
  params?: readonly (string | number | bigint | null | Uint8Array)[],
): unknown[][] {
  const stmt = conn.prepare(sql);
  stmt.setReturnArrays(true);
  return (params ? stmt.all(...params) : stmt.all()) as unknown as unknown[][];
}

export function readPragmaInt(conn: DatabaseSync, pragma: string): number {
  let row: unknown[] | null;
  try {
    row = querySingleArrayRow(conn, `PRAGMA ${pragma};`);
  } catch (err) {
    if (isSqliteError(err)) {
      if (isSqliteIoerr(err)) {
        throw new IoError(
          `SQLite I/O error executing PRAGMA ${pragma}: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new CorruptStoreError(
        `SQLite error executing PRAGMA ${pragma}: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  }
  if (!row || !isExactInt(row[0])) {
    throw new CorruptStoreError(
      `PRAGMA ${pragma} returned unexpected result: ${JSON.stringify(row)}.`,
    );
  }
  return row[0];
}

export function verifyFsqliteMetaIndexed(conn: DatabaseSync, descriptor: StoreDescriptor): void {
  const expectedPairs: ReadonlyArray<readonly [string, string]> = [
    ["format", FORMAT_VERSION],
    ["store_id", descriptor.store_id],
    ["engine", descriptor.engine],
    ["blobs_mode", descriptor.blobs_mode],
  ];
  try {
    for (const [key, expectedVal] of expectedPairs) {
      const row = querySingleArrayRow(conn, "SELECT value FROM fsqlite_meta WHERE key = ?;", [key]);
      if (!row || typeof row[0] !== "string" || row[0] !== expectedVal) {
        throw new CorruptStoreError(
          `fsqlite_meta[${JSON.stringify(key)}] mismatch: expected ${JSON.stringify(expectedVal)}, got ${JSON.stringify(row?.[0] ?? null)}.`,
        );
      }
    }
  } catch (err) {
    if (err instanceof CorruptStoreError) {
      throw err;
    }
    if (isSqliteError(err)) {
      if (isSqliteIoerr(err)) {
        throw new IoError(
          `SQLite I/O error reading fsqlite_meta: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new CorruptStoreError(
        `Failed verifying fsqlite_meta: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  }
}

export function runPragmaQuickCheck(conn: DatabaseSync): void {
  let rows: unknown[][];
  try {
    rows = queryAllArrayRows(conn, "PRAGMA quick_check;");
  } catch (err) {
    if (isSqliteError(err)) {
      if (isSqliteIoerr(err)) {
        throw new IoError(
          `SQLite I/O error during PRAGMA quick_check: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new CorruptStoreError(
        `SQLite PRAGMA quick_check failed: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  }
  if (rows.length !== 1 || rows[0]?.length !== 1 || rows[0][0] !== "ok") {
    throw new CorruptStoreError(
      `SQLite PRAGMA quick_check reported errors: ${JSON.stringify(rows)}.`,
    );
  }
}

export function countForeignKeyViolations(conn: DatabaseSync): number {
  let rows: unknown[][];
  try {
    rows = queryAllArrayRows(conn, "PRAGMA foreign_key_check;");
  } catch (err) {
    if (isSqliteError(err)) {
      if (isSqliteIoerr(err)) {
        throw new IoError(
          `SQLite I/O error during PRAGMA foreign_key_check: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new CorruptStoreError(
        `SQLite PRAGMA foreign_key_check failed: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  }
  return rows.length;
}

export interface ValidatedBlobRef {
  readonly tableName: string;
  readonly columnName: string;
  readonly nullable: boolean;
}

export function validateBlobRefsTable(conn: DatabaseSync): ValidatedBlobRef[] {
  let rows: unknown[][];
  try {
    const tbl = querySingleArrayRow(
      conn,
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_blob_refs';",
    );
    if (!tbl) {
      throw new CorruptStoreError("Missing required fsqlite_blob_refs table for blobs_mode='cas'.");
    }

    const colRows = queryAllArrayRows(conn, "PRAGMA table_info('fsqlite_blob_refs');");
    const colNames = new Set(
      colRows.filter((r) => typeof r[1] === "string").map((r) => r[1] as string),
    );
    const missingCols = Array.from(BLOB_REFS_REQUIRED_COLUMNS)
      .filter((c) => !colNames.has(c))
      .sort();
    if (missingCols.length > 0) {
      throw new CorruptStoreError(
        `fsqlite_blob_refs missing required columns: [${missingCols.join(", ")}].`,
      );
    }

    rows = queryAllArrayRows(
      conn,
      "SELECT registry_version, table_name, column_name, nullable FROM fsqlite_blob_refs;",
    );
  } catch (err) {
    if (err instanceof CorruptStoreError) {
      throw err;
    }
    if (isSqliteError(err)) {
      if (isSqliteIoerr(err)) {
        throw new IoError(
          `SQLite I/O error inspecting fsqlite_blob_refs: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new CorruptStoreError(
        `Failed inspecting fsqlite_blob_refs: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  }

  const validated: ValidatedBlobRef[] = [];
  for (const row of rows) {
    const regVer = row[0];
    const tableName = row[1];
    const columnName = row[2];
    const nullable = row[3];
    if (!isExactInt(regVer) || regVer !== 1) {
      throw new CorruptStoreError(
        `Unsupported fsqlite_blob_refs.registry_version: expected 1, got ${JSON.stringify(regVer)}.`,
      );
    }
    if (typeof tableName !== "string" || tableName.length === 0 || tableName.includes("\x00")) {
      throw new CorruptStoreError(
        `Invalid fsqlite_blob_refs.table_name: ${JSON.stringify(tableName)}.`,
      );
    }
    if (typeof columnName !== "string" || columnName.length === 0 || columnName.includes("\x00")) {
      throw new CorruptStoreError(
        `Invalid fsqlite_blob_refs.column_name: ${JSON.stringify(columnName)}.`,
      );
    }
    if (!isExactInt(nullable) || (nullable !== 0 && nullable !== 1)) {
      throw new CorruptStoreError(
        `Invalid fsqlite_blob_refs.nullable: expected 0 or 1, got ${JSON.stringify(nullable)}.`,
      );
    }

    try {
      const targetTbl = querySingleArrayRow(
        conn,
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?;",
        [tableName],
      );
      if (!targetTbl) {
        throw new CorruptStoreError(
          `fsqlite_blob_refs references non-existent table ${JSON.stringify(tableName)}.`,
        );
      }
      const infoRows = queryAllArrayRows(conn, `PRAGMA table_info(${quoteSqlIdent(tableName)});`);
      const targetCols = new Set(
        infoRows.filter((r) => typeof r[1] === "string").map((r) => r[1] as string),
      );
      if (!targetCols.has(columnName)) {
        throw new CorruptStoreError(
          `fsqlite_blob_refs references non-existent column ${JSON.stringify(tableName)}.${JSON.stringify(columnName)}.`,
        );
      }
    } catch (err) {
      if (err instanceof CorruptStoreError) {
        throw err;
      }
      if (isSqliteError(err)) {
        if (isSqliteIoerr(err)) {
          throw new IoError(
            `SQLite I/O error validating fsqlite_blob_refs target ${JSON.stringify(tableName)}: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw new CorruptStoreError(
          `Failed validating fsqlite_blob_refs target ${JSON.stringify(tableName)}: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw err;
    }

    validated.push({ tableName, columnName, nullable: nullable === 1 });
  }

  return validated;
}

/**
 * Open a committed immutable snapshot file with `mode=ro&immutable=1` (ZERO writes),
 * run `fn(conn)`, and close cleanly in `finally`.
 */
export function openFrozenSnapshotReadonly<T>(snapPath: string, fn: (conn: DatabaseSync) => T): T {
  const resolved = fs.realpathSync(snapPath);
  const uri = toSqliteFileUri(resolved, "mode=ro&immutable=1");
  let conn: DatabaseSync | null = null;
  try {
    try {
      conn = openSqliteDatabase(uri, { readOnly: true });
      conn.exec("PRAGMA query_only = ON;");
    } catch (err) {
      if (isSqliteError(err)) {
        if (isSqliteIoerr(err)) {
          throw new IoError(
            `SQLite I/O error opening snapshot ${snapPath}: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw new CorruptStoreError(
          `Failed opening snapshot ${snapPath} as SQLite database: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw err;
    }
    return fn(conn);
  } finally {
    if (conn !== null) {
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

// ---------------------------------------------------------------------------
// Local private 0700 staging & stream-copy helpers (A9)
// ---------------------------------------------------------------------------

function selectVerifiedLocalTempBase(): string {
  const candidates: string[] = [];
  const tmpdirEnv = (process.env["TMPDIR"] ?? "").trim();
  if (tmpdirEnv) {
    candidates.push(tmpdirEnv);
  }
  candidates.push(os.tmpdir());
  candidates.push("/tmp");

  const seen = new Set<string>();
  for (const base of candidates) {
    if (seen.has(base)) {
      continue;
    }
    seen.add(base);
    try {
      if (!fs.statSync(base).isDirectory()) {
        continue;
      }
      const info = resolveMount(base);
      if (info.localLocks) {
        return base;
      }
    } catch {
      continue;
    }
  }
  return os.tmpdir();
}

/**
 * Run `fn(tmpDir)` with an owner-only `0700` private local staging directory
 * (NEVER inside `<storeDir>`), removing it in `finally`.
 */
export function withPrivateLocalStagingDir<T>(fn: (tmpDir: string) => T): T {
  const base = selectVerifiedLocalTempBase();
  let tmpDir: string;
  try {
    tmpDir = fs.mkdtempSync(path.join(base, "fsqlite-snap-stage-"));
    fs.chmodSync(tmpDir, 0o700);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to create local 0700 staging directory under ${base}`);
  }
  try {
    return fn(tmpDir);
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // Best-effort local staging cleanup.
    }
  }
}

/**
 * Stream-copy bytes from open regular `srcFd` into new exclusive `dstPath`,
 * returning `{ sha256, bytes }`.
 */
export function copyFdToExclusiveFileAndHash(
  srcFd: number,
  dstPath: string,
  mode = 0o600,
): { sha256: string; bytes: number } {
  const dstFlags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);
  let dstFd: number;
  try {
    dstFd = fs.openSync(dstPath, dstFlags, mode);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed creating exclusive staging file ${dstPath}`);
  }

  let closed = false;
  const hasher = createHash("sha256");
  const buf = Buffer.allocUnsafe(65_536);
  let total = 0;

  try {
    while (true) {
      let nRead: number;
      try {
        nRead = fs.readSync(srcFd, buf, 0, 65_536, null);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed reading source snapshot into ${dstPath}`);
      }
      if (nRead === 0) {
        break;
      }
      const chunk = nRead === 65_536 ? buf : buf.subarray(0, nRead);
      hasher.update(chunk);
      let written = 0;
      while (written < nRead) {
        let nWritten: number;
        try {
          nWritten = fs.writeSync(dstFd, chunk, written, nRead - written);
        } catch (err) {
          throw IoError.fromNodeError(err, `Failed writing staging file ${dstPath}`);
        }
        if (nWritten <= 0) {
          throw new IoError(`Short write (0 bytes) while writing ${dstPath}.`);
        }
        written += nWritten;
      }
      total += nRead;
    }
    closed = true;
    fs.closeSync(dstFd);
    return { sha256: hasher.digest("hex"), bytes: total };
  } catch (err) {
    if (!closed) {
      try {
        fs.closeSync(dstFd);
      } catch {
        // Suppress secondary close error.
      }
    }
    try {
      fs.unlinkSync(dstPath);
    } catch {
      // Best-effort cleanup.
    }
    if (err instanceof IoError) {
      throw err;
    }
    throw IoError.fromNodeError(err, `Failed closing staging file ${dstPath}`);
  }
}

function transferAndPublishSnapshotPayload(
  localDbPath: string,
  options: {
    snapshotsDir: string;
    attemptId: string;
    snapshotName: string;
    expectedSha256: string;
    expectedBytes: number;
    syncFileFn: (filePath: string) => void;
    syncDirFn: (dirPath: string) => void;
    linkFn: (existingPath: string, newPath: string) => void;
  },
): string {
  const tmpSnapPath = path.join(options.snapshotsDir, `.tmp-${options.attemptId}.sqlite`);
  const finalSnapPath = path.join(options.snapshotsDir, options.snapshotName);

  const srcFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let srcFd: number;
  try {
    srcFd = fs.openSync(localDbPath, srcFlags);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed opening local staged snapshot ${localDbPath}`);
  }

  let copied: { sha256: string; bytes: number };
  try {
    copied = copyFdToExclusiveFileAndHash(srcFd, tmpSnapPath, 0o600);
  } finally {
    try {
      fs.closeSync(srcFd);
    } catch {
      // Suppress secondary close error.
    }
  }

  if (copied.bytes !== options.expectedBytes || copied.sha256 !== options.expectedSha256) {
    try {
      fs.unlinkSync(tmpSnapPath);
    } catch {
      // Best-effort cleanup.
    }
    throw new IoError(
      `Transferred snapshot digest/size mismatch for ${tmpSnapPath}: ` +
        `expected (${options.expectedBytes}, ${options.expectedSha256}), got (${copied.bytes}, ${copied.sha256}).`,
    );
  }

  // Re-verify transferred file on destination mount BEFORE sync and publication.
  let destHash: { sha256: string; bytes: number };
  try {
    destHash = sha256RegularFile(tmpSnapPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpSnapPath);
    } catch {
      // Best-effort cleanup.
    }
    throw err;
  }
  if (destHash.bytes !== options.expectedBytes || destHash.sha256 !== options.expectedSha256) {
    try {
      fs.unlinkSync(tmpSnapPath);
    } catch {
      // Best-effort cleanup.
    }
    throw new IoError(
      `Destination snapshot verification mismatch for ${tmpSnapPath}: ` +
        `expected (${options.expectedBytes}, ${options.expectedSha256}), got (${destHash.bytes}, ${destHash.sha256}).`,
    );
  }

  try {
    options.syncFileFn(tmpSnapPath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpSnapPath);
    } catch {
      // Best-effort cleanup.
    }
    throw err;
  }

  try {
    options.linkFn(tmpSnapPath, finalSnapPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (typeof code === "string" && LINK_UNSUPPORTED_CODES.has(code)) {
      try {
        fs.unlinkSync(tmpSnapPath);
      } catch {
        // Best-effort cleanup.
      }
    }
    throw IoError.fromNodeError(err, `Create-only link(${tmpSnapPath}, ${finalSnapPath}) failed`);
  }

  // F9: syncDir(snapshots/) STRICTLY BEFORE unlinking temp staging file.
  options.syncDirFn(options.snapshotsDir);

  try {
    fs.unlinkSync(tmpSnapPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw IoError.fromNodeError(err, `Failed unlinking staged snapshot temp file ${tmpSnapPath}`);
    }
  }

  return finalSnapPath;
}

function assertNoSqliteSidecars(dbPath: string): void {
  for (const suffix of ["-journal", "-wal", "-shm"] as const) {
    const sidecar = `${dbPath}${suffix}`;
    if (pathLexists(sidecar)) {
      throw new IoError(
        `Unexpected SQLite sidecar ${path.basename(sidecar)} remained after closing DELETE-journal snapshot.`,
      );
    }
  }
}

function rollbackLocalConnOrClose(conn: DatabaseSync): void {
  let inTx: boolean;
  try {
    inTx = isDatabaseInTransaction(conn);
  } catch {
    try {
      if (conn.isOpen) conn.close();
    } catch {
      // Ignore close error.
    }
    return;
  }
  if (!inTx) {
    return;
  }
  try {
    conn.exec("ROLLBACK;");
  } catch {
    try {
      if (conn.isOpen) conn.close();
    } catch {
      // Ignore close error.
    }
    return;
  }
  try {
    if (isDatabaseInTransaction(conn) && conn.isOpen) {
      conn.close();
    }
  } catch {
    try {
      if (conn.isOpen) conn.close();
    } catch {
      // Ignore close error.
    }
  }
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

function precreateSnapshotSubdirs(
  storeDir: string,
  blobsMode: StoreBlobsMode,
  syncDirFn: (dirPath: string) => void,
): void {
  ensureDir0700(path.join(storeDir, "commits"), { syncParent: true, syncDirFn });
  ensureDir0700(path.join(storeDir, "snapshots"), { syncParent: true, syncDirFn });
  ensureDir0700(path.join(storeDir, "snapshots", ".trash"), { syncParent: true, syncDirFn });
  ensureDir0700(path.join(storeDir, "locks"), { syncParent: true, syncDirFn });
  ensureDir0700(path.join(storeDir, "inbox"), { syncParent: true, syncDirFn });

  if (blobsMode === "cas" || blobsMode === "cache") {
    const blobsDir = path.join(storeDir, "blobs");
    ensureDir0700(blobsDir, { syncParent: true, syncDirFn });
    syncDirFn(storeDir);
    ensureDir0700(path.join(blobsDir, ".trash"), { syncParent: true, syncDirFn });
    const leaf = blobsMode === "cas" ? "cas" : "cache";
    ensureDir0700(path.join(blobsDir, leaf), { syncParent: true, syncDirFn });
    syncDirFn(blobsDir);
  }
}

// ---------------------------------------------------------------------------
// Shared Receipt-First Reconciliation Helper (D1, F4, A1, A2, A3)
// ---------------------------------------------------------------------------

interface ReconcileSlotResult {
  readonly outcome: "won" | "foreign_win";
  readonly manifest: CommitManifest | null;
}

function reconcileCommitSlotPublication(options: {
  storeDir: string;
  targetVersion: number;
  expectedStoreId: string;
  attemptId: string;
  snapshotName: string;
  tmpManifestPath: string;
  targetManifestPath: string;
  stagedSnapshotPath: string;
  syncDirFn: (dirPath: string) => void;
  linkFn: (existingPath: string, newPath: string) => void;
  postLinkBeforeSyncHook?: (version: number) => void;
}): ReconcileSlotResult {
  const commitsDir = path.join(options.storeDir, "commits");
  const snapshotsDir = path.join(options.storeDir, "snapshots");

  let linkSucceeded = false;
  try {
    options.linkFn(options.tmpManifestPath, options.targetManifestPath);
    linkSucceeded = true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "EEXIST") {
      if (typeof code === "string" && LINK_UNSUPPORTED_CODES.has(code)) {
        try {
          fs.unlinkSync(options.tmpManifestPath);
        } catch {
          // Best-effort cleanup.
        }
        try {
          fs.unlinkSync(options.stagedSnapshotPath);
        } catch {
          // Best-effort cleanup.
        }
        throw IoError.fromNodeError(
          err,
          `Create-only link(${options.tmpManifestPath}, ${options.targetManifestPath}) unsupported`,
        );
      }
      // Ambiguous link() error (ETIMEDOUT, EIO, ESTALE, ...): fall through to receipt-first reconciliation!
    }
  }

  if (linkSucceeded) {
    // Outcome A: link() returned 0 -> publication is IRREVOCABLE (A1)!
    if (options.postLinkBeforeSyncHook) {
      options.postLinkBeforeSyncHook(options.targetVersion);
    }

    try {
      options.syncDirFn(commitsDir);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CommitOutcomeUnknownError(
        `Post-link syncDir(commits/) failed for generation ${options.targetVersion}: ${msg}`,
        { attemptId: options.attemptId, version: options.targetVersion },
      );
    }

    try {
      fs.unlinkSync(options.tmpManifestPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(
          err,
          `Failed to unlink staged commit manifest ${options.tmpManifestPath} after durable publish`,
        );
      }
    }

    return { outcome: "won", manifest: null };
  }

  // Outcome B: EEXIST or ambiguous link() error -> STRICT RECEIPT-FIRST RECONCILIATION!
  let raw: Buffer;
  try {
    raw = readBoundedRegularFile(options.targetManifestPath, MAX_MANIFEST_BYTES);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CommitOutcomeUnknownError(
      `Unable to read commit receipt ${options.targetManifestPath} for reconciliation: ${msg}`,
      { attemptId: options.attemptId, version: options.targetVersion },
    );
  }

  let winning: CommitManifest;
  try {
    winning = validateCommitReceipt(raw, {
      expectedVersion: options.targetVersion,
      expectedStoreId: options.expectedStoreId,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new CommitOutcomeUnknownError(
      `Commit receipt ${options.targetManifestPath} failed strict reconciliation validation: ${msg}`,
      { attemptId: options.attemptId, version: options.targetVersion },
    );
  }

  // Own attempt won: BOTH attempt_id AND exact derived snapshot filename match ours.
  if (winning.attempt_id === options.attemptId && winning.snapshot === options.snapshotName) {
    let actual: { sha256: string; bytes: number };
    try {
      actual = sha256RegularFile(options.stagedSnapshotPath);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CommitOutcomeUnknownError(
        `Own winning snapshot ${options.stagedSnapshotPath} could not be verified during reconciliation: ${msg}`,
        { attemptId: options.attemptId, version: options.targetVersion },
      );
    }
    if (actual.bytes !== winning.bytes || actual.sha256 !== winning.sha256) {
      throw new CommitOutcomeUnknownError(
        `Own winning snapshot ${options.stagedSnapshotPath} digest/size mismatch during reconciliation.`,
        { attemptId: options.attemptId, version: options.targetVersion },
      );
    }

    if (options.postLinkBeforeSyncHook) {
      options.postLinkBeforeSyncHook(options.targetVersion);
    }

    try {
      options.syncDirFn(snapshotsDir);
      options.syncDirFn(commitsDir);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new CommitOutcomeUnknownError(
        `Durability syncDir failed after own-win reconciliation for generation ${options.targetVersion}: ${msg}`,
        { attemptId: options.attemptId, version: options.targetVersion },
      );
    }

    try {
      fs.unlinkSync(options.tmpManifestPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(
          err,
          `Failed to unlink staged commit manifest ${options.tmpManifestPath} after own-win sync`,
        );
      }
    }

    return { outcome: "won", manifest: winning };
  }

  // Proven distinct foreign winner: schema-valid AND BOTH attempt_id and snapshot differ from ours.
  if (winning.attempt_id !== options.attemptId && winning.snapshot !== options.snapshotName) {
    try {
      fs.unlinkSync(options.tmpManifestPath);
    } catch {
      // Best-effort cleanup of own losing temp manifest.
    }
    try {
      fs.unlinkSync(options.stagedSnapshotPath);
    } catch {
      // Best-effort cleanup of own losing snapshot.
    }
    return { outcome: "foreign_win", manifest: winning };
  }

  // Defensive guard for any inconsistent identity: preserve ALL files!
  throw new CommitOutcomeUnknownError(
    `Inconsistent commit receipt identity at ${options.targetManifestPath}; preserving all files.`,
    { attemptId: options.attemptId, version: options.targetVersion },
  );
}

// ---------------------------------------------------------------------------
// SnapshotStore Handle
// ---------------------------------------------------------------------------

export interface SnapshotRevision {
  readonly storeId: string;
  readonly version: number;
}

export interface SnapshotWriteResult<T> {
  readonly version: number;
  readonly result: T;
}

export interface SnapshotReadOptions {
  _discoverHeadFn?: (storeDir: string) => number;
}

export interface SnapshotWriteOptions {
  _syncFileFn?: (filePath: string) => void;
  _syncDirFn?: (dirPath: string) => void;
  _linkFn?: (existingPath: string, newPath: string) => void;
  _commitLinkFn?: (existingPath: string, newPath: string) => void;
  _discoverHeadFn?: (storeDir: string) => number;
  _beforeCommitLinkHook?: (targetVersion: number) => void;
  _postLinkBeforeSyncHook?: (targetVersion: number) => void;
  _attemptIdOverride?: string;
}

export interface SnapshotWriteRetryableOptions {
  maxRetries?: number;
}

export interface SnapshotSealOptions {
  syncFileFn?: (filePath: string) => void;
  syncDirFn?: (dirPath: string) => void;
}

interface SnapshotStoreInit {
  path: string;
  descriptor: StoreDescriptor;
  mount: MountInfo;
  schemaVersion: number | null;
  allowQualifiedShared: boolean;
  allowUnverifiedSnapshotCache: boolean;
  freshnessQualified: boolean;
  mountResolver?: (targetPath: string) => MountInfo;
  syncFileFn: (filePath: string) => void;
  syncDirFn: (dirPath: string) => void;
  linkFn?: (existingPath: string, newPath: string) => void;
  discoverHeadFn?: (storeDir: string) => number;
  initialHead?: number | null;
}

/**
 * Lock-free CAS immutable SQLite snapshot store handle (`engine === "snapshot"`).
 */
export class SnapshotStore {
  readonly path: string;
  readonly effectivePath: string;
  readonly relocated = false as const;
  readonly sharingScope = "shared-local" as const;
  readonly descriptor: StoreDescriptor;
  readonly mount: MountInfo;
  readonly schemaVersion: number | null;
  readonly darwinDurabilityMetadata: DarwinDurabilityMetadata;

  readonly _allowQualifiedShared: boolean;
  readonly _allowUnverifiedSnapshotCache: boolean;
  readonly _freshnessQualified: boolean;
  readonly _mountResolver: ((targetPath: string) => MountInfo) | undefined;
  readonly _syncFileFn: (filePath: string) => void;
  readonly _syncDirFn: (dirPath: string) => void;
  readonly _linkFn: (existingPath: string, newPath: string) => void;
  readonly _discoverHeadFn: (storeDir: string) => number;

  private _cachedHead: number | null;
  private readonly _creatorPid: number;
  private _closed = false;

  constructor(init: SnapshotStoreInit) {
    this.path = init.path;
    this.effectivePath = init.path;
    this.descriptor = init.descriptor;
    this.mount = init.mount;
    this.schemaVersion = init.schemaVersion;
    this._allowQualifiedShared = init.allowQualifiedShared;
    this._allowUnverifiedSnapshotCache = init.allowUnverifiedSnapshotCache;
    this._freshnessQualified = init.freshnessQualified;
    this._mountResolver = init.mountResolver;
    this._syncFileFn = init.syncFileFn;
    this._syncDirFn = init.syncDirFn;
    this._linkFn = init.linkFn ?? fs.linkSync;
    this._discoverHeadFn = init.discoverHeadFn ?? discoverSnapshotHead;
    this._cachedHead = init.initialHead ?? null;
    this._creatorPid = process.pid;
    this.darwinDurabilityMetadata = getDarwinDurabilityMetadata();
  }

  get storeId(): string {
    return this.descriptor.store_id;
  }

  get engine(): "snapshot" {
    return "snapshot";
  }

  get durability(): StoreDurability {
    return this.descriptor.durability;
  }

  get blobsMode(): StoreBlobsMode {
    return this.descriptor.blobs_mode;
  }

  get closed(): boolean {
    return this._closed;
  }

  /** @internal */
  _checkHandleUsable(): void {
    if (process.pid !== this._creatorPid) {
      throw new HandleOwnershipError(
        `SnapshotStore handle cannot be used across fork() ` +
          `(creator_pid=${this._creatorPid}, current_pid=${process.pid}).`,
        { creator_pid: this._creatorPid, current_pid: process.pid },
      );
    }
    checkProcessNotForked();
    if (this._closed) {
      throw new HandleOwnershipError("SnapshotStore handle has already been closed.");
    }
  }

  /** @internal */
  _resolveHeadWithRevalidationForRead(options: {
    useCachedFirst: boolean;
    discoverHeadFn?: (storeDir: string) => number;
  }): { manifest: CommitManifest; snapPath: string } {
    const discover = options.discoverHeadFn ?? this._discoverHeadFn;
    let head =
      options.useCachedFirst && this._cachedHead !== null ? this._cachedHead : discover(this.path);

    for (let reval = 0; reval <= MAX_HEAD_REVALIDATIONS; reval += 1) {
      const manifest = readCommitManifest(this.path, head, {
        expectedStoreId: this.descriptor.store_id,
      });
      const snapPath = path.join(this.path, "snapshots", manifest.snapshot);
      const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);

      let fd: number;
      try {
        fd = fs.openSync(snapPath, flags);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "ENOENT") {
          if (reval < MAX_HEAD_REVALIDATIONS) {
            const freshHead = discover(this.path);
            if (freshHead > head) {
              head = freshHead;
              this._cachedHead = head;
              continue;
            }
          }
          if (!this._freshnessQualified) {
            throw new IoError(
              `Cannot establish snapshot freshness for missing head candidate ${head} ` +
                `on unqualified mount: ${snapPath}`,
            );
          }
          throw new CorruptStoreError(
            `Missing HEAD snapshot file for generation ${head}: ${manifest.snapshot}`,
          );
        }
        if (code === "ELOOP" || code === "EISDIR") {
          throw new CorruptStoreError(
            `HEAD snapshot is not a regular non-symlink file: ${snapPath}`,
          );
        }
        throw IoError.fromNodeError(err, `Failed opening ${snapPath}`);
      }

      let header: ReturnType<typeof parseSqliteHeaderBytes>;
      try {
        const st = fs.fstatSync(fd);
        if (!st.isFile()) {
          throw new CorruptStoreError(
            `HEAD snapshot is not a regular non-symlink file: ${snapPath}`,
          );
        }
        if (st.size !== manifest.bytes) {
          throw new CorruptStoreError(
            `HEAD snapshot size mismatch for ${manifest.snapshot}: expected ${manifest.bytes}, got ${st.size}.`,
          );
        }
        const headerBuf = Buffer.allocUnsafe(100);
        let offset = 0;
        while (offset < 100) {
          const n = fs.readSync(fd, headerBuf, offset, 100 - offset, null);
          if (n === 0) break;
          offset += n;
        }
        header = parseSqliteHeaderBytes(headerBuf.subarray(0, offset));
      } catch (err) {
        if (err instanceof FsqliteError) {
          throw err;
        }
        throw IoError.fromNodeError(err, `Failed inspecting HEAD snapshot ${snapPath}`);
      } finally {
        try {
          fs.closeSync(fd);
        } catch {
          // Suppress secondary close error.
        }
      }

      if (header.applicationId !== APP_ID) {
        throw new CorruptStoreError(
          `HEAD snapshot ${manifest.snapshot} application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
        );
      }
      if (header.userVersion !== manifest.schema_version) {
        throw new CorruptStoreError(
          `HEAD snapshot ${manifest.snapshot} header user_version ${header.userVersion} disagrees with manifest schema_version ${manifest.schema_version}.`,
        );
      }

      this._cachedHead = head;
      return { manifest, snapPath };
    }

    throw new CorruptStoreError(`Exhausted head revalidations for snapshot store ${this.path}.`);
  }

  // ------------------------------------------------------------------
  // 100% Read-Only Reads (A7, A13, C9, E2, F5, F6)
  // ------------------------------------------------------------------

  private _executeRead<T>(
    fn: (rtx: ReadTx) => T,
    options: {
      useCachedFirst: boolean;
      discoverHeadFn?: (storeDir: string) => number;
    },
  ): T {
    this._checkHandleUsable();
    const { manifest, snapPath } = this._resolveHeadWithRevalidationForRead(options);

    const resolved = fs.realpathSync(snapPath);
    const uri = toSqliteFileUri(resolved, "mode=ro&immutable=1");
    let conn: DatabaseSync | null = null;
    let rtx: ReadTx | null = null;

    try {
      try {
        conn = openSqliteDatabase(uri, { readOnly: true });
        conn.exec("PRAGMA query_only = ON;");
        conn.exec("BEGIN DEFERRED;");
        verifyFsqliteMetaIndexed(conn, this.descriptor);
        const appId = readPragmaInt(conn, "application_id");
        if (appId !== APP_ID) {
          throw new CorruptStoreError(
            `Snapshot ${manifest.snapshot} application_id mismatch: expected ${APP_ID}, got ${appId}.`,
          );
        }
        const uv = readPragmaInt(conn, "user_version");
        if (uv !== manifest.schema_version) {
          throw new CorruptStoreError(
            `Snapshot ${manifest.snapshot} PRAGMA user_version ${uv} disagrees with manifest schema_version ${manifest.schema_version}.`,
          );
        }
        if (this.schemaVersion !== null && uv > this.schemaVersion) {
          throw new NewerSchemaError(
            `Store PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${this.schemaVersion}).`,
            { user_version: uv, schema_version: this.schemaVersion },
          );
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
              `SQLite I/O error opening snapshot ${snapPath}: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          throw new CorruptStoreError(
            `Failed opening snapshot ${snapPath}: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw err;
      }

      rtx = new ReadTx(conn);
      const result = fn(rtx);

      // E2: Post-callback / pre-return transaction ownership verification.
      if (rtx._isInvalidated() || !isDatabaseInTransaction(conn)) {
        rtx._markInvalidated();
        throw new TransactionAbortedError(
          "SQLite terminated the snapshot read transaction before callback returned.",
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

  read<T>(fn: (rtx: ReadTx) => T, options?: SnapshotReadOptions): T {
    return this._executeRead(fn, {
      useCachedFirst: false,
      discoverHeadFn: options?._discoverHeadFn,
    });
  }

  readLatest<T>(fn: (rtx: ReadTx) => T, options?: SnapshotReadOptions): T {
    return this._executeRead(fn, {
      useCachedFirst: false,
      discoverHeadFn: options?._discoverHeadFn,
    });
  }

  /**
   * Helper executing `read` starting from an explicit stale cached head candidate (`F6`).
   */
  _readWithStaleHeadCandidate<T>(
    fn: (rtx: ReadTx) => T,
    staleHead: number,
    options?: SnapshotReadOptions,
  ): T {
    this._cachedHead = staleHead;
    return this._executeRead(fn, {
      useCachedFirst: true,
      discoverHeadFn: options?._discoverHeadFn,
    });
  }

  // ------------------------------------------------------------------
  // Local Private Staging & Irrevocable CAS Write (F1, A1, A2, A9, A12, C3, C5, E13, F3, F4)
  // ------------------------------------------------------------------

  write<T>(fn: (tx: Tx) => T, options?: SnapshotWriteOptions): SnapshotWriteResult<T> {
    this._checkHandleUsable();
    const doSyncFile = options?._syncFileFn ?? this._syncFileFn;
    const doSyncDir = options?._syncDirFn ?? this._syncDirFn;
    const doLink = options?._linkFn ?? this._linkFn;
    const doCommitLink = options?._commitLinkFn ?? doLink;
    const doDiscover = options?._discoverHeadFn ?? this._discoverHeadFn;
    const attemptId = options?._attemptIdOverride ?? newUuidv4();

    let parentManifest!: CommitManifest;
    let targetVersion = 0;
    let newUserVersion = 0;
    let newSha256 = "";
    let newBytes = 0;
    let snapshotName = "";
    let finalSnapPath = "";
    let result!: T;

    withPrivateLocalStagingDir((localTmpDir) => {
      const localDbPath = path.join(localTmpDir, "stage.sqlite");
      let resolvedParent: CommitManifest | null = null;
      let head = doDiscover(this.path);

      for (let reval = 0; reval <= MAX_HEAD_REVALIDATIONS; reval += 1) {
        const candidateManifest = readCommitManifest(this.path, head, {
          expectedStoreId: this.descriptor.store_id,
        });
        const baseSnapPath = path.join(this.path, "snapshots", candidateManifest.snapshot);
        const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);

        let srcFd: number;
        try {
          srcFd = fs.openSync(baseSnapPath, openFlags);
        } catch (err) {
          const code = (err as NodeJS.ErrnoException).code;
          if (code === "ENOENT") {
            if (reval < MAX_HEAD_REVALIDATIONS) {
              const freshHead = doDiscover(this.path);
              if (freshHead > head) {
                head = freshHead;
                continue;
              }
            }
            if (!this._freshnessQualified) {
              throw new IoError(
                `Cannot establish snapshot freshness for missing base candidate ${head}: ${baseSnapPath}`,
              );
            }
            throw new CorruptStoreError(
              `Missing HEAD snapshot file for generation ${head}: ${candidateManifest.snapshot}`,
            );
          }
          if (code === "ELOOP" || code === "EISDIR") {
            throw new CorruptStoreError(
              `Base snapshot is not a regular non-symlink file: ${baseSnapPath}`,
            );
          }
          throw IoError.fromNodeError(err, `Failed opening base snapshot ${baseSnapPath}`);
        }

        let copied: { sha256: string; bytes: number };
        try {
          const srcSt = fs.fstatSync(srcFd);
          if (!srcSt.isFile()) {
            throw new CorruptStoreError(
              `Base snapshot is not a regular non-symlink file: ${baseSnapPath}`,
            );
          }
          copied = copyFdToExclusiveFileAndHash(srcFd, localDbPath, 0o600);
        } finally {
          try {
            fs.closeSync(srcFd);
          } catch {
            // Suppress secondary close error.
          }
        }

        // C5: Verify unmodified local private base copy byte length & full SHA-256
        // STRICTLY BEFORE opening SQLite or invoking caller callback fn!
        const staged = sha256RegularFile(localDbPath);
        if (
          copied.bytes !== candidateManifest.bytes ||
          copied.sha256 !== candidateManifest.sha256 ||
          staged.bytes !== candidateManifest.bytes ||
          staged.sha256 !== candidateManifest.sha256
        ) {
          throw new CorruptStoreError(
            `Unmodified base snapshot ${candidateManifest.snapshot} checksum/size mismatch: ` +
              `expected (${candidateManifest.bytes}, ${candidateManifest.sha256}), ` +
              `got (${staged.bytes}, ${staged.sha256}).`,
          );
        }

        resolvedParent = candidateManifest;
        break;
      }

      if (resolvedParent === null) {
        throw new CorruptStoreError(`Exhausted base head revalidations for ${this.path}.`);
      }

      parentManifest = resolvedParent;
      targetVersion = parentManifest.version + 1;
      if (targetVersion > MAX_SNAPSHOT_VERSION) {
        throw new IoError(
          `Snapshot generation ${targetVersion} exceeds f2.0 maximum ${MAX_SNAPSHOT_VERSION}.`,
        );
      }

      // Step 3: Execute mutable SQLite transaction on local private copy ONLY (A9).
      let committed = false;
      newUserVersion = parentManifest.schema_version;
      let conn: DatabaseSync | null = null;
      let tx: Tx | null = null;

      try {
        try {
          conn = openSqliteDatabase(localDbPath);
          const jmRow = querySingleArrayRow(conn, "PRAGMA journal_mode = DELETE;");
          const jm =
            jmRow && jmRow[0] !== null && jmRow[0] !== undefined
              ? String(jmRow[0]).toLowerCase()
              : "";
          if (jm !== "delete") {
            throw new IoError(
              `Failed setting local snapshot staging journal_mode=DELETE (got ${JSON.stringify(jm)}).`,
            );
          }
          conn.exec("PRAGMA foreign_keys = ON;");
          conn.exec("PRAGMA temp_store = MEMORY;");
          conn.exec("BEGIN IMMEDIATE;");

          const appId = readPragmaInt(conn, "application_id");
          if (appId !== APP_ID) {
            throw new CorruptStoreError(
              `Base snapshot ${parentManifest.snapshot} application_id mismatch: expected ${APP_ID}, got ${appId}.`,
            );
          }
          verifyFsqliteMetaIndexed(conn, this.descriptor);
          const baseUv = readPragmaInt(conn, "user_version");
          if (baseUv !== parentManifest.schema_version) {
            throw new CorruptStoreError(
              `Base snapshot ${parentManifest.snapshot} PRAGMA user_version ${baseUv} disagrees with manifest schema_version ${parentManifest.schema_version}.`,
            );
          }
          if (this.schemaVersion !== null && baseUv > this.schemaVersion) {
            throw new NewerSchemaError(
              `Store PRAGMA user_version (${baseUv}) exceeds handle schema_version ceiling (${this.schemaVersion}).`,
              { user_version: baseUv, schema_version: this.schemaVersion },
            );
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
                `SQLite I/O error preparing local snapshot staging DB: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            if (isSqliteCorrupt(err)) {
              throw new CorruptStoreError(
                `SQLite corruption preparing local snapshot staging DB: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
          }
          throw err;
        }

        // Invoke fn(tx) AT MOST ONCE (A12).
        tx = new Tx(conn);
        try {
          result = fn(tx);
        } catch (err) {
          if (isSqliteError(err)) {
            if (isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error inside snapshot write callback: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            if (isSqliteCorrupt(err)) {
              throw new CorruptStoreError(
                `SQLite corruption inside snapshot write callback: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
          }
          throw err;
        }

        // C3/E13: Final pre-commit transaction ownership check BEFORE revision bump & COMMIT.
        if (tx._isInvalidated() || !isDatabaseInTransaction(conn)) {
          tx._markInvalidated();
          throw new TransactionAbortedError(
            "SQLite terminated the write transaction before commit; zero snapshots published.",
          );
        }
        tx._markClosed();

        // Increment fsqlite_revision if present, then COMMIT with mandatory F3 rollback on error.
        try {
          const hasRev = querySingleArrayRow(
            conn,
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_revision';",
          );
          if (hasRev !== null) {
            conn.exec("UPDATE fsqlite_revision SET revision = revision + 1 WHERE id = 1;");
          }
          conn.exec("COMMIT;");
          // E13: Record commit success IMMEDIATELY after COMMIT succeeds and BEFORE closing!
          committed = true;
        } catch (err) {
          // F3: Immediately execute ROLLBACK if active, preserve constraint errors, NEVER retry!
          rollbackLocalConnOrClose(conn);
          if (isSqliteError(err)) {
            if (isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error during local snapshot COMMIT: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            if (isSqliteCorrupt(err)) {
              throw new CorruptStoreError(
                `SQLite corruption during local snapshot COMMIT: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
          }
          throw err;
        }

        // Post-COMMIT integrity & metadata verification before closing SQLite.
        try {
          const postAppId = readPragmaInt(conn, "application_id");
          if (postAppId !== APP_ID) {
            throw new CorruptStoreError(
              `Callback mutated PRAGMA application_id to ${postAppId}; expected ${APP_ID}.`,
            );
          }
          verifyFsqliteMetaIndexed(conn, this.descriptor);
          const postJmRow = querySingleArrayRow(conn, "PRAGMA journal_mode;");
          const postJm =
            postJmRow && postJmRow[0] !== null && postJmRow[0] !== undefined
              ? String(postJmRow[0]).toLowerCase()
              : "";
          if (postJm !== "delete") {
            throw new CorruptStoreError(
              `Callback changed journal_mode to ${JSON.stringify(postJm)}; snapshot requires 'delete'.`,
            );
          }
          runPragmaQuickCheck(conn);
          newUserVersion = readPragmaInt(conn, "user_version");
        } catch (err) {
          committed = false;
          if (err instanceof CorruptStoreError || err instanceof IoError) {
            throw err;
          }
          if (isSqliteError(err)) {
            if (isSqliteIoerr(err)) {
              throw new IoError(
                `SQLite I/O error verifying committed local snapshot: ${err.message}`,
                sqliteErrorDetails(err),
              );
            }
            throw new CorruptStoreError(
              `Failed verifying committed local snapshot: ${err.message}`,
              sqliteErrorDetails(err),
            );
          }
          throw err;
        }
      } finally {
        if (tx !== null) {
          tx._markClosed();
        }
        if (conn !== null) {
          if (!committed) {
            rollbackLocalConnOrClose(conn);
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

      // E13: Gate transfer & publication strictly on recorded COMMIT success.
      if (!committed) {
        throw new TransactionAbortedError(
          "Local snapshot commit did not succeed; aborting publication.",
        );
      }
      assertNoSqliteSidecars(localDbPath);

      const finalHash = sha256RegularFile(localDbPath);
      newSha256 = finalHash.sha256;
      newBytes = finalHash.bytes;

      // Step 4: Transfer closed private SQLite file to snapshots/<N+1>-<attempt>.sqlite.
      snapshotName = `${formatVersion12(targetVersion)}-${attemptId}.sqlite`;
      const snapshotsDir = path.join(this.path, "snapshots");
      finalSnapPath = transferAndPublishSnapshotPayload(localDbPath, {
        snapshotsDir,
        attemptId,
        snapshotName,
        expectedSha256: newSha256,
        expectedBytes: newBytes,
        syncFileFn: doSyncFile,
        syncDirFn: doSyncDir,
        linkFn: doLink,
      });
    });

    // Step 5: Stage commit manifest & execute MANDATORY PREDECESSOR DURABILITY BARRIER (F1)!
    const commitsDir = path.join(this.path, "commits");
    const tmpManifestPath = path.join(commitsDir, `.tmp-${attemptId}.json`);
    const targetManifestPath = path.join(commitsDir, `${formatVersion12(targetVersion)}.json`);

    const manifestObj = new CommitManifest({
      version: targetVersion,
      attempt_id: attemptId,
      snapshot: snapshotName,
      parent_snapshot: parentManifest.snapshot,
      store_id: this.descriptor.store_id,
      schema_version: newUserVersion,
      sha256: newSha256,
      bytes: newBytes,
      created_at: utcNowIso(),
      writer_id: makeWriterId(attemptId),
    });
    const manifestBytes = canonicalJsonBytes(manifestObj.toDict());

    try {
      writeFileExclusiveAndSync(tmpManifestPath, manifestBytes, 0o600);
    } catch (err) {
      try {
        fs.unlinkSync(tmpManifestPath);
      } catch {
        // Best-effort cleanup.
      }
      try {
        fs.unlinkSync(finalSnapPath);
      } catch {
        // Best-effort cleanup.
      }
      throw err;
    }

    // F1: Mandatory predecessor durability barrier syncDir(commits/) for validated parent N
    // STRICTLY BEFORE calling link() on commits/<N+1>.json!
    try {
      doSyncDir(commitsDir);
    } catch (err) {
      try {
        fs.unlinkSync(tmpManifestPath);
      } catch {
        // Best-effort cleanup.
      }
      try {
        fs.unlinkSync(finalSnapPath);
      } catch {
        // Best-effort cleanup.
      }
      if (err instanceof IoError) {
        throw err;
      }
      throw IoError.fromNodeError(
        err,
        `Predecessor durability syncDir(commits/) failed for parent ${parentManifest.version}`,
      );
    }

    if (options?._beforeCommitLinkHook) {
      options._beforeCommitLinkHook(targetVersion);
    }

    // Step 6: Irrevocable slot publication via link(2) & receipt-first reconciliation (A1, A2, F4).
    const { outcome, manifest: winningManifest } = reconcileCommitSlotPublication({
      storeDir: this.path,
      targetVersion,
      expectedStoreId: this.descriptor.store_id,
      attemptId,
      snapshotName,
      tmpManifestPath,
      targetManifestPath,
      stagedSnapshotPath: finalSnapPath,
      syncDirFn: doSyncDir,
      linkFn: doCommitLink,
      postLinkBeforeSyncHook: options?._postLinkBeforeSyncHook,
    });

    if (outcome === "won") {
      this._cachedHead = Math.max(this._cachedHead ?? 0, targetVersion);
      return { version: targetVersion, result };
    }

    // Proven distinct foreign winner -> throw WriteConflictError (A12: never replay inside write()).
    throw new WriteConflictError(
      `Concurrent writer committed generation ${targetVersion}; attempt ${attemptId} lost CAS race.`,
      {
        version: targetVersion,
        attempt_id: attemptId,
        winning_attempt_id: winningManifest?.attempt_id ?? null,
      },
    );
  }

  writeRetryable<T>(
    fn: (tx: Tx) => T,
    options?: SnapshotWriteRetryableOptions,
  ): SnapshotWriteResult<T> {
    this._checkHandleUsable();
    const maxRetries = options?.maxRetries ?? DEFAULT_SNAPSHOT_WRITE_RETRY_MAX;
    if (!isExactInt(maxRetries) || maxRetries < 0) {
      throw new InvalidArgumentError(
        `maxRetries must be a non-negative integer, got ${String(maxRetries)}.`,
      );
    }

    let attempt = 0;
    while (true) {
      try {
        return this.write(fn);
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
  // Metadata, Seal Export, & Teardown
  // ------------------------------------------------------------------

  revision(): SnapshotRevision {
    this._checkHandleUsable();
    const head = this._discoverHeadFn(this.path);
    this._cachedHead = head;
    return Object.freeze({ storeId: this.descriptor.store_id, version: head });
  }

  seal(dest: string, options?: SnapshotSealOptions): SealResult {
    this._checkHandleUsable();
    const doSyncFile = options?.syncFileFn ?? this._syncFileFn;
    const doSyncDir = options?.syncDirFn ?? this._syncDirFn;
    const destPath = path.resolve(dest);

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

    // Reject dest resolving inside storeDir.
    const storeSt = fs.statSync(fs.realpathSync(this.path), { bigint: true });
    const storeKey = `${storeSt.dev.toString()}:${storeSt.ino.toString()}`;
    let cur = fs.realpathSync(destParent);
    while (true) {
      const curSt = fs.statSync(cur, { bigint: true });
      if (`${curSt.dev.toString()}:${curSt.ino.toString()}` === storeKey) {
        throw new InvalidArgumentError(
          `Seal destination ${destPath} resolves inside store directory ${this.path}.`,
        );
      }
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }

    const { manifest, snapPath } = this._resolveHeadWithRevalidationForRead({
      useCachedFirst: false,
    });

    let stagingDir: string | null = null;
    let stagedFile: string | null = null;
    let linked = false;

    try {
      stagingDir = path.join(destParent, `.fsqlite-seal-${newUuidv4()}`);
      try {
        fs.mkdirSync(stagingDir, { mode: 0o700 });
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to create seal staging directory ${stagingDir}`);
      }

      stagedFile = path.join(stagingDir, "sealed.sqlite");
      const srcFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
      let srcFd: number;
      try {
        srcFd = fs.openSync(snapPath, srcFlags);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          throw new CorruptStoreError(`HEAD snapshot disappeared during seal: ${snapPath}`);
        }
        throw IoError.fromNodeError(err, `Failed to open ${snapPath}`);
      }

      try {
        const srcSt = fs.fstatSync(srcFd);
        if (!srcSt.isFile()) {
          throw new CorruptStoreError(`HEAD snapshot is not a regular file: ${snapPath}`);
        }
        const copied = copyFdToExclusiveFileAndHash(srcFd, stagedFile, 0o600);
        if (copied.bytes !== manifest.bytes || copied.sha256 !== manifest.sha256) {
          throw new CorruptStoreError(
            `HEAD snapshot ${manifest.snapshot} checksum/size mismatch during seal: ` +
              `expected (${manifest.bytes}, ${manifest.sha256}), got (${copied.bytes}, ${copied.sha256}).`,
          );
        }
      } finally {
        try {
          fs.closeSync(srcFd);
        } catch {
          // Suppress secondary close error.
        }
      }

      fs.chmodSync(stagedFile, 0o600);

      let fkViolations = 0;
      const verifyUri = toSqliteFileUri(stagedFile, "mode=ro");
      const vconn = openSqliteDatabase(verifyUri, { readOnly: true });
      try {
        const jmRow = querySingleArrayRow(vconn, "PRAGMA journal_mode;");
        const jm =
          jmRow && jmRow[0] !== null && jmRow[0] !== undefined
            ? String(jmRow[0]).toLowerCase()
            : "";
        if (jm !== "delete") {
          throw new CorruptStoreError(
            `Sealed snapshot export expected journal_mode='delete', got ${JSON.stringify(jm)}.`,
          );
        }
        const appId = readPragmaInt(vconn, "application_id");
        if (appId !== APP_ID) {
          throw new CorruptStoreError(
            `Sealed snapshot export application_id mismatch: expected ${APP_ID}, got ${appId}.`,
          );
        }
        const uv = readPragmaInt(vconn, "user_version");
        if (uv !== manifest.schema_version) {
          throw new CorruptStoreError(
            `Sealed snapshot export user_version ${uv} disagrees with manifest ${manifest.schema_version}.`,
          );
        }
        verifyFsqliteMetaIndexed(vconn, this.descriptor);
        runPragmaQuickCheck(vconn);
        fkViolations = countForeignKeyViolations(vconn);
      } finally {
        try {
          if (vconn.isOpen) vconn.close();
        } catch {
          // Suppress close error.
        }
      }

      doSyncFile(stagedFile);

      try {
        fs.linkSync(stagedFile, destPath);
        linked = true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "EEXIST") {
          throw new InvalidArgumentError(`Seal destination already exists: ${destPath}`);
        }
        throw IoError.fromNodeError(
          err,
          `Failed publishing sealed export via link(${stagedFile}, ${destPath})`,
        );
      }

      doSyncDir(destParent);
      fs.unlinkSync(stagedFile);
      stagedFile = null;
      fs.rmdirSync(stagingDir);
      stagingDir = null;
      doSyncDir(destParent);

      const exportedBytes = fs.statSync(destPath).size;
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
    }
  }

  close(): void {
    if (process.pid !== this._creatorPid) {
      throw new HandleOwnershipError(
        "SnapshotStore.close() cannot be called in a forked child process.",
        { creator_pid: this._creatorPid, current_pid: process.pid },
      );
    }
    checkProcessNotForked();
    this._closed = true;
  }

  [Symbol.dispose](): void {
    this.close();
  }
}

// ---------------------------------------------------------------------------
// Initialization, Crash Recovery (Branch A & Branch B), & Open Entry Points
// ---------------------------------------------------------------------------

export interface InitSnapshotStoreOptions {
  durability?: StoreDurability | string;
  blobsMode?: StoreBlobsMode | string;
  schemaVersion?: number | null;
  allowQualifiedShared?: boolean;
  allowUnverifiedSnapshotCache?: boolean;
  freshnessQualified?: boolean;
  existOk?: boolean;
  initLockTimeoutMs?: number;
  mountResolver?: (targetPath: string) => MountInfo;
  syncFileFn?: (filePath: string) => void;
  syncDirFn?: (dirPath: string) => void;
  linkFn?: (existingPath: string, newPath: string) => void;
  discoverHeadFn?: (storeDir: string) => number;
  _gen1LinkFn?: (existingPath: string, newPath: string) => void;
  _gen1AttemptIdOverride?: string;
}

export interface OpenSnapshotStoreOptions {
  schemaVersion?: number | null;
  allowQualifiedShared?: boolean;
  allowUnverifiedSnapshotCache?: boolean;
  freshnessQualified?: boolean;
  mountResolver?: (targetPath: string) => MountInfo;
  syncFileFn?: (filePath: string) => void;
  syncDirFn?: (dirPath: string) => void;
  linkFn?: (existingPath: string, newPath: string) => void;
  discoverHeadFn?: (storeDir: string) => number;
}

function validateSnapshotInitOptions(options: {
  durability: string;
  blobsMode: string;
  schemaVersion: number | null;
  initLockTimeoutMs: number;
}): { durability: StoreDurability; blobsMode: StoreBlobsMode } {
  const { durability, blobsMode, schemaVersion, initLockTimeoutMs } = options;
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
  if (!isExactInt(initLockTimeoutMs) || initLockTimeoutMs < 0) {
    throw new InvalidArgumentError(
      `initLockTimeoutMs must be a non-negative integer, got ${String(initLockTimeoutMs)}.`,
    );
  }
  return {
    durability: durability as StoreDurability,
    blobsMode: blobsMode as StoreBlobsMode,
  };
}

function checkSnapshotMountAdmission(
  mountInfo: MountInfo,
  options: {
    durability: StoreDurability;
    allowQualifiedShared: boolean;
    allowUnverifiedSnapshotCache: boolean;
  },
): void {
  if (
    !admitMount(mountInfo, {
      engine: "snapshot",
      durability: options.durability,
      allowQualifiedShared: options.allowQualifiedShared,
      allowUnverifiedSnapshotCache: options.allowUnverifiedSnapshotCache,
    })
  ) {
    throw new NonLocalMountError(
      `Mount ${JSON.stringify(mountInfo.mountPoint)} (fstype=${JSON.stringify(mountInfo.fstype)}, ` +
        `local_locks=${mountInfo.localLocks}, persistent=${mountInfo.persistent}) ` +
        `cannot admit snapshot store with durability=${JSON.stringify(options.durability)}.`,
    );
  }
}

function createGen1LocalDatabase(localDbPath: string, intent: InitIntent): number {
  const openFlags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);
  try {
    const fd = fs.openSync(localDbPath, openFlags, 0o600);
    fs.closeSync(fd);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed pre-creating generation-1 staging DB ${localDbPath}`);
  }

  const conn = openSqliteDatabase(localDbPath);
  try {
    const jmRow = querySingleArrayRow(conn, "PRAGMA journal_mode = DELETE;");
    const jm =
      jmRow && jmRow[0] !== null && jmRow[0] !== undefined ? String(jmRow[0]).toLowerCase() : "";
    if (jm !== "delete") {
      throw new IoError(
        `Failed setting journal_mode=DELETE for generation 1 (got ${JSON.stringify(jm)}).`,
      );
    }
    conn.exec("PRAGMA foreign_keys = ON;");
    conn.exec("PRAGMA temp_store = MEMORY;");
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
      insertMeta.run("engine", "snapshot");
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
      conn.exec(FSQLITE_INBOX_APPLIED_DDL);
      conn.exec("COMMIT;");
    } catch (err) {
      rollbackLocalConnOrClose(conn);
      throw err;
    }

    runPragmaQuickCheck(conn);
    return readPragmaInt(conn, "user_version");
  } catch (err) {
    if (err instanceof CorruptStoreError || err instanceof IoError) {
      throw err;
    }
    if (isSqliteError(err)) {
      throw new IoError(
        `Failed initializing generation-1 snapshot database ${localDbPath}: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  } finally {
    try {
      if (conn.isOpen) conn.close();
    } catch {
      // Suppress close error.
    }
  }
}

function adoptGen1Baseline(
  storeDir: string,
  options: {
    intent: InitIntent;
    syncFileFn: (filePath: string) => void;
    syncDirFn: (dirPath: string) => void;
  },
): void {
  const commitsDir = path.join(storeDir, "commits");
  const snapshotsDir = path.join(storeDir, "snapshots");
  const gen1Path = path.join(commitsDir, "000000000001.json");

  let raw: Buffer;
  try {
    raw = readBoundedRegularFile(gen1Path, MAX_MANIFEST_BYTES);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new CorruptStoreError(`Missing generation-1 commit receipt: ${gen1Path}`);
    }
    if (err instanceof NonRegularFileError || err instanceof StrictJsonError) {
      throw new CorruptStoreError(
        `Invalid generation-1 commit receipt ${gen1Path}: ${err.message}`,
      );
    }
    throw err;
  }

  const manifest = validateCommitReceipt(raw, {
    expectedVersion: 1,
    expectedStoreId: options.intent.store_id,
  });
  if (manifest.parent_snapshot !== null) {
    throw new CorruptStoreError(
      `Generation-1 receipt must have parent_snapshot=null, got ${JSON.stringify(manifest.parent_snapshot)}.`,
    );
  }

  const snapPath = path.join(snapshotsDir, manifest.snapshot);
  let actual: { sha256: string; bytes: number };
  try {
    actual = sha256RegularFile(snapPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new CorruptStoreError(
        `Missing generation-1 snapshot file referenced by receipt: ${snapPath}`,
      );
    }
    throw err;
  }

  if (actual.bytes !== manifest.bytes || actual.sha256 !== manifest.sha256) {
    throw new CorruptStoreError(
      `Adopted generation-1 snapshot ${manifest.snapshot} checksum/size mismatch: ` +
        `expected (${manifest.bytes}, ${manifest.sha256}), got (${actual.bytes}, ${actual.sha256}).`,
    );
  }

  const header = readSqliteHeaderReadonly(snapPath);
  if (header.applicationId !== APP_ID) {
    throw new CorruptStoreError(
      `Adopted generation-1 snapshot application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
    );
  }
  if (header.userVersion !== manifest.schema_version) {
    throw new CorruptStoreError(
      `Adopted generation-1 snapshot header user_version ${header.userVersion} disagrees with manifest schema_version ${manifest.schema_version}.`,
    );
  }

  const expectedDesc = new StoreDescriptor({
    format: FORMAT_VERSION,
    store_id: options.intent.store_id,
    engine: "snapshot",
    durability: options.intent.durability,
    blobs_mode: options.intent.blobs_mode,
    app_id: APP_ID,
    created_at: options.intent.created_at,
  });

  openFrozenSnapshotReadonly(snapPath, (conn) => {
    verifyFsqliteMetaIndexed(conn, expectedDesc);
    const uv = readPragmaInt(conn, "user_version");
    if (uv !== manifest.schema_version) {
      throw new CorruptStoreError(
        `Adopted generation-1 snapshot PRAGMA user_version ${uv} disagrees with manifest schema_version ${manifest.schema_version}.`,
      );
    }
    if (options.intent.schema_version !== null && uv !== options.intent.schema_version) {
      throw new CorruptStoreError(
        `Adopted generation-1 snapshot PRAGMA user_version ${uv} disagrees with init.intent.json schema_version ${options.intent.schema_version}.`,
      );
    }
    runPragmaQuickCheck(conn);
    if (options.intent.blobs_mode === "cas") {
      validateBlobRefsTable(conn);
    }
  });

  // D2: Unconditional durability barriers BEFORE proceeding to Step 5 (fsqlite.json).
  options.syncFileFn(snapPath);
  options.syncDirFn(snapshotsDir);
  options.syncDirFn(commitsDir);
}

function adoptInitIntentSnapshot(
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
    intent.engine !== "snapshot" ||
    intent.durability !== options.durability ||
    intent.blobs_mode !== options.blobsMode ||
    intent.app_id !== APP_ID ||
    intent.schema_version !== options.schemaVersion
  ) {
    throw new StoreConfigConflictError(
      "Requested options conflict with existing init.intent.json " +
        `(intent: engine=${JSON.stringify(intent.engine)}, durability=${JSON.stringify(intent.durability)}, ` +
        `blobs_mode=${JSON.stringify(intent.blobs_mode)}, schema_version=${String(intent.schema_version)}; ` +
        `requested: engine='snapshot', durability=${JSON.stringify(options.durability)}, ` +
        `blobs_mode=${JSON.stringify(options.blobsMode)}, schema_version=${String(options.schemaVersion)}).`,
    );
  }

  // E3: Mandatory syncDir(<storeDir>) IMMEDIATELY upon adopting existing intent!
  options.syncDirFn(storeDir);
  return intent;
}

function loadOrPublishInitIntentSnapshot(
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
    return adoptInitIntentSnapshot(storeDir, options);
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
    engine: "snapshot",
    durability: options.durability,
    blobs_mode: options.blobsMode,
    app_id: APP_ID,
    schema_version: options.schemaVersion,
    attempt_id: newUuidv4(),
    created_at: utcNowIso(),
  });

  const { published } = canonicalPublishCreateOnly(
    storeDir,
    "init.intent.json",
    canonicalJsonBytes(freshIntent.toDict()),
    {
      tempPrefix: "init.intent.json.tmp",
      mode: 0o600,
      unlinkTmpOnEexist: true,
      syncDirFn: options.syncDirFn,
      linkFn: options.linkFn,
    },
  );
  if (published) {
    return freshIntent;
  }
  return adoptInitIntentSnapshot(storeDir, options);
}

function adoptPublishedSnapshotStoreForInit(
  storeDir: string,
  options: {
    durability: StoreDurability;
    blobsMode: StoreBlobsMode;
    schemaVersion: number | null;
    existOk: boolean;
    allowQualifiedShared: boolean;
    allowUnverifiedSnapshotCache: boolean;
    freshnessQualified: boolean;
    mountInfo: MountInfo;
    mountResolver?: (targetPath: string) => MountInfo;
    syncFileFn: (filePath: string) => void;
    syncDirFn: (dirPath: string) => void;
    linkFn?: (existingPath: string, newPath: string) => void;
    discoverHeadFn?: (storeDir: string) => number;
  },
): SnapshotStore {
  if (!options.existOk) {
    throw new StoreAlreadyExistsError(`Store already exists at ${storeDir}.`);
  }

  const descriptor = readStoreDescriptor(storeDir);
  if (
    descriptor.engine !== "snapshot" ||
    descriptor.durability !== options.durability ||
    descriptor.blobs_mode !== options.blobsMode ||
    descriptor.app_id !== APP_ID
  ) {
    throw new StoreConfigConflictError(
      "Requested options conflict with existing fsqlite.json descriptor " +
        `(existing: engine=${JSON.stringify(descriptor.engine)}, durability=${JSON.stringify(descriptor.durability)}, ` +
        `blobs_mode=${JSON.stringify(descriptor.blobs_mode)}; requested: engine='snapshot', ` +
        `durability=${JSON.stringify(options.durability)}, blobs_mode=${JSON.stringify(options.blobsMode)}).`,
    );
  }

  const discover = options.discoverHeadFn ?? discoverSnapshotHead;
  let head = discover(storeDir);
  let headManifest: CommitManifest | null = null;
  let headSnapPath: string | null = null;

  for (let reval = 0; reval <= MAX_HEAD_REVALIDATIONS; reval += 1) {
    // E8: Verify gap-free receipts 1..head WITHOUT requiring legally reclaimed historical snapshots < head.
    const manifests = loadVerifiedReceiptChain(storeDir, head, {
      expectedStoreId: descriptor.store_id,
    });
    const candidate = manifests.get(head);
    if (!candidate) {
      throw new CorruptStoreError(`Missing HEAD commit receipt ${head} in ${storeDir}.`);
    }
    const snapPath = path.join(storeDir, "snapshots", candidate.snapshot);
    let actual: { sha256: string; bytes: number };
    try {
      actual = sha256RegularFile(snapPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        if (reval < MAX_HEAD_REVALIDATIONS) {
          const freshHead = discover(storeDir);
          if (freshHead > head) {
            head = freshHead;
            continue;
          }
        }
        if (!options.freshnessQualified) {
          throw new IoError(
            `Cannot establish snapshot freshness for missing HEAD candidate ${head}: ${snapPath}`,
          );
        }
        throw new CorruptStoreError(
          `Missing HEAD snapshot file for generation ${head}: ${candidate.snapshot}`,
        );
      }
      throw err;
    }

    if (actual.bytes !== candidate.bytes || actual.sha256 !== candidate.sha256) {
      throw new CorruptStoreError(
        `HEAD snapshot ${candidate.snapshot} checksum/size mismatch: ` +
          `expected (${candidate.bytes}, ${candidate.sha256}), got (${actual.bytes}, ${actual.sha256}).`,
      );
    }
    headManifest = candidate;
    headSnapPath = snapPath;
    break;
  }

  if (headManifest === null || headSnapPath === null) {
    throw new CorruptStoreError(`Exhausted HEAD revalidations for ${storeDir}.`);
  }

  const header = readSqliteHeaderReadonly(headSnapPath);
  if (header.applicationId !== APP_ID) {
    throw new CorruptStoreError(
      `HEAD snapshot application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
    );
  }
  if (header.userVersion !== headManifest.schema_version) {
    throw new CorruptStoreError(
      `HEAD snapshot header user_version ${header.userVersion} disagrees with manifest schema_version ${headManifest.schema_version}.`,
    );
  }

  const resolvedManifest = headManifest;
  openFrozenSnapshotReadonly(headSnapPath, (conn) => {
    verifyFsqliteMetaIndexed(conn, descriptor);
    const uv = readPragmaInt(conn, "user_version");
    if (uv !== resolvedManifest.schema_version) {
      throw new CorruptStoreError(
        `HEAD snapshot PRAGMA user_version ${uv} disagrees with manifest schema_version ${resolvedManifest.schema_version}.`,
      );
    }
    if (descriptor.blobs_mode === "cas") {
      validateBlobRefsTable(conn);
    }
    // A4: Verify HEAD snapshot user_version <= schemaVersion ceiling!
    if (options.schemaVersion !== null && uv > options.schemaVersion) {
      throw new NewerSchemaError(
        `Store PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${options.schemaVersion}).`,
        { user_version: uv, schema_version: options.schemaVersion },
      );
    }
  });

  // D2: Mandatory adoption durability barriers BEFORE returning success!
  options.syncDirFn(path.join(storeDir, "snapshots"));
  options.syncDirFn(path.join(storeDir, "commits"));
  options.syncDirFn(storeDir);

  return new SnapshotStore({
    path: storeDir,
    descriptor,
    mount: options.mountInfo,
    schemaVersion: options.schemaVersion,
    allowQualifiedShared: options.allowQualifiedShared,
    allowUnverifiedSnapshotCache: options.allowUnverifiedSnapshotCache,
    freshnessQualified: options.freshnessQualified,
    mountResolver: options.mountResolver,
    syncFileFn: options.syncFileFn,
    syncDirFn: options.syncDirFn,
    linkFn: options.linkFn,
    discoverHeadFn: options.discoverHeadFn,
    initialHead: head,
  });
}

/**
 * Initialize (or compatibly adopt when `existOk: true`) an f2.0 `snapshot` store.
 */
export function initSnapshotStore(
  storePath: string,
  options?: InitSnapshotStoreOptions,
): SnapshotStore {
  checkProcessNotForked();

  const durabilityInput = options?.durability ?? "authoritative";
  const blobsModeInput = options?.blobsMode ?? "none";
  const schemaVersion = options?.schemaVersion === undefined ? 0 : options.schemaVersion;
  const allowQualifiedShared = options?.allowQualifiedShared ?? false;
  const allowUnverifiedSnapshotCache = options?.allowUnverifiedSnapshotCache ?? false;
  const freshnessQualified = options?.freshnessQualified ?? true;
  const existOk = options?.existOk ?? false;
  const initLockTimeoutMs = options?.initLockTimeoutMs ?? DEFAULT_INIT_LOCK_TIMEOUT_MS;
  const doSyncFile = options?.syncFileFn ?? defaultSyncFile;
  const doSyncDir = options?.syncDirFn ?? defaultSyncDir;
  const linkFn = options?.linkFn;
  const discoverHeadFn = options?.discoverHeadFn;

  const { durability, blobsMode } = validateSnapshotInitOptions({
    durability: durabilityInput,
    blobsMode: blobsModeInput,
    schemaVersion,
    initLockTimeoutMs,
  });

  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
  const reqMount = resolveFn(storePath);
  checkSnapshotMountAdmission(reqMount, {
    durability,
    allowQualifiedShared,
    allowUnverifiedSnapshotCache,
  });

  // Step 1: Fast pre-check for existing fsqlite.json before taking init lock.
  const descPath = path.join(storePath, "fsqlite.json");
  if (pathLexists(descPath)) {
    return adoptPublishedSnapshotStoreForInit(storePath, {
      durability,
      blobsMode,
      schemaVersion,
      existOk,
      allowQualifiedShared,
      allowUnverifiedSnapshotCache,
      freshnessQualified,
      mountInfo: reqMount,
      mountResolver: options?.mountResolver,
      syncFileFn: doSyncFile,
      syncDirFn: doSyncDir,
      linkFn,
      discoverHeadFn,
    });
  }

  // Step 2: Ensure <storeDir> (0700) and acquire advisory locks/init.lock/.
  ensureDirTree0700(storePath, doSyncDir);
  const initLock = new DirLock(path.join(storePath, "locks"), "init", {
    localLocks: reqMount.localLocks,
    timeoutMs: initLockTimeoutMs,
    purpose: "init",
    syncDirFn: doSyncDir,
  });

  const doLink = linkFn ?? fs.linkSync;
  const doGen1Link = options?._gen1LinkFn ?? doLink;
  let adoptedAfterLock = false;

  initLock.withLock(() => {
    // B2: Mandatory immediate post-lock re-check of fsqlite.json.
    if (pathLexists(descPath)) {
      adoptedAfterLock = true;
      return;
    }

    const intent = loadOrPublishInitIntentSnapshot(storePath, {
      durability,
      blobsMode,
      schemaVersion,
      existOk,
      syncDirFn: doSyncDir,
      linkFn,
    });

    // Pre-create required directories (B5).
    precreateSnapshotSubdirs(storePath, intent.blobs_mode, doSyncDir);

    const commitsDir = path.join(storePath, "commits");
    const snapshotsDir = path.join(storePath, "snapshots");
    const gen1ReceiptPath = path.join(commitsDir, "000000000001.json");

    if (pathLexists(gen1ReceiptPath)) {
      // Branch A: Generation 1 receipt already exists -> verify & sync barriers (D2).
      adoptGen1Baseline(storePath, {
        intent,
        syncFileFn: doSyncFile,
        syncDirFn: doSyncDir,
      });
    } else {
      // Branch B (E1): NEVER delete pre-existing foreign snapshot or staging files!
      const myAttemptId = options?._gen1AttemptIdOverride ?? newUuidv4();
      const mySnapshot = `000000000001-${myAttemptId}.sqlite`;

      let actualUv = 0;
      let gen1Sha256 = "";
      let gen1Bytes = 0;
      let finalSnapPath = "";

      withPrivateLocalStagingDir((localTmpDir) => {
        const localDbPath = path.join(localTmpDir, "gen1.sqlite");
        actualUv = createGen1LocalDatabase(localDbPath, intent);
        assertNoSqliteSidecars(localDbPath);
        const h = sha256RegularFile(localDbPath);
        gen1Sha256 = h.sha256;
        gen1Bytes = h.bytes;

        finalSnapPath = transferAndPublishSnapshotPayload(localDbPath, {
          snapshotsDir,
          attemptId: myAttemptId,
          snapshotName: mySnapshot,
          expectedSha256: gen1Sha256,
          expectedBytes: gen1Bytes,
          syncFileFn: doSyncFile,
          syncDirFn: doSyncDir,
          linkFn: doLink,
        });
      });

      const tmpManifestPath = path.join(commitsDir, `.tmp-${myAttemptId}.json`);
      const gen1Manifest = new CommitManifest({
        version: 1,
        attempt_id: myAttemptId,
        snapshot: mySnapshot,
        parent_snapshot: null,
        store_id: intent.store_id,
        schema_version: actualUv,
        sha256: gen1Sha256,
        bytes: gen1Bytes,
        created_at: utcNowIso(),
        writer_id: makeWriterId(myAttemptId),
      });
      writeFileExclusiveAndSync(tmpManifestPath, canonicalJsonBytes(gen1Manifest.toDict()), 0o600);

      const { outcome } = reconcileCommitSlotPublication({
        storeDir: storePath,
        targetVersion: 1,
        expectedStoreId: intent.store_id,
        attemptId: myAttemptId,
        snapshotName: mySnapshot,
        tmpManifestPath,
        targetManifestPath: gen1ReceiptPath,
        stagedSnapshotPath: finalSnapPath,
        syncDirFn: doSyncDir,
        linkFn: doGen1Link,
      });

      if (outcome === "foreign_win") {
        if (pathLexists(descPath)) {
          adoptedAfterLock = true;
        } else if (!existOk) {
          throw new StoreAlreadyExistsError(
            `Concurrent initializer already published generation 1 at ${storePath}.`,
          );
        } else {
          adoptGen1Baseline(storePath, {
            intent,
            syncFileFn: doSyncFile,
            syncDirFn: doSyncDir,
          });
        }
      }
    }

    // Step 5: Publish fsqlite.json strictly LAST via F9 create-only link().
    if (!adoptedAfterLock) {
      const descriptor = new StoreDescriptor({
        format: FORMAT_VERSION,
        store_id: intent.store_id,
        engine: "snapshot",
        durability: intent.durability,
        blobs_mode: intent.blobs_mode,
        app_id: APP_ID,
        created_at: intent.created_at,
      });
      const { published } = canonicalPublishCreateOnly(
        storePath,
        "fsqlite.json",
        canonicalJsonBytes(descriptor.toDict()),
        {
          tempPrefix: "fsqlite.json.tmp",
          mode: 0o600,
          unlinkTmpOnEexist: true,
          syncDirFn: doSyncDir,
          linkFn,
        },
      );

      const intentPath = path.join(storePath, "init.intent.json");
      if (published) {
        try {
          fs.unlinkSync(intentPath);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw IoError.fromNodeError(err, `Failed to unlink ${intentPath}`);
          }
        }
        doSyncDir(storePath);
      } else {
        doSyncDir(storePath);
        readStoreDescriptor(storePath);
        try {
          fs.unlinkSync(intentPath);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
            throw IoError.fromNodeError(err, `Failed to unlink ${intentPath}`);
          }
        }
        doSyncDir(storePath);
        adoptedAfterLock = true;
      }
    }
  });

  if (adoptedAfterLock) {
    return adoptPublishedSnapshotStoreForInit(storePath, {
      durability,
      blobsMode,
      schemaVersion,
      existOk,
      allowQualifiedShared,
      allowUnverifiedSnapshotCache,
      freshnessQualified,
      mountInfo: reqMount,
      mountResolver: options?.mountResolver,
      syncFileFn: doSyncFile,
      syncDirFn: doSyncDir,
      linkFn,
      discoverHeadFn,
    });
  }

  const finalDescriptor = readStoreDescriptor(storePath);
  const discover = discoverHeadFn ?? discoverSnapshotHead;
  const head = discover(storePath);
  return new SnapshotStore({
    path: storePath,
    descriptor: finalDescriptor,
    mount: reqMount,
    schemaVersion,
    allowQualifiedShared,
    allowUnverifiedSnapshotCache,
    freshnessQualified,
    mountResolver: options?.mountResolver,
    syncFileFn: doSyncFile,
    syncDirFn: doSyncDir,
    linkFn,
    discoverHeadFn,
    initialHead: head,
  });
}

/**
 * Open an existing f2.0 `snapshot` store strictly read-only without upgrading format or schema.
 */
export function openSnapshotStore(
  storePath: string,
  options?: OpenSnapshotStoreOptions,
): SnapshotStore {
  checkProcessNotForked();
  const schemaVersion = options?.schemaVersion ?? null;
  if (
    schemaVersion !== null &&
    (!isExactInt(schemaVersion) || schemaVersion < INT32_MIN || schemaVersion > INT32_MAX)
  ) {
    throw new InvalidArgumentError(
      `schemaVersion must be a 32-bit signed integer or null, got ${String(schemaVersion)}.`,
    );
  }

  const allowQualifiedShared = options?.allowQualifiedShared ?? false;
  const allowUnverifiedSnapshotCache = options?.allowUnverifiedSnapshotCache ?? false;
  const freshnessQualified = options?.freshnessQualified ?? true;

  const descriptor = readStoreDescriptor(storePath);
  if (descriptor.engine !== "snapshot") {
    throw new StoreConfigConflictError(
      `Expected snapshot store at ${storePath}, found engine=${JSON.stringify(descriptor.engine)}.`,
    );
  }

  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
  const mountInfo = resolveFn(storePath);
  checkSnapshotMountAdmission(mountInfo, {
    durability: descriptor.durability,
    allowQualifiedShared,
    allowUnverifiedSnapshotCache,
  });

  const store = new SnapshotStore({
    path: storePath,
    descriptor,
    mount: mountInfo,
    schemaVersion,
    allowQualifiedShared,
    allowUnverifiedSnapshotCache,
    freshnessQualified,
    mountResolver: options?.mountResolver,
    syncFileFn: options?.syncFileFn ?? defaultSyncFile,
    syncDirFn: options?.syncDirFn ?? defaultSyncDir,
    linkFn: options?.linkFn,
    discoverHeadFn: options?.discoverHeadFn,
  });

  // Structural read-only verification on open (ZERO writes, 0555/0444 safe, enforces A13 & F6).
  const { manifest, snapPath } = store._resolveHeadWithRevalidationForRead({
    useCachedFirst: false,
  });
  openFrozenSnapshotReadonly(snapPath, (conn) => {
    verifyFsqliteMetaIndexed(conn, descriptor);
    const appId = readPragmaInt(conn, "application_id");
    if (appId !== APP_ID) {
      throw new CorruptStoreError(
        `HEAD snapshot ${manifest.snapshot} application_id mismatch: expected ${APP_ID}, got ${appId}.`,
      );
    }
    const uv = readPragmaInt(conn, "user_version");
    if (uv !== manifest.schema_version) {
      throw new CorruptStoreError(
        `HEAD snapshot ${manifest.snapshot} PRAGMA user_version ${uv} disagrees with manifest schema_version ${manifest.schema_version}.`,
      );
    }
    if (schemaVersion !== null && uv > schemaVersion) {
      throw new NewerSchemaError(
        `Store PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${schemaVersion}).`,
        { user_version: uv, schema_version: schemaVersion },
      );
    }
  });

  return store;
}

/**
 * Idempotently open or create an f2.0 `snapshot` store (`initSnapshotStore(..., { existOk: true })`).
 */
export function openOrCreateSnapshotStore(
  storePath: string,
  options?: Omit<InitSnapshotStoreOptions, "existOk">,
): SnapshotStore {
  return initSnapshotStore(storePath, { ...options, existOk: true });
}
