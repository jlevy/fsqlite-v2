/**
 * Store recognition, deep verification, filesystem inspection, stats, doctor, compact, and seal.
 *
 * Implements:
 * - `docs/format-spec.md#store-recognition-deep-verification-and-error-taxonomy`
 * - `docs/format-spec.md#cli---json-output-schemas-and-golden-normalization-rules`
 * - `docs/format-spec.md#snapshot-engine-contract` (strictly read-only recognition, validation, seal)
 * - `conformance/schemas/cli-envelopes.json`
 */

import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import type { DatabaseSync } from "node:sqlite";

import { HEX_SHARD_RE, sha256RegularFile } from "./blobs.js";
import { inspectLocksReadonly } from "./dirlock.js";
import type { InspectedLockEntry } from "./dirlock.js";
import { syncDir as defaultSyncDir, syncFd, syncFile as defaultSyncFile } from "./durability.js";
import {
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
} from "./errors.js";
import type { FsqliteErrorDict } from "./errors.js";
import {
  APP_ID,
  StoreDescriptor,
  isExactInt,
  isValidSha256,
  isValidUuidv4,
  newUuidv4,
} from "./json-strict.js";
import type { StoreDescriptorDict } from "./json-strict.js";
import {
  admitMount,
  resolveMount,
  resolveNearestExistingAncestor,
  resolveRelocation,
} from "./mount.js";
import type { MountInfo, MountInfoDict, RelocationFsinspectDict, SharingScope } from "./mount.js";
import {
  BLOB_REFS_REQUIRED_COLUMNS,
  COMMIT_FILENAME_RE,
  COMMIT_MANIFEST_REQUIRED_KEYS,
  CommitManifest,
  MAX_HEAD_REVALIDATIONS,
  MAX_SNAPSHOT_VERSION,
  SNAPSHOT_FILENAME_RE,
  countForeignKeyViolations,
  discoverSnapshotHead,
  loadVerifiedReceiptChain,
  openFrozenSnapshotReadonly,
  parseCommitManifestBytes,
  readCommitManifest,
  readPragmaInt,
  runPragmaQuickCheck,
  validateBlobRefsTable,
  verifyFsqliteMetaIndexed,
} from "./snapshot.js";
import type { CommitManifestDict, ValidatedBlobRef } from "./snapshot.js";
import {
  DEFAULT_BUSY_TIMEOUT_MS,
  DEFAULT_JOURNAL_SIZE_LIMIT,
  MIN_SQLITE_VERSION,
  SealResult,
  borrowRegistryConnection,
  checkProcessNotForked,
  checkSqliteVersion,
  getSqliteVersion,
  hasInitOrBaselineMarkers,
  isDatabaseInTransaction,
  isGuestCoordinationUnavailable,
  isSqliteCorrupt,
  isSqliteError,
  isSqliteIoerr,
  openSqliteDatabase,
  openWalStore,
  readSqliteHeaderReadonly,
  readStoreDescriptor,
  sqliteErrorDetails,
  toSqliteFileUri,
} from "./wal.js";
import type {
  CompactResultDict,
  RevisionState,
  SealResultDict,
  SqliteVersionTuple,
} from "./wal.js";

// Re-export shared constants & helpers for full recognize module parity.
export {
  BLOB_REFS_REQUIRED_COLUMNS,
  COMMIT_FILENAME_RE,
  COMMIT_MANIFEST_REQUIRED_KEYS,
  CommitManifest,
  HEX_SHARD_RE,
  MAX_HEAD_REVALIDATIONS,
  MAX_SNAPSHOT_VERSION,
  SNAPSHOT_FILENAME_RE,
  countForeignKeyViolations,
  discoverSnapshotHead,
  hasInitOrBaselineMarkers,
  loadVerifiedReceiptChain,
  openFrozenSnapshotReadonly,
  parseCommitManifestBytes,
  readCommitManifest,
  readPragmaInt,
  readStoreDescriptor,
  runPragmaQuickCheck,
  sha256RegularFile,
  validateBlobRefsTable,
  verifyFsqliteMetaIndexed,
};
export type { CommitManifestDict, ValidatedBlobRef };

// ---------------------------------------------------------------------------
// Normative CLI envelope types matching conformance/schemas/cli-envelopes.json
// ---------------------------------------------------------------------------

export type StoreEnvelopeState =
  "healthy" | "error" | "in-flight" | "corrupt" | "not-a-store" | "invalid" | "unsupported";

export type CheckDepth = "structural" | "deep" | null;

export type StoreCommandName = "info" | "validate" | "stats" | "doctor" | "compact" | "gc" | "seal";

export interface StoreChecksDict {
  verified_checksums: boolean | null;
  verified_sqlite_integrity: boolean | null;
  verified_blobs: boolean | null;
  foreign_key_violations: number | null;
  present_snapshots: number | null;
  reclaimed_snapshots: number | null;
}

export interface StoreBaseEnvelope {
  ok: boolean;
  state: StoreEnvelopeState;
  depth: CheckDepth;
  path: string;
  effective_path: string | null;
  relocated: boolean | null;
  sharing_scope: SharingScope | null;
  descriptor: StoreDescriptorDict | null;
  checks: StoreChecksDict;
  error: FsqliteErrorDict | null;
  [key: string]: unknown;
}

export interface InfoEnvelope extends StoreBaseEnvelope {
  sqlite_version: string | null;
  user_version: number | null;
  wal_bytes: number | null;
  head_version: number | null;
  revision: RevisionState | null;
  mount: MountInfoDict | null;
  diagnostics: string[];
}

export type ValidateEnvelope = StoreBaseEnvelope;

export interface FsinspectEnvelope {
  ok: boolean;
  path: string;
  resolved_ancestor: string | null;
  path_exists: boolean | null;
  mount: MountInfoDict | null;
  relocation: RelocationFsinspectDict | null;
  store: null;
  error: FsqliteErrorDict | null;
  [key: string]: unknown;
}

export interface StatsPayloadDict {
  page_size: number | null;
  page_count: number | null;
  freelist_count: number | null;
  db_bytes: number | null;
  wal_bytes: number | null;
  wal_soft_limit_bytes: number | null;
  snapshot_count: number | null;
  receipt_count: number | null;
  blobs_cas_count: number | null;
  blobs_cas_bytes: number | null;
  blobs_cache_count: number | null;
  blobs_cache_bytes: number | null;
}

export interface StatsEnvelope extends StoreBaseEnvelope {
  stats: StatsPayloadDict | null;
}

export interface DoctorFindingDict {
  severity: string;
  code: string;
  message: string;
  hint: string | null;
}

export interface DoctorEnvelope extends StoreBaseEnvelope {
  mount: MountInfoDict | null;
  sqlite_version: string | null;
  sqlite_version_supported: boolean | null;
  locks: InspectedLockEntry[];
  findings: DoctorFindingDict[];
}

export interface CompactEnvelope extends StoreBaseEnvelope {
  compact: CompactResultDict | null;
}

export interface SealEnvelope extends StoreBaseEnvelope {
  seal: SealResultDict | null;
}

// ---------------------------------------------------------------------------
// Shared envelope builders matching conformance/schemas/cli-envelopes.json
// ---------------------------------------------------------------------------

/**
 * Return the normative 6-key `checks` object with every field explicitly `null`.
 */
export function emptyChecks(): StoreChecksDict {
  return {
    verified_checksums: null,
    verified_sqlite_integrity: null,
    verified_blobs: null,
    foreign_key_violations: null,
    present_snapshots: null,
    reclaimed_snapshots: null,
  };
}

/**
 * Return the normative 6-key `checks` object for healthy structural recognition.
 */
export function structuralHealthyChecks(): StoreChecksDict {
  return {
    verified_checksums: false,
    verified_sqlite_integrity: false,
    verified_blobs: null,
    foreign_key_violations: null,
    present_snapshots: null,
    reclaimed_snapshots: null,
  };
}

export interface BuildStoreBaseEnvelopeOptions {
  ok: boolean;
  state: StoreEnvelopeState;
  depth: CheckDepth;
  path: string;
  effectivePath: string | null;
  relocated: boolean | null;
  sharingScope: SharingScope | null;
  descriptor: StoreDescriptor | StoreDescriptorDict | null;
  checks?: Partial<StoreChecksDict> | null;
  error?: FsqliteError | FsqliteErrorDict | null;
}

/**
 * Construct the exact 10-key `store_command_base_envelope` with no omitted keys.
 */
export function buildStoreBaseEnvelope(options: BuildStoreBaseEnvelopeOptions): StoreBaseEnvelope {
  let descDict: StoreDescriptorDict | null;
  if (options.descriptor instanceof StoreDescriptor) {
    descDict = options.descriptor.toDict();
  } else if (options.descriptor !== null) {
    descDict = { ...options.descriptor };
  } else {
    descDict = null;
  }

  let errDict: FsqliteErrorDict | null;
  if (options.error instanceof FsqliteError) {
    errDict = options.error.toDict();
  } else if (options.error !== undefined && options.error !== null) {
    errDict = { ...options.error };
  } else {
    errDict = null;
  }

  const resolvedChecks = emptyChecks();
  if (options.checks !== undefined && options.checks !== null) {
    if ("verified_checksums" in options.checks && options.checks.verified_checksums !== undefined) {
      resolvedChecks.verified_checksums = options.checks.verified_checksums;
    }
    if (
      "verified_sqlite_integrity" in options.checks &&
      options.checks.verified_sqlite_integrity !== undefined
    ) {
      resolvedChecks.verified_sqlite_integrity = options.checks.verified_sqlite_integrity;
    }
    if ("verified_blobs" in options.checks && options.checks.verified_blobs !== undefined) {
      resolvedChecks.verified_blobs = options.checks.verified_blobs;
    }
    if (
      "foreign_key_violations" in options.checks &&
      options.checks.foreign_key_violations !== undefined
    ) {
      resolvedChecks.foreign_key_violations = options.checks.foreign_key_violations;
    }
    if ("present_snapshots" in options.checks && options.checks.present_snapshots !== undefined) {
      resolvedChecks.present_snapshots = options.checks.present_snapshots;
    }
    if (
      "reclaimed_snapshots" in options.checks &&
      options.checks.reclaimed_snapshots !== undefined
    ) {
      resolvedChecks.reclaimed_snapshots = options.checks.reclaimed_snapshots;
    }
  }

  return {
    ok: options.ok,
    state: options.state,
    depth: options.depth,
    path: String(options.path),
    effective_path: options.effectivePath !== null ? String(options.effectivePath) : null,
    relocated: options.relocated,
    sharing_scope: options.sharingScope,
    descriptor: descDict,
    checks: resolvedChecks,
    error: errDict,
  };
}

export interface BuildErrorEnvelopeOptions {
  command: StoreCommandName | string;
  error: FsqliteError;
  path: string;
  depth?: CheckDepth;
  effectivePath?: string | null;
  relocated?: boolean | null;
  sharingScope?: SharingScope | null;
  descriptor?: StoreDescriptor | StoreDescriptorDict | null;
  checks?: Partial<StoreChecksDict> | null;
  mount?: MountInfo | null;
  sqliteVersionStr?: string | null;
  sqliteVersionSupported?: boolean | null;
}

/**
 * Build a schema-exact error/non-healthy envelope for any of the 7 store CLI subcommands.
 */
export function buildErrorEnvelopeForStoreCommand(
  options: BuildErrorEnvelopeOptions,
): StoreBaseEnvelope {
  const { command, error, path: reqPath } = options;
  const state: StoreEnvelopeState = error.envelopeState;

  // State matrix: recognition states (in-flight, corrupt, not-a-store, invalid, unsupported)
  // require depth in {"structural", "deep"} (never null).
  let effDepth: CheckDepth = options.depth ?? null;
  if (
    state === "in-flight" ||
    state === "corrupt" ||
    state === "not-a-store" ||
    state === "invalid" ||
    state === "unsupported"
  ) {
    if (effDepth === null) {
      effDepth = "structural";
    }
  } else if ((command === "info" || command === "doctor") && effDepth === null) {
    effDepth = "structural";
  }

  let effPath: string | null = options.effectivePath ?? null;
  let effRelocated: boolean | null = options.relocated ?? null;
  let effScope: SharingScope | null = options.sharingScope ?? null;
  let effDesc: StoreDescriptor | StoreDescriptorDict | null = options.descriptor ?? null;
  let effChecks: Partial<StoreChecksDict> = emptyChecks();

  if (state === "corrupt") {
    effPath = effPath === null ? reqPath : effPath;
    effRelocated = effRelocated === null ? false : effRelocated;
    if (options.checks !== undefined && options.checks !== null) {
      effChecks = options.checks;
    }
  } else if (state === "not-a-store" || state === "invalid" || state === "unsupported") {
    effScope = null;
    effDesc = null;
  } else if (state === "in-flight") {
    effDesc = null;
  }
  // state === "error": checks MUST be all-six null.

  const envelope = buildStoreBaseEnvelope({
    ok: false,
    state,
    depth: effDepth,
    path: reqPath,
    effectivePath: effPath,
    relocated: effRelocated,
    sharingScope: effScope,
    descriptor: effDesc,
    checks: effChecks,
    error,
  });

  if (command === "info") {
    envelope["sqlite_version"] = options.sqliteVersionStr ?? null;
    envelope["user_version"] = null;
    envelope["wal_bytes"] = null;
    envelope["head_version"] = null;
    envelope["revision"] = null;
    envelope["mount"] = options.mount ? options.mount.toDict() : null;
    envelope["diagnostics"] = [];
  } else if (command === "stats") {
    envelope["stats"] = null;
  } else if (command === "doctor") {
    envelope["mount"] = options.mount ? options.mount.toDict() : null;
    envelope["sqlite_version"] = options.sqliteVersionStr ?? null;
    envelope["sqlite_version_supported"] = options.sqliteVersionSupported ?? null;
    envelope["locks"] = [];
    envelope["findings"] = [
      {
        severity: "error",
        code: error.code,
        message: error.message,
        hint: null,
      },
    ];
  } else if (command === "compact") {
    envelope["compact"] = null;
  } else if (command === "gc") {
    envelope["gc"] = null;
  } else if (command === "seal") {
    envelope["seal"] = null;
  }
  // command === "validate" has no additional top-level keys.

  return envelope;
}

// ---------------------------------------------------------------------------
// Internal SQLite & filesystem helpers
// ---------------------------------------------------------------------------

function quoteSqlIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}

function compareVersionTuples(a: SqliteVersionTuple, b: SqliteVersionTuple): number {
  if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
  if (a[1] !== b[1]) return a[1] < b[1] ? -1 : 1;
  if (a[2] !== b[2]) return a[2] < b[2] ? -1 : 1;
  return 0;
}

export function formatSqliteVersion(versionOverride?: readonly number[] | null): {
  tuple: SqliteVersionTuple;
  versionString: string;
} {
  if (versionOverride === undefined || versionOverride === null) {
    return getSqliteVersion();
  }
  const v0 = Math.trunc(Number(versionOverride[0] ?? 0));
  const v1 = Math.trunc(Number(versionOverride[1] ?? 0));
  const v2 = Math.trunc(Number(versionOverride[2] ?? 0));
  const tuple: SqliteVersionTuple = Object.freeze([v0, v1, v2] as const);
  return { tuple, versionString: `${v0}.${v1}.${v2}` };
}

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
// Shared SQLite structural & deep verification helpers (used by gc.ts too)
// ---------------------------------------------------------------------------

/**
 * Read and validate the single `fsqlite_revision` row `id = 1`.
 */
export function readWalRevisionDict(conn: DatabaseSync): RevisionState {
  let row: unknown[] | null;
  try {
    row = querySingleArrayRow(
      conn,
      "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;",
    );
  } catch (err) {
    if (isSqliteError(err)) {
      if (isSqliteIoerr(err)) {
        throw new IoError(
          `SQLite I/O error reading fsqlite_revision: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw new CorruptStoreError(
        `Failed reading fsqlite_revision: ${err.message}`,
        sqliteErrorDetails(err),
      );
    }
    throw err;
  }

  if (row === null) {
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
  return {
    epoch,
    revision: rev,
    vacuum_state: vacState,
  };
}

/**
 * Collect all non-null 64-hex SHA-256 hashes referenced via validated `fsqlite_blob_refs`.
 */
export function collectReferencedCasHashes(
  conn: DatabaseSync,
  refs: readonly ValidatedBlobRef[],
): Set<string> {
  const hashes = new Set<string>();
  for (const { tableName, columnName, nullable } of refs) {
    const qTbl = quoteSqlIdent(tableName);
    const qCol = quoteSqlIdent(columnName);
    try {
      if (!nullable) {
        const nullRow = querySingleArrayRow(
          conn,
          `SELECT 1 FROM ${qTbl} WHERE ${qCol} IS NULL LIMIT 1;`,
        );
        if (nullRow !== null) {
          throw new CorruptStoreError(
            `Non-nullable blob reference column ${JSON.stringify(tableName)}.${JSON.stringify(columnName)} contains NULL.`,
          );
        }
      }
      const stmt = conn.prepare(`SELECT ${qCol} FROM ${qTbl} WHERE ${qCol} IS NOT NULL;`);
      stmt.setReturnArrays(true);
      for (const row of stmt.iterate() as Iterable<unknown[]>) {
        const val = row[0];
        if (!isValidSha256(val)) {
          throw new CorruptStoreError(
            `Invalid CAS SHA-256 reference in ${JSON.stringify(tableName)}.${JSON.stringify(columnName)}: ${JSON.stringify(val)}.`,
          );
        }
        hashes.add(val);
      }
    } catch (err) {
      if (err instanceof CorruptStoreError) {
        throw err;
      }
      if (isSqliteError(err)) {
        if (isSqliteIoerr(err)) {
          throw new IoError(
            `SQLite I/O error scanning blob references in ${JSON.stringify(tableName)}.${JSON.stringify(columnName)}: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw new CorruptStoreError(
          `Failed scanning blob references in ${JSON.stringify(tableName)}.${JSON.stringify(columnName)}: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw err;
    }
  }
  return hashes;
}

/**
 * Verify every referenced CAS blob exists as a regular non-symlink file matching its SHA-256.
 */
export function verifyCasBlobs(storeDir: string, hashes: Iterable<string>): void {
  const casRoot = path.join(storeDir, "blobs", "cas");
  const sorted = Array.from(new Set(hashes)).sort();
  for (const digest of sorted) {
    const shard = digest.slice(0, 2);
    const blobPath = path.join(casRoot, shard, digest);
    let actualDigest: string;
    try {
      actualDigest = sha256RegularFile(blobPath).sha256;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new CorruptStoreError(`Missing referenced CAS blob: blobs/cas/${shard}/${digest}`);
      }
      throw err;
    }
    if (actualDigest !== digest) {
      throw new CorruptStoreError(
        `CAS blob SHA-256 mismatch for blobs/cas/${shard}/${digest}: got ${actualDigest}.`,
      );
    }
  }
}

export interface OpenWalReadonlyOptions {
  descriptor: StoreDescriptor;
  mountInfo: MountInfo;
  allowHeaderOnlyFallback: boolean;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
}

export interface WalInspectionContext {
  readonly conn: DatabaseSync | null;
  readonly userVersion: number;
  readonly diagnostics: readonly string[];
}

/**
 * Inspect `data.sqlite` safely: reuse in-process registry or enforce mount/SQLite gates (`B6`).
 *
 * Passes `{ conn, userVersion, diagnostics }` to `fn` where `conn` is `null` ONLY when
 * `allowHeaderOnlyFallback === true` and mount/SQLite/guest coordination disallowed opening WAL.
 */
export function openWalReadonlyForInspection<T>(
  storeDir: string,
  options: OpenWalReadonlyOptions,
  fn: (ctx: WalInspectionContext) => T,
): T {
  const {
    descriptor,
    mountInfo,
    allowHeaderOnlyFallback,
    sqliteVersionOverride = null,
    attestedBackport = false,
  } = options;
  const dataPath = path.join(storeDir, "data.sqlite");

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
    throw new CorruptStoreError(`WAL data.sqlite is not a regular non-symlink file: ${dataPath}`);
  }

  // Fast path: reuse already-open process registry connection (NEVER raw open/close!).
  let handledByRegistry = false;
  let registryResult!: T;
  borrowRegistryConnection(st.dev, st.ino, (entry) => {
    if (entry !== null) {
      const conn = entry.conn;
      const appId = readPragmaInt(conn, "application_id");
      if (appId !== APP_ID) {
        throw new CorruptStoreError(
          `WAL data.sqlite application_id mismatch: expected ${APP_ID}, got ${appId}.`,
        );
      }
      const uv = readPragmaInt(conn, "user_version");
      registryResult = fn({ conn, userVersion: uv, diagnostics: [] });
      handledByRegistry = true;
    }
  });
  if (handledByRegistry) {
    return registryResult;
  }

  // Cold path: enforce mount locality and SQLite >= 3.51.3 BEFORE opening SQLite (B6).
  const diagnostics: string[] = [];
  const mountOk = admitMount(mountInfo, { engine: "wal", durability: descriptor.durability });
  const { tuple: verTuple, versionString: verStr } = formatSqliteVersion(sqliteVersionOverride);
  const sqliteOk = attestedBackport || compareVersionTuples(verTuple, MIN_SQLITE_VERSION) >= 0;

  if (!mountOk) {
    const msg =
      `Disallowed WAL mount ${JSON.stringify(mountInfo.mountPoint)} ` +
      `(fstype=${JSON.stringify(mountInfo.fstype)}, local_locks=${String(mountInfo.localLocks)}, ` +
      `persistent=${String(mountInfo.persistent)}) for durability=${JSON.stringify(descriptor.durability)}.`;
    if (!allowHeaderOnlyFallback) {
      throw new NonLocalMountError(msg);
    }
    diagnostics.push(msg);
  }

  if (!sqliteOk) {
    const minStr = `${MIN_SQLITE_VERSION[0]}.${MIN_SQLITE_VERSION[1]}.${MIN_SQLITE_VERSION[2]}`;
    const msg = `Linked SQLite ${verStr} is older than required minimum ${minStr} for concurrent WAL.`;
    if (!allowHeaderOnlyFallback) {
      checkSqliteVersion(sqliteVersionOverride, { attestedBackport });
    }
    diagnostics.push(msg);
  }

  // Verify 100-byte SQLite header before opening SQLite (ZERO -wal/-shm sidecars on corrupt header).
  const header = readSqliteHeaderReadonly(dataPath);
  if (header.applicationId !== APP_ID) {
    throw new CorruptStoreError(
      `data.sqlite header application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
    );
  }

  if (diagnostics.length > 0) {
    return fn({ conn: null, userVersion: header.userVersion, diagnostics });
  }

  let resolved: string;
  try {
    resolved = fs.realpathSync(dataPath);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to resolve realpath of ${dataPath}`);
  }

  const uri = toSqliteFileUri(resolved, "mode=ro");
  let conn: DatabaseSync | null = null;
  try {
    let uv: number;
    try {
      conn = openSqliteDatabase(uri, { readOnly: true });
      conn.exec(`PRAGMA busy_timeout = ${DEFAULT_BUSY_TIMEOUT_MS};`);
      conn.exec("PRAGMA query_only = ON;");
      conn.exec("BEGIN DEFERRED;");
      // Execute initial read inside connect/coordination guard so first-read -shm errors map cleanly.
      const uvRow = querySingleArrayRow(conn, "PRAGMA user_version;");
      if (!uvRow || !isExactInt(uvRow[0])) {
        throw new CorruptStoreError(
          `PRAGMA user_version returned unexpected result: ${JSON.stringify(uvRow)}.`,
        );
      }
      uv = uvRow[0];
    } catch (err) {
      if (conn !== null) {
        try {
          if (conn.isOpen) conn.close();
        } catch {
          // Suppress secondary close error.
        }
        conn = null;
      }
      if (
        err instanceof CorruptStoreError ||
        err instanceof IoError ||
        err instanceof GuestReadRequiresExportError
      ) {
        throw err;
      }
      if (isSqliteError(err)) {
        if (isSqliteCorrupt(err)) {
          throw new CorruptStoreError(
            `SQLite corruption opening WAL data.sqlite: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        if (isGuestCoordinationUnavailable(err)) {
          if (allowHeaderOnlyFallback) {
            diagnostics.push(
              `Coordinated WAL read unavailable (header-only fallback): ${err.message}`,
            );
            return fn({ conn: null, userVersion: header.userVersion, diagnostics });
          }
          throw new GuestReadRequiresExportError(
            `Coordinated read-only WAL inspection unavailable on ${storeDir}: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        if (isSqliteIoerr(err)) {
          throw new IoError(
            `SQLite I/O error opening WAL data.sqlite: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw new IoError(
          `SQLite error opening WAL data.sqlite: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw err;
    }

    return fn({ conn, userVersion: uv, diagnostics });
  } finally {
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

function walSidecarBytes(storeDir: string): number {
  const walPath = path.join(storeDir, "data.sqlite-wal");
  try {
    return fs.statSync(walPath).size;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return 0;
    }
    throw IoError.fromNodeError(err, `Failed to stat ${walPath}`);
  }
}

function verifySnapshotStructuralWithRevalidation(
  storeDir: string,
  options: { descriptor: StoreDescriptor; freshnessQualified?: boolean },
): { manifest: CommitManifest; snapPath: string; userVersion: number } {
  const { descriptor, freshnessQualified = true } = options;
  let head = discoverSnapshotHead(storeDir);

  for (let reval = 0; reval <= MAX_HEAD_REVALIDATIONS; reval += 1) {
    const manifest = readCommitManifest(storeDir, head, {
      expectedStoreId: descriptor.store_id,
    });
    const snapPath = path.join(storeDir, "snapshots", manifest.snapshot);

    let snapSt: fs.Stats;
    try {
      snapSt = fs.lstatSync(snapPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        if (reval < MAX_HEAD_REVALIDATIONS) {
          const freshHead = discoverSnapshotHead(storeDir);
          if (freshHead > head) {
            head = freshHead;
            continue;
          }
        }
        if (!freshnessQualified) {
          throw new IoError(
            `Cannot establish snapshot freshness for missing head candidate ${head} on unqualified mount: ${snapPath}`,
          );
        }
        throw new CorruptStoreError(
          `Missing HEAD snapshot file for generation ${head}: ${manifest.snapshot}`,
        );
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${snapPath}`);
    }

    if (snapSt.isSymbolicLink() || !snapSt.isFile()) {
      throw new CorruptStoreError(`HEAD snapshot is not a regular non-symlink file: ${snapPath}`);
    }
    if (snapSt.size !== manifest.bytes) {
      throw new CorruptStoreError(
        `HEAD snapshot size mismatch: expected ${manifest.bytes}, got ${snapSt.size}.`,
      );
    }

    const header = readSqliteHeaderReadonly(snapPath);
    if (header.applicationId !== APP_ID) {
      throw new CorruptStoreError(
        `HEAD snapshot header application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
      );
    }
    if (header.userVersion !== manifest.schema_version) {
      throw new CorruptStoreError(
        `HEAD snapshot header user_version ${header.userVersion} disagrees with manifest schema_version ${manifest.schema_version}.`,
      );
    }

    openFrozenSnapshotReadonly(snapPath, (conn) => {
      verifyFsqliteMetaIndexed(conn, descriptor);
      const uv = readPragmaInt(conn, "user_version");
      if (uv !== manifest.schema_version) {
        throw new CorruptStoreError(
          `HEAD snapshot PRAGMA user_version ${uv} disagrees with manifest schema_version ${manifest.schema_version}.`,
        );
      }
    });

    return { manifest, snapPath, userVersion: header.userVersion };
  }

  throw new CorruptStoreError(`Exhausted head revalidations for snapshot store ${storeDir}.`);
}

function scanBlobSubtreeStats(
  root: string,
  options: { casMode: boolean },
): { count: number; totalBytes: number } {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(root);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { count: 0, totalBytes: 0 };
    }
    throw IoError.fromNodeError(err, `Failed to stat ${root}`);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    return { count: 0, totalBytes: 0 };
  }

  let shards: string[];
  try {
    shards = fs.readdirSync(root).sort();
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to list ${root}`);
  }

  let count = 0;
  let totalBytes = 0;
  for (const shard of shards) {
    if (!HEX_SHARD_RE.test(shard)) {
      continue;
    }
    const shardPath = path.join(root, shard);
    let sst: fs.Stats;
    try {
      sst = fs.lstatSync(shardPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to stat ${shardPath}`);
    }
    if (sst.isSymbolicLink() || !sst.isDirectory()) {
      continue;
    }

    let names: string[];
    try {
      names = fs.readdirSync(shardPath).sort();
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to list ${shardPath}`);
    }

    for (const name of names) {
      if (name.startsWith(".")) {
        continue;
      }
      if (options.casMode && (!isValidSha256(name) || name.slice(0, 2) !== shard)) {
        continue;
      }
      const fpath = path.join(shardPath, name);
      let fst: fs.Stats;
      try {
        fst = fs.lstatSync(fpath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to stat ${fpath}`);
      }
      if (fst.isFile() && !fst.isSymbolicLink()) {
        count += 1;
        totalBytes += fst.size;
      }
    }
  }

  return { count, totalBytes };
}

// ---------------------------------------------------------------------------
// Public Entry Point #1: inspectFilesystem (fsinspect, D7/E11)
// ---------------------------------------------------------------------------

export interface InspectFilesystemOptions {
  mountResolver?: (targetPath: string) => MountInfo;
  env?: Readonly<Record<string, string | undefined>>;
}

/**
 * Strictly mount-only read-only inspection (ZERO writes, `store` ALWAYS `null`).
 */
export function inspectFilesystem(
  targetPath: string,
  options?: InspectFilesystemOptions,
): FsinspectEnvelope {
  checkProcessNotForked();
  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));

  const { ancestor, pathExists } = resolveNearestExistingAncestor(targetPath);
  const mountInfo = resolveFn(targetPath);
  const reloc = resolveRelocation(targetPath, mountInfo, {
    engine: "wal",
    durability: "cache",
    env: options?.env,
    mountResolver: resolveFn,
    createDirs: false,
  });

  return {
    ok: true,
    path: String(targetPath),
    resolved_ancestor: ancestor,
    path_exists: pathExists,
    mount: mountInfo.toDict(),
    relocation: reloc.toFsinspectDict(),
    store: null,
    error: null,
  };
}

// ---------------------------------------------------------------------------
// Public Entry Point #2: recognizeStore (info, structural 6-state decision tree)
// ---------------------------------------------------------------------------

export interface RecognizeStoreOptions {
  allowHeaderOnlyFallback?: boolean;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
  freshnessQualified?: boolean;
}

/**
 * Run fast structural 6-state recognition returning the exact `info` JSON envelope.
 */
export function recognizeStore(targetPath: string, options?: RecognizeStoreOptions): InfoEnvelope {
  checkProcessNotForked();
  const allowHeaderOnlyFallback = options?.allowHeaderOnlyFallback ?? true;
  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
  const sqliteVersionOverride = options?.sqliteVersionOverride ?? null;
  const attestedBackport = options?.attestedBackport ?? false;
  const freshnessQualified = options?.freshnessQualified ?? true;
  const { versionString: sqliteVerStr } = formatSqliteVersion(sqliteVersionOverride);

  let descriptor: StoreDescriptor;
  try {
    descriptor = readStoreDescriptor(targetPath);
  } catch (err) {
    if (
      err instanceof NotAStoreError ||
      err instanceof StoreInFlightError ||
      err instanceof InvalidDescriptorError ||
      err instanceof UnsupportedFormatError
    ) {
      return buildErrorEnvelopeForStoreCommand({
        command: "info",
        error: err,
        path: targetPath,
        depth: "structural",
        effectivePath: targetPath,
        relocated: false,
        sharingScope: null,
        descriptor: null,
        mount: null,
        sqliteVersionStr: sqliteVerStr,
      }) as InfoEnvelope;
    }
    throw err;
  }

  const mountInfo = resolveFn(targetPath);

  try {
    if (descriptor.engine === "wal") {
      let revision: RevisionState | null = null;
      let userVersion: number | null = null;
      let diagnostics: string[] = [];

      openWalReadonlyForInspection(
        targetPath,
        {
          descriptor,
          mountInfo,
          allowHeaderOnlyFallback,
          sqliteVersionOverride,
          attestedBackport,
        },
        ({ conn, userVersion: uv, diagnostics: diags }) => {
          userVersion = uv;
          diagnostics = [...diags];
          if (conn !== null) {
            verifyFsqliteMetaIndexed(conn, descriptor);
            revision = readWalRevisionDict(conn);
          }
        },
      );
      const walBytes = walSidecarBytes(targetPath);

      const base = buildStoreBaseEnvelope({
        ok: true,
        state: "healthy",
        depth: "structural",
        path: targetPath,
        effectivePath: targetPath,
        relocated: false,
        sharingScope: "shared-local",
        descriptor,
        checks: structuralHealthyChecks(),
        error: null,
      });
      return {
        ...base,
        sqlite_version: sqliteVerStr,
        user_version: userVersion,
        wal_bytes: walBytes,
        head_version: null,
        revision,
        mount: mountInfo.toDict(),
        diagnostics,
      };
    }

    // engine === "snapshot": strictly read-only, zero writes!
    const { manifest, userVersion } = verifySnapshotStructuralWithRevalidation(targetPath, {
      descriptor,
      freshnessQualified,
    });
    const base = buildStoreBaseEnvelope({
      ok: true,
      state: "healthy",
      depth: "structural",
      path: targetPath,
      effectivePath: targetPath,
      relocated: false,
      sharingScope: "shared-local",
      descriptor,
      checks: structuralHealthyChecks(),
      error: null,
    });
    return {
      ...base,
      sqlite_version: sqliteVerStr,
      user_version: userVersion,
      wal_bytes: null,
      head_version: manifest.version,
      revision: null,
      mount: mountInfo.toDict(),
      diagnostics: [],
    };
  } catch (err) {
    if (err instanceof CorruptStoreError) {
      return buildErrorEnvelopeForStoreCommand({
        command: "info",
        error: err,
        path: targetPath,
        depth: "structural",
        effectivePath: targetPath,
        relocated: false,
        sharingScope: "shared-local",
        descriptor,
        checks: emptyChecks(),
        mount: mountInfo,
        sqliteVersionStr: sqliteVerStr,
      }) as InfoEnvelope;
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Public Entry Point #3: validateStore (structural, --deep, --deep --blobs)
// ---------------------------------------------------------------------------

export interface ValidateStoreOptions {
  deep?: boolean;
  verifyBlobs?: boolean;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
  freshnessQualified?: boolean;
}

/**
 * Validate an f2.0 store enforcing all 4 `(deep, verifyBlobs)` combinations (`D6`).
 */
export function validateStore(
  targetPath: string,
  options?: ValidateStoreOptions,
): ValidateEnvelope {
  checkProcessNotForked();
  const deep = options?.deep ?? false;
  const verifyBlobs = options?.verifyBlobs ?? false;
  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
  const sqliteVersionOverride = options?.sqliteVersionOverride ?? null;
  const attestedBackport = options?.attestedBackport ?? false;
  const freshnessQualified = options?.freshnessQualified ?? true;

  if (typeof deep !== "boolean") {
    throw new InvalidArgumentError(`deep must be a boolean, got ${typeof deep}.`);
  }
  if (typeof verifyBlobs !== "boolean") {
    throw new InvalidArgumentError(`verifyBlobs must be a boolean, got ${typeof verifyBlobs}.`);
  }
  if (!deep && verifyBlobs) {
    throw new InvalidArgumentError("--blobs requires --deep.");
  }

  const depth: "structural" | "deep" = deep ? "deep" : "structural";

  // Steps 1 & 2: descriptor recognition.
  let descriptor: StoreDescriptor;
  try {
    descriptor = readStoreDescriptor(targetPath);
  } catch (err) {
    if (
      err instanceof NotAStoreError ||
      err instanceof StoreInFlightError ||
      err instanceof InvalidDescriptorError ||
      err instanceof UnsupportedFormatError
    ) {
      return buildErrorEnvelopeForStoreCommand({
        command: "validate",
        error: err,
        path: targetPath,
        depth,
        effectivePath: targetPath,
        relocated: false,
        sharingScope: null,
        descriptor: null,
      });
    }
    throw err;
  }

  // D6: (deep=true, verifyBlobs=true) on non-CAS store -> InvalidArgumentError (exit 1).
  if (deep && verifyBlobs && descriptor.blobs_mode !== "cas") {
    throw new InvalidArgumentError(
      `--blobs requires blobs_mode='cas' (store has blobs_mode=${JSON.stringify(descriptor.blobs_mode)}).`,
      { blobs_mode: descriptor.blobs_mode },
    );
  }

  const mountInfo = resolveFn(targetPath);

  // Structural validation path (deep=false, verifyBlobs=false).
  if (!deep) {
    try {
      if (descriptor.engine === "wal") {
        openWalReadonlyForInspection(
          targetPath,
          {
            descriptor,
            mountInfo,
            allowHeaderOnlyFallback: false,
            sqliteVersionOverride,
            attestedBackport,
          },
          ({ conn }) => {
            if (conn === null) {
              throw new IoError("Unexpected null SQLite connection during structural validation.");
            }
            verifyFsqliteMetaIndexed(conn, descriptor);
            readWalRevisionDict(conn);
          },
        );
      } else {
        verifySnapshotStructuralWithRevalidation(targetPath, {
          descriptor,
          freshnessQualified,
        });
      }
    } catch (err) {
      if (err instanceof CorruptStoreError) {
        return buildErrorEnvelopeForStoreCommand({
          command: "validate",
          error: err,
          path: targetPath,
          depth: "structural",
          effectivePath: targetPath,
          relocated: false,
          sharingScope: "shared-local",
          descriptor,
          checks: emptyChecks(),
        });
      }
      throw err;
    }

    return buildStoreBaseEnvelope({
      ok: true,
      state: "healthy",
      depth: "structural",
      path: targetPath,
      effectivePath: targetPath,
      relocated: false,
      sharingScope: "shared-local",
      descriptor,
      checks: structuralHealthyChecks(),
      error: null,
    });
  }

  // Deep validation path (deep=true).
  const checks = emptyChecks();
  try {
    if (descriptor.engine === "wal") {
      openWalReadonlyForInspection(
        targetPath,
        {
          descriptor,
          mountInfo,
          allowHeaderOnlyFallback: false,
          sqliteVersionOverride,
          attestedBackport,
        },
        ({ conn }) => {
          if (conn === null) {
            throw new IoError("Unexpected null SQLite connection during deep validation.");
          }
          verifyFsqliteMetaIndexed(conn, descriptor);
          readWalRevisionDict(conn);
          try {
            runPragmaQuickCheck(conn);
          } catch (err) {
            if (err instanceof CorruptStoreError) {
              checks.verified_sqlite_integrity = false;
            }
            throw err;
          }
          checks.verified_sqlite_integrity = true;
          checks.foreign_key_violations = countForeignKeyViolations(conn);

          if (descriptor.blobs_mode === "cas") {
            const refs = validateBlobRefsTable(conn);
            if (verifyBlobs) {
              const hashes = collectReferencedCasHashes(conn, refs);
              try {
                verifyCasBlobs(targetPath, hashes);
              } catch (err) {
                if (err instanceof CorruptStoreError) {
                  checks.verified_blobs = false;
                }
                throw err;
              }
              checks.verified_blobs = true;
            } else {
              checks.verified_blobs = false;
            }
          } else {
            checks.verified_blobs = null;
          }
        },
      );

      return buildStoreBaseEnvelope({
        ok: true,
        state: "healthy",
        depth: "deep",
        path: targetPath,
        effectivePath: targetPath,
        relocated: false,
        sharingScope: "shared-local",
        descriptor,
        checks,
        error: null,
      });
    }

    // Snapshot deep validation (100% read-only, works on 0555/0444 trees).
    let head = discoverSnapshotHead(targetPath);
    let manifests!: Map<number, CommitManifest>;
    let headManifest!: CommitManifest;
    let headSnapPath!: string;
    let headDigest!: string;
    let headSize!: number;
    let resolvedHead = false;

    for (let reval = 0; reval <= MAX_HEAD_REVALIDATIONS; reval += 1) {
      manifests = loadVerifiedReceiptChain(targetPath, head, {
        expectedStoreId: descriptor.store_id,
      });
      headManifest = manifests.get(head) as CommitManifest;
      headSnapPath = path.join(targetPath, "snapshots", headManifest.snapshot);
      try {
        const res = sha256RegularFile(headSnapPath);
        headDigest = res.sha256;
        headSize = res.bytes;
        resolvedHead = true;
        break;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          if (reval < MAX_HEAD_REVALIDATIONS) {
            const freshHead = discoverSnapshotHead(targetPath);
            if (freshHead > head) {
              head = freshHead;
              continue;
            }
          }
          if (!freshnessQualified) {
            throw new IoError(
              `Cannot establish snapshot freshness for missing head candidate ${head}: ${headSnapPath}`,
            );
          }
          throw new CorruptStoreError(
            `Missing HEAD snapshot file for generation ${head}: ${headManifest.snapshot}`,
          );
        }
        throw err;
      }
    }

    if (!resolvedHead) {
      throw new CorruptStoreError(`Exhausted head revalidations for ${targetPath}.`);
    }

    if (headSize !== headManifest.bytes || headDigest !== headManifest.sha256) {
      checks.verified_checksums = false;
      throw new CorruptStoreError(
        `HEAD snapshot checksum/size mismatch for ${headManifest.snapshot}: ` +
          `expected (${headManifest.bytes}, ${headManifest.sha256}), got (${headSize}, ${headDigest}).`,
      );
    }

    const headHeader = readSqliteHeaderReadonly(headSnapPath);
    if (headHeader.applicationId !== APP_ID) {
      throw new CorruptStoreError(
        `HEAD snapshot application_id mismatch: expected ${APP_ID}, got ${headHeader.applicationId}.`,
      );
    }
    if (headHeader.userVersion !== headManifest.schema_version) {
      throw new CorruptStoreError(
        `HEAD snapshot header user_version ${headHeader.userVersion} disagrees with manifest schema_version ${headManifest.schema_version}.`,
      );
    }

    const allCasHashes = new Set<string>();
    let fkViolations = 0;

    openFrozenSnapshotReadonly(headSnapPath, (hconn) => {
      verifyFsqliteMetaIndexed(hconn, descriptor);
      const hUv = readPragmaInt(hconn, "user_version");
      if (hUv !== headManifest.schema_version) {
        throw new CorruptStoreError(
          `HEAD snapshot PRAGMA user_version ${hUv} disagrees with manifest schema_version ${headManifest.schema_version}.`,
        );
      }
      try {
        runPragmaQuickCheck(hconn);
      } catch (err) {
        if (err instanceof CorruptStoreError) {
          checks.verified_sqlite_integrity = false;
        }
        throw err;
      }
      fkViolations = countForeignKeyViolations(hconn);
      if (descriptor.blobs_mode === "cas") {
        const hRefs = validateBlobRefsTable(hconn);
        if (verifyBlobs) {
          for (const h of collectReferencedCasHashes(hconn, hRefs)) {
            allCasHashes.add(h);
          }
        }
      }
    });

    let presentSnapshots = 1;
    let reclaimedSnapshots = 0;

    for (let gen = 1; gen < head; gen += 1) {
      const m = manifests.get(gen) as CommitManifest;
      const histPath = path.join(targetPath, "snapshots", m.snapshot);
      let histDigest: string;
      let histSize: number;
      try {
        const res = sha256RegularFile(histPath);
        histDigest = res.sha256;
        histSize = res.bytes;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          reclaimedSnapshots += 1;
          continue;
        }
        throw err;
      }

      if (histSize !== m.bytes || histDigest !== m.sha256) {
        checks.verified_checksums = false;
        throw new CorruptStoreError(
          `Historical snapshot ${m.snapshot} checksum/size mismatch: ` +
            `expected (${m.bytes}, ${m.sha256}), got (${histSize}, ${histDigest}).`,
        );
      }

      const histHeader = readSqliteHeaderReadonly(histPath);
      if (histHeader.applicationId !== APP_ID) {
        throw new CorruptStoreError(
          `Historical snapshot ${m.snapshot} application_id mismatch: expected ${APP_ID}, got ${histHeader.applicationId}.`,
        );
      }
      if (histHeader.userVersion !== m.schema_version) {
        throw new CorruptStoreError(
          `Historical snapshot ${m.snapshot} user_version ${histHeader.userVersion} disagrees with manifest ${m.schema_version}.`,
        );
      }

      openFrozenSnapshotReadonly(histPath, (pconn) => {
        verifyFsqliteMetaIndexed(pconn, descriptor);
        const pUv = readPragmaInt(pconn, "user_version");
        if (pUv !== m.schema_version) {
          throw new CorruptStoreError(
            `Historical snapshot ${m.snapshot} PRAGMA user_version ${pUv} disagrees with manifest ${m.schema_version}.`,
          );
        }
        try {
          runPragmaQuickCheck(pconn);
        } catch (err) {
          if (err instanceof CorruptStoreError) {
            checks.verified_sqlite_integrity = false;
          }
          throw err;
        }
        if (descriptor.blobs_mode === "cas") {
          const pRefs = validateBlobRefsTable(pconn);
          if (verifyBlobs) {
            for (const h of collectReferencedCasHashes(pconn, pRefs)) {
              allCasHashes.add(h);
            }
          }
        }
      });

      presentSnapshots += 1;
    }

    checks.verified_checksums = true;
    checks.verified_sqlite_integrity = true;
    checks.foreign_key_violations = fkViolations;
    checks.present_snapshots = presentSnapshots;
    checks.reclaimed_snapshots = reclaimedSnapshots;

    if (descriptor.blobs_mode === "cas") {
      if (verifyBlobs) {
        try {
          verifyCasBlobs(targetPath, allCasHashes);
        } catch (err) {
          if (err instanceof CorruptStoreError) {
            checks.verified_blobs = false;
          }
          throw err;
        }
        checks.verified_blobs = true;
      } else {
        checks.verified_blobs = false;
      }
    } else {
      checks.verified_blobs = null;
    }

    return buildStoreBaseEnvelope({
      ok: true,
      state: "healthy",
      depth: "deep",
      path: targetPath,
      effectivePath: targetPath,
      relocated: false,
      sharingScope: "shared-local",
      descriptor,
      checks,
      error: null,
    });
  } catch (err) {
    if (err instanceof CorruptStoreError) {
      return buildErrorEnvelopeForStoreCommand({
        command: "validate",
        error: err,
        path: targetPath,
        depth: "deep",
        effectivePath: targetPath,
        relocated: false,
        sharingScope: "shared-local",
        descriptor,
        checks,
      });
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Public Entry Point #4: statsStore (strictly read-only)
// ---------------------------------------------------------------------------

export interface StatsStoreOptions {
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
  freshnessQualified?: boolean;
}

/**
 * Collect read-only storage statistics returning the exact `stats` JSON envelope.
 */
export function statsStore(targetPath: string, options?: StatsStoreOptions): StatsEnvelope {
  checkProcessNotForked();
  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
  const sqliteVersionOverride = options?.sqliteVersionOverride ?? null;
  const attestedBackport = options?.attestedBackport ?? false;
  const freshnessQualified = options?.freshnessQualified ?? true;

  let descriptor: StoreDescriptor;
  try {
    descriptor = readStoreDescriptor(targetPath);
  } catch (err) {
    if (
      err instanceof NotAStoreError ||
      err instanceof StoreInFlightError ||
      err instanceof InvalidDescriptorError ||
      err instanceof UnsupportedFormatError
    ) {
      return buildErrorEnvelopeForStoreCommand({
        command: "stats",
        error: err,
        path: targetPath,
        depth: "structural",
        effectivePath: targetPath,
        relocated: false,
        sharingScope: null,
        descriptor: null,
      }) as StatsEnvelope;
    }
    throw err;
  }

  const mountInfo = resolveFn(targetPath);

  try {
    let pageSize = 0;
    let pageCount = 0;
    let freelistCount = 0;
    let dbBytes: number;
    let walBytes: number | null;
    let walSoftLimitBytes: number | null;
    let snapshotCount: number | null;
    let receiptCount: number | null;

    if (descriptor.engine === "wal") {
      openWalReadonlyForInspection(
        targetPath,
        {
          descriptor,
          mountInfo,
          allowHeaderOnlyFallback: false,
          sqliteVersionOverride,
          attestedBackport,
        },
        ({ conn }) => {
          if (conn === null) {
            throw new IoError("Unexpected null SQLite connection during stats.");
          }
          verifyFsqliteMetaIndexed(conn, descriptor);
          readWalRevisionDict(conn);
          pageSize = readPragmaInt(conn, "page_size");
          pageCount = readPragmaInt(conn, "page_count");
          freelistCount = readPragmaInt(conn, "freelist_count");
        },
      );

      try {
        dbBytes = fs.statSync(path.join(targetPath, "data.sqlite")).size;
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to stat data.sqlite in ${targetPath}`);
      }
      walBytes = walSidecarBytes(targetPath);
      walSoftLimitBytes = DEFAULT_JOURNAL_SIZE_LIMIT;
      snapshotCount = null;
      receiptCount = null;
    } else {
      const { manifest, snapPath } = verifySnapshotStructuralWithRevalidation(targetPath, {
        descriptor,
        freshnessQualified,
      });
      openFrozenSnapshotReadonly(snapPath, (sconn) => {
        pageSize = readPragmaInt(sconn, "page_size");
        pageCount = readPragmaInt(sconn, "page_count");
        freelistCount = readPragmaInt(sconn, "freelist_count");
      });

      try {
        dbBytes = fs.statSync(snapPath).size;
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to stat ${snapPath}`);
      }

      let commitEntries: string[];
      let snapEntries: string[];
      try {
        commitEntries = fs.readdirSync(path.join(targetPath, "commits"));
        snapEntries = fs.readdirSync(path.join(targetPath, "snapshots"));
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed listing commits/snapshots in ${targetPath}`);
      }

      const receiptVersions = new Set<number>();
      for (const name of commitEntries) {
        const m = COMMIT_FILENAME_RE.exec(name);
        if (m && m[1]) {
          const ver = Number.parseInt(m[1], 10);
          if (ver >= 1) {
            receiptVersions.add(ver);
          }
        }
      }
      receiptCount = receiptVersions.size > 0 ? receiptVersions.size : manifest.version;

      let presentSnapCount = 0;
      for (const name of snapEntries) {
        if (!SNAPSHOT_FILENAME_RE.test(name)) {
          continue;
        }
        const p = path.join(targetPath, "snapshots", name);
        let pst: fs.Stats;
        try {
          pst = fs.lstatSync(p);
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "ENOENT") {
            continue;
          }
          throw IoError.fromNodeError(err, `Failed to lstat ${p}`);
        }
        if (pst.isFile() && !pst.isSymbolicLink()) {
          presentSnapCount += 1;
        }
      }
      snapshotCount = presentSnapCount;
      walBytes = null;
      walSoftLimitBytes = null;
    }

    const casStats = scanBlobSubtreeStats(path.join(targetPath, "blobs", "cas"), {
      casMode: true,
    });
    const cacheStats = scanBlobSubtreeStats(path.join(targetPath, "blobs", "cache"), {
      casMode: false,
    });

    const base = buildStoreBaseEnvelope({
      ok: true,
      state: "healthy",
      depth: "structural",
      path: targetPath,
      effectivePath: targetPath,
      relocated: false,
      sharingScope: "shared-local",
      descriptor,
      checks: structuralHealthyChecks(),
      error: null,
    });

    return {
      ...base,
      stats: {
        page_size: pageSize,
        page_count: pageCount,
        freelist_count: freelistCount,
        db_bytes: dbBytes,
        wal_bytes: walBytes,
        wal_soft_limit_bytes: walSoftLimitBytes,
        snapshot_count: snapshotCount,
        receipt_count: receiptCount,
        blobs_cas_count: casStats.count,
        blobs_cas_bytes: casStats.totalBytes,
        blobs_cache_count: cacheStats.count,
        blobs_cache_bytes: cacheStats.totalBytes,
      },
    };
  } catch (err) {
    if (err instanceof CorruptStoreError) {
      return buildErrorEnvelopeForStoreCommand({
        command: "stats",
        error: err,
        path: targetPath,
        depth: "structural",
        effectivePath: targetPath,
        relocated: false,
        sharingScope: "shared-local",
        descriptor,
        checks: emptyChecks(),
      }) as StatsEnvelope;
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Public Entry Point #5: doctorStore (strictly read-only, zero clock probes)
// ---------------------------------------------------------------------------

export interface DoctorStoreOptions {
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
  freshnessQualified?: boolean;
}

/**
 * Run read-only diagnostics returning the exact `doctor` JSON envelope (ZERO writes).
 */
export function doctorStore(targetPath: string, options?: DoctorStoreOptions): DoctorEnvelope {
  checkProcessNotForked();
  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
  const sqliteVersionOverride = options?.sqliteVersionOverride ?? null;
  const attestedBackport = options?.attestedBackport ?? false;
  const freshnessQualified = options?.freshnessQualified ?? true;

  const { tuple: verTuple, versionString: sqliteVerStr } =
    formatSqliteVersion(sqliteVersionOverride);
  const sqliteSupported =
    attestedBackport || compareVersionTuples(verTuple, MIN_SQLITE_VERSION) >= 0;

  let descriptor: StoreDescriptor;
  try {
    descriptor = readStoreDescriptor(targetPath);
  } catch (err) {
    if (
      err instanceof NotAStoreError ||
      err instanceof StoreInFlightError ||
      err instanceof InvalidDescriptorError ||
      err instanceof UnsupportedFormatError
    ) {
      return buildErrorEnvelopeForStoreCommand({
        command: "doctor",
        error: err,
        path: targetPath,
        depth: "structural",
        effectivePath: targetPath,
        relocated: false,
        sharingScope: null,
        descriptor: null,
        mount: null,
        sqliteVersionStr: sqliteVerStr,
        sqliteVersionSupported: sqliteSupported,
      }) as DoctorEnvelope;
    }
    throw err;
  }

  const mountInfo = resolveFn(targetPath);
  const locks = inspectLocksReadonly(path.join(targetPath, "locks"), {
    localLocks: mountInfo.localLocks,
  });
  const findings: DoctorFindingDict[] = [];

  for (const lock of locks) {
    if (lock.stale) {
      findings.push({
        severity: "warning",
        code: "STALE_LOCK",
        message: `Advisory lock ${JSON.stringify(lock.name)} appears stale (host=${JSON.stringify(lock.host)}, pid=${String(lock.pid)}).`,
        hint: "Next contender will reclaim it safely, or run quiescent GC if store is idle.",
      });
    }
  }

  if (pathLexists(path.join(targetPath, "init.intent.json"))) {
    findings.push({
      severity: "info",
      code: "LEFTOVER_INIT_INTENT",
      message: "Leftover init.intent.json present alongside published fsqlite.json.",
      hint: "Run 'fsqlite gc <path> --apply --quiescent' during maintenance to remove it.",
    });
  }

  try {
    if (descriptor.engine === "wal") {
      openWalReadonlyForInspection(
        targetPath,
        {
          descriptor,
          mountInfo,
          allowHeaderOnlyFallback: true,
          sqliteVersionOverride,
          attestedBackport,
        },
        ({ conn, diagnostics }) => {
          for (const diag of diagnostics) {
            const code = diag.includes("SQLite")
              ? "UNSUPPORTED_SQLITE_VERSION"
              : diag.toLowerCase().includes("mount")
                ? "NON_LOCAL_MOUNT"
                : "HEADER_ONLY_FALLBACK";
            findings.push({
              severity: "warning",
              code,
              message: diag,
              hint: "Use a local persistent mount and SQLite >= 3.51.3 for live WAL access.",
            });
          }
          if (conn !== null) {
            verifyFsqliteMetaIndexed(conn, descriptor);
            const rev = readWalRevisionDict(conn);
            if (rev.vacuum_state !== 0) {
              findings.push({
                severity: "warning",
                code: "INCOMPLETE_VACUUM",
                message: "fsqlite_revision.vacuum_state == 1 indicates an interrupted VACUUM.",
                hint: "Run 'fsqlite compact <path> --vacuum' to finish recovery.",
              });
            }
          }
        },
      );

      const walBytes = walSidecarBytes(targetPath);
      if (walBytes > DEFAULT_JOURNAL_SIZE_LIMIT) {
        findings.push({
          severity: "warning",
          code: "WAL_SOFT_LIMIT_EXCEEDED",
          message: `data.sqlite-wal (${walBytes} bytes) exceeds 64 MiB soft limit.`,
          hint: "Run 'fsqlite compact <path>' to checkpoint and truncate WAL.",
        });
      }
    } else {
      verifySnapshotStructuralWithRevalidation(targetPath, {
        descriptor,
        freshnessQualified,
      });
    }
  } catch (err) {
    if (err instanceof CorruptStoreError) {
      const env = buildErrorEnvelopeForStoreCommand({
        command: "doctor",
        error: err,
        path: targetPath,
        depth: "structural",
        effectivePath: targetPath,
        relocated: false,
        sharingScope: "shared-local",
        descriptor,
        checks: emptyChecks(),
        mount: mountInfo,
        sqliteVersionStr: sqliteVerStr,
        sqliteVersionSupported: sqliteSupported,
      }) as DoctorEnvelope;
      env.locks = locks;
      env.findings = [
        ...findings,
        {
          severity: "error",
          code: err.code,
          message: err.message,
          hint: "Run 'fsqlite validate <path> --deep' to inspect integrity failures.",
        },
      ];
      return env;
    }
    throw err;
  }

  const base = buildStoreBaseEnvelope({
    ok: true,
    state: "healthy",
    depth: "structural",
    path: targetPath,
    effectivePath: targetPath,
    relocated: false,
    sharingScope: "shared-local",
    descriptor,
    checks: structuralHealthyChecks(),
    error: null,
  });

  return {
    ...base,
    mount: mountInfo.toDict(),
    sqlite_version: sqliteVerStr,
    sqlite_version_supported: sqliteSupported,
    locks,
    findings,
  };
}

// ---------------------------------------------------------------------------
// Public Entry Point #6: compactStore (WAL online maintenance)
// ---------------------------------------------------------------------------

export interface CompactStoreOptions {
  vacuum?: boolean;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
}

/**
 * Run online WAL compaction returning the exact `compact` JSON envelope.
 */
export function compactStore(targetPath: string, options?: CompactStoreOptions): CompactEnvelope {
  checkProcessNotForked();
  const vacuum = options?.vacuum ?? false;
  if (typeof vacuum !== "boolean") {
    throw new InvalidArgumentError(`vacuum must be a boolean, got ${typeof vacuum}.`);
  }

  const descriptor = readStoreDescriptor(targetPath);
  if (descriptor.engine !== "wal") {
    throw new InvalidArgumentError(
      `compact is only supported on wal stores (found engine=${JSON.stringify(descriptor.engine)}).`,
    );
  }

  const store = openWalStore(targetPath, {
    mountResolver: options?.mountResolver,
    sqliteVersionOverride: options?.sqliteVersionOverride,
    attestedBackport: options?.attestedBackport,
  });
  try {
    const result = store.compact({ vacuum });
    const base = buildStoreBaseEnvelope({
      ok: true,
      state: "healthy",
      depth: null,
      path: targetPath,
      effectivePath: store.effectivePath,
      relocated: store.relocated,
      sharingScope: store.sharingScope,
      descriptor: store.descriptor,
      checks: emptyChecks(),
      error: null,
    });
    return {
      ...base,
      compact: result.toDict(),
    };
  } finally {
    store.close();
  }
}

// ---------------------------------------------------------------------------
// Public Entry Point #7: sealStore (WAL & snapshot atomic database-only export)
// ---------------------------------------------------------------------------

function validateSealDestination(
  storeDir: string,
  dest: string,
): { destPath: string; destParent: string } {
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

  const forbiddenInodes = new Set<string>();
  try {
    const realSt = fs.statSync(fs.realpathSync(storeDir), { bigint: true });
    forbiddenInodes.add(`${realSt.dev.toString()}:${realSt.ino.toString()}`);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to stat store directory ${storeDir}`);
  }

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
    if (forbiddenInodes.has(`${curSt.dev.toString()}:${curSt.ino.toString()}`)) {
      throw new InvalidArgumentError(
        `Seal destination ${destPath} resolves inside store directory ${storeDir}.`,
      );
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }

  return { destPath, destParent };
}

function sealSnapshotStore(
  storeDir: string,
  dest: string,
  options: {
    descriptor: StoreDescriptor;
    freshnessQualified: boolean;
    syncFileFn: (filePath: string) => void;
    syncDirFn: (dirPath: string) => void;
  },
): SealResult {
  const { descriptor, freshnessQualified, syncFileFn, syncDirFn } = options;
  const { destPath, destParent } = validateSealDestination(storeDir, dest);

  // Resolve HEAD with bounded stale-head revalidation (F6), strictly read-only on source.
  let head = discoverSnapshotHead(storeDir);
  let manifest: CommitManifest | null = null;
  let snapPath: string | null = null;

  for (let reval = 0; reval <= MAX_HEAD_REVALIDATIONS; reval += 1) {
    manifest = readCommitManifest(storeDir, head, { expectedStoreId: descriptor.store_id });
    snapPath = path.join(storeDir, "snapshots", manifest.snapshot);
    try {
      const st = fs.lstatSync(snapPath);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new CorruptStoreError(`HEAD snapshot is not a regular non-symlink file: ${snapPath}`);
      }
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        if (reval < MAX_HEAD_REVALIDATIONS) {
          const freshHead = discoverSnapshotHead(storeDir);
          if (freshHead > head) {
            head = freshHead;
            continue;
          }
        }
        if (!freshnessQualified) {
          throw new IoError(
            `Cannot establish snapshot freshness for missing head candidate ${head}: ${snapPath}`,
          );
        }
        throw new CorruptStoreError(
          `Missing HEAD snapshot file for generation ${head}: ${manifest.snapshot}`,
        );
      }
      if (err instanceof CorruptStoreError) {
        throw err;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${snapPath}`);
    }
  }

  if (manifest === null || snapPath === null) {
    throw new CorruptStoreError(`Exhausted head revalidations for snapshot store ${storeDir}.`);
  }

  // Stage inside owner-only 0700 sibling directory using pre-created 0600 file.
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
    const dstFlags =
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_WRONLY |
      (fs.constants.O_NOFOLLOW ?? 0);

    let srcFd: number;
    try {
      srcFd = fs.openSync(snapPath, srcFlags);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        throw new CorruptStoreError(`HEAD snapshot disappeared during seal: ${snapPath}`);
      }
      if (code === "ELOOP" || code === "EISDIR") {
        throw new CorruptStoreError(`HEAD snapshot is not a regular file: ${snapPath}`);
      }
      throw IoError.fromNodeError(err, `Failed to open ${snapPath}`);
    }

    try {
      let srcSt: fs.Stats;
      try {
        srcSt = fs.fstatSync(srcFd);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to fstat ${snapPath}`);
      }
      if (!srcSt.isFile()) {
        throw new CorruptStoreError(`HEAD snapshot is not a regular file: ${snapPath}`);
      }

      let dstFd: number;
      try {
        dstFd = fs.openSync(stagedFile, dstFlags, 0o600);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to create staged seal file ${stagedFile}`);
      }

      let dstClosed = false;
      try {
        const hasher = createHash("sha256");
        const buf = Buffer.allocUnsafe(65_536);
        let copied = 0;
        while (true) {
          let nRead: number;
          try {
            nRead = fs.readSync(srcFd, buf, 0, 65_536, null);
          } catch (err) {
            throw IoError.fromNodeError(err, `Failed reading ${snapPath}`);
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
              throw IoError.fromNodeError(err, `Failed writing staged seal file ${stagedFile}`);
            }
            if (nWritten <= 0) {
              throw new IoError(`Short write copying snapshot to ${stagedFile}.`);
            }
            written += nWritten;
          }
          copied += nRead;
        }

        const actualDigest = hasher.digest("hex");
        if (copied !== manifest.bytes || actualDigest !== manifest.sha256) {
          throw new CorruptStoreError(
            `HEAD snapshot ${manifest.snapshot} checksum/size mismatch during seal: ` +
              `expected (${manifest.bytes}, ${manifest.sha256}), got (${copied}, ${actualDigest}).`,
          );
        }

        syncFd(dstFd);
        dstClosed = true;
        fs.closeSync(dstFd);
      } catch (err) {
        if (!dstClosed) {
          try {
            fs.closeSync(dstFd);
          } catch {
            // Suppress secondary close error.
          }
        }
        if (err instanceof FsqliteError) {
          throw err;
        }
        throw IoError.fromNodeError(err, `Failed syncing/closing staged seal file ${stagedFile}`);
      }
    } finally {
      try {
        fs.closeSync(srcFd);
      } catch {
        // Suppress secondary close error.
      }
    }

    try {
      fs.chmodSync(stagedFile, 0o600);
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to enforce 0600 mode on ${stagedFile}`);
    }

    // Verify standalone DELETE-journal export integrity, metadata, and FK count on staged file.
    const verifyUri = toSqliteFileUri(stagedFile, "mode=ro");
    let vconn: DatabaseSync | null = null;
    let fkViolations = 0;
    try {
      vconn = openSqliteDatabase(verifyUri, { readOnly: true });
      const jmRow = querySingleArrayRow(vconn, "PRAGMA journal_mode;");
      const jm =
        jmRow && jmRow[0] !== null && jmRow[0] !== undefined ? String(jmRow[0]).toLowerCase() : "";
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
      verifyFsqliteMetaIndexed(vconn, descriptor);
      runPragmaQuickCheck(vconn);
      fkViolations = countForeignKeyViolations(vconn);
    } catch (err) {
      if (err instanceof CorruptStoreError || err instanceof IoError) {
        throw err;
      }
      if (isSqliteError(err)) {
        if (isSqliteIoerr(err)) {
          throw new IoError(
            `SQLite I/O error verifying sealed snapshot ${stagedFile}: ${err.message}`,
            sqliteErrorDetails(err),
          );
        }
        throw new CorruptStoreError(
          `Failed verifying sealed snapshot ${stagedFile}: ${err.message}`,
          sqliteErrorDetails(err),
        );
      }
      throw err;
    } finally {
      if (vconn !== null) {
        try {
          if (vconn.isOpen) vconn.close();
        } catch {
          // Suppress close error.
        }
      }
    }

    syncFileFn(stagedFile);

    // Create-only publication via link() (F9).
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

    // F9: syncDir(destParent) STRICTLY BEFORE unlinking staging files!
    syncDirFn(destParent);

    try {
      fs.unlinkSync(stagedFile);
      stagedFile = null;
      fs.rmdirSync(stagingDir);
      stagingDir = null;
    } catch (err) {
      throw IoError.fromNodeError(err, "Failed removing seal staging directory after publish");
    }

    syncDirFn(destParent);

    let exportedBytes: number;
    try {
      exportedBytes = fs.statSync(destPath).size;
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to stat sealed export ${destPath}`);
    }

    const hasExternalBlobs = descriptor.blobs_mode === "cas";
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

export interface SealStoreOptions {
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
  freshnessQualified?: boolean;
  syncFileFn?: (filePath: string) => void;
  syncDirFn?: (dirPath: string) => void;
}

/**
 * Export a standalone `0600` `DELETE`-journal SQLite file from a `wal` or `snapshot` store.
 */
export function sealStore(
  targetPath: string,
  destPath: string,
  options?: SealStoreOptions,
): SealEnvelope {
  checkProcessNotForked();
  const syncFileFn = options?.syncFileFn ?? defaultSyncFile;
  const syncDirFn = options?.syncDirFn ?? defaultSyncDir;
  const freshnessQualified = options?.freshnessQualified ?? true;

  const descriptor = readStoreDescriptor(targetPath);

  if (descriptor.engine === "wal") {
    const store = openWalStore(targetPath, {
      mountResolver: options?.mountResolver,
      sqliteVersionOverride: options?.sqliteVersionOverride,
      attestedBackport: options?.attestedBackport,
    });
    try {
      const result = store.seal(destPath, { syncFileFn, syncDirFn });
      const base = buildStoreBaseEnvelope({
        ok: true,
        state: "healthy",
        depth: null,
        path: targetPath,
        effectivePath: store.effectivePath,
        relocated: store.relocated,
        sharingScope: store.sharingScope,
        descriptor: store.descriptor,
        checks: emptyChecks(),
        error: null,
      });
      return {
        ...base,
        seal: result.toDict(),
      };
    } finally {
      store.close();
    }
  }

  const result = sealSnapshotStore(targetPath, destPath, {
    descriptor,
    freshnessQualified,
    syncFileFn,
    syncDirFn,
  });
  const base = buildStoreBaseEnvelope({
    ok: true,
    state: "healthy",
    depth: null,
    path: targetPath,
    effectivePath: targetPath,
    relocated: false,
    sharingScope: "shared-local",
    descriptor,
    checks: emptyChecks(),
    error: null,
  });
  return {
    ...base,
    seal: result.toDict(),
  };
}
