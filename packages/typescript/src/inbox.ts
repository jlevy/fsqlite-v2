/**
 * Phase 2B append-only `inbox/` coalescer for `SnapshotStore` (f2.0).
 *
 * Implements `docs/format-spec.md#optional-inbox-coalescing-envelope-contract`
 * and normative invariants A5, C1, E5, E10, F1, F9.
 */

import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { DatabaseSync } from "node:sqlite";

import {
  canonicalPublishCreateOnly,
  ensureDir0700,
  fsNowMs,
  syncDir as defaultSyncDir,
} from "./durability.js";
import {
  CorruptStoreError,
  InvalidArgumentError,
  IoError,
  NewerSchemaError,
  NotAStoreError,
} from "./errors.js";
import {
  APP_ID,
  MAX_INBOX_BYTES,
  NonRegularFileError,
  StrictJsonError,
  canonicalJsonBytes,
  isExactInt,
  isSafeSingleSegment,
  isValidRfc3339Utc,
  newUuidv4,
  parseJsonStrictBytes,
  readBoundedRegularFile,
  utcNowIso,
} from "./json-strict.js";
import {
  FSQLITE_INBOX_APPLIED_DDL,
  MAX_HEAD_REVALIDATIONS,
  copyFdToExclusiveFileAndHash,
  openFrozenSnapshotReadonly,
  readCommitManifest,
  readPragmaInt,
  verifyFsqliteMetaIndexed,
  withPrivateLocalStagingDir,
} from "./snapshot.js";
import type { CommitManifest, SnapshotStore } from "./snapshot.js";
import { checkProcessNotForked } from "./wal.js";
import type { ReadTx, Tx } from "./wal.js";

// ---------------------------------------------------------------------------
// Normative constants & types
// ---------------------------------------------------------------------------

export const DEFAULT_BATCH_LIMIT = 100;

export const ENVELOPE_ID_RE = /^[a-z0-9_-]{8,64}$/;
export const INBOX_ENVELOPE_REQUIRED_KEYS: ReadonlySet<string> = new Set([
  "id",
  "created_at",
  "producer",
  "kind",
  "payload",
]);

// Lowercase Crockford Base32 alphabet (sortable, unambiguous, matches ^[a-z0-9_-]{8,64}$).
const CROCKFORD_B32_LOWER = "0123456789abcdefghjkmnpqrstvwxyz";

class AllAlreadyAppliedSignal extends Error {
  constructor() {
    super("All envelopes already applied.");
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

class NothingToPruneSignal extends Error {
  constructor() {
    super("Nothing to prune.");
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface InboxEnvelope {
  readonly id: string;
  readonly createdAt: string;
  readonly producer: string;
  readonly kind: string;
  readonly payload: unknown;
  readonly path: string;
}

export interface DrainResult {
  readonly committedVersion: number | null;
  readonly appliedIds: readonly string[];
  readonly skippedAlreadyAppliedIds: readonly string[];
  readonly unlinkedIds: readonly string[];
  readonly quarantinedFiles: readonly string[];
  readonly fastPathUnlinked: boolean;
}

export interface PruneResult {
  readonly committedVersion: number | null;
  readonly prunedIds: readonly string[];
  readonly retainedCount: number;
}

export interface AppendEnvelopeResult {
  readonly id: string;
  readonly path: string;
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

function isExistingDir(dirPath: string): boolean {
  try {
    return fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Envelope ID & timestamp helpers
// ---------------------------------------------------------------------------

function encodeCrockfordBase32BigInt(value: bigint, width: number): string {
  const chars = new Array<string>(width);
  let v = value;
  for (let idx = width - 1; idx >= 0; idx -= 1) {
    chars[idx] = CROCKFORD_B32_LOWER[Number(v & 0x1fn)] as string;
    v >>= 5n;
  }
  return chars.join("");
}

export interface GenerateEnvelopeIdOptions {
  timestampMs?: number;
}

/**
 * Generate a lexicographically time-sortable lowercase `<ulid>-<8hex>` envelope ID.
 */
export function generateEnvelopeId(options?: GenerateEnvelopeIdOptions): string {
  const rawTs = options?.timestampMs ?? Date.now();
  const clampedTs = rawTs < 0 ? 0 : Math.floor(rawTs);
  const tsBig = BigInt(clampedTs) & ((1n << 48n) - 1n);
  const tsPart = encodeCrockfordBase32BigInt(tsBig, 10);

  const rand10 = randomBytes(10);
  let rand80 = 0n;
  for (let i = 0; i < 10; i += 1) {
    rand80 = (rand80 << 8n) | BigInt(rand10[i] as number);
  }
  const randPart = encodeCrockfordBase32BigInt(rand80, 16);
  const suffix = randomBytes(4).toString("hex");
  return `${tsPart}${randPart}-${suffix}`;
}

function msToRfc3339Utc(ms: number): string {
  return new Date(ms).toISOString();
}

function rfc3339UtcToMs(ts: string): number | null {
  if (!isValidRfc3339Utc(ts)) {
    return null;
  }
  const parsed = Date.parse(ts);
  return Number.isFinite(parsed) ? Math.floor(parsed) : null;
}

function currentStoreTimeMs(store: SnapshotStore, nowMs?: number | null): number {
  if (nowMs !== undefined && nowMs !== null) {
    if (!isExactInt(nowMs) || nowMs < 0) {
      throw new InvalidArgumentError(
        `nowMs must be a non-negative exact integer, got ${String(nowMs)}.`,
      );
    }
    return nowMs;
  }
  const locksDir = path.join(store.path, "locks");
  if (isExistingDir(locksDir)) {
    return fsNowMs(locksDir);
  }
  return Date.now();
}

function validateEnvelopeId(envelopeId: unknown): string {
  if (
    typeof envelopeId !== "string" ||
    !isSafeSingleSegment(envelopeId) ||
    !ENVELOPE_ID_RE.test(envelopeId)
  ) {
    throw new InvalidArgumentError(
      `Invalid envelopeId: expected lowercase alphanumeric/ULID/UUID token matching ` +
        `${ENVELOPE_ID_RE.source}, got ${JSON.stringify(envelopeId)}.`,
    );
  }
  return envelopeId;
}

// ---------------------------------------------------------------------------
// Public API #1: appendEnvelope (E10, F9)
// ---------------------------------------------------------------------------

export interface AppendEnvelopeOptions {
  envelopeId?: string;
  createdAt?: string;
  producer?: string;
  kind?: string;
  syncDirFn?: (dirPath: string) => void;
  linkFn?: (existingPath: string, newPath: string) => void;
}

/**
 * Validate and atomically publish an immutable envelope into `<storeDir>/inbox/<id>.json`.
 *
 * - Enforces the Cross-Language JSON Numeric Profile (`E10`): safe integers `±(2^53 - 1)`,
 *   post-binary64-rounding check (rejecting e.g. `9007199254740991.5`), finite IEEE-754
 *   binary64, and `-0 -> 0` normalization.
 * - Enforces `envelopeId` token format `^[a-z0-9_-]{8,64}$` and size `<= 1 MiB`.
 * - Publishes via F9 create-only `temp -> syncFd -> close -> link -> syncDir(inbox/) -> unlink`.
 */
export function appendEnvelope(
  storeDir: string,
  payload: unknown,
  options?: AppendEnvelopeOptions,
): AppendEnvelopeResult {
  checkProcessNotForked();

  const resolvedId =
    options?.envelopeId === undefined
      ? generateEnvelopeId()
      : validateEnvelopeId(options.envelopeId);

  const resolvedCreatedAt = options?.createdAt ?? utcNowIso();
  if (!isValidRfc3339Utc(resolvedCreatedAt)) {
    throw new InvalidArgumentError(
      `createdAt must be a valid RFC 3339 UTC timestamp ending in Z, got ${JSON.stringify(resolvedCreatedAt)}.`,
    );
  }

  const resolvedProducer = options?.producer ?? `${os.hostname() || "unknown-host"}:${process.pid}`;
  if (typeof resolvedProducer !== "string" || resolvedProducer.trim().length === 0) {
    throw new InvalidArgumentError(
      `producer must be a non-empty string, got ${JSON.stringify(resolvedProducer)}.`,
    );
  }

  const resolvedKind = options?.kind ?? "event";
  if (typeof resolvedKind !== "string" || resolvedKind.trim().length === 0) {
    throw new InvalidArgumentError(
      `kind must be a non-empty string, got ${JSON.stringify(resolvedKind)}.`,
    );
  }

  const envelopeObj = {
    id: resolvedId,
    created_at: resolvedCreatedAt,
    producer: resolvedProducer,
    kind: resolvedKind,
    payload,
  };

  let rawBytes: Buffer;
  try {
    rawBytes = canonicalJsonBytes(envelopeObj);
  } catch (err) {
    if (err instanceof StrictJsonError) {
      throw new InvalidArgumentError(
        `Inbox envelope payload violates Cross-Language JSON Numeric Profile / strict JSON: ${err.message}`,
      );
    }
    throw err;
  }

  if (rawBytes.byteLength > MAX_INBOX_BYTES) {
    throw new InvalidArgumentError(
      `Serialized inbox envelope exceeds maximum size of ${MAX_INBOX_BYTES} bytes ` +
        `(got ${rawBytes.byteLength} bytes).`,
    );
  }

  // Round-trip strict decode check guarantees cross-language E10 acceptance parity.
  try {
    parseJsonStrictBytes(rawBytes, {
      maxBytes: MAX_INBOX_BYTES,
      validatePayloadNumbers: true,
    });
  } catch (err) {
    if (err instanceof StrictJsonError) {
      throw new InvalidArgumentError(
        `Inbox envelope failed strict E10 JSON validation: ${err.message}`,
      );
    }
    throw err;
  }

  let st: fs.Stats;
  try {
    st = fs.statSync(storeDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw new NotAStoreError(`Store directory does not exist: ${storeDir}`);
    }
    throw IoError.fromNodeError(err, `Failed to stat ${storeDir}`);
  }
  if (!st.isDirectory()) {
    throw new NotAStoreError(`Store path is not a directory: ${storeDir}`);
  }

  const doSyncDir = options?.syncDirFn ?? defaultSyncDir;
  const inboxDir = path.join(storeDir, "inbox");
  ensureDir0700(inboxDir, { syncParent: true, syncDirFn: doSyncDir });

  let ist: fs.Stats;
  try {
    ist = fs.lstatSync(inboxDir);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to inspect inbox directory ${inboxDir}`);
  }
  if (ist.isSymbolicLink() || !ist.isDirectory()) {
    throw new CorruptStoreError(`inbox path is not a regular directory: ${inboxDir}`);
  }

  const targetName = `${resolvedId}.json`;
  const { published } = canonicalPublishCreateOnly(inboxDir, targetName, rawBytes, {
    tempPrefix: ".tmp-inbox",
    tmpName: `.tmp-${newUuidv4()}.json`,
    mode: 0o600,
    unlinkTmpOnEexist: true,
    syncDirFn: doSyncDir,
    linkFn: options?.linkFn,
  });

  if (!published) {
    throw new InvalidArgumentError(
      `Inbox envelope ${JSON.stringify(targetName)} already exists in ${inboxDir}.`,
      { envelope_id: resolvedId },
    );
  }

  return Object.freeze({ id: resolvedId, path: path.join(inboxDir, targetName) });
}

// ---------------------------------------------------------------------------
// Internal helpers for strict envelope parsing, quarantine, & verified HEAD
// ---------------------------------------------------------------------------

function readAndValidateInboxEnvelope(filePath: string, filename: string): InboxEnvelope {
  let raw: Buffer;
  try {
    raw = readBoundedRegularFile(filePath, MAX_INBOX_BYTES);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      throw err;
    }
    if (err instanceof NonRegularFileError || err instanceof StrictJsonError) {
      throw new InvalidArgumentError(
        `Malformed inbox envelope ${JSON.stringify(filename)}: ${err.message}`,
      );
    }
    throw err;
  }

  let parsed: unknown;
  try {
    parsed = parseJsonStrictBytes(raw, {
      maxBytes: MAX_INBOX_BYTES,
      validatePayloadNumbers: true,
    });
  } catch (err) {
    if (err instanceof StrictJsonError) {
      throw new InvalidArgumentError(
        `Malformed inbox envelope ${JSON.stringify(filename)} (strict JSON / E10 violation): ${err.message}`,
      );
    }
    throw err;
  }

  if (!isPlainRecord(parsed)) {
    throw new InvalidArgumentError(
      `Malformed inbox envelope ${JSON.stringify(filename)}: root value must be a JSON object.`,
    );
  }

  const keys = Object.keys(parsed);
  const keySet = new Set(keys);
  const unknown = keys.filter((k) => !INBOX_ENVELOPE_REQUIRED_KEYS.has(k)).sort();
  if (unknown.length > 0) {
    throw new InvalidArgumentError(
      `Malformed inbox envelope ${JSON.stringify(filename)}: unknown top-level keys [${unknown.join(", ")}].`,
    );
  }
  const missing = Array.from(INBOX_ENVELOPE_REQUIRED_KEYS)
    .filter((k) => !keySet.has(k))
    .sort();
  if (missing.length > 0) {
    throw new InvalidArgumentError(
      `Malformed inbox envelope ${JSON.stringify(filename)}: missing required keys [${missing.join(", ")}].`,
    );
  }

  const envId = validateEnvelopeId(parsed["id"]);
  const stem = filename.slice(0, -5);
  if (envId !== stem) {
    throw new InvalidArgumentError(
      `Malformed inbox envelope ${JSON.stringify(filename)}: envelope id ${JSON.stringify(envId)} disagrees with filename stem ${JSON.stringify(stem)}.`,
    );
  }

  const createdAt = parsed["created_at"];
  if (!isValidRfc3339Utc(createdAt)) {
    throw new InvalidArgumentError(
      `Malformed inbox envelope ${JSON.stringify(filename)}: invalid created_at ${JSON.stringify(createdAt)}.`,
    );
  }

  const producer = parsed["producer"];
  if (typeof producer !== "string" || producer.trim().length === 0) {
    throw new InvalidArgumentError(
      `Malformed inbox envelope ${JSON.stringify(filename)}: invalid producer ${JSON.stringify(producer)}.`,
    );
  }

  const kind = parsed["kind"];
  if (typeof kind !== "string" || kind.trim().length === 0) {
    throw new InvalidArgumentError(
      `Malformed inbox envelope ${JSON.stringify(filename)}: invalid kind ${JSON.stringify(kind)}.`,
    );
  }

  return Object.freeze({
    id: envId,
    createdAt,
    producer,
    kind,
    payload: parsed["payload"],
    path: filePath,
  });
}

function quarantineMalformedEnvelope(
  inboxDir: string,
  filename: string,
  syncDirFn: (dirPath: string) => void,
): boolean {
  const srcPath = path.join(inboxDir, filename);
  const quarantineDir = path.join(inboxDir, ".quarantine");
  ensureDir0700(quarantineDir, { syncParent: true, syncDirFn });
  const dstPath = path.join(quarantineDir, `${filename}-${newUuidv4()}.json`);
  try {
    fs.renameSync(srcPath, dstPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return false;
    }
    throw IoError.fromNodeError(
      err,
      `Failed quarantining malformed envelope ${srcPath} -> ${dstPath}`,
    );
  }
  syncDirFn(quarantineDir);
  syncDirFn(inboxDir);
  return true;
}

function queryConnRows(conn: DatabaseSync, sql: string): unknown[][] {
  const stmt = conn.prepare(sql);
  stmt.setReturnArrays(true);
  return stmt.all() as unknown as unknown[][];
}

function parseAppliedRows(
  rows: readonly (readonly unknown[])[],
  hasIso: boolean,
  hasMs: boolean,
): Map<string, number> {
  const applied = new Map<string, number>();
  if (hasMs && hasIso) {
    for (const row of rows) {
      const eid = row[0];
      const isoVal = row[1];
      const msVal = row[2];
      if (typeof eid !== "string") {
        throw new CorruptStoreError(
          `Invalid fsqlite_inbox_applied.envelope_id: ${JSON.stringify(eid)}.`,
        );
      }
      if (
        isExactInt(msVal) &&
        (msVal !== 0 || !(typeof isoVal === "string" && isoVal.length > 0))
      ) {
        applied.set(eid, msVal);
      } else if (typeof isoVal === "string" && isoVal.length > 0) {
        const parsedMs = rfc3339UtcToMs(isoVal);
        applied.set(eid, parsedMs ?? 0);
      } else {
        applied.set(eid, 0);
      }
    }
  } else if (hasMs) {
    for (const row of rows) {
      const eid = row[0];
      const msVal = row[1];
      if (typeof eid !== "string" || !isExactInt(msVal)) {
        throw new CorruptStoreError(
          `Invalid fsqlite_inbox_applied row: (${JSON.stringify(eid)}, ${JSON.stringify(msVal)}).`,
        );
      }
      applied.set(eid, msVal);
    }
  } else if (hasIso) {
    for (const row of rows) {
      const eid = row[0];
      const isoVal = row[1];
      if (typeof eid !== "string" || typeof isoVal !== "string") {
        throw new CorruptStoreError(
          `Invalid fsqlite_inbox_applied row: (${JSON.stringify(eid)}, ${JSON.stringify(isoVal)}).`,
        );
      }
      applied.set(eid, rfc3339UtcToMs(isoVal) ?? 0);
    }
  } else {
    for (const row of rows) {
      const eid = row[0];
      if (typeof eid !== "string") {
        throw new CorruptStoreError(
          `Invalid fsqlite_inbox_applied.envelope_id: ${JSON.stringify(eid)}.`,
        );
      }
      applied.set(eid, 0);
    }
  }
  return applied;
}

function readAppliedMapFromConn(conn: DatabaseSync): Map<string, number> {
  const tbl = queryConnRows(
    conn,
    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_inbox_applied';",
  );
  if (tbl.length === 0) {
    return new Map();
  }
  const colRows = queryConnRows(conn, "PRAGMA table_info('fsqlite_inbox_applied');");
  const colNames = new Set(
    colRows.filter((r) => typeof r[1] === "string").map((r) => r[1] as string),
  );
  if (!colNames.has("envelope_id")) {
    throw new CorruptStoreError("fsqlite_inbox_applied table is missing envelope_id column.");
  }
  const hasMs = colNames.has("applied_at_ms");
  const hasIso = colNames.has("applied_at");
  const sql =
    hasMs && hasIso
      ? "SELECT envelope_id, applied_at, applied_at_ms FROM fsqlite_inbox_applied;"
      : hasMs
        ? "SELECT envelope_id, applied_at_ms FROM fsqlite_inbox_applied;"
        : hasIso
          ? "SELECT envelope_id, applied_at FROM fsqlite_inbox_applied;"
          : "SELECT envelope_id FROM fsqlite_inbox_applied;";
  return parseAppliedRows(queryConnRows(conn, sql), hasIso, hasMs);
}

function readAppliedMapFromTx(tx: Tx | ReadTx): Map<string, number> {
  const tbl = tx.fetchone(
    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_inbox_applied';",
  );
  if (tbl === null) {
    return new Map();
  }
  const colRows = tx.fetchall("PRAGMA table_info('fsqlite_inbox_applied');");
  const colNames = new Set(
    colRows.filter((r) => typeof r[1] === "string").map((r) => r[1] as string),
  );
  if (!colNames.has("envelope_id")) {
    throw new CorruptStoreError("fsqlite_inbox_applied table is missing envelope_id column.");
  }
  const hasMs = colNames.has("applied_at_ms");
  const hasIso = colNames.has("applied_at");
  const sql =
    hasMs && hasIso
      ? "SELECT envelope_id, applied_at, applied_at_ms FROM fsqlite_inbox_applied;"
      : hasMs
        ? "SELECT envelope_id, applied_at_ms FROM fsqlite_inbox_applied;"
        : hasIso
          ? "SELECT envelope_id, applied_at FROM fsqlite_inbox_applied;"
          : "SELECT envelope_id FROM fsqlite_inbox_applied;";
  return parseAppliedRows(tx.fetchall(sql), hasIso, hasMs);
}

function insertAppliedRowInTx(
  tx: Tx,
  options: {
    envelopeId: string;
    appliedAtIso: string;
    appliedAtMs: number;
    colNames: ReadonlySet<string>;
  },
): void {
  if (options.colNames.has("applied_at_ms") && options.colNames.has("applied_at")) {
    tx.execute(
      "INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at, applied_at_ms) VALUES (?, ?, ?);",
      [options.envelopeId, options.appliedAtIso, options.appliedAtMs],
    );
  } else if (options.colNames.has("applied_at_ms")) {
    tx.execute("INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at_ms) VALUES (?, ?);", [
      options.envelopeId,
      options.appliedAtMs,
    ]);
  } else {
    tx.execute("INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at) VALUES (?, ?);", [
      options.envelopeId,
      options.appliedAtIso,
    ]);
  }
}

/**
 * Verify HEAD snapshot byte length + SHA-256 against `commits/<H>.json` (`E5`)
 * and sync `commits/` (`C1`) BEFORE reading `fsqlite_inbox_applied`.
 */
function loadVerifiedHeadAppliedIds(
  store: SnapshotStore,
  syncDirFn: (dirPath: string) => void,
): { manifest: CommitManifest; appliedMap: Map<string, number> } {
  const commitsDir = path.join(store.path, "commits");
  let head = store._discoverHeadFn(store.path);

  return withPrivateLocalStagingDir((localTmpDir) => {
    const localCopy = path.join(localTmpDir, "head-verify.sqlite");
    let manifest: CommitManifest | null = null;

    for (let reval = 0; reval <= MAX_HEAD_REVALIDATIONS; reval += 1) {
      const candidate = readCommitManifest(store.path, head, {
        expectedStoreId: store.descriptor.store_id,
      });
      const snapPath = path.join(store.path, "snapshots", candidate.snapshot);
      const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);

      let srcFd: number;
      try {
        srcFd = fs.openSync(snapPath, flags);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "ENOENT") {
          if (reval < MAX_HEAD_REVALIDATIONS) {
            const freshHead = store._discoverHeadFn(store.path);
            if (freshHead > head) {
              head = freshHead;
              continue;
            }
          }
          if (!store._freshnessQualified) {
            throw new IoError(
              `Cannot establish snapshot freshness for missing HEAD candidate ${head}: ${snapPath}`,
            );
          }
          throw new CorruptStoreError(
            `Missing HEAD snapshot file for generation ${head}: ${candidate.snapshot}`,
          );
        }
        if (code === "ELOOP" || code === "EISDIR") {
          throw new CorruptStoreError(
            `HEAD snapshot is not a regular non-symlink file: ${snapPath}`,
          );
        }
        throw IoError.fromNodeError(err, `Failed opening HEAD snapshot ${snapPath}`);
      }

      let copied: { sha256: string; bytes: number };
      try {
        const st = fs.fstatSync(srcFd);
        if (!st.isFile()) {
          throw new CorruptStoreError(
            `HEAD snapshot is not a regular non-symlink file: ${snapPath}`,
          );
        }
        copied = copyFdToExclusiveFileAndHash(srcFd, localCopy, 0o600);
      } finally {
        try {
          fs.closeSync(srcFd);
        } catch {
          // Suppress secondary close error.
        }
      }

      // E5: Exact observed snapshot byte length AND full SHA-256 against the SAME receipt!
      if (copied.bytes !== candidate.bytes || copied.sha256 !== candidate.sha256) {
        throw new CorruptStoreError(
          `HEAD snapshot ${candidate.snapshot} checksum/size mismatch against ` +
            `commits/${String(candidate.version).padStart(12, "0")}.json: ` +
            `expected (${candidate.bytes}, ${candidate.sha256}), got (${copied.bytes}, ${copied.sha256}).`,
        );
      }

      manifest = candidate;
      break;
    }

    if (manifest === null) {
      throw new CorruptStoreError(`Exhausted HEAD revalidations for ${store.path}.`);
    }

    // C1: Mandatory durable receipt barrier BEFORE trusting fsqlite_inbox_applied!
    syncDirFn(commitsDir);

    const resolvedManifest = manifest;
    const appliedMap = openFrozenSnapshotReadonly(localCopy, (conn) => {
      verifyFsqliteMetaIndexed(conn, store.descriptor);
      const appId = readPragmaInt(conn, "application_id");
      if (appId !== APP_ID) {
        throw new CorruptStoreError(
          `HEAD snapshot ${resolvedManifest.snapshot} application_id mismatch: expected ${APP_ID}, got ${appId}.`,
        );
      }
      const uv = readPragmaInt(conn, "user_version");
      if (uv !== resolvedManifest.schema_version) {
        throw new CorruptStoreError(
          `HEAD snapshot ${resolvedManifest.snapshot} PRAGMA user_version ${uv} disagrees with manifest schema_version ${resolvedManifest.schema_version}.`,
        );
      }
      if (store.schemaVersion !== null && uv > store.schemaVersion) {
        throw new NewerSchemaError(
          `Store PRAGMA user_version (${uv}) exceeds handle schema_version ceiling (${store.schemaVersion}).`,
          { user_version: uv, schema_version: store.schemaVersion },
        );
      }
      return readAppliedMapFromConn(conn);
    });

    return { manifest: resolvedManifest, appliedMap };
  });
}

// ---------------------------------------------------------------------------
// Public API #2: drainInbox (C1, E5, E10, F1)
// ---------------------------------------------------------------------------

export interface DrainInboxOptions {
  batchLimit?: number;
  maxBatchBytes?: number | null;
  quarantineMalformed?: boolean;
  nowMs?: number | null;
  syncDirFn?: (dirPath: string) => void;
  _afterCommitBeforeUnlinkHook?: (version: number, appliedIds: readonly string[]) => void;
}

/**
 * Drain pending `inbox/*.json` envelopes into `SnapshotStore` idempotently.
 */
export function drainInbox(
  store: SnapshotStore,
  applyFn: (tx: Tx, envelopeId: string, payload: unknown) => unknown,
  options?: DrainInboxOptions,
): DrainResult {
  checkProcessNotForked();
  store._checkHandleUsable();

  const batchLimit = options?.batchLimit ?? DEFAULT_BATCH_LIMIT;
  const maxBatchBytes = options?.maxBatchBytes ?? null;
  const quarantineMalformed = options?.quarantineMalformed ?? false;
  const nowMs = options?.nowMs ?? null;

  if (!isExactInt(batchLimit) || batchLimit < 1) {
    throw new InvalidArgumentError(
      `batchLimit must be an exact integer >= 1, got ${String(batchLimit)}.`,
    );
  }
  if (maxBatchBytes !== null && (!isExactInt(maxBatchBytes) || maxBatchBytes < 1)) {
    throw new InvalidArgumentError(
      `maxBatchBytes must be an exact integer >= 1 or null, got ${String(maxBatchBytes)}.`,
    );
  }
  if (typeof quarantineMalformed !== "boolean") {
    throw new InvalidArgumentError(
      `quarantineMalformed must be a boolean, got ${typeof quarantineMalformed}.`,
    );
  }
  if (nowMs !== null && (!isExactInt(nowMs) || nowMs < 0)) {
    throw new InvalidArgumentError(
      `nowMs must be a non-negative exact integer or null, got ${String(nowMs)}.`,
    );
  }

  const effectiveSyncDir = options?.syncDirFn ?? store._syncDirFn;
  const inboxDir = path.join(store.path, "inbox");

  let inboxSt: fs.Stats;
  try {
    inboxSt = fs.lstatSync(inboxDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return Object.freeze({
        committedVersion: null,
        appliedIds: [],
        skippedAlreadyAppliedIds: [],
        unlinkedIds: [],
        quarantinedFiles: [],
        fastPathUnlinked: false,
      });
    }
    throw IoError.fromNodeError(err, `Failed to inspect inbox directory ${inboxDir}`);
  }
  if (inboxSt.isSymbolicLink() || !inboxSt.isDirectory()) {
    throw new CorruptStoreError(`inbox path is not a regular directory: ${inboxDir}`);
  }

  let entries: string[];
  try {
    entries = fs.readdirSync(inboxDir).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to list inbox directory ${inboxDir}`);
  }

  const batch: InboxEnvelope[] = [];
  const quarantined: string[] = [];
  let batchBytes = 0;

  for (const name of entries) {
    if (batch.length >= batchLimit) {
      break;
    }
    if (name.startsWith(".") || !name.endsWith(".json")) {
      continue;
    }
    const fpath = path.join(inboxDir, name);
    let env: InboxEnvelope;
    try {
      env = readAndValidateInboxEnvelope(fpath, name);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      if (err instanceof InvalidArgumentError) {
        if (!quarantineMalformed) {
          throw err;
        }
        if (quarantineMalformedEnvelope(inboxDir, name, effectiveSyncDir)) {
          quarantined.push(name);
        }
        continue;
      }
      throw err;
    }

    if (maxBatchBytes !== null) {
      let fsize: number;
      try {
        fsize = fs.lstatSync(fpath).size;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to stat ${fpath}`);
      }
      if (batch.length > 0 && batchBytes + fsize > maxBatchBytes) {
        break;
      }
      batchBytes += fsize;
    }

    batch.push(env);
  }

  if (batch.length === 0) {
    return Object.freeze({
      committedVersion: null,
      appliedIds: [],
      skippedAlreadyAppliedIds: [],
      unlinkedIds: [],
      quarantinedFiles: Object.freeze([...quarantined]),
      fastPathUnlinked: false,
    });
  }

  // Step 2: Fast-path idempotent unlink (E5 verified SHA-256 & bytes + C1 syncDir(commits/)).
  const { appliedMap } = loadVerifiedHeadAppliedIds(store, effectiveSyncDir);

  const alreadyApplied = batch.filter((env) => appliedMap.has(env.id));
  const newEnvelopes = batch.filter((env) => !appliedMap.has(env.id));

  const fastUnlinkedIds: string[] = [];
  if (alreadyApplied.length > 0) {
    for (const env of alreadyApplied) {
      try {
        fs.unlinkSync(env.path);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw IoError.fromNodeError(
            err,
            `Failed unlinking already-applied inbox envelope ${env.path}`,
          );
        }
      }
      fastUnlinkedIds.push(env.id);
    }
    effectiveSyncDir(inboxDir);
  }

  if (newEnvelopes.length === 0) {
    return Object.freeze({
      committedVersion: null,
      appliedIds: [],
      skippedAlreadyAppliedIds: Object.freeze([...fastUnlinkedIds]),
      unlinkedIds: Object.freeze([...fastUnlinkedIds]),
      quarantinedFiles: Object.freeze([...quarantined]),
      fastPathUnlinked: true,
    });
  }

  // Step 3: Coalescing commit of remaining envelopes via ONE SnapshotStore.write (C1, F1).
  const appliedAtMs = currentStoreTimeMs(store, nowMs);
  const appliedAtIso = msToRfc3339Utc(appliedAtMs);

  let committedVersion: number;
  let newlyAppliedIds: string[];
  let skippedInTxIds: string[];

  try {
    const writeRes = store.write(
      (tx) => {
        tx.execute(FSQLITE_INBOX_APPLIED_DDL);
        const colRows = tx.fetchall("PRAGMA table_info('fsqlite_inbox_applied');");
        const colNames = new Set(
          colRows.filter((r) => typeof r[1] === "string").map((r) => r[1] as string),
        );
        const existingInTx = readAppliedMapFromTx(tx);

        const toApply: InboxEnvelope[] = [];
        const skippedInTx: string[] = [];
        for (const env of newEnvelopes) {
          if (existingInTx.has(env.id)) {
            skippedInTx.push(env.id);
          } else {
            toApply.push(env);
          }
        }

        if (toApply.length === 0) {
          throw new AllAlreadyAppliedSignal();
        }

        const newlyApplied: string[] = [];
        for (const env of toApply) {
          applyFn(tx, env.id, env.payload);
          insertAppliedRowInTx(tx, {
            envelopeId: env.id,
            appliedAtIso,
            appliedAtMs,
            colNames,
          });
          newlyApplied.push(env.id);
        }
        return { newlyApplied, skippedInTx };
      },
      { _syncDirFn: effectiveSyncDir },
    );
    committedVersion = writeRes.version;
    newlyAppliedIds = writeRes.result.newlyApplied;
    skippedInTxIds = writeRes.result.skippedInTx;
  } catch (err) {
    if (err instanceof AllAlreadyAppliedSignal) {
      // Concurrent drainer committed all remaining IDs; verify HEAD receipt + syncDir(commits/)
      // and unlink via verified fast-path without publishing an empty generation!
      const { appliedMap: appliedMap2 } = loadVerifiedHeadAppliedIds(store, effectiveSyncDir);
      const extraUnlinked: string[] = [];
      for (const env of newEnvelopes) {
        if (appliedMap2.has(env.id)) {
          try {
            fs.unlinkSync(env.path);
          } catch (unlinkErr) {
            if ((unlinkErr as NodeJS.ErrnoException).code !== "ENOENT") {
              throw IoError.fromNodeError(
                unlinkErr,
                `Failed unlinking concurrently applied envelope ${env.path}`,
              );
            }
          }
          extraUnlinked.push(env.id);
        }
      }
      if (extraUnlinked.length > 0) {
        effectiveSyncDir(inboxDir);
      }
      const allSkipped = [...fastUnlinkedIds, ...extraUnlinked];
      return Object.freeze({
        committedVersion: null,
        appliedIds: [],
        skippedAlreadyAppliedIds: Object.freeze(allSkipped),
        unlinkedIds: Object.freeze(allSkipped),
        quarantinedFiles: Object.freeze([...quarantined]),
        fastPathUnlinked: true,
      });
    }
    throw err;
  }

  if (options?._afterCommitBeforeUnlinkHook) {
    options._afterCommitBeforeUnlinkHook(committedVersion, newlyAppliedIds);
  }

  // Post-commit cleanup ONLY AFTER durable syncDir(commits/) succeeded inside store.write()!
  const postUnlinkedIds: string[] = [];
  for (const env of newEnvelopes) {
    try {
      fs.unlinkSync(env.path);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(err, `Failed unlinking committed inbox envelope ${env.path}`);
      }
    }
    postUnlinkedIds.push(env.id);
  }
  effectiveSyncDir(inboxDir);

  return Object.freeze({
    committedVersion,
    appliedIds: Object.freeze([...newlyAppliedIds]),
    skippedAlreadyAppliedIds: Object.freeze([...fastUnlinkedIds, ...skippedInTxIds]),
    unlinkedIds: Object.freeze([...fastUnlinkedIds, ...postUnlinkedIds]),
    quarantinedFiles: Object.freeze([...quarantined]),
    fastPathUnlinked: fastUnlinkedIds.length > 0,
  });
}

// ---------------------------------------------------------------------------
// Public API #3: pruneApplied (A5, C1)
// ---------------------------------------------------------------------------

export interface PruneAppliedOptions {
  replayWindowMs?: number | null;
  nowMs?: number | null;
  syncDirFn?: (dirPath: string) => void;
}

/**
 * Prune expired rows from `fsqlite_inbox_applied` safely (`A5`, `C1`).
 *
 * - Defaults to unbounded retention (`replayWindowMs: null` -> prunes 0 rows, publishes 0 generations).
 * - When `replayWindowMs >= 0`:
 *   1. Confirms each candidate's `inbox/<id>.json` is absent AND `nowMs - appliedAtMs >= replayWindowMs`.
 *   2. Executes `syncDir(inbox/)` STRICTLY AFTER observing absence and STRICTLY BEFORE committing
 *      the pruning snapshot generation via `SnapshotStore.write()`.
 */
export function pruneApplied(store: SnapshotStore, options?: PruneAppliedOptions): PruneResult {
  checkProcessNotForked();
  store._checkHandleUsable();

  const replayWindowMs = options?.replayWindowMs ?? null;
  if (replayWindowMs === null) {
    const retainedCount = store.readLatest((rtx) => readAppliedMapFromTx(rtx).size);
    return Object.freeze({
      committedVersion: null,
      prunedIds: [],
      retainedCount,
    });
  }

  if (!isExactInt(replayWindowMs) || replayWindowMs < 0) {
    throw new InvalidArgumentError(
      `replayWindowMs must be a non-negative exact integer or null, got ${String(replayWindowMs)}.`,
    );
  }

  const effectiveNowMs = currentStoreTimeMs(store, options?.nowMs ?? null);
  const effectiveSyncDir = options?.syncDirFn ?? store._syncDirFn;
  const inboxDir = path.join(store.path, "inbox");

  const appliedMap = store.readLatest((rtx) => readAppliedMapFromTx(rtx));
  const candidates = Array.from(appliedMap.entries())
    .filter(
      ([eid, appliedAtMs]) =>
        effectiveNowMs - appliedAtMs >= replayWindowMs &&
        !pathLexists(path.join(inboxDir, `${eid}.json`)),
    )
    .map(([eid]) => eid)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  if (candidates.length === 0) {
    return Object.freeze({
      committedVersion: null,
      prunedIds: [],
      retainedCount: appliedMap.size,
    });
  }

  // C1: Mandatory syncDir(inbox/) STRICTLY AFTER observing absence and BEFORE pruning commit!
  if (isExistingDir(inboxDir)) {
    effectiveSyncDir(inboxDir);
  }

  const stillAbsent = candidates.filter((eid) => !pathLexists(path.join(inboxDir, `${eid}.json`)));
  if (stillAbsent.length === 0) {
    return Object.freeze({
      committedVersion: null,
      prunedIds: [],
      retainedCount: appliedMap.size,
    });
  }

  try {
    const writeRes = store.write(
      (tx) => {
        const currentMap = readAppliedMapFromTx(tx);
        const toDelete = stillAbsent.filter((eid) => {
          const ts = currentMap.get(eid);
          return (
            ts !== undefined &&
            effectiveNowMs - ts >= replayWindowMs &&
            !pathLexists(path.join(inboxDir, `${eid}.json`))
          );
        });
        if (toDelete.length === 0) {
          throw new NothingToPruneSignal();
        }
        for (const eid of toDelete) {
          tx.execute("DELETE FROM fsqlite_inbox_applied WHERE envelope_id = ?;", [eid]);
        }
        const remainingRaw = tx.scalar("SELECT COUNT(*) FROM fsqlite_inbox_applied;");
        const remaining = remainingRaw !== null ? Number(remainingRaw) : 0;
        return { toDelete, remaining };
      },
      { _syncDirFn: effectiveSyncDir },
    );

    return Object.freeze({
      committedVersion: writeRes.version,
      prunedIds: Object.freeze([...writeRes.result.toDelete]),
      retainedCount: writeRes.result.remaining,
    });
  } catch (err) {
    if (err instanceof NothingToPruneSignal) {
      const retainedCount = store.readLatest((rtx) => readAppliedMapFromTx(rtx).size);
      return Object.freeze({
        committedVersion: null,
        prunedIds: [],
        retainedCount,
      });
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Convenience Wrapper: InboxCoalescer
// ---------------------------------------------------------------------------

/**
 * High-level wrapper composing `appendEnvelope`, `drainInbox`, and `pruneApplied`.
 */
export class InboxCoalescer {
  readonly store: SnapshotStore;

  constructor(store: SnapshotStore) {
    this.store = store;
  }

  append(
    payload: unknown,
    options?: Omit<AppendEnvelopeOptions, "syncDirFn" | "linkFn">,
  ): AppendEnvelopeResult {
    return appendEnvelope(this.store.path, payload, {
      ...options,
      syncDirFn: this.store._syncDirFn,
      linkFn: this.store._linkFn,
    });
  }

  drain(
    applyFn: (tx: Tx, envelopeId: string, payload: unknown) => unknown,
    options?: DrainInboxOptions,
  ): DrainResult {
    return drainInbox(this.store, applyFn, options);
  }

  pruneApplied(options?: PruneAppliedOptions): PruneResult {
    return pruneApplied(this.store, options);
  }
}
