/**
 * Phase 2B Hybrid Blobs: CacheBlobs, CasBlobs, and ProjectionManifest (f2.0).
 *
 * Implements `docs/format-spec.md#hybrid-blobs-contract`:
 * - `CacheBlobs` (`blobs/cache/<shard>/<key>`): rebuildable cache blobs with strict
 *   regex validation, `0600` staging in `blobs/.tmp-<uuid>`, atomic `renameSync`,
 *   and `O_NOFOLLOW` symlink rejection.
 * - `CasBlobs` (`blobs/cas/<h[0:2]>/<sha256>`): authoritative content-addressed blobs
 *   enforcing `blobs_mode === "cas"` + `durability === "authoritative"` (`E12`),
 *   transactional `fsqlite_blob_refs` registration, explicit `blobs/.tmp-<uuid>`
 *   same-filesystem staging exception with dual-path `link()` / `EEXIST` durability
 *   barriers (`A6`, `F9`), and temp retention strictly until after SQLite commit (`A5`).
 * - `ProjectionManifest` (`fsqlite_source_manifest`): lossless 5-field
 *   `(dev, ino, ctime_ns, size_bytes, mtime_ns)` identity storage with 8-byte unsigned
 *   big-endian `BLOB` encoding for `dev`/`ino` and `BigInt` nanosecond timestamps (`F8`),
 *   verified pre-read source-filesystem clock lower bound (`F7`), persistent `racy` flag
 *   (`C16`, `E9`), pre/post `lstat` stability retry loop (`A27`), POSIX relative paths,
 *   and no-follow symlinks.
 */

import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

import {
  LINK_UNSUPPORTED_CODES,
  syncDir as defaultSyncDir,
  syncFd as defaultSyncFd,
  syncFile as defaultSyncFile,
  writeFileExclusiveAndSync,
} from "./durability.js";
import {
  CommitOutcomeUnknownError,
  CorruptStoreError,
  InvalidArgumentError,
  IoError,
  WriteConflictError,
} from "./errors.js";
import { isExactInt, isSafeSingleSegment, newUuidv4, sha256Hex, utcNowIso } from "./json-strict.js";
import type { StoreDescriptor } from "./json-strict.js";
import { readStoreDescriptor } from "./wal.js";
import type { LocalStore, ReadTx, Tx } from "./wal.js";

// ---------------------------------------------------------------------------
// Normative constants & strict validation patterns
// ---------------------------------------------------------------------------

export const UINT64_MIN = 0n;
export const UINT64_MAX = (1n << 64n) - 1n;
export const INT64_MIN = -(1n << 63n);
export const INT64_MAX = (1n << 63n) - 1n;

export const DEFAULT_CLOCK_GRANULARITY_NS = 1_000_000_000n; // 1 second
export const DEFAULT_MAX_FILE_RETRIES = 3;

export const HEX_SHARD_RE = /^[0-9a-f]{2}$/;
export const SHA256_STRICT_RE = /^[0-9a-f]{64}$/;
export const CACHE_KEY_RE = /^[a-z0-9][a-z0-9._-]{0,199}$/;
export const SQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

const RESERVED_INTERNAL_TABLES: ReadonlySet<string> = new Set([
  "fsqlite_meta",
  "fsqlite_revision",
  "fsqlite_blob_refs",
  "fsqlite_source_manifest",
  "fsqlite_inbox_applied",
]);

const FSQLITE_BLOB_REFS_DDL = `
CREATE TABLE IF NOT EXISTS fsqlite_blob_refs (
    registry_version INTEGER NOT NULL CHECK (registry_version = 1),
    table_name TEXT NOT NULL,
    column_name TEXT NOT NULL,
    nullable INTEGER NOT NULL CHECK (nullable IN (0, 1)),
    PRIMARY KEY (table_name, column_name)
);
`;

export const FSQLITE_SOURCE_MANIFEST_DDL = `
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
`;

const CLOCK_PROBE_PREFIX = ".fsqlite-clock-";
const READ_CHUNK_BYTES = 65_536;

// ---------------------------------------------------------------------------
// Shared validation & low-level POSIX file helpers
// ---------------------------------------------------------------------------

/**
 * Validate a 2-character lowercase hex shard segment (`^[0-9a-f]{2}$`).
 */
export function validateShard(shard: string): string {
  if (typeof shard !== "string" || !HEX_SHARD_RE.test(shard)) {
    throw new InvalidArgumentError(
      `Invalid blob shard ${JSON.stringify(shard)}; expected 2 lowercase hex characters (^[0-9a-f]{2}$).`,
    );
  }
  return shard;
}

/**
 * Validate a `CacheBlobs` key against `^[a-z0-9][a-z0-9._-]{0,199}$` with no `..`.
 */
export function validateCacheKey(key: string): string {
  if (
    typeof key !== "string" ||
    !CACHE_KEY_RE.test(key) ||
    key.includes("..") ||
    !isSafeSingleSegment(key)
  ) {
    throw new InvalidArgumentError(
      `Invalid CacheBlobs key ${JSON.stringify(key)}; must match ^[a-z0-9][a-z0-9._-]{0,199}$ ` +
        "and must not contain '..' or path separators.",
    );
  }
  return key;
}

/**
 * Return default 2-hex shard `sha256(key).slice(0, 2)` for validated `key`.
 */
export function deriveCacheShard(key: string): string {
  const validated = validateCacheKey(key);
  return sha256Hex(Buffer.from(validated, "utf8")).slice(0, 2);
}

/**
 * Validate a lowercase 64-character hex SHA-256 digest string.
 */
export function validateSha256Hex(sha256: string): string {
  if (typeof sha256 !== "string" || !SHA256_STRICT_RE.test(sha256)) {
    throw new InvalidArgumentError(
      `Invalid SHA-256 digest ${JSON.stringify(sha256)}; expected 64 lowercase hexadecimal characters.`,
    );
  }
  return sha256;
}

function validateSqlIdentifier(name: string, kind: string): string {
  if (typeof name !== "string" || !SQL_IDENT_RE.test(name)) {
    throw new InvalidArgumentError(
      `Invalid SQL ${kind} identifier ${JSON.stringify(name)}; expected ^[A-Za-z_][A-Za-z0-9_]{0,127}$.`,
    );
  }
  return name;
}

function normalizeBytes(data: Buffer | Uint8Array): Buffer {
  if (!(data instanceof Uint8Array)) {
    throw new InvalidArgumentError(
      `Blob payload must be a Buffer or Uint8Array, got ${typeof data}.`,
    );
  }
  return Buffer.isBuffer(data) ? data : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

function ensureRealDir0700(
  dirPath: string,
  options: { syncParent: boolean; syncDirFn: (dir: string) => void },
): boolean {
  try {
    fs.mkdirSync(dirPath, { mode: 0o700 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EEXIST") {
      let st: fs.Stats;
      try {
        st = fs.lstatSync(dirPath);
      } catch (lstatErr) {
        throw IoError.fromNodeError(lstatErr, `Failed to lstat directory ${dirPath}`);
      }
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new CorruptStoreError(
          `Expected regular non-symlink directory, found non-directory/symlink: ${dirPath}`,
        );
      }
      return false;
    }
    throw IoError.fromNodeError(err, `Failed to create directory ${dirPath}`);
  }

  if (options.syncParent) {
    options.syncDirFn(path.dirname(path.resolve(dirPath)));
  }
  return true;
}

function assertNotSymlinkDirIfExists(dirPath: string): boolean {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(dirPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return false;
    }
    throw IoError.fromNodeError(err, `Failed to lstat ${dirPath}`);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new CorruptStoreError(
      `Expected regular non-symlink directory, found non-directory/symlink: ${dirPath}`,
    );
  }
  return true;
}

function writeExclusiveFile(
  filePath: string,
  data: Buffer,
  options: { mode?: number; durable: boolean; syncFdFn: (fd: number) => void },
): void {
  const mode = options.mode ?? 0o600;
  if (options.durable) {
    writeFileExclusiveAndSync(filePath, data, mode, { syncFdFn: options.syncFdFn });
    return;
  }

  const flags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(filePath, flags, mode);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to stage exclusive file ${filePath}`);
  }

  let closed = false;
  try {
    let written = 0;
    const total = data.byteLength;
    while (written < total) {
      const n = fs.writeSync(fd, data, written, total - written);
      if (n <= 0) {
        throw new IoError(`Short write (0 bytes) while writing ${filePath}.`);
      }
      written += n;
    }
    closed = true;
    fs.closeSync(fd);
  } catch (err) {
    if (!closed) {
      try {
        fs.closeSync(fd);
      } catch {
        // Suppress secondary close error.
      }
    }
    if (err instanceof IoError) {
      throw err;
    }
    throw IoError.fromNodeError(err, `Failed writing or closing ${filePath}`);
  }
}

function readRegularFileNofollow(filePath: string): Buffer {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      throw err;
    }
    if (code === "ELOOP" || code === "EISDIR") {
      throw new CorruptStoreError(
        `Expected regular non-symlink file, got symlink or directory: ${filePath}`,
      );
    }
    throw IoError.fromNodeError(err, `Failed to open ${filePath}`);
  }

  try {
    let st: fs.Stats;
    try {
      st = fs.fstatSync(fd);
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to fstat ${filePath}`);
    }
    if (!st.isFile()) {
      throw new CorruptStoreError(`Expected regular file, got non-regular file: ${filePath}`);
    }

    const chunks: Buffer[] = [];
    let total = 0;
    while (true) {
      const buf = Buffer.allocUnsafe(READ_CHUNK_BYTES);
      let n: number;
      try {
        n = fs.readSync(fd, buf, 0, READ_CHUNK_BYTES, null);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to read ${filePath}`);
      }
      if (n === 0) {
        break;
      }
      chunks.push(n === READ_CHUNK_BYTES ? buf : buf.subarray(0, n));
      total += n;
    }
    return chunks.length === 1 ? (chunks[0] as Buffer) : Buffer.concat(chunks, total);
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // Suppress secondary close error.
    }
  }
}

/**
 * Stream-hash `filePath` via `O_RDONLY | O_NOFOLLOW`; returns `{ sha256, bytes }`.
 *
 * - Re-throws `ENOENT` when absent.
 * - Throws `CorruptStoreError` for symlinks (`ELOOP`), directories (`EISDIR`), or non-regular files.
 * - Throws `IoError` for OS/hardware errors.
 */
export function sha256RegularFile(filePath: string): { sha256: string; bytes: number } {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      throw err;
    }
    if (code === "ELOOP" || code === "EISDIR") {
      throw new CorruptStoreError(
        `Expected regular non-symlink file, got symlink or directory: ${filePath}`,
      );
    }
    throw IoError.fromNodeError(err, `Failed to open ${filePath}`);
  }

  try {
    let st: fs.Stats;
    try {
      st = fs.fstatSync(fd);
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to fstat ${filePath}`);
    }
    if (!st.isFile()) {
      throw new CorruptStoreError(`Expected regular file, got non-regular file: ${filePath}`);
    }

    const hasher = createHash("sha256");
    const buf = Buffer.allocUnsafe(READ_CHUNK_BYTES);
    let total = 0;
    while (true) {
      let n: number;
      try {
        n = fs.readSync(fd, buf, 0, READ_CHUNK_BYTES, null);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to read ${filePath}`);
      }
      if (n === 0) {
        break;
      }
      hasher.update(n === READ_CHUNK_BYTES ? buf : buf.subarray(0, n));
      total += n;
    }
    return { sha256: hasher.digest("hex"), bytes: total };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // Suppress secondary close error.
    }
  }
}

// ---------------------------------------------------------------------------
// 1. CacheBlobs (blobs/cache/<shard>/<key>)
// ---------------------------------------------------------------------------

export interface CacheBlobsOptions {
  syncFdFn?: (fd: number) => void;
  syncDirFn?: (dirPath: string) => void;
}

export interface CacheBlobKeyOptions {
  shard?: string;
}

export interface CacheBlobWriteOptions extends CacheBlobKeyOptions {
  durable?: boolean;
}

/**
 * Rebuildable, non-authoritative cache blobs stored under `blobs/cache/<shard>/<key>`.
 */
export class CacheBlobs {
  readonly storeDir: string;
  private readonly _syncFd: (fd: number) => void;
  private readonly _syncDir: (dirPath: string) => void;

  constructor(storeDir: string, options?: CacheBlobsOptions) {
    this.storeDir = storeDir;
    this._syncFd = options?.syncFdFn ?? defaultSyncFd;
    this._syncDir = options?.syncDirFn ?? defaultSyncDir;
  }

  private _resolveShardAndKey(key: string, shard?: string): { shard: string; key: string } {
    const validatedKey = validateCacheKey(key);
    const resolvedShard =
      shard === undefined ? deriveCacheShard(validatedKey) : validateShard(shard);
    return { shard: resolvedShard, key: validatedKey };
  }

  pathFor(key: string, options?: CacheBlobKeyOptions): string {
    const { shard, key: validatedKey } = this._resolveShardAndKey(key, options?.shard);
    return path.join(this.storeDir, "blobs", "cache", shard, validatedKey);
  }

  put(key: string, data: Buffer | Uint8Array, options?: CacheBlobWriteOptions): string {
    const durable = options?.durable ?? false;
    if (typeof durable !== "boolean") {
      throw new InvalidArgumentError(`durable must be a boolean, got ${typeof durable}.`);
    }
    const payload = normalizeBytes(data);
    const { shard, key: validatedKey } = this._resolveShardAndKey(key, options?.shard);

    const blobsDir = path.join(this.storeDir, "blobs");
    const cacheDir = path.join(blobsDir, "cache");
    const shardDir = path.join(cacheDir, shard);
    const targetPath = path.join(shardDir, validatedKey);

    ensureRealDir0700(blobsDir, { syncParent: durable, syncDirFn: this._syncDir });
    ensureRealDir0700(cacheDir, { syncParent: durable, syncDirFn: this._syncDir });
    ensureRealDir0700(shardDir, { syncParent: durable, syncDirFn: this._syncDir });

    const tmpPath = path.join(blobsDir, `.tmp-${newUuidv4()}`);
    try {
      writeExclusiveFile(tmpPath, payload, {
        mode: 0o600,
        durable,
        syncFdFn: this._syncFd,
      });
      fs.renameSync(tmpPath, targetPath);
    } catch (err) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Best-effort cleanup.
      }
      if (err instanceof IoError || err instanceof CorruptStoreError) {
        throw err;
      }
      throw IoError.fromNodeError(err, `Failed to publish cache blob ${targetPath}`);
    }

    if (durable) {
      this._syncDir(shardDir);
    }
    return targetPath;
  }

  get(key: string, options?: CacheBlobKeyOptions): Buffer | null {
    const { shard, key: validatedKey } = this._resolveShardAndKey(key, options?.shard);
    const blobsDir = path.join(this.storeDir, "blobs");
    const cacheDir = path.join(blobsDir, "cache");
    const shardDir = path.join(cacheDir, shard);

    if (!assertNotSymlinkDirIfExists(blobsDir)) return null;
    if (!assertNotSymlinkDirIfExists(cacheDir)) return null;
    if (!assertNotSymlinkDirIfExists(shardDir)) return null;

    const targetPath = path.join(shardDir, validatedKey);
    try {
      return readRegularFileNofollow(targetPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return null;
      }
      throw err;
    }
  }

  exists(key: string, options?: CacheBlobKeyOptions): boolean {
    const { shard, key: validatedKey } = this._resolveShardAndKey(key, options?.shard);
    const blobsDir = path.join(this.storeDir, "blobs");
    const cacheDir = path.join(blobsDir, "cache");
    const shardDir = path.join(cacheDir, shard);

    if (!assertNotSymlinkDirIfExists(blobsDir)) return false;
    if (!assertNotSymlinkDirIfExists(cacheDir)) return false;
    if (!assertNotSymlinkDirIfExists(shardDir)) return false;

    const targetPath = path.join(shardDir, validatedKey);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(targetPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return false;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${targetPath}`);
    }
    return st.isFile() && !st.isSymbolicLink();
  }

  delete(key: string, options?: CacheBlobWriteOptions): boolean {
    const durable = options?.durable ?? false;
    if (typeof durable !== "boolean") {
      throw new InvalidArgumentError(`durable must be a boolean, got ${typeof durable}.`);
    }
    const { shard, key: validatedKey } = this._resolveShardAndKey(key, options?.shard);
    const blobsDir = path.join(this.storeDir, "blobs");
    const cacheDir = path.join(blobsDir, "cache");
    const shardDir = path.join(cacheDir, shard);

    if (!assertNotSymlinkDirIfExists(blobsDir)) return false;
    if (!assertNotSymlinkDirIfExists(cacheDir)) return false;
    if (!assertNotSymlinkDirIfExists(shardDir)) return false;

    const targetPath = path.join(shardDir, validatedKey);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(targetPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return false;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${targetPath}`);
    }
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new CorruptStoreError(
        `Refusing to delete non-regular or symlink cache target: ${targetPath}`,
      );
    }

    try {
      fs.unlinkSync(targetPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return false;
      }
      throw IoError.fromNodeError(err, `Failed to delete cache blob ${targetPath}`);
    }

    if (durable) {
      this._syncDir(shardDir);
    }
    return true;
  }
}

// ---------------------------------------------------------------------------
// 2. CasBlobs (blobs/cas/<h[0:2]>/<sha256>)
// ---------------------------------------------------------------------------

/**
 * Handle to a durably published CAS blob retaining `blobs/.tmp-<uuid>` until post-commit.
 */
export class StagedCasBlob {
  readonly sha256: string;
  readonly sizeBytes: number;
  readonly path: string;
  readonly tmpPath: string;
  readonly deduplicated: boolean;
  private _cleaned = false;

  constructor(fields: {
    sha256: string;
    sizeBytes: number;
    path: string;
    tmpPath: string;
    deduplicated: boolean;
  }) {
    this.sha256 = fields.sha256;
    this.sizeBytes = fields.sizeBytes;
    this.path = fields.path;
    this.tmpPath = fields.tmpPath;
    this.deduplicated = fields.deduplicated;
  }

  /**
   * Unlink retained `blobs/.tmp-<uuid>` AFTER Step 3 SQLite commit completes (`A5`/`F9`).
   */
  cleanupTemp(): boolean {
    if (this._cleaned) {
      return false;
    }
    try {
      fs.unlinkSync(this.tmpPath);
      this._cleaned = true;
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        this._cleaned = true;
        return false;
      }
      throw IoError.fromNodeError(err, `Failed to unlink staged CAS temp file ${this.tmpPath}`);
    }
  }
}

export interface CasBlobsOptions {
  syncFdFn?: (fd: number) => void;
  syncFileFn?: (filePath: string) => void;
  syncDirFn?: (dirPath: string) => void;
  linkFn?: (existingPath: string, newPath: string) => void;
}

export interface RegisterColumnOptions {
  nullable?: boolean | null;
}

export interface PutAndCommitOptions {
  bumpRevision?: boolean;
}

export interface GetCasBlobOptions {
  verify?: boolean;
}

/**
 * Authoritative content-addressed blobs under `blobs/cas/<h[0:2]>/<sha256>`.
 */
export class CasBlobs {
  readonly storeDir: string;
  readonly descriptor: StoreDescriptor;
  private readonly _syncFd: (fd: number) => void;
  private readonly _syncFile: (filePath: string) => void;
  private readonly _syncDir: (dirPath: string) => void;
  private readonly _link: (existingPath: string, newPath: string) => void;

  constructor(storeDir: string, options?: CasBlobsOptions) {
    this.storeDir = storeDir;
    const descriptor = readStoreDescriptor(storeDir);
    if (descriptor.durability !== "authoritative" || descriptor.blobs_mode !== "cas") {
      throw new InvalidArgumentError(
        "CasBlobs requires blobs_mode='cas' and durability='authoritative' " +
          `(got blobs_mode=${JSON.stringify(descriptor.blobs_mode)}, durability=${JSON.stringify(descriptor.durability)}).`,
      );
    }
    this.descriptor = descriptor;
    this._syncFd = options?.syncFdFn ?? defaultSyncFd;
    this._syncFile = options?.syncFileFn ?? defaultSyncFile;
    this._syncDir = options?.syncDirFn ?? defaultSyncDir;
    this._link = options?.linkFn ?? fs.linkSync;
  }

  pathFor(sha256: string): string {
    const digest = validateSha256Hex(sha256);
    return path.join(this.storeDir, "blobs", "cas", digest.slice(0, 2), digest);
  }

  registerColumn(
    tx: Tx,
    tableName: string,
    columnName: string,
    options?: RegisterColumnOptions,
  ): void {
    const tname = validateSqlIdentifier(tableName, "table");
    const cname = validateSqlIdentifier(columnName, "column");
    if (
      tname.toLowerCase().startsWith("sqlite_") ||
      RESERVED_INTERNAL_TABLES.has(tname.toLowerCase())
    ) {
      throw new InvalidArgumentError(
        `Cannot register reserved SQLite/fsqlite internal table ${JSON.stringify(tname)} in fsqlite_blob_refs.`,
      );
    }
    const nullableOpt = options?.nullable ?? null;
    if (nullableOpt !== null && typeof nullableOpt !== "boolean") {
      throw new InvalidArgumentError(
        `nullable must be a boolean or null, got ${typeof nullableOpt}.`,
      );
    }

    const tblRow = tx.fetchone(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?;",
      [tname],
    );
    if (tblRow === null) {
      throw new InvalidArgumentError(`Table ${JSON.stringify(tname)} does not exist.`);
    }

    const colRows = tx.fetchall(`PRAGMA table_info("${tname}");`);
    let matchedCol: readonly unknown[] | null = null;
    for (const row of colRows) {
      if (row.length >= 4 && row[1] === cname) {
        matchedCol = row;
        break;
      }
    }
    if (matchedCol === null) {
      throw new InvalidArgumentError(
        `Column ${JSON.stringify(tname)}.${JSON.stringify(cname)} does not exist.`,
      );
    }

    const nullableInt = nullableOpt === null ? (matchedCol[3] ? 0 : 1) : nullableOpt ? 1 : 0;

    tx.execute(FSQLITE_BLOB_REFS_DDL);
    tx.execute(
      "INSERT INTO fsqlite_blob_refs (registry_version, table_name, column_name, nullable) " +
        "VALUES (1, ?, ?, ?) " +
        "ON CONFLICT(table_name, column_name) DO UPDATE SET " +
        "registry_version = excluded.registry_version, " +
        "nullable = excluded.nullable;",
      [tname, cname, nullableInt],
    );
  }

  unregisterColumn(tx: Tx, tableName: string, columnName: string): boolean {
    const tname = validateSqlIdentifier(tableName, "table");
    const cname = validateSqlIdentifier(columnName, "column");
    const res = tx.execute(
      "DELETE FROM fsqlite_blob_refs WHERE table_name = ? AND column_name = ?;",
      [tname, cname],
    );
    return res.rowcount > 0;
  }

  /**
   * Execute Steps 1 & 2 of the 3-step Write-Ahead CAS protocol (`A5`, `A6`, `F9`).
   *
   * Retains `blobs/.tmp-<uuid>` intact inside the returned `StagedCasBlob` until the
   * caller invokes `cleanupTemp()` strictly AFTER Step 3 SQLite commit completes.
   */
  putStaged(data: Buffer | Uint8Array): StagedCasBlob {
    const payload = normalizeBytes(data);
    const digest = sha256Hex(payload);
    const byteLen = payload.byteLength;

    const blobsDir = path.join(this.storeDir, "blobs");
    const trashDir = path.join(blobsDir, ".trash");
    const casDir = path.join(blobsDir, "cas");
    const shardDir = path.join(casDir, digest.slice(0, 2));
    const targetPath = path.join(shardDir, digest);

    ensureRealDir0700(blobsDir, { syncParent: true, syncDirFn: this._syncDir });
    ensureRealDir0700(trashDir, { syncParent: true, syncDirFn: this._syncDir });
    ensureRealDir0700(casDir, { syncParent: true, syncDirFn: this._syncDir });
    ensureRealDir0700(shardDir, { syncParent: true, syncDirFn: this._syncDir });

    // Step 1: Same-filesystem staging exception in blobs/.tmp-<uuid> (0600) + syncFd + close.
    const tmpPath = path.join(blobsDir, `.tmp-${newUuidv4()}`);
    writeFileExclusiveAndSync(tmpPath, payload, 0o600, { syncFdFn: this._syncFd });

    // Step 2: Create-only link() with full durability barriers on BOTH link and EEXIST paths (A6).
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        this._link(tmpPath, targetPath);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "EEXIST") {
          let actual: { sha256: string; bytes: number };
          try {
            actual = sha256RegularFile(targetPath);
          } catch (hashErr) {
            if ((hashErr as NodeJS.ErrnoException).code === "ENOENT") {
              // Target disappeared between link EEXIST and open; retry link().
              continue;
            }
            if (hashErr instanceof CorruptStoreError) {
              try {
                fs.unlinkSync(tmpPath);
              } catch {
                // Best-effort cleanup of own non-published temp file.
              }
            }
            throw hashErr;
          }

          if (actual.bytes !== byteLen || actual.sha256 !== digest) {
            try {
              fs.unlinkSync(tmpPath);
            } catch {
              // Best-effort cleanup.
            }
            throw new CorruptStoreError(
              `Existing CAS blob at ${targetPath} failed integrity check on dedup: ` +
                `expected (${byteLen}, ${digest}), got (${actual.bytes}, ${actual.sha256}).`,
            );
          }

          // A6: Unconditional durability barriers BEFORE returning for Step 3 pointer commit.
          // If any barrier throws IoError, tmpPath is preserved as crash evidence (F9).
          this._syncFile(targetPath);
          this._syncDir(shardDir);
          this._syncDir(casDir);
          return new StagedCasBlob({
            sha256: digest,
            sizeBytes: byteLen,
            path: targetPath,
            tmpPath,
            deduplicated: true,
          });
        }

        if (typeof code === "string" && LINK_UNSUPPORTED_CODES.has(code)) {
          try {
            fs.unlinkSync(tmpPath);
          } catch {
            // Best-effort cleanup.
          }
        }
        throw IoError.fromNodeError(err, `Create-only link(${tmpPath}, ${targetPath}) failed`);
      }

      // New link path (F9): BOTH syncDir(shard) AND syncDir(blobs/cas) strictly BEFORE Step 3;
      // retain tmpPath until after Step 3 SQLite commit succeeds!
      this._syncDir(shardDir);
      this._syncDir(casDir);
      return new StagedCasBlob({
        sha256: digest,
        sizeBytes: byteLen,
        path: targetPath,
        tmpPath,
        deduplicated: false,
      });
    }

    throw new IoError(`Repeated EEXIST/ENOENT race while linking CAS blob ${targetPath}.`);
  }

  /**
   * Stage & durably publish `data`, commit SQLite pointer via `store.write`, then unlink temp.
   */
  putAndCommit<T>(
    store: LocalStore,
    data: Buffer | Uint8Array,
    commitFn: (tx: Tx, sha256: string) => T,
    options?: PutAndCommitOptions,
  ): { sha256: string; result: T } {
    if (
      store.descriptor.store_id !== this.descriptor.store_id ||
      store.blobsMode !== "cas" ||
      store.durability !== "authoritative"
    ) {
      throw new InvalidArgumentError(
        "CasBlobs.putAndCommit requires a matching authoritative blobs_mode='cas' LocalStore.",
      );
    }

    const staged = this.putStaged(data);
    let result: T;
    try {
      result = store.write((tx) => commitFn(tx, staged.sha256), {
        bumpRevision: options?.bumpRevision ?? true,
      });
    } catch (err) {
      if (err instanceof IoError || err instanceof CommitOutcomeUnknownError) {
        // Indeterminate durability outcome: preserve blobs/.tmp-<uuid> as evidence (F9).
        throw err;
      }
      // Confirmed non-publication of Step 3 transaction: remove own temp file cleanly.
      try {
        staged.cleanupTemp();
      } catch {
        // Suppress cleanup error so original error propagates.
      }
      throw err;
    }

    // Unlink blobs/.tmp-<uuid> strictly AFTER Step 3 SQLite commit succeeded (A5/F9).
    staged.cleanupTemp();
    return { sha256: staged.sha256, result };
  }

  exists(sha256: string): boolean {
    const target = this.pathFor(sha256);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(target);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return false;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${target}`);
    }
    return st.isFile() && !st.isSymbolicLink();
  }

  get(sha256: string, options?: GetCasBlobOptions): Buffer {
    const verify = options?.verify ?? true;
    if (typeof verify !== "boolean") {
      throw new InvalidArgumentError(`verify must be a boolean, got ${typeof verify}.`);
    }
    const digest = validateSha256Hex(sha256);
    const target = path.join(this.storeDir, "blobs", "cas", digest.slice(0, 2), digest);
    const data = readRegularFileNofollow(target);
    if (verify) {
      const actual = sha256Hex(data);
      if (actual !== digest) {
        throw new CorruptStoreError(
          `CAS blob SHA-256 mismatch for ${target}: expected ${digest}, got ${actual}.`,
        );
      }
    }
    return data;
  }
}

// ---------------------------------------------------------------------------
// 3. ProjectionManifest (fsqlite_source_manifest)
// ---------------------------------------------------------------------------

/**
 * Encode unsigned 64-bit integer `[0n, 2n**64n - 1n]` (including `2n**63n + 1n`)
 * to an exact 8-byte big-endian `Buffer` (`F8`).
 */
export function encodeU64Be(value: bigint | number): Buffer {
  let big: bigint;
  if (typeof value === "bigint") {
    big = value;
  } else if (isExactInt(value)) {
    big = BigInt(value);
  } else {
    throw new InvalidArgumentError(
      `Value must be an unsigned 64-bit integer in [0, 2^64 - 1], got ${String(value)}.`,
    );
  }
  if (big < UINT64_MIN || big > UINT64_MAX) {
    throw new InvalidArgumentError(
      `Value must be an unsigned 64-bit integer in [0, 2^64 - 1], got ${big.toString()}.`,
    );
  }
  const buf = Buffer.allocUnsafe(8);
  buf.writeBigUInt64BE(big, 0);
  return buf;
}

/**
 * Decode an exact 8-byte big-endian `BLOB` into an unsigned 64-bit `bigint` (`[0n, 2n**64n - 1n]`).
 */
export function decodeU64Be(raw: Buffer | Uint8Array): bigint {
  if (!(raw instanceof Uint8Array)) {
    throw new InvalidArgumentError(
      `Expected 8-byte Buffer or Uint8Array for u64 decode, got ${typeof raw}.`,
    );
  }
  const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  if (buf.byteLength !== 8) {
    throw new InvalidArgumentError(
      `Expected exactly 8 bytes for big-endian u64 decode, got ${buf.byteLength} bytes.`,
    );
  }
  return buf.readBigUInt64BE(0);
}

function isSubpath(base: string, target: string): boolean {
  const rel = path.relative(base, target);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function isSameOrSubpath(base: string, target: string): boolean {
  const rel = path.relative(base, target);
  return !rel.startsWith("..") && !path.isAbsolute(rel);
}

export interface NormalizeRelPathOptions {
  followSymlinks?: boolean;
}

/**
 * Normalize `filePath` relative to `sourceRoot` as a safe POSIX `/`-separated path.
 *
 * Rejects leading `/`, `..`, `.`, backslashes, NUL bytes, paths outside `sourceRoot`,
 * and symlinks (unless `followSymlinks: true`, in which case escaping symlinks are still rejected).
 */
export function normalizeRelPath(
  sourceRoot: string,
  filePath: string,
  options?: NormalizeRelPathOptions,
): string {
  if (typeof sourceRoot !== "string") {
    throw new InvalidArgumentError(`sourceRoot must be a string, got ${typeof sourceRoot}.`);
  }
  if (typeof filePath !== "string") {
    throw new InvalidArgumentError(`filePath must be a string, got ${typeof filePath}.`);
  }
  const followSymlinks = options?.followSymlinks ?? false;
  if (typeof followSymlinks !== "boolean") {
    throw new InvalidArgumentError(
      `followSymlinks must be a boolean, got ${typeof followSymlinks}.`,
    );
  }
  if (sourceRoot.includes("\x00") || filePath.includes("\x00")) {
    throw new InvalidArgumentError("NUL byte is forbidden in sourceRoot or filePath.");
  }
  if (filePath.length === 0) {
    throw new InvalidArgumentError("filePath must be non-empty.");
  }

  let rootAbs: string;
  let rootReal: string;
  try {
    rootAbs = path.resolve(sourceRoot);
    rootReal = fs.realpathSync(sourceRoot);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to resolve sourceRoot ${sourceRoot}`);
  }

  if (filePath.includes("\\")) {
    throw new InvalidArgumentError(
      `Backslash separator is forbidden in filePath: ${JSON.stringify(filePath)}.`,
    );
  }

  const rawSegments = filePath.split("/");
  if (rawSegments.includes("..")) {
    throw new InvalidArgumentError(
      `Parent traversal ('..') is forbidden in filePath: ${JSON.stringify(filePath)}.`,
    );
  }

  let parts: string[];
  if (path.isAbsolute(filePath)) {
    let matchedRel: string | null = null;
    for (const base of [rootAbs, rootReal]) {
      const candidate = path.relative(base, filePath);
      if (candidate === "") {
        throw new InvalidArgumentError("filePath cannot resolve to sourceRoot itself.");
      }
      if (!candidate.startsWith("..") && !path.isAbsolute(candidate)) {
        matchedRel = candidate;
        break;
      }
    }
    if (matchedRel === null) {
      throw new InvalidArgumentError(
        `Path ${JSON.stringify(filePath)} is outside sourceRoot ${JSON.stringify(sourceRoot)} (leading '/' rejected).`,
      );
    }
    parts = matchedRel.split(path.sep);
  } else {
    if (filePath.startsWith("/")) {
      throw new InvalidArgumentError(
        `Relative path ${JSON.stringify(filePath)} must use POSIX '/' separators with no leading slash.`,
      );
    }
    if (rawSegments.some((seg) => seg === "" || seg === "." || seg === "..")) {
      throw new InvalidArgumentError(
        `Relative path ${JSON.stringify(filePath)} contains empty, '.', or '..' segments.`,
      );
    }
    parts = rawSegments;
  }

  if (parts.length === 0) {
    throw new InvalidArgumentError("filePath cannot resolve to sourceRoot itself.");
  }

  for (const seg of parts) {
    if (!isSafeSingleSegment(seg)) {
      throw new InvalidArgumentError(
        `Unsafe path segment ${JSON.stringify(seg)} in ${JSON.stringify(filePath)}.`,
      );
    }
  }

  // Walk each component under rootReal via lstatSync to reject symlinks / escapes.
  let cur = rootReal;
  for (const seg of parts) {
    cur = path.join(cur, seg);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        break;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${cur}`);
    }
    if (st.isSymbolicLink()) {
      if (!followSymlinks) {
        throw new InvalidArgumentError(
          `Symlink component rejected with followSymlinks=false: ${cur}`,
        );
      }
      let targetReal: string;
      try {
        targetReal = fs.realpathSync(cur);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to resolve symlink ${cur}`);
      }
      if (!isSameOrSubpath(rootReal, targetReal)) {
        throw new InvalidArgumentError(`Symlink ${cur} escapes sourceRoot ${rootReal}.`);
      }
    }
  }

  // Final realpath containment check (when target exists).
  const fullPath = path.join(rootReal, ...parts);
  try {
    const finalReal = fs.realpathSync(fullPath);
    if (!isSubpath(rootReal, finalReal)) {
      throw new InvalidArgumentError(
        `Path ${JSON.stringify(filePath)} escapes sourceRoot ${rootReal}.`,
      );
    }
  } catch (err) {
    if (err instanceof InvalidArgumentError) {
      throw err;
    }
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw IoError.fromNodeError(err, `Failed to resolve realpath for ${filePath}`);
    }
  }

  return parts.join("/");
}

export interface ManifestEntry {
  readonly relPath: string;
  readonly dev: bigint;
  readonly ino: bigint;
  readonly ctimeNs: bigint;
  readonly sizeBytes: bigint;
  readonly mtimeNs: bigint;
  readonly contentSha256: string;
  readonly indexedAt: string;
  readonly racy: 0 | 1;
}

export interface SyncStats {
  readonly scanned: number;
  readonly indexed: number;
  readonly skipped: number;
  readonly deleted: number;
  readonly racy: number;
  readonly retries: number;
  readonly skippedSymlinks: number;
}

interface EncodedIdentity {
  readonly devBlob: Buffer;
  readonly inoBlob: Buffer;
  readonly ctimeNs: bigint;
  readonly sizeBytes: bigint;
  readonly mtimeNs: bigint;
  readonly lossless: boolean;
}

interface StatTuple {
  readonly dev: bigint;
  readonly ino: bigint;
  readonly ctimeNs: bigint;
  readonly size: bigint;
  readonly mtimeNs: bigint;
}

function statTupleFromResult(st: fs.BigIntStats): StatTuple {
  return {
    dev: st.dev,
    ino: st.ino,
    ctimeNs: st.ctimeNs,
    size: st.size,
    mtimeNs: st.mtimeNs,
  };
}

function statTuplesEqual(a: StatTuple, b: StatTuple): boolean {
  return (
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.ctimeNs === b.ctimeNs &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs
  );
}

function encodeStatIdentity(t: StatTuple): EncodedIdentity {
  const lossless =
    t.dev >= UINT64_MIN &&
    t.dev <= UINT64_MAX &&
    t.ino >= UINT64_MIN &&
    t.ino <= UINT64_MAX &&
    t.ctimeNs >= INT64_MIN &&
    t.ctimeNs <= INT64_MAX &&
    t.size >= 0n &&
    t.size <= INT64_MAX &&
    t.mtimeNs >= INT64_MIN &&
    t.mtimeNs <= INT64_MAX;

  if (!lossless) {
    return {
      devBlob: Buffer.alloc(8),
      inoBlob: Buffer.alloc(8),
      ctimeNs: 0n,
      sizeBytes: 0n,
      mtimeNs: 0n,
      lossless: false,
    };
  }
  return {
    devBlob: encodeU64Be(t.dev),
    inoBlob: encodeU64Be(t.ino),
    ctimeNs: t.ctimeNs,
    sizeBytes: t.size,
    mtimeNs: t.mtimeNs,
    lossless: true,
  };
}

function probeDirectoryClockNs(probeDir: string, expectedDev: bigint): bigint | null {
  let dirSt: fs.BigIntStats;
  try {
    dirSt = fs.statSync(probeDir, { bigint: true });
  } catch {
    return null;
  }
  if (!dirSt.isDirectory() || dirSt.dev !== expectedDev) {
    return null;
  }

  const probePath = path.join(probeDir, `${CLOCK_PROBE_PREFIX}${newUuidv4()}`);
  const flags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);

  let fd: number;
  try {
    fd = fs.openSync(probePath, flags, 0o600);
  } catch {
    return null;
  }

  let closed = false;
  try {
    const fst = fs.fstatSync(fd, { bigint: true });
    if (fst.dev !== expectedDev) {
      return null;
    }
    const mtimeNs = fst.mtimeNs;
    closed = true;
    fs.closeSync(fd);
    return mtimeNs;
  } catch {
    if (!closed) {
      try {
        fs.closeSync(fd);
      } catch {
        // Suppress secondary close error.
      }
    }
    return null;
  } finally {
    try {
      fs.unlinkSync(probePath);
    } catch {
      // Best-effort probe cleanup.
    }
  }
}

function sampleVerifiedSourceClockNs(
  sourceDev: bigint,
  options: {
    sourceRoot: string;
    probeDir: string | null;
    probeSourceClock: boolean;
    clockSampler?: (dev: bigint) => bigint | null;
  },
): bigint | null {
  if (options.clockSampler !== undefined) {
    const sampled = options.clockSampler(sourceDev);
    if (sampled === null) {
      return null;
    }
    if (typeof sampled !== "bigint") {
      throw new InvalidArgumentError(
        `clockSampler must return a bigint or null, got ${typeof sampled}.`,
      );
    }
    return sampled;
  }

  if (options.probeDir !== null) {
    return probeDirectoryClockNs(options.probeDir, sourceDev);
  }

  if (options.probeSourceClock) {
    return probeDirectoryClockNs(options.sourceRoot, sourceDev);
  }

  return null;
}

interface RawManifestRow {
  readonly relPath: string;
  readonly devBlob: Buffer;
  readonly inoBlob: Buffer;
  readonly ctimeNs: bigint;
  readonly sizeBytes: bigint;
  readonly mtimeNs: bigint;
  readonly contentSha256: string;
  readonly indexedAt: string;
  readonly racy: 0 | 1;
}

interface PendingIndexRecord {
  readonly relPath: string;
  readonly identity: EncodedIdentity;
  readonly contentSha256: string;
  readonly racy: 0 | 1;
  readonly data: Buffer;
  readonly indexedAt: string;
}

interface DiscoveredFile {
  readonly relPath: string;
  readonly entryPath: string;
  readonly stat: fs.BigIntStats;
}

function walkSourceTree(
  sourceRoot: string,
  followSymlinks: boolean,
): { files: DiscoveredFile[]; skippedSymlinks: number } {
  const files: DiscoveredFile[] = [];
  let skippedSymlinks = 0;
  const visitedDirs = new Set<string>();

  const rootSt = fs.statSync(sourceRoot, { bigint: true });
  visitedDirs.add(`${rootSt.dev.toString()}:${rootSt.ino.toString()}`);

  function visitDir(currentDir: string): void {
    let entries: string[];
    try {
      entries = fs.readdirSync(currentDir).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to list ${currentDir}`);
    }

    for (const name of entries) {
      if (name.startsWith(CLOCK_PROBE_PREFIX)) {
        continue;
      }
      const entryPath = path.join(currentDir, name);
      let lst: fs.BigIntStats;
      try {
        lst = fs.lstatSync(entryPath, { bigint: true });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${entryPath}`);
      }

      let st: fs.BigIntStats;
      if (lst.isSymbolicLink()) {
        if (!followSymlinks) {
          skippedSymlinks += 1;
          continue;
        }
        try {
          st = fs.statSync(entryPath, { bigint: true });
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code === "ENOENT") {
            continue;
          }
          throw IoError.fromNodeError(err, `Failed to stat symlink ${entryPath}`);
        }
        const targetReal = fs.realpathSync(entryPath);
        if (!isSameOrSubpath(sourceRoot, targetReal)) {
          skippedSymlinks += 1;
          continue;
        }
      } else {
        st = lst;
      }

      if (st.isDirectory()) {
        const dirKey = `${st.dev.toString()}:${st.ino.toString()}`;
        if (visitedDirs.has(dirKey)) {
          continue;
        }
        visitedDirs.add(dirKey);
        visitDir(entryPath);
      } else if (st.isFile()) {
        const relPath = normalizeRelPath(sourceRoot, entryPath, { followSymlinks });
        files.push({ relPath, entryPath, stat: st });
      }
    }
  }

  visitDir(sourceRoot);
  return { files, skippedSymlinks };
}

function readStableFile(
  relPath: string,
  filePath: string,
  options: {
    sourceRoot: string;
    probeDir: string | null;
    probeSourceClock: boolean;
    clockGranularityNs: bigint;
    maxRetries: number;
    followSymlinks: boolean;
    initialDevClocks: Map<bigint, bigint | null>;
    clockSampler?: (dev: bigint) => bigint | null;
    afterReadHook?: (relPath: string, attempt: number) => void;
  },
): { record: PendingIndexRecord | null; retries: number } {
  const openFlags =
    fs.constants.O_RDONLY | (options.followSymlinks ? 0 : (fs.constants.O_NOFOLLOW ?? 0));
  let retries = 0;

  for (let attempt = 0; attempt <= options.maxRetries; attempt += 1) {
    let st1: fs.BigIntStats;
    try {
      st1 = options.followSymlinks
        ? fs.statSync(filePath, { bigint: true })
        : fs.lstatSync(filePath, { bigint: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return { record: null, retries };
      }
      throw IoError.fromNodeError(err, `Failed to stat ${filePath}`);
    }

    if (!options.followSymlinks && st1.isSymbolicLink()) {
      throw new InvalidArgumentError(`Refusing to index symlink source file: ${filePath}`);
    }
    if (!st1.isFile()) {
      throw new InvalidArgumentError(`Refusing to index non-regular source file: ${filePath}`);
    }

    // Verified pre-read source-clock lower bound strictly BEFORE reading (F7).
    let sourceNowNs: bigint | null;
    if (attempt === 0 && options.initialDevClocks.has(st1.dev)) {
      sourceNowNs = options.initialDevClocks.get(st1.dev) ?? null;
    } else {
      sourceNowNs = sampleVerifiedSourceClockNs(st1.dev, {
        sourceRoot: options.sourceRoot,
        probeDir: options.probeDir,
        probeSourceClock: options.probeSourceClock,
        clockSampler: options.clockSampler,
      });
      if (attempt === 0) {
        options.initialDevClocks.set(st1.dev, sourceNowNs);
      }
    }

    const tuple1 = statTupleFromResult(st1);

    let fd: number;
    try {
      fd = fs.openSync(filePath, openFlags);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        if (attempt < options.maxRetries) {
          retries += 1;
        }
        continue;
      }
      if (!options.followSymlinks && (code === "ELOOP" || code === "EISDIR")) {
        throw new InvalidArgumentError(
          `Refusing to open symlink or directory source file: ${filePath}`,
        );
      }
      throw IoError.fromNodeError(err, `Failed to open ${filePath}`);
    }

    let fst2: fs.BigIntStats;
    const chunks: Buffer[] = [];
    const hasher = createHash("sha256");
    let totalRead = 0;
    let statMismatchBeforeRead = false;

    try {
      let fst1: fs.BigIntStats;
      try {
        fst1 = fs.fstatSync(fd, { bigint: true });
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to fstat ${filePath}`);
      }
      if (!fst1.isFile()) {
        throw new InvalidArgumentError(`Source file is not a regular file: ${filePath}`);
      }
      if (!statTuplesEqual(statTupleFromResult(fst1), tuple1)) {
        statMismatchBeforeRead = true;
        fst2 = fst1;
      } else {
        while (true) {
          const buf = Buffer.allocUnsafe(READ_CHUNK_BYTES);
          let n: number;
          try {
            n = fs.readSync(fd, buf, 0, READ_CHUNK_BYTES, null);
          } catch (err) {
            throw IoError.fromNodeError(err, `Failed to read ${filePath}`);
          }
          if (n === 0) {
            break;
          }
          const slice = n === READ_CHUNK_BYTES ? buf : buf.subarray(0, n);
          chunks.push(slice);
          hasher.update(slice);
          totalRead += n;
        }

        if (options.afterReadHook) {
          options.afterReadHook(relPath, attempt);
        }

        try {
          fst2 = fs.fstatSync(fd, { bigint: true });
        } catch (err) {
          throw IoError.fromNodeError(err, `Failed post-read fstat ${filePath}`);
        }
      }
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // Suppress secondary close error.
      }
    }

    if (statMismatchBeforeRead) {
      if (attempt < options.maxRetries) {
        retries += 1;
      }
      continue;
    }

    let st2: fs.BigIntStats;
    try {
      st2 = options.followSymlinks
        ? fs.statSync(filePath, { bigint: true })
        : fs.lstatSync(filePath, { bigint: true });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        if (attempt < options.maxRetries) {
          retries += 1;
        }
        continue;
      }
      throw IoError.fromNodeError(err, `Failed post-read stat ${filePath}`);
    }

    if (!options.followSymlinks && st2.isSymbolicLink()) {
      throw new InvalidArgumentError(`Source file became symlink during read: ${filePath}`);
    }

    const tupleFst2 = statTupleFromResult(fst2);
    const tuple2 = statTupleFromResult(st2);

    if (
      statTuplesEqual(tuple1, tupleFst2) &&
      statTuplesEqual(tuple1, tuple2) &&
      BigInt(totalRead) === st2.size
    ) {
      const identity = encodeStatIdentity(tuple2);
      const maxTs = identity.mtimeNs >= identity.ctimeNs ? identity.mtimeNs : identity.ctimeNs;
      const racy: 0 | 1 =
        identity.lossless &&
        sourceNowNs !== null &&
        sourceNowNs - maxTs > options.clockGranularityNs
          ? 0
          : 1;

      const data = chunks.length === 1 ? (chunks[0] as Buffer) : Buffer.concat(chunks, totalRead);
      return {
        record: {
          relPath,
          identity,
          contentSha256: hasher.digest("hex"),
          racy,
          data,
          indexedAt: utcNowIso(),
        },
        retries,
      };
    }

    if (attempt < options.maxRetries) {
      retries += 1;
    }
  }

  throw new WriteConflictError(
    `Source file ${JSON.stringify(relPath)} changed concurrently and remained unstable after ` +
      `${options.maxRetries} retries.`,
    { rel_path: relPath, max_retries: options.maxRetries },
  );
}

function asBigInt(val: unknown, label: string): bigint {
  if (typeof val === "bigint") {
    return val;
  }
  if (isExactInt(val)) {
    return BigInt(val);
  }
  throw new CorruptStoreError(`Invalid ${label} in fsqlite_source_manifest: ${String(val)}`);
}

function asRacyFlag(val: unknown): 0 | 1 {
  const n = typeof val === "bigint" ? Number(val) : val;
  if (n === 0 || n === 1) {
    return n;
  }
  throw new CorruptStoreError(`Invalid racy flag in fsqlite_source_manifest: ${String(val)}`);
}

export interface SyncTreeOptions {
  onDelete?: (tx: Tx, relPath: string) => void;
  probeDir?: string | null;
  probeSourceClock?: boolean;
  clockGranularityNs?: bigint | number;
  maxRetries?: number;
  followSymlinks?: boolean;
  bumpRevision?: boolean;
  clockSampler?: (dev: bigint) => bigint | null;
  _afterReadHook?: (relPath: string, attempt: number) => void;
}

/**
 * Derived-index manifest coordinator for `fsqlite_source_manifest` (`A27`, `C16`, `E9`, `F7`, `F8`).
 */
export class ProjectionManifest {
  static readonly SCHEMA_DDL = FSQLITE_SOURCE_MANIFEST_DDL;

  static encodeU64Be(value: bigint | number): Buffer {
    return encodeU64Be(value);
  }

  static decodeU64Be(raw: Buffer | Uint8Array): bigint {
    return decodeU64Be(raw);
  }

  static normalizeRelPath(
    sourceRoot: string,
    filePath: string,
    options?: NormalizeRelPathOptions,
  ): string {
    return normalizeRelPath(sourceRoot, filePath, options);
  }

  static ensureSchema(tx: Tx): void {
    tx.execute(FSQLITE_SOURCE_MANIFEST_DDL);
  }

  static upsertEntry(tx: Tx, entry: ManifestEntry): void {
    validateSha256Hex(entry.contentSha256);
    if (entry.racy !== 0 && entry.racy !== 1) {
      throw new InvalidArgumentError(`racy must be 0 or 1, got ${String(entry.racy)}.`);
    }
    if (
      typeof entry.sizeBytes !== "bigint" ||
      entry.sizeBytes < 0n ||
      entry.sizeBytes > INT64_MAX
    ) {
      throw new InvalidArgumentError(
        `sizeBytes must be a bigint in [0, 2^63 - 1], got ${String(entry.sizeBytes)}.`,
      );
    }
    if (
      typeof entry.ctimeNs !== "bigint" ||
      entry.ctimeNs < INT64_MIN ||
      entry.ctimeNs > INT64_MAX
    ) {
      throw new InvalidArgumentError(
        `ctimeNs must be a signed 64-bit bigint, got ${String(entry.ctimeNs)}.`,
      );
    }
    if (
      typeof entry.mtimeNs !== "bigint" ||
      entry.mtimeNs < INT64_MIN ||
      entry.mtimeNs > INT64_MAX
    ) {
      throw new InvalidArgumentError(
        `mtimeNs must be a signed 64-bit bigint, got ${String(entry.mtimeNs)}.`,
      );
    }

    const devBlob = encodeU64Be(entry.dev);
    const inoBlob = encodeU64Be(entry.ino);
    tx.execute(FSQLITE_SOURCE_MANIFEST_DDL);
    tx.execute(
      "INSERT INTO fsqlite_source_manifest (" +
        "rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, content_sha256, indexed_at, racy" +
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) " +
        "ON CONFLICT(rel_path) DO UPDATE SET " +
        "dev = excluded.dev, " +
        "ino = excluded.ino, " +
        "ctime_ns = excluded.ctime_ns, " +
        "size_bytes = excluded.size_bytes, " +
        "mtime_ns = excluded.mtime_ns, " +
        "content_sha256 = excluded.content_sha256, " +
        "indexed_at = excluded.indexed_at, " +
        "racy = excluded.racy;",
      [
        entry.relPath,
        devBlob,
        inoBlob,
        entry.ctimeNs,
        entry.sizeBytes,
        entry.mtimeNs,
        entry.contentSha256,
        entry.indexedAt,
        entry.racy,
      ],
    );
  }

  static getEntry(tx: ReadTx | Tx, relPath: string): ManifestEntry | null {
    const row = tx.fetchone(
      "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, " +
        "content_sha256, indexed_at, racy " +
        "FROM fsqlite_source_manifest WHERE rel_path = ?;",
      [relPath],
      { readBigInts: true },
    );
    if (row === null) {
      return null;
    }
    return Object.freeze({
      relPath: String(row[0]),
      dev: decodeU64Be(row[1] as Uint8Array),
      ino: decodeU64Be(row[2] as Uint8Array),
      ctimeNs: asBigInt(row[3], "ctime_ns"),
      sizeBytes: asBigInt(row[4], "size_bytes"),
      mtimeNs: asBigInt(row[5], "mtime_ns"),
      contentSha256: String(row[6]),
      indexedAt: String(row[7]),
      racy: asRacyFlag(row[8]),
    });
  }

  static listEntries(tx: ReadTx | Tx): ManifestEntry[] {
    const rows = tx.fetchall(
      "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, " +
        "content_sha256, indexed_at, racy " +
        "FROM fsqlite_source_manifest ORDER BY rel_path ASC;",
      undefined,
      { readBigInts: true },
    );
    return rows.map((r) =>
      Object.freeze({
        relPath: String(r[0]),
        dev: decodeU64Be(r[1] as Uint8Array),
        ino: decodeU64Be(r[2] as Uint8Array),
        ctimeNs: asBigInt(r[3], "ctime_ns"),
        sizeBytes: asBigInt(r[4], "size_bytes"),
        mtimeNs: asBigInt(r[5], "mtime_ns"),
        contentSha256: String(r[6]),
        indexedAt: String(r[7]),
        racy: asRacyFlag(r[8]),
      }),
    );
  }

  static syncTree(
    store: LocalStore,
    sourceRoot: string,
    indexFn: (tx: Tx, relPath: string, data: Buffer, sha256: string) => void,
    options?: SyncTreeOptions,
  ): SyncStats {
    const probeSourceClock = options?.probeSourceClock ?? true;
    const followSymlinks = options?.followSymlinks ?? false;
    const maxRetries = options?.maxRetries ?? DEFAULT_MAX_FILE_RETRIES;
    const bumpRevision = options?.bumpRevision ?? true;
    const rawGranularity = options?.clockGranularityNs ?? DEFAULT_CLOCK_GRANULARITY_NS;

    if (typeof probeSourceClock !== "boolean") {
      throw new InvalidArgumentError(
        `probeSourceClock must be a boolean, got ${typeof probeSourceClock}.`,
      );
    }
    if (typeof followSymlinks !== "boolean") {
      throw new InvalidArgumentError(
        `followSymlinks must be a boolean, got ${typeof followSymlinks}.`,
      );
    }

    let clockGranularityNs: bigint;
    if (typeof rawGranularity === "bigint") {
      clockGranularityNs = rawGranularity;
    } else if (isExactInt(rawGranularity)) {
      clockGranularityNs = BigInt(rawGranularity);
    } else {
      throw new InvalidArgumentError(
        `clockGranularityNs must be a non-negative integer or bigint, got ${String(rawGranularity)}.`,
      );
    }
    if (clockGranularityNs < 0n) {
      throw new InvalidArgumentError(
        `clockGranularityNs must be non-negative, got ${clockGranularityNs.toString()}.`,
      );
    }
    if (!isExactInt(maxRetries) || maxRetries < 0) {
      throw new InvalidArgumentError(
        `maxRetries must be a non-negative integer, got ${String(maxRetries)}.`,
      );
    }

    let rootSt: fs.Stats;
    try {
      rootSt = fs.statSync(sourceRoot);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new InvalidArgumentError(`sourceRoot does not exist: ${sourceRoot}`);
      }
      throw IoError.fromNodeError(err, `Failed to stat sourceRoot ${sourceRoot}`);
    }
    if (!rootSt.isDirectory()) {
      throw new InvalidArgumentError(`sourceRoot is not a directory: ${sourceRoot}`);
    }
    const rootReal = fs.realpathSync(sourceRoot);
    const resolvedProbeDir = options?.probeDir ?? null;

    // 1. Load existing manifest rows in a single read transaction (readBigInts=true for F8!).
    const { tableExists, existing } = store.read((rtx) => {
      const tbl = rtx.fetchone(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_source_manifest';",
      );
      if (tbl === null) {
        return { tableExists: false, existing: new Map<string, RawManifestRow>() };
      }
      const rows = rtx.fetchall(
        "SELECT rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, " +
          "content_sha256, indexed_at, racy FROM fsqlite_source_manifest;",
        undefined,
        { readBigInts: true },
      );
      const map = new Map<string, RawManifestRow>();
      for (const r of rows) {
        if (
          typeof r[0] === "string" &&
          r[1] instanceof Uint8Array &&
          r[1].byteLength === 8 &&
          r[2] instanceof Uint8Array &&
          r[2].byteLength === 8 &&
          typeof r[3] === "bigint" &&
          typeof r[4] === "bigint" &&
          typeof r[5] === "bigint" &&
          typeof r[6] === "string" &&
          typeof r[7] === "string" &&
          (r[8] === 0n || r[8] === 1n)
        ) {
          map.set(r[0], {
            relPath: r[0],
            devBlob: Buffer.from(r[1]),
            inoBlob: Buffer.from(r[2]),
            ctimeNs: r[3],
            sizeBytes: r[4],
            mtimeNs: r[5],
            contentSha256: r[6],
            indexedAt: r[7],
            racy: r[8] === 0n ? 0 : 1,
          });
        }
      }
      return { tableExists: true, existing: map };
    });

    // 2. Deterministically walk sourceRoot (no-follow symlinks by default).
    const { files: discovered, skippedSymlinks } = walkSourceTree(rootReal, followSymlinks);

    // 3. Evaluate lossless 5-tuple + racy + verified pre-read source clock per device.
    const devClocks = new Map<bigint, bigint | null>();
    const presentRelPaths = new Set<string>();
    const pendingUpdates: PendingIndexRecord[] = [];
    let skippedCount = 0;
    let totalRetries = 0;
    let racyCount = 0;

    for (const item of discovered) {
      if (!devClocks.has(item.stat.dev)) {
        devClocks.set(
          item.stat.dev,
          sampleVerifiedSourceClockNs(item.stat.dev, {
            sourceRoot: rootReal,
            probeDir: resolvedProbeDir,
            probeSourceClock,
            clockSampler: options?.clockSampler,
          }),
        );
      }
      const sourceNowNs = devClocks.get(item.stat.dev) ?? null;
      const identity = encodeStatIdentity(statTupleFromResult(item.stat));
      const prev = existing.get(item.relPath);
      const maxTs = identity.mtimeNs >= identity.ctimeNs ? identity.mtimeNs : identity.ctimeNs;

      const canSkip =
        prev !== undefined &&
        prev.racy === 0 &&
        identity.lossless &&
        prev.devBlob.equals(identity.devBlob) &&
        prev.inoBlob.equals(identity.inoBlob) &&
        prev.ctimeNs === identity.ctimeNs &&
        prev.sizeBytes === identity.sizeBytes &&
        prev.mtimeNs === identity.mtimeNs &&
        sourceNowNs !== null &&
        sourceNowNs - maxTs > clockGranularityNs;

      if (canSkip) {
        presentRelPaths.add(item.relPath);
        skippedCount += 1;
        continue;
      }

      const { record, retries } = readStableFile(item.relPath, item.entryPath, {
        sourceRoot: rootReal,
        probeDir: resolvedProbeDir,
        probeSourceClock,
        clockGranularityNs,
        maxRetries,
        followSymlinks,
        initialDevClocks: devClocks,
        clockSampler: options?.clockSampler,
        afterReadHook: options?._afterReadHook,
      });
      totalRetries += retries;
      if (record === null) {
        continue;
      }
      presentRelPaths.add(item.relPath);
      pendingUpdates.push(record);
      if (record.racy === 1) {
        racyCount += 1;
      }
    }

    const deletedRelPaths = Array.from(existing.keys())
      .filter((k) => !presentRelPaths.has(k))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    // 4. Atomically commit derived updates, manifest upserts, and deletions in ONE write tx.
    if (!tableExists || pendingUpdates.length > 0 || deletedRelPaths.length > 0) {
      store.write(
        (tx) => {
          tx.execute(FSQLITE_SOURCE_MANIFEST_DDL);
          for (const rec of pendingUpdates) {
            indexFn(tx, rec.relPath, rec.data, rec.contentSha256);
            tx.execute(
              "INSERT INTO fsqlite_source_manifest (" +
                "rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, " +
                "content_sha256, indexed_at, racy" +
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) " +
                "ON CONFLICT(rel_path) DO UPDATE SET " +
                "dev = excluded.dev, " +
                "ino = excluded.ino, " +
                "ctime_ns = excluded.ctime_ns, " +
                "size_bytes = excluded.size_bytes, " +
                "mtime_ns = excluded.mtime_ns, " +
                "content_sha256 = excluded.content_sha256, " +
                "indexed_at = excluded.indexed_at, " +
                "racy = excluded.racy;",
              [
                rec.relPath,
                rec.identity.devBlob,
                rec.identity.inoBlob,
                rec.identity.ctimeNs,
                rec.identity.sizeBytes,
                rec.identity.mtimeNs,
                rec.contentSha256,
                rec.indexedAt,
                rec.racy,
              ],
            );
          }
          for (const relPath of deletedRelPaths) {
            if (options?.onDelete) {
              options.onDelete(tx, relPath);
            }
            tx.execute("DELETE FROM fsqlite_source_manifest WHERE rel_path = ?;", [relPath]);
          }
        },
        { bumpRevision },
      );
    }

    return Object.freeze({
      scanned: presentRelPaths.size,
      indexed: pendingUpdates.length,
      skipped: skippedCount,
      deleted: deletedRelPaths.length,
      racy: racyCount,
      retries: totalRetries,
      skippedSymlinks,
    });
  }
}
