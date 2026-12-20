/**
 * Unified 4-phase quiescent garbage collection for fsqlite f2.0 (WAL and snapshot stores).
 *
 * Implements:
 * - `docs/format-spec.md#mandatory-explicit-quiescence-and-unified-cli-gc-flag-matrix` (E7, F2)
 * - `docs/format-spec.md#unified-quiescent-gc-protocol-dry_runfalse-quiescenttrue` (E4, E6, E8, D5)
 * - `docs/format-spec.md#safe-casblobs-mark-and-sweep-gc-contract-quiescent-only-in-f20`
 */

import * as fs from "node:fs";
import * as path from "node:path";

import { DirLock } from "./dirlock.js";
import { ensureDir0700, syncDir as defaultSyncDir } from "./durability.js";
import {
  CorruptStoreError,
  InvalidArgumentError,
  IoError,
  NonLocalMountError,
  QuiescenceRequiredError,
} from "./errors.js";
import { APP_ID, isExactInt, isValidSha256, newUuidv4 } from "./json-strict.js";
import type { StoreDescriptor } from "./json-strict.js";
import { admitMount, resolveMount } from "./mount.js";
import type { MountInfo } from "./mount.js";
import {
  HEX_SHARD_RE,
  SNAPSHOT_FILENAME_RE,
  buildStoreBaseEnvelope,
  collectReferencedCasHashes,
  discoverSnapshotHead,
  emptyChecks,
  loadVerifiedReceiptChain,
  openFrozenSnapshotReadonly,
  openWalReadonlyForInspection,
  readPragmaInt,
  readStoreDescriptor,
  readWalRevisionDict,
  runPragmaQuickCheck,
  sha256RegularFile,
  validateBlobRefsTable,
  verifyFsqliteMetaIndexed,
} from "./recognize.js";
import type { StoreBaseEnvelope } from "./recognize.js";
import {
  DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
  checkProcessNotForked,
  checkSqliteVersion,
  readSqliteHeaderReadonly,
} from "./wal.js";

// ---------------------------------------------------------------------------
// Normative GC types
// ---------------------------------------------------------------------------

export interface GcPayloadDict {
  dry_run: boolean;
  quiescent: boolean;
  retain: number;
  reclaimable_snapshots: number;
  reclaimable_orphans: number;
  reclaimable_blobs: number;
  reclaimable_staging: number;
  deleted_snapshots: number;
  deleted_orphans: number;
  deleted_blobs: number;
  deleted_staging: number;
  retained_receipts: number | null;
}

export interface GcEnvelope extends StoreBaseEnvelope {
  gc: GcPayloadDict | null;
}

export interface GcStoreOptions {
  dryRun?: boolean;
  quiescent?: boolean;
  retain?: number;
  lockTimeoutMs?: number;
  allowQualifiedShared?: boolean;
  mountResolver?: (targetPath: string) => MountInfo;
  sqliteVersionOverride?: readonly number[] | null;
  attestedBackport?: boolean;
  syncDirFn?: (dirPath: string) => void;
}

// ---------------------------------------------------------------------------
// Internal helpers for two-phase trash deletion & abandoned staging discovery
// ---------------------------------------------------------------------------

function twoPhaseDeleteFile(
  srcPath: string,
  options: {
    srcDir: string;
    trashDir: string;
    syncDirFn: (dirPath: string) => void;
  },
): boolean {
  const { srcDir, trashDir, syncDirFn } = options;
  ensureDir0700(trashDir, { syncParent: true, syncDirFn });
  const trashed = path.join(trashDir, `${path.basename(srcPath)}-${newUuidv4()}`);
  try {
    fs.renameSync(srcPath, trashed);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return false;
    }
    throw IoError.fromNodeError(err, `Failed moving ${srcPath} to trash ${trashed}`);
  }

  syncDirFn(srcDir);

  try {
    fs.unlinkSync(trashed);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw IoError.fromNodeError(err, `Failed unlinking trashed file ${trashed}`);
    }
  }

  syncDirFn(trashDir);
  return true;
}

function discoverUnreferencedCasBlobs(
  storeDir: string,
  liveHashes: ReadonlySet<string>,
): Array<{ shardDir: string; blobPath: string }> {
  const casRoot = path.join(storeDir, "blobs", "cas");
  let st: fs.Stats;
  try {
    st = fs.lstatSync(casRoot);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return [];
    }
    throw IoError.fromNodeError(err, `Failed to stat ${casRoot}`);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    return [];
  }

  let shards: string[];
  try {
    shards = fs.readdirSync(casRoot).sort();
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to list ${casRoot}`);
  }

  const reclaimable: Array<{ shardDir: string; blobPath: string }> = [];
  for (const shard of shards) {
    if (!HEX_SHARD_RE.test(shard)) {
      continue;
    }
    const shardDir = path.join(casRoot, shard);
    let sst: fs.Stats;
    try {
      sst = fs.lstatSync(shardDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to stat ${shardDir}`);
    }
    if (sst.isSymbolicLink() || !sst.isDirectory()) {
      continue;
    }

    let names: string[];
    try {
      names = fs.readdirSync(shardDir).sort();
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to list ${shardDir}`);
    }

    for (const name of names) {
      if (!isValidSha256(name) || name.slice(0, 2) !== shard) {
        continue;
      }
      if (liveHashes.has(name)) {
        continue;
      }
      const blobPath = path.join(shardDir, name);
      let bst: fs.Stats;
      try {
        bst = fs.lstatSync(blobPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${blobPath}`);
      }
      if (bst.isFile() && !bst.isSymbolicLink()) {
        reclaimable.push({ shardDir, blobPath });
      }
    }
  }

  return reclaimable;
}

function discoverAbandonedStaging(storeDir: string): {
  stagingFiles: Array<{ parentDir: string; filePath: string }>;
  stagingLockDirs: string[];
} {
  const stagingFiles: Array<{ parentDir: string; filePath: string }> = [];
  const stagingLockDirs: string[] = [];

  // 1. Top-level staging files + leftover init.intent.json (safe because fsqlite.json is valid).
  let topEntries: string[];
  try {
    topEntries = fs.readdirSync(storeDir).sort();
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to list ${storeDir}`);
  }

  for (const name of topEntries) {
    if (
      name === "init.intent.json" ||
      name.startsWith("fsqlite.json.tmp.") ||
      name.startsWith("data.sqlite.tmp.") ||
      name.startsWith("init.intent.json.tmp.")
    ) {
      const p = path.join(storeDir, name);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(p);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${p}`);
      }
      if (st.isFile() && !st.isSymbolicLink()) {
        stagingFiles.push({ parentDir: storeDir, filePath: p });
      }
    }
  }

  // 2. Subdirectory .tmp-* regular files in commits/, snapshots/, inbox/, blobs/.
  for (const subdirName of ["commits", "snapshots", "inbox", "blobs"] as const) {
    const subdir = path.join(storeDir, subdirName);
    let dst: fs.Stats;
    try {
      dst = fs.lstatSync(subdir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${subdir}`);
    }
    if (dst.isSymbolicLink() || !dst.isDirectory()) {
      continue;
    }

    let names: string[];
    try {
      names = fs.readdirSync(subdir).sort();
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to list ${subdir}`);
    }

    for (const name of names) {
      if (!name.startsWith(".tmp-")) {
        continue;
      }
      const p = path.join(subdir, name);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(p);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${p}`);
      }
      if (st.isFile() && !st.isSymbolicLink()) {
        stagingFiles.push({ parentDir: subdir, filePath: p });
      }
    }
  }

  // 2b. Leftover regular files from interrupted prior GC inside snapshots/.trash/ and blobs/.trash/.
  for (const trashRel of [
    ["snapshots", ".trash"],
    ["blobs", ".trash"],
  ] as const) {
    const trashDir = path.join(storeDir, trashRel[0], trashRel[1]);
    let tst: fs.Stats;
    try {
      tst = fs.lstatSync(trashDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${trashDir}`);
    }
    if (tst.isSymbolicLink() || !tst.isDirectory()) {
      continue;
    }

    let names: string[];
    try {
      names = fs.readdirSync(trashDir).sort();
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to list ${trashDir}`);
    }

    for (const name of names) {
      const p = path.join(trashDir, name);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(p);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${p}`);
      }
      if (st.isFile() && !st.isSymbolicLink()) {
        stagingFiles.push({ parentDir: trashDir, filePath: p });
      }
    }
  }

  // 3. Abandoned DirLock staging directories: locks/.tmp-<token>/ (NEVER locks/<name>.lock/).
  const locksDir = path.join(storeDir, "locks");
  let lst: fs.Stats | null = null;
  try {
    lst = fs.lstatSync(locksDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw IoError.fromNodeError(err, `Failed to lstat ${locksDir}`);
    }
  }

  if (lst !== null && lst.isDirectory() && !lst.isSymbolicLink()) {
    let lockEntries: string[];
    try {
      lockEntries = fs.readdirSync(locksDir).sort();
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to list ${locksDir}`);
    }

    for (const name of lockEntries) {
      if (!name.startsWith(".tmp-")) {
        continue;
      }
      const p = path.join(locksDir, name);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(p);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${p}`);
      }
      if (st.isDirectory() && !st.isSymbolicLink()) {
        stagingLockDirs.push(p);
      } else if (st.isFile() && !st.isSymbolicLink()) {
        stagingFiles.push({ parentDir: locksDir, filePath: p });
      }
    }
  }

  return { stagingFiles, stagingLockDirs };
}

/**
 * Safely remove `locks/.tmp-<token>/` via `unlink(child)` + `rmdir` (NEVER direct dir unlink, D5).
 */
function removeAbandonedLockTmpDir(
  tmpLockDir: string,
  options: { locksDir: string; syncDirFn: (dirPath: string) => void },
): boolean {
  let children: string[];
  try {
    children = fs.readdirSync(tmpLockDir).sort();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return false;
    }
    throw IoError.fromNodeError(
      err,
      `Failed listing abandoned lock staging directory ${tmpLockDir}`,
    );
  }

  for (const child of children) {
    const childPath = path.join(tmpLockDir, child);
    let cst: fs.Stats;
    try {
      cst = fs.lstatSync(childPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to lstat ${childPath}`);
    }
    if (cst.isDirectory() && !cst.isSymbolicLink()) {
      throw new IoError(
        `Unexpected nested subdirectory inside abandoned lock staging dir: ${childPath}`,
      );
    }
    try {
      fs.unlinkSync(childPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(err, `Failed unlinking ${childPath} inside ${tmpLockDir}`);
      }
    }
  }

  try {
    fs.rmdirSync(tmpLockDir);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return false;
    }
    if (code === "ENOTEMPTY") {
      throw IoError.fromNodeError(
        err,
        `Abandoned lock staging directory ${tmpLockDir} was not empty on rmdir`,
      );
    }
    throw IoError.fromNodeError(
      err,
      `Failed removing abandoned lock staging directory ${tmpLockDir}`,
    );
  }

  options.syncDirFn(options.locksDir);
  return true;
}

function runGcFourPhases(
  storeDir: string,
  options: {
    descriptor: StoreDescriptor;
    mountInfo: MountInfo;
    dryRun: boolean;
    quiescent: boolean;
    retain: number;
    sqliteVersionOverride: readonly number[] | null;
    attestedBackport: boolean;
    syncDirFn: (dirPath: string) => void;
  },
): GcPayloadDict {
  const {
    descriptor,
    mountInfo,
    dryRun,
    quiescent,
    retain,
    sqliteVersionOverride,
    attestedBackport,
    syncDirFn,
  } = options;

  const liveBlobHashes = new Set<string>();
  let retainedReceipts: number | null = null;
  const excludedSnapshotPaths: string[] = [];
  const orphanSnapshotPaths: string[] = [];

  // ------------------------------------------------------------------
  // Phase 1 (Preflight) & Phase 2 (Mark live CAS blob hashes)
  // ZERO deletions permitted until Phases 1 & 2 succeed completely!
  // ------------------------------------------------------------------
  if (descriptor.engine === "snapshot") {
    const commitsDir = path.join(storeDir, "commits");
    const snapshotsDir = path.join(storeDir, "snapshots");

    const head = discoverSnapshotHead(storeDir);
    const manifests = loadVerifiedReceiptChain(storeDir, head, {
      expectedStoreId: descriptor.store_id,
    });
    retainedReceipts = head;
    const referencedSnapshots = new Set<string>();
    for (const m of manifests.values()) {
      referencedSnapshots.add(m.snapshot);
    }

    // Mandatory durable-receipt directory barrier BEFORE any deletion (E4/E6).
    if (!dryRun) {
      syncDirFn(commitsDir);
      syncDirFn(snapshotsDir);
    }

    const windowStart = Math.max(1, head - retain + 1);

    // Verify HEAD H (mandatory present) and every still-present snapshot in [windowStart .. H-1].
    for (let gen = head; gen >= windowStart; gen -= 1) {
      const manifest = manifests.get(gen);
      if (!manifest) {
        throw new CorruptStoreError(`Missing commit manifest for generation ${gen}.`);
      }
      const snapPath = path.join(snapshotsDir, manifest.snapshot);
      let digest: string;
      let byteLen: number;
      try {
        const hashed = sha256RegularFile(snapPath);
        digest = hashed.sha256;
        byteLen = hashed.bytes;
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          if (gen === head) {
            throw new CorruptStoreError(
              `Missing HEAD snapshot file for generation ${head}: ${manifest.snapshot}`,
            );
          }
          // E8: Absent historical snapshot (< H) with intact receipt is legally reclaimed!
          continue;
        }
        throw err;
      }

      if (byteLen !== manifest.bytes || digest !== manifest.sha256) {
        throw new CorruptStoreError(
          `Protected snapshot ${manifest.snapshot} checksum/size mismatch: ` +
            `expected (${manifest.bytes}, ${manifest.sha256}), got (${byteLen}, ${digest}).`,
        );
      }

      const header = readSqliteHeaderReadonly(snapPath);
      if (header.applicationId !== APP_ID) {
        throw new CorruptStoreError(
          `Protected snapshot ${manifest.snapshot} application_id mismatch: expected ${APP_ID}, got ${header.applicationId}.`,
        );
      }
      if (header.userVersion !== manifest.schema_version) {
        throw new CorruptStoreError(
          `Protected snapshot ${manifest.snapshot} header user_version ${header.userVersion} disagrees with manifest ${manifest.schema_version}.`,
        );
      }

      openFrozenSnapshotReadonly(snapPath, (sconn) => {
        verifyFsqliteMetaIndexed(sconn, descriptor);
        const uv = readPragmaInt(sconn, "user_version");
        if (uv !== manifest.schema_version) {
          throw new CorruptStoreError(
            `Protected snapshot ${manifest.snapshot} PRAGMA user_version ${uv} disagrees with manifest ${manifest.schema_version}.`,
          );
        }
        runPragmaQuickCheck(sconn);
        if (descriptor.blobs_mode === "cas") {
          const refs = validateBlobRefsTable(sconn);
          for (const h of collectReferencedCasHashes(sconn, refs)) {
            liveBlobHashes.add(h);
          }
        }
      });
    }

    // Identify Phase 3 candidates: excluded historical snapshots (< windowStart).
    for (let gen = 1; gen < windowStart; gen += 1) {
      const manifest = manifests.get(gen);
      if (!manifest) {
        continue;
      }
      const snapPath = path.join(snapshotsDir, manifest.snapshot);
      let st: fs.Stats;
      try {
        st = fs.lstatSync(snapPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${snapPath}`);
      }
      if (st.isFile() && !st.isSymbolicLink()) {
        excludedSnapshotPaths.push(snapPath);
      }
    }

    // Identify Phase 3 candidates: final-name orphans unreferenced by commits/1..H.
    let snapEntries: string[];
    try {
      snapEntries = fs.readdirSync(snapshotsDir).sort();
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to list ${snapshotsDir}`);
    }

    for (const name of snapEntries) {
      if (!SNAPSHOT_FILENAME_RE.test(name)) {
        continue;
      }
      if (referencedSnapshots.has(name)) {
        continue;
      }
      const orphanPath = path.join(snapshotsDir, name);
      let ost: fs.Stats;
      try {
        ost = fs.lstatSync(orphanPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") {
          continue;
        }
        throw IoError.fromNodeError(err, `Failed to lstat ${orphanPath}`);
      }
      if (ost.isFile() && !ost.isSymbolicLink()) {
        orphanSnapshotPaths.push(orphanPath);
      }
    }
  } else {
    // engine === "wal": verify data.sqlite + quick_check + fsqlite_blob_refs (if cas).
    openWalReadonlyForInspection(
      storeDir,
      {
        descriptor,
        mountInfo,
        allowHeaderOnlyFallback: false,
        sqliteVersionOverride,
        attestedBackport,
      },
      ({ conn }) => {
        if (conn === null) {
          throw new IoError("Unexpected null SQLite connection during WAL GC preflight.");
        }
        verifyFsqliteMetaIndexed(conn, descriptor);
        readWalRevisionDict(conn);
        runPragmaQuickCheck(conn);
        if (descriptor.blobs_mode === "cas") {
          const refs = validateBlobRefsTable(conn);
          for (const h of collectReferencedCasHashes(conn, refs)) {
            liveBlobHashes.add(h);
          }
        }
      },
    );
  }

  // Identify Phase 4 candidates (CAS blobs + abandoned staging).
  const reclaimableBlobEntries =
    descriptor.blobs_mode === "cas" ? discoverUnreferencedCasBlobs(storeDir, liveBlobHashes) : [];
  const { stagingFiles, stagingLockDirs } = discoverAbandonedStaging(storeDir);

  const reclaimableSnapshots = excludedSnapshotPaths.length;
  const reclaimableOrphans = orphanSnapshotPaths.length;
  const reclaimableBlobs = reclaimableBlobEntries.length;
  const reclaimableStaging = stagingFiles.length + stagingLockDirs.length;

  let deletedSnapshots = 0;
  let deletedOrphans = 0;
  let deletedBlobs = 0;
  let deletedStaging = 0;

  if (!dryRun) {
    // ------------------------------------------------------------------
    // Phase 3: Durably retire excluded snapshots & final-name orphans
    // STRICTLY BEFORE Phase 4 sweeps blobs/cas/ (E4)!
    // Permanent commits/1..H receipts are NEVER deleted.
    // ------------------------------------------------------------------
    if (descriptor.engine === "snapshot") {
      const snapshotsDir = path.join(storeDir, "snapshots");
      const snapTrashDir = path.join(snapshotsDir, ".trash");
      for (const snapPath of excludedSnapshotPaths) {
        if (
          twoPhaseDeleteFile(snapPath, {
            srcDir: snapshotsDir,
            trashDir: snapTrashDir,
            syncDirFn,
          })
        ) {
          deletedSnapshots += 1;
        }
      }
      for (const orphanPath of orphanSnapshotPaths) {
        if (
          twoPhaseDeleteFile(orphanPath, {
            srcDir: snapshotsDir,
            trashDir: snapTrashDir,
            syncDirFn,
          })
        ) {
          deletedOrphans += 1;
        }
      }
    }

    // ------------------------------------------------------------------
    // Phase 4: Sweep unreferenced blobs/cas/ & clean abandoned staging
    // ------------------------------------------------------------------
    if (descriptor.blobs_mode === "cas" && reclaimableBlobEntries.length > 0) {
      const blobsTrashDir = path.join(storeDir, "blobs", ".trash");
      for (const { shardDir, blobPath } of reclaimableBlobEntries) {
        if (
          twoPhaseDeleteFile(blobPath, {
            srcDir: shardDir,
            trashDir: blobsTrashDir,
            syncDirFn,
          })
        ) {
          deletedBlobs += 1;
        }
      }
    }

    // Sync <storeDir> first if removing leftover init.intent.json alongside valid fsqlite.json.
    if (
      stagingFiles.some(
        ({ parentDir, filePath }) =>
          path.basename(filePath) === "init.intent.json" && parentDir === storeDir,
      )
    ) {
      syncDirFn(storeDir);
    }

    const touchedDirs = new Set<string>();
    for (const { parentDir, filePath } of stagingFiles) {
      try {
        fs.unlinkSync(filePath);
        deletedStaging += 1;
        touchedDirs.add(parentDir);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw IoError.fromNodeError(err, `Failed unlinking abandoned staging file ${filePath}`);
        }
      }
    }

    for (const touched of Array.from(touchedDirs).sort()) {
      syncDirFn(touched);
    }

    const locksDir = path.join(storeDir, "locks");
    for (const tmpLockDir of stagingLockDirs) {
      if (removeAbandonedLockTmpDir(tmpLockDir, { locksDir, syncDirFn })) {
        deletedStaging += 1;
      }
    }
  }

  return {
    dry_run: dryRun,
    quiescent,
    retain,
    reclaimable_snapshots: reclaimableSnapshots,
    reclaimable_orphans: reclaimableOrphans,
    reclaimable_blobs: reclaimableBlobs,
    reclaimable_staging: reclaimableStaging,
    deleted_snapshots: deletedSnapshots,
    deleted_orphans: deletedOrphans,
    deleted_blobs: deletedBlobs,
    deleted_staging: deletedStaging,
    retained_receipts: retainedReceipts,
  };
}

// ---------------------------------------------------------------------------
// Public Entry Point: named-options gcStore (F2, E4, E6, E7, E8)
// ---------------------------------------------------------------------------

/**
 * Run unified 4-phase preview or quiescent destructive GC returning the exact `gc` envelope.
 *
 * Requires a named options object (`F2`) and fails closed on `dryRun === false && quiescent === false`
 * with `QuiescenceRequiredError` (`QUIESCENCE_REQUIRED`, exit `1`, zero deletions).
 */
export function gcStore(targetPath: string, options?: GcStoreOptions): GcEnvelope {
  checkProcessNotForked();

  if (
    options !== undefined &&
    (typeof options !== "object" || options === null || Array.isArray(options))
  ) {
    throw new InvalidArgumentError(
      "gcStore requires a named options object ({ dryRun?, quiescent?, retain? }).",
    );
  }

  const dryRun = options?.dryRun ?? true;
  const quiescent = options?.quiescent ?? false;
  const retain = options?.retain ?? 2;
  const lockTimeoutMs = options?.lockTimeoutMs ?? DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS;
  const allowQualifiedShared = options?.allowQualifiedShared ?? false;
  const sqliteVersionOverride = options?.sqliteVersionOverride ?? null;
  const attestedBackport = options?.attestedBackport ?? false;
  const syncDirFn = options?.syncDirFn ?? defaultSyncDir;

  if (typeof dryRun !== "boolean") {
    throw new InvalidArgumentError(`dryRun must be a boolean, got ${typeof dryRun}.`);
  }
  if (typeof quiescent !== "boolean") {
    throw new InvalidArgumentError(`quiescent must be a boolean, got ${typeof quiescent}.`);
  }
  if (!isExactInt(retain) || retain < 1) {
    throw new InvalidArgumentError(
      `retain must be an exact integer >= 1, got ${JSON.stringify(retain)}.`,
    );
  }
  if (!isExactInt(lockTimeoutMs) || lockTimeoutMs < 0) {
    throw new InvalidArgumentError(
      `lockTimeoutMs must be a non-negative integer, got ${JSON.stringify(lockTimeoutMs)}.`,
    );
  }
  if (!dryRun && !quiescent) {
    throw new QuiescenceRequiredError(
      "Destructive garbage collection (dryRun=false / --apply) requires explicit quiescent=true (--quiescent).",
    );
  }

  const descriptor = readStoreDescriptor(targetPath);
  const resolveFn = options?.mountResolver ?? ((p: string) => resolveMount(p));
  const mountInfo = resolveFn(targetPath);

  if (descriptor.engine === "wal") {
    if (!admitMount(mountInfo, { engine: "wal", durability: descriptor.durability })) {
      throw new NonLocalMountError(
        `Mount ${JSON.stringify(mountInfo.mountPoint)} (fstype=${JSON.stringify(mountInfo.fstype)}) ` +
          `cannot admit wal GC for durability=${JSON.stringify(descriptor.durability)}.`,
      );
    }
    checkSqliteVersion(sqliteVersionOverride, { attestedBackport });
  } else if (
    !dryRun &&
    !admitMount(mountInfo, {
      engine: "snapshot",
      durability: descriptor.durability,
      allowQualifiedShared,
    })
  ) {
    // Shared-mount prerequisite for destructive snapshot GC (E6): require local or qualified shared mount.
    throw new NonLocalMountError(
      `Mount ${JSON.stringify(mountInfo.mountPoint)} (fstype=${JSON.stringify(mountInfo.fstype)}, ` +
        `local_locks=${String(mountInfo.localLocks)}, persistent=${String(mountInfo.persistent)}) ` +
        "cannot admit destructive snapshot GC without a qualified coherent mount profile.",
    );
  }

  let gcPayload: GcPayloadDict;
  if (dryRun) {
    // Strictly zero writes on preview modes (never creates locks/gc.lock/).
    gcPayload = runGcFourPhases(targetPath, {
      descriptor,
      mountInfo,
      dryRun: true,
      quiescent,
      retain,
      sqliteVersionOverride,
      attestedBackport,
      syncDirFn,
    });
  } else {
    const gcLock = new DirLock(path.join(targetPath, "locks"), "gc", {
      localLocks: mountInfo.localLocks,
      timeoutMs: lockTimeoutMs,
      purpose: "gc",
      syncDirFn,
    });
    gcPayload = gcLock.withLock(() =>
      runGcFourPhases(targetPath, {
        descriptor,
        mountInfo,
        dryRun: false,
        quiescent: true,
        retain,
        sqliteVersionOverride,
        attestedBackport,
        syncDirFn,
      }),
    );
  }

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
    gc: gcPayload,
  };
}
