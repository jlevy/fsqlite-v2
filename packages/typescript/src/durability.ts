/**
 * POSIX and Apple/Darwin durability barriers, F9 create-only publication,
 * and filesystem clock (`fsNowNs` / `fsNowMs`).
 *
 * Implements `docs/format-spec.md#durability-barriers-contract` and
 * `docs/format-spec.md#filesystem-clock-fs_now--fs_now_ms`.
 */

import * as fs from "node:fs";
import * as path from "node:path";

import { InvalidArgumentError, IoError } from "./errors.js";
import { isSafeSingleSegment, newUuidv4 } from "./json-strict.js";

/**
 * Bundled libuv versions whose `deps/uv/src/unix/fs.c` Darwin `uv__fs_fsync`
 * sequence (`F_FULLFSYNC` -> `F_BARRIERFSYNC` -> `fsync` without `errno` filtering)
 * has been audited directly in source (`conformance/probes/node_macos_probe.mjs`, A17/D4).
 */
export const AUDITED_LIBUV_VERSIONS: readonly string[] = Object.freeze([
  "1.50.0",
  "1.51.0",
  "1.52.1",
]);

/**
 * Explicit D4 / A17 Darwin caveat flag: on `darwin`, zero-dependency Node.js stdlib
 * does not expose raw `fcntl(2)`, and libuv's `fs.fsyncSync` runs
 * `F_FULLFSYNC -> F_BARRIERFSYNC -> fsync` without filtering `errno` to
 * `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` (so a hardware `EIO` from `F_FULLFSYNC`
 * could theoretically be masked if a weaker fallback succeeded).
 */
export const DARWIN_LIBUV_FSYNC_CAVEAT: boolean = process.platform === "darwin";

export const LINK_UNSUPPORTED_CODES: ReadonlySet<string> = new Set([
  "EOPNOTSUPP",
  "ENOTSUP",
  "ENOSYS",
  "EXDEV",
]);

export interface DarwinDurabilityMetadata {
  readonly platform: string;
  readonly darwinLibuvFsyncCaveat: boolean;
  readonly observedLibuvVersion: string;
  readonly auditedLibuvVersions: readonly string[];
  readonly matchesAuditedLibuvBuild: boolean;
  readonly auditStatus: "audited_build_no_errno_filtering" | "unknown_unverified_build";
  readonly fallbackChain: readonly string[] | "unknown_unverified_build";
  readonly checksErrnoBeforeFallback: false | "unknown_unverified_build";
  readonly masksInitialEioIfFallbackSucceeds: true | "unknown_unverified_build";
  readonly explanation: string;
}

/**
 * Return honest D4 / A17 durability metadata describing Node.js libuv's
 * Darwin `fs.fsyncSync` fallback behavior and `EIO`-masking caveat.
 */
export function getDarwinDurabilityMetadata(
  uvVersion: string = process.versions.uv ?? "",
  platform: string = process.platform,
): DarwinDurabilityMetadata {
  const observed = String(uvVersion);
  const matchesAudited = AUDITED_LIBUV_VERSIONS.includes(observed);
  const caveatApplies = platform === "darwin";

  if (!matchesAudited) {
    return {
      platform,
      darwinLibuvFsyncCaveat: caveatApplies,
      observedLibuvVersion: observed,
      auditedLibuvVersions: [...AUDITED_LIBUV_VERSIONS],
      matchesAuditedLibuvBuild: false,
      auditStatus: "unknown_unverified_build",
      fallbackChain: "unknown_unverified_build",
      checksErrnoBeforeFallback: "unknown_unverified_build",
      masksInitialEioIfFallbackSucceeds: "unknown_unverified_build",
      explanation:
        `Observed libuv ${observed || "<missing>"} is outside audited_libuv_versions ` +
        `[${AUDITED_LIBUV_VERSIONS.join(", ")}]. Zero-dependency Node.js delegates ` +
        "fs.fsyncSync to libuv without raw fcntl(2) errno filtering.",
    };
  }

  return {
    platform,
    darwinLibuvFsyncCaveat: caveatApplies,
    observedLibuvVersion: observed,
    auditedLibuvVersions: [...AUDITED_LIBUV_VERSIONS],
    matchesAuditedLibuvBuild: true,
    auditStatus: "audited_build_no_errno_filtering",
    fallbackChain: [
      "fcntl(fd, F_FULLFSYNC /* 51 */)",
      "fcntl(fd, F_BARRIERFSYNC /* 85 */)",
      "fsync(fd)",
    ],
    checksErrnoBeforeFallback: false,
    masksInitialEioIfFallbackSucceeds: true,
    explanation:
      `On Darwin, Node.js libuv ${observed} fs.fsyncSync runs F_FULLFSYNC -> ` +
      "F_BARRIERFSYNC -> fsync without filtering errno to {ENOTSUP, EOPNOTSUPP, " +
      "EINVAL, ENOTTY} (D4/A17 EIO-masking caveat).",
  };
}

export interface SyncOptions {
  fsyncFn?: (fd: number) => void;
}

/**
 * Execute the durability barrier on open file or directory descriptor `fd`.
 */
export function syncFd(fd: number, options?: SyncOptions): void {
  const doFsync = options?.fsyncFn ?? fs.fsyncSync;
  try {
    doFsync(fd);
  } catch (err) {
    throw IoError.fromNodeError(err, `fsync failed on fd ${fd}`);
  }
}

/**
 * Open `filePath` with `O_RDONLY | O_NOFOLLOW`, execute `syncFd`, and verify `close`.
 */
export function syncFile(filePath: string, options?: SyncOptions): void {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to open file for sync ${filePath}`);
  }

  let closed = false;
  try {
    syncFd(fd, options);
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
    throw IoError.fromNodeError(err, `Failed to close synced file ${filePath}`);
  }
}

/**
 * Open `dirPath` with `O_RDONLY | O_DIRECTORY`, execute `syncFd`, and verify `close`.
 */
export function syncDir(dirPath: string, options?: SyncOptions): void {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY ?? 0);
  let fd: number;
  try {
    fd = fs.openSync(dirPath, flags);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to open directory for sync ${dirPath}`);
  }

  let closed = false;
  try {
    syncFd(fd, options);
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
    throw IoError.fromNodeError(err, `Failed to close synced directory ${dirPath}`);
  }
}

export interface EnsureDirOptions {
  syncParent?: boolean;
  syncDirFn?: (dirPath: string) => void;
}

/**
 * Ensure `dirPath` exists with mode `0o700`, syncing its parent if newly created.
 *
 * Returns `true` if the directory was newly created, `false` if it already existed.
 */
export function ensureDir0700(dirPath: string, options?: EnsureDirOptions): boolean {
  const syncParent = options?.syncParent ?? true;
  const doSyncDir = options?.syncDirFn ?? syncDir;

  try {
    fs.mkdirSync(dirPath, { mode: 0o700 });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST") {
      return false;
    }
    throw IoError.fromNodeError(err, `Failed to create directory ${dirPath}`);
  }

  if (syncParent) {
    doSyncDir(path.dirname(path.resolve(dirPath)));
  }
  return true;
}

export interface WriteFileExclusiveOptions {
  syncFdFn?: (fd: number) => void;
}

/**
 * Create `filePath` exclusively (`O_CREAT | O_EXCL | O_WRONLY`), write all bytes,
 * `syncFd(fd)`, and verify `close(fd)`.
 */
export function writeFileExclusiveAndSync(
  filePath: string,
  data: Buffer | Uint8Array,
  mode = 0o600,
  options?: WriteFileExclusiveOptions,
): void {
  const doSyncFd = options?.syncFdFn ?? syncFd;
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
    const buf = Buffer.isBuffer(data)
      ? data
      : Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    let written = 0;
    const total = buf.byteLength;
    while (written < total) {
      const n = fs.writeSync(fd, buf, written, total - written);
      if (n <= 0) {
        throw new IoError(`Short write (0 bytes) while writing ${filePath}.`);
      }
      written += n;
    }
    doSyncFd(fd);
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
    throw IoError.fromNodeError(err, `Failed while writing or syncing ${filePath}`);
  }
}

export interface CanonicalPublishOptions {
  tempPrefix: string;
  tmpName?: string;
  mode?: number;
  unlinkTmpOnEexist?: boolean;
  syncFdFn?: (fd: number) => void;
  syncDirFn?: (dirPath: string) => void;
  linkFn?: (existingPath: string, newPath: string) => void;
}

export interface CanonicalPublishResult {
  readonly published: boolean;
  readonly tmpPath: string;
}

/**
 * Execute the normative F9 Canonical Create-Only Publication Sequence:
 *
 * 1. Stage `<parentDir>/<tmpName>` via `O_CREAT | O_EXCL | O_WRONLY` (`0600`).
 * 2. Write complete bytes, `syncFd(fd)`, and verify `close(fd)`.
 * 3. Execute create-only `fs.linkSync(tmpPath, targetPath)` (NEVER `rename`).
 * 4. On `link` success: execute `syncDir(parentDir)` STRICTLY FIRST; unlink
 *    `tmpPath` ONLY AFTER `syncDir(parentDir)` succeeds (preserving `tmpPath`
 *    and `targetPath` as crash evidence if `syncDir` fails).
 * 5. On `EEXIST`: if `unlinkTmpOnEexist === true`, unlink own `tmpPath`;
 *    otherwise preserve `tmpPath` for caller receipt-first reconciliation.
 * 6. On deterministic pre-publication rejection (`EOPNOTSUPP`, `ENOTSUP`,
 *    `ENOSYS`, `EXDEV`): clean up own `tmpPath` and throw `IoError`.
 * 7. On ambiguous `link` error (`EIO`, `ETIMEDOUT`, `ESTALE`, etc.): preserve
 *    `tmpPath` as evidence and throw `IoError`.
 */
export function canonicalPublishCreateOnly(
  parentDir: string,
  targetName: string,
  data: Buffer | Uint8Array,
  options: CanonicalPublishOptions,
): CanonicalPublishResult {
  if (!isSafeSingleSegment(targetName)) {
    throw new InvalidArgumentError(
      `targetName must be a safe single path segment: ${JSON.stringify(targetName)}`,
    );
  }
  const stagedName = options.tmpName ?? `${options.tempPrefix}.${newUuidv4()}`;
  if (!isSafeSingleSegment(stagedName)) {
    throw new InvalidArgumentError(
      `staged temp filename must be a safe single path segment: ${JSON.stringify(stagedName)}`,
    );
  }

  const tmpPath = path.join(parentDir, stagedName);
  const targetPath = path.join(parentDir, targetName);
  const mode = options.mode ?? 0o600;
  const doSyncDir = options.syncDirFn ?? syncDir;
  const doLink = options.linkFn ?? fs.linkSync;

  writeFileExclusiveAndSync(tmpPath, data, mode, { syncFdFn: options.syncFdFn });

  try {
    doLink(tmpPath, targetPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST") {
      if (options.unlinkTmpOnEexist === true) {
        try {
          fs.unlinkSync(tmpPath);
        } catch (unlinkErr) {
          if ((unlinkErr as NodeJS.ErrnoException).code !== "ENOENT") {
            throw IoError.fromNodeError(
              unlinkErr,
              `Failed to unlink staging file ${tmpPath} after EEXIST`,
            );
          }
        }
      }
      return { published: false, tmpPath };
    }

    if (typeof code === "string" && LINK_UNSUPPORTED_CODES.has(code)) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Best-effort cleanup of unlinked staging file.
      }
    }
    throw IoError.fromNodeError(err, `Create-only link(${tmpPath}, ${targetPath}) failed`);
  }

  // Step 5: syncDir(parentDir) STRICTLY BEFORE unlinking tmpPath!
  // If syncDir fails, tmpPath is intentionally preserved as crash/recovery evidence.
  doSyncDir(parentDir);

  try {
    fs.unlinkSync(tmpPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw IoError.fromNodeError(
        err,
        `Failed to unlink staging file ${tmpPath} after durable publish`,
      );
    }
  }

  return { published: true, tmpPath };
}

/**
 * Measure the store filesystem's clock in nanoseconds via an ephemeral 0-byte probe file.
 */
export function fsNowNs(dirPath: string): bigint {
  const probePath = path.join(dirPath, `.clock-${newUuidv4()}`);
  const flags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);

  let fd: number;
  try {
    fd = fs.openSync(probePath, flags, 0o600);
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to create filesystem clock probe in ${dirPath}`);
  }

  let closed = false;
  try {
    const st = fs.fstatSync(fd, { bigint: true });
    closed = true;
    fs.closeSync(fd);
    return st.mtimeNs;
  } catch (err) {
    if (!closed) {
      try {
        fs.closeSync(fd);
      } catch {
        // Suppress secondary close error.
      }
    }
    throw IoError.fromNodeError(err, `Failed to stat filesystem clock probe ${probePath}`);
  } finally {
    try {
      fs.unlinkSync(probePath);
    } catch {
      // Best-effort probe cleanup.
    }
  }
}

/**
 * Measure the store filesystem's clock in integer milliseconds (`Number(fsNowNs(dirPath) / 1_000_000n)`).
 */
export function fsNowMs(dirPath: string): number {
  return Number(fsNowNs(dirPath) / 1_000_000n);
}
