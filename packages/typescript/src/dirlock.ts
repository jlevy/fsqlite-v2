/**
 * Hardened flock-free advisory DirLock protocol and cross-language wire identity.
 *
 * Implements `docs/format-spec.md#directory-lock-contract` (A4, A8, A9, A10, A18,
 * B3, B8, C10) and validates against `conformance/fixtures/dirlock/cases.json`.
 */

import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import {
  ensureDir0700,
  fsNowMs as defaultFsNowMs,
  syncDir as defaultSyncDir,
  writeFileExclusiveAndSync,
} from "./durability.js";
import { InvalidArgumentError, IoError, LockTimeoutError } from "./errors.js";
import {
  MAX_OWNER_BYTES,
  StrictJsonError,
  canonicalJsonBytes,
  isExactInt,
  isValidRfc3339Utc,
  isValidUuid,
  isValidUuidv4,
  newUuidv4,
  parseJsonStrictBytes,
  readBoundedRegularFileWithStat,
  utcNowIso,
} from "./json-strict.js";

export const LOCK_NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
export const OWNER_FILENAME_RE =
  /^owner-([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.json$/;
export const PID_NS_READLINK_RE = /^pid:\[(\d+)\]$/;
export const PID_NS_DIGITS_RE = /^[0-9]+$/;

export const MIN_TTL_MS = 1000;
export const DEFAULT_TTL_MS = 60_000;

export type PidStartUnit = "linux_jiffies" | "darwin_epoch_us";
export type IdentityPlatform = "linux" | "darwin" | "other";
export type Kill0Result = "0" | "EPERM" | "ESRCH" | "not_applicable" | "error";

export const VALID_PID_START_UNITS: ReadonlySet<string> = new Set<PidStartUnit>([
  "linux_jiffies",
  "darwin_epoch_us",
]);

export const OWNER_REQUIRED_KEYS: ReadonlySet<string> = new Set<string>([
  "host",
  "boot_id",
  "pid_namespace",
  "pid",
  "pid_start",
  "pid_start_unit",
  "token",
  "created_at",
  "heartbeat_at",
  "ttl_ms",
]);

const DIGITS_ONLY_RE = /^\d+$/;
const SLEEP_INT32 = new Int32Array(new SharedArrayBuffer(4));

function sleepSyncMs(ms: number): void {
  const rounded = Math.ceil(ms);
  if (rounded > 0) {
    Atomics.wait(SLEEP_INT32, 0, 0, rounded);
  }
}

export interface LocalIdentity {
  readonly platform: IdentityPlatform;
  readonly host: string;
  readonly boot_id: string | null;
  readonly pid_namespace: string | null;
  readonly pid: number;
  readonly pid_start: number | null;
  readonly pid_start_unit: PidStartUnit | null;
}

export interface OwnerMetadataDict {
  host: string;
  boot_id: string | null;
  pid_namespace: string | null;
  pid: number;
  pid_start: number | null;
  pid_start_unit: PidStartUnit | null;
  token: string;
  created_at: string;
  heartbeat_at: string;
  ttl_ms: number;
}

export class OwnerMetadata {
  readonly host: string;
  readonly boot_id: string | null;
  readonly pid_namespace: string | null;
  readonly pid: number;
  readonly pid_start: number | null;
  readonly pid_start_unit: PidStartUnit | null;
  readonly token: string;
  readonly created_at: string;
  readonly heartbeat_at: string;
  readonly ttl_ms: number;

  constructor(fields: OwnerMetadataDict) {
    this.host = fields.host;
    this.boot_id = fields.boot_id;
    this.pid_namespace = fields.pid_namespace;
    this.pid = fields.pid;
    this.pid_start = fields.pid_start;
    this.pid_start_unit = fields.pid_start_unit;
    this.token = fields.token;
    this.created_at = fields.created_at;
    this.heartbeat_at = fields.heartbeat_at;
    this.ttl_ms = fields.ttl_ms;
    Object.freeze(this);
  }

  toDict(): OwnerMetadataDict {
    return {
      host: this.host,
      boot_id: this.boot_id,
      pid_namespace: this.pid_namespace,
      pid: this.pid,
      pid_start: this.pid_start,
      pid_start_unit: this.pid_start_unit,
      token: this.token,
      created_at: this.created_at,
      heartbeat_at: this.heartbeat_at,
      ttl_ms: this.ttl_ms,
    };
  }
}

export interface PidProbeResult {
  readonly kill0Result: Kill0Result;
  readonly observedPidStart: number | null;
  readonly observedPidStartUnit: PidStartUnit | null;
}

export interface StaleEvaluation {
  readonly stale: boolean;
  readonly allowInstantReclaim: boolean;
  readonly reason: string;
}

// ---------------------------------------------------------------------------
// Wire schema parsing and validation
// ---------------------------------------------------------------------------

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export interface ParseOwnerOptions {
  expectedFilename?: string;
}

/**
 * Validate an `owner-<token>.json` object against the exact 10-key f2.0 wire schema.
 */
export function validateOwnerDict(obj: unknown, options?: ParseOwnerOptions): OwnerMetadata {
  if (!isPlainRecord(obj)) {
    throw new StrictJsonError("DirLock owner metadata must be a JSON object.");
  }

  const keys = Object.keys(obj);
  const keySet = new Set(keys);
  const missing = Array.from(OWNER_REQUIRED_KEYS)
    .filter((k) => !keySet.has(k))
    .sort();
  if (missing.length > 0) {
    throw new StrictJsonError(
      `DirLock owner metadata missing required keys: [${missing.join(", ")}].`,
    );
  }
  const extra = keys.filter((k) => !OWNER_REQUIRED_KEYS.has(k)).sort();
  if (extra.length > 0) {
    throw new StrictJsonError(
      `DirLock owner metadata contains unknown keys: [${extra.join(", ")}].`,
    );
  }

  const host = obj["host"];
  if (typeof host !== "string" || host.length === 0) {
    throw new StrictJsonError(
      `DirLock owner.host must be a non-empty string, got ${JSON.stringify(host)}.`,
    );
  }

  const bootId = obj["boot_id"];
  if (bootId !== null && !isValidUuid(bootId)) {
    throw new StrictJsonError(
      `DirLock owner.boot_id must be a lowercase canonical UUID or null, got ${JSON.stringify(bootId)}.`,
    );
  }

  const pidNamespace = obj["pid_namespace"];
  if (
    pidNamespace !== null &&
    (typeof pidNamespace !== "string" || !PID_NS_DIGITS_RE.test(pidNamespace))
  ) {
    throw new StrictJsonError(
      `DirLock owner.pid_namespace must be a decimal digit string or null, got ${JSON.stringify(pidNamespace)}.`,
    );
  }

  const pid = obj["pid"];
  if (!isExactInt(pid) || pid < 1) {
    throw new StrictJsonError(
      `DirLock owner.pid must be an exact integer >= 1, got ${JSON.stringify(pid)}.`,
    );
  }

  const pidStart = obj["pid_start"];
  const pidStartUnit = obj["pid_start_unit"];
  if ((pidStart === null) !== (pidStartUnit === null)) {
    throw new StrictJsonError(
      "DirLock owner.pid_start and owner.pid_start_unit must be non-null together or both null.",
    );
  }
  if (pidStart !== null && (!isExactInt(pidStart) || pidStart < 0)) {
    throw new StrictJsonError(
      `DirLock owner.pid_start must be an exact non-negative integer or null, got ${JSON.stringify(pidStart)}.`,
    );
  }
  if (
    pidStartUnit !== null &&
    (typeof pidStartUnit !== "string" || !VALID_PID_START_UNITS.has(pidStartUnit))
  ) {
    throw new StrictJsonError(
      `DirLock owner.pid_start_unit must be in [darwin_epoch_us, linux_jiffies] or null, got ${JSON.stringify(pidStartUnit)}.`,
    );
  }

  const token = obj["token"];
  if (!isValidUuidv4(token)) {
    throw new StrictJsonError(
      `DirLock owner.token must be a lowercase canonical UUIDv4, got ${JSON.stringify(token)}.`,
    );
  }

  if (options?.expectedFilename !== undefined) {
    const m = OWNER_FILENAME_RE.exec(options.expectedFilename);
    if (!m) {
      throw new StrictJsonError(
        `Invalid DirLock owner filename: ${JSON.stringify(options.expectedFilename)}.`,
      );
    }
    if (m[1] !== token) {
      throw new StrictJsonError(
        `DirLock owner.token ${JSON.stringify(token)} disagrees with filename ${JSON.stringify(options.expectedFilename)}.`,
      );
    }
  }

  const createdAt = obj["created_at"];
  if (!isValidRfc3339Utc(createdAt)) {
    throw new StrictJsonError(
      `DirLock owner.created_at must be a valid RFC 3339 UTC timestamp, got ${JSON.stringify(createdAt)}.`,
    );
  }

  const heartbeatAt = obj["heartbeat_at"];
  if (!isValidRfc3339Utc(heartbeatAt)) {
    throw new StrictJsonError(
      `DirLock owner.heartbeat_at must be a valid RFC 3339 UTC timestamp, got ${JSON.stringify(heartbeatAt)}.`,
    );
  }

  const ttlMs = obj["ttl_ms"];
  if (!isExactInt(ttlMs) || ttlMs < MIN_TTL_MS) {
    throw new StrictJsonError(
      `DirLock owner.ttl_ms must be an exact integer >= ${MIN_TTL_MS}, got ${JSON.stringify(ttlMs)}.`,
    );
  }

  return new OwnerMetadata({
    host,
    boot_id: bootId,
    pid_namespace: pidNamespace,
    pid,
    pid_start: pidStart,
    pid_start_unit: pidStartUnit as PidStartUnit | null,
    token,
    created_at: createdAt,
    heartbeat_at: heartbeatAt,
    ttl_ms: ttlMs,
  });
}

/**
 * Strictly parse raw `owner-<token>.json` bytes enforcing all f2.0 rules.
 */
export function parseOwnerMetadata(
  raw: Buffer | Uint8Array,
  options?: ParseOwnerOptions,
): OwnerMetadata {
  const parsed = parseJsonStrictBytes(raw, {
    maxBytes: MAX_OWNER_BYTES,
    schemaIntKeys: new Set(["pid", "ttl_ms"]),
    nullableSchemaIntKeys: new Set(["pid_start"]),
    validatePayloadNumbers: true,
  });
  if (!isPlainRecord(parsed)) {
    throw new StrictJsonError("DirLock owner metadata root must be a JSON object.");
  }
  return validateOwnerDict(parsed, options);
}

// ---------------------------------------------------------------------------
// Cross-platform host & process identity helpers
// ---------------------------------------------------------------------------

/**
 * Trim, lowercase, and validate a canonical boot-session UUID string.
 */
export function normalizeBootId(raw: unknown): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const cleaned = raw.trim().toLowerCase();
  return isValidUuid(cleaned) ? cleaned : null;
}

/**
 * Parse decimal PID namespace inode string from `readlink('/proc/self/ns/pid')`.
 */
export function parseLinuxPidNamespace(rawReadlink: string): string | null {
  const m = PID_NS_READLINK_RE.exec(rawReadlink.trim());
  return m ? (m[1] ?? null) : null;
}

export interface LinuxProcStatResult {
  readonly pid: number;
  readonly comm: string;
  readonly state: string;
  readonly starttime: number;
}

/**
 * Parse Linux `/proc/<pid>/stat` strictly AFTER the last `')'`.
 *
 * Handles process `comm` names containing spaces, digits, and nested/multiple parentheses.
 */
export function parseLinuxProcStat(rawStat: string): LinuxProcStatResult {
  const lparen = rawStat.indexOf("(");
  const rparen = rawStat.lastIndexOf(")");
  if (lparen <= 0 || rparen <= lparen) {
    throw new RangeError(`Malformed /proc/<pid>/stat line: ${JSON.stringify(rawStat)}`);
  }

  const pidStr = rawStat.slice(0, lparen).trim();
  if (!DIGITS_ONLY_RE.test(pidStr)) {
    throw new RangeError(`Invalid pid in /proc/<pid>/stat: ${JSON.stringify(pidStr)}`);
  }
  const pid = Number.parseInt(pidStr, 10);
  const comm = rawStat.slice(lparen + 1, rparen);
  const after = rawStat
    .slice(rparen + 1)
    .trim()
    .split(/\s+/);
  // Field 3 (state) is after[0]; field 22 (starttime) is after[22 - 3] === after[19].
  if (after.length <= 19) {
    throw new RangeError(
      `/proc/<pid>/stat has too few fields after last ')': expected >= 20, got ${after.length}`,
    );
  }
  const state = after[0] ?? "";
  const starttimeStr = after[19] ?? "";
  if (!DIGITS_ONLY_RE.test(starttimeStr)) {
    throw new RangeError(`Invalid starttime in /proc/<pid>/stat: ${JSON.stringify(starttimeStr)}`);
  }
  const starttime = Number.parseInt(starttimeStr, 10);
  if (!isExactInt(pid) || pid < 1 || !isExactInt(starttime) || starttime < 0) {
    throw new RangeError(
      `Invalid pid/starttime in /proc/<pid>/stat: pid=${pid}, start=${starttime}`,
    );
  }
  return { pid, comm, state, starttime };
}

/**
 * Encode Darwin `kp_proc.p_starttime` `struct timeval` as exact integer microseconds.
 */
export function encodeDarwinPidStart(tvSec: number, tvUsec: number): number {
  if (!isExactInt(tvSec) || tvSec < 0 || !isExactInt(tvUsec) || tvUsec < 0 || tvUsec >= 1_000_000) {
    throw new RangeError(
      `Invalid Darwin timeval components: tvSec=${String(tvSec)}, tvUsec=${String(tvUsec)}`,
    );
  }
  return tvSec * 1_000_000 + tvUsec;
}

let cachedDarwinBootId: string | null | undefined;

/**
 * Read local OS boot session UUID (Linux `/proc/sys/kernel/random/boot_id`,
 * macOS cached `sysctl -n kern.bootsessionuuid`).
 */
export function readLocalBootId(platform: string = process.platform): string | null {
  if (platform === "linux") {
    try {
      const raw = fs.readFileSync("/proc/sys/kernel/random/boot_id", "ascii");
      return normalizeBootId(raw);
    } catch {
      return null;
    }
  }

  if (platform === "darwin") {
    if (cachedDarwinBootId !== undefined) {
      return cachedDarwinBootId;
    }
    try {
      const raw = execFileSync("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"], {
        encoding: "ascii",
        timeout: 2000,
        stdio: ["ignore", "pipe", "ignore"],
      });
      cachedDarwinBootId = normalizeBootId(raw);
      return cachedDarwinBootId;
    } catch {
      cachedDarwinBootId = null;
      return null;
    }
  }

  return null;
}

/**
 * Read local Linux PID namespace inode string, or `null` on macOS/unavailable.
 */
export function readLocalPidNamespace(platform: string = process.platform): string | null {
  if (platform !== "linux") {
    return null;
  }
  try {
    const linkTarget = fs.readlinkSync("/proc/self/ns/pid");
    return parseLinuxPidNamespace(linkTarget);
  } catch {
    return null;
  }
}

export interface ProcessStartResult {
  readonly pidStart: number | null;
  readonly pidStartUnit: PidStartUnit | null;
}

/**
 * Read process start time and canonical unit for `pid`.
 *
 * - Linux: `/proc/<pid>/stat` field 22 (`"linux_jiffies"`).
 * - Darwin / other: `{ pidStart: null, pidStartUnit: null }` (zero-dependency Node on macOS
 *   safely routes live PIDs to `fs_now_ms - mtime_ms > ttl_ms` per A18).
 */
export function readProcessStart(
  pid: number,
  platform: string = process.platform,
): ProcessStartResult {
  if (!isExactInt(pid) || pid < 1) {
    return { pidStart: null, pidStartUnit: null };
  }

  if (platform === "linux") {
    try {
      const raw = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      const { starttime } = parseLinuxProcStat(raw);
      return { pidStart: starttime, pidStartUnit: "linux_jiffies" };
    } catch {
      return { pidStart: null, pidStartUnit: null };
    }
  }

  return { pidStart: null, pidStartUnit: null };
}

function currentIdentityPlatform(platform: string = process.platform): IdentityPlatform {
  if (platform === "darwin") {
    return "darwin";
  }
  if (platform === "linux") {
    return "linux";
  }
  return "other";
}

/**
 * Capture current process's canonical DirLock identity.
 */
export function getLocalIdentity(): LocalIdentity {
  const plat = currentIdentityPlatform(process.platform);
  const host = os.hostname() || "localhost";
  const pid = process.pid;
  const bootId = readLocalBootId(plat);
  const pidNs = readLocalPidNamespace(plat);
  const { pidStart, pidStartUnit } = readProcessStart(pid, plat);

  return Object.freeze({
    platform: plat,
    host,
    boot_id: bootId,
    pid_namespace: pidNs,
    pid,
    pid_start: pidStart,
    pid_start_unit: pidStartUnit,
  });
}

/**
 * Probe local `pid` using `process.kill(pid, 0)` and OS start-time lookup.
 *
 * `EPERM` is treated as ALIVE (never proof of death), and start-time lookup is still
 * attempted for PID-reuse verification.
 */
export function probePid(pid: number, platform: string = process.platform): PidProbeResult {
  let killRes: Kill0Result;
  try {
    process.kill(pid, 0);
    killRes = "0";
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ESRCH") {
      return { kill0Result: "ESRCH", observedPidStart: null, observedPidStartUnit: null };
    }
    if (code === "EPERM") {
      killRes = "EPERM";
    } else {
      return { kill0Result: "error", observedPidStart: null, observedPidStartUnit: null };
    }
  }

  const { pidStart, pidStartUnit } = readProcessStart(pid, platform);
  return {
    kill0Result: killRes,
    observedPidStart: pidStart,
    observedPidStartUnit: pidStartUnit,
  };
}

// ---------------------------------------------------------------------------
// Stale-owner decision logic (A9, A18, B3, B8)
// ---------------------------------------------------------------------------

export interface OwnerIdentityLike {
  readonly host?: string | null;
  readonly boot_id?: string | null;
  readonly pid_namespace?: string | null;
  readonly pid?: number | null;
  readonly pid_start?: number | null;
  readonly pid_start_unit?: PidStartUnit | string | null;
  readonly ttl_ms: number;
}

export interface LocalIdentityLike {
  readonly platform?: IdentityPlatform | string;
  readonly host?: string | null;
  readonly boot_id?: string | null;
  readonly pid_namespace?: string | null;
  readonly pid?: number | null;
  readonly pid_start?: number | null;
  readonly pid_start_unit?: PidStartUnit | string | null;
}

export interface EvaluateOwnerStaleOptions {
  localIdentity: LocalIdentityLike;
  localLocks: boolean;
  fsNowMs: number;
  ownerMtimeMs: number;
  pidProbeFn?: (pid: number) => PidProbeResult;
  platform?: IdentityPlatform | string;
}

/**
 * Evaluate normative f2.0 DirLock stale-owner rules returning full decision details.
 *
 * Enforces:
 * - B3 reboot proof (`owner.boot_id !== local.boot_id` on same host) ONLY when
 *   `localLocks === true`; on shared mounts (`localLocks === false`), falls back to
 *   `(fsNowMs - ownerMtimeMs) > owner.ttl_ms`.
 * - Platform PID namespace rules: Linux requires two equal non-null `pid_namespace`
 *   strings; Darwin accepts `null` on both sides.
 * - `EPERM` from `kill(pid, 0)` is treated as alive, never instant proof of death.
 * - Missing or incomparable `pid_start` / `pid_start_unit` routes to strict
 *   filesystem-clock TTL expiry `(fsNowMs - ownerMtimeMs) > owner.ttl_ms`.
 */
export function evaluateOwnerStaleDetailed(
  owner: OwnerMetadata | OwnerIdentityLike,
  options: EvaluateOwnerStaleOptions,
): StaleEvaluation {
  const { localIdentity, localLocks, fsNowMs, ownerMtimeMs, pidProbeFn } = options;
  const ttlMs = owner.ttl_ms;

  if (!isExactInt(ttlMs) || !isExactInt(fsNowMs) || !isExactInt(ownerMtimeMs)) {
    throw new RangeError("ttl_ms, fsNowMs, and ownerMtimeMs must be exact safe integers.");
  }

  const ttlExpired = fsNowMs - ownerMtimeMs > ttlMs;
  const effPlatform =
    options.platform ?? localIdentity.platform ?? currentIdentityPlatform(process.platform);

  const oHost = owner.host ?? null;
  const lHost = localIdentity.host ?? null;

  if (typeof oHost === "string" && typeof lHost === "string" && oHost === lHost) {
    const oBoot = owner.boot_id ?? null;
    const lBoot = localIdentity.boot_id ?? null;
    if (typeof oBoot === "string" && typeof lBoot === "string") {
      if (oBoot !== lBoot) {
        if (localLocks) {
          return {
            stale: true,
            allowInstantReclaim: true,
            reason: "same_host_reboot",
          };
        }
        return {
          stale: ttlExpired,
          allowInstantReclaim: false,
          reason: ttlExpired
            ? "ttl_expired"
            : "inconclusive_shared_mount_boot_id_mismatch_within_ttl",
        };
      }

      // Same host + same non-null boot_id: apply platform PID namespace rule.
      const oNs = owner.pid_namespace ?? null;
      const lNs = localIdentity.pid_namespace ?? null;
      let nsOk: boolean;
      if (effPlatform === "linux") {
        nsOk =
          typeof oNs === "string" &&
          oNs.length > 0 &&
          typeof lNs === "string" &&
          lNs.length > 0 &&
          oNs === lNs;
      } else if (effPlatform === "darwin") {
        nsOk = oNs === null && lNs === null;
      } else {
        nsOk = false;
      }

      const oPid = owner.pid;
      if (nsOk && isExactInt(oPid) && oPid >= 1) {
        const probe = pidProbeFn ? pidProbeFn(oPid) : probePid(oPid, effPlatform);
        if (probe.kill0Result === "ESRCH") {
          return {
            stale: true,
            allowInstantReclaim: true,
            reason: "same_host_pid_dead",
          };
        }
        if (probe.kill0Result === "0" || probe.kill0Result === "EPERM") {
          const oStart = owner.pid_start ?? null;
          const oUnit = owner.pid_start_unit ?? null;
          const obsStart = probe.observedPidStart;
          const obsUnit = probe.observedPidStartUnit ?? localIdentity.pid_start_unit ?? null;
          if (
            isExactInt(oStart) &&
            isExactInt(obsStart) &&
            typeof oUnit === "string" &&
            typeof obsUnit === "string" &&
            oUnit === obsUnit
          ) {
            if (oStart !== obsStart) {
              return {
                stale: true,
                allowInstantReclaim: true,
                reason: "same_host_pid_recycled",
              };
            }
            return {
              stale: false,
              allowInstantReclaim: false,
              reason:
                probe.kill0Result === "EPERM"
                  ? "alive_eperm_matching_identity"
                  : "alive_matching_identity",
            };
          }
          // Missing or incomparable pid_start / unit -> fall back to fsNowMs TTL.
          return {
            stale: ttlExpired,
            allowInstantReclaim: false,
            reason: ttlExpired ? "ttl_expired" : "within_ttl",
          };
        }
      }
    }
  }

  return {
    stale: ttlExpired,
    allowInstantReclaim: false,
    reason: ttlExpired ? "ttl_expired" : "within_ttl",
  };
}

/**
 * Return `true` iff `owner` is proven dead or expired past `owner.ttl_ms` on the FS clock.
 */
export function evaluateOwnerStale(
  owner: OwnerMetadata | OwnerIdentityLike,
  options: EvaluateOwnerStaleOptions,
): boolean {
  return evaluateOwnerStaleDetailed(owner, options).stale;
}

// ---------------------------------------------------------------------------
// Advisory DirLock implementation
// ---------------------------------------------------------------------------

export interface DirLockOptions {
  localLocks: boolean;
  ttlMs?: number;
  timeoutMs?: number;
  maxAttempts?: number | null;
  purpose?: string;
  pollMinMs?: number;
  pollMaxMs?: number;
  identity?: LocalIdentity | null;
  syncFdFn?: (fd: number) => void;
  syncDirFn?: (dirPath: string) => void;
  fsNowMsFn?: (dirPath: string) => number;
  pidProbeFn?: (pid: number) => PidProbeResult;
}

function isExistingDir(dirPath: string): boolean {
  try {
    return fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Flock-free advisory directory lock with atomic non-empty rename and token-scoped reclaim.
 *
 * Implements `docs/format-spec.md#atomic-publication-heartbeat-compare-and-delete-release-and-reclaim`.
 */
export class DirLock {
  readonly locksDir: string;
  readonly name: string;
  readonly localLocks: boolean;
  readonly ttlMs: number;
  readonly timeoutMs: number;
  readonly maxAttempts: number | null;
  readonly purpose: string;
  readonly lockDir: string;

  private readonly pollMinMs: number;
  private readonly pollMaxMs: number;
  private readonly identity: LocalIdentity | null;
  private readonly syncFdFn: ((fd: number) => void) | undefined;
  private readonly syncDirFn: (dirPath: string) => void;
  private readonly fsNowMsFn: (dirPath: string) => number;
  private readonly pidProbeFn: ((pid: number) => PidProbeResult) | undefined;

  private _token: string | null = null;
  private _owner: OwnerMetadata | null = null;
  private _held = false;

  constructor(locksDir: string, name: string, options: DirLockOptions) {
    if (typeof name !== "string" || !LOCK_NAME_RE.test(name)) {
      throw new InvalidArgumentError(
        `Invalid DirLock name ${JSON.stringify(name)}; must match ${LOCK_NAME_RE.source}.`,
      );
    }

    const ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    const timeoutMs = options.timeoutMs ?? 10_000;
    const maxAttempts = options.maxAttempts ?? null;
    const pollMinMs = options.pollMinMs ?? 25;
    const pollMaxMs = options.pollMaxMs ?? 250;

    if (!isExactInt(ttlMs) || ttlMs < MIN_TTL_MS) {
      throw new InvalidArgumentError(
        `DirLock ttlMs must be an exact integer >= ${MIN_TTL_MS}, got ${String(ttlMs)}.`,
      );
    }
    if (!isExactInt(timeoutMs) || timeoutMs < 0) {
      throw new InvalidArgumentError(
        `DirLock timeoutMs must be an exact integer >= 0, got ${String(timeoutMs)}.`,
      );
    }
    if (maxAttempts !== null && (!isExactInt(maxAttempts) || maxAttempts < 1)) {
      throw new InvalidArgumentError(
        `DirLock maxAttempts must be an exact integer >= 1 or null, got ${String(maxAttempts)}.`,
      );
    }
    if (
      !isExactInt(pollMinMs) ||
      !isExactInt(pollMaxMs) ||
      pollMinMs < 0 ||
      pollMaxMs < pollMinMs
    ) {
      throw new InvalidArgumentError("Invalid DirLock poll interval bounds.");
    }

    this.locksDir = locksDir;
    this.name = name;
    this.localLocks = options.localLocks;
    this.ttlMs = ttlMs;
    this.timeoutMs = timeoutMs;
    this.maxAttempts = maxAttempts;
    this.purpose = options.purpose ?? "maintenance";
    this.pollMinMs = pollMinMs;
    this.pollMaxMs = pollMaxMs;
    this.identity = options.identity ?? null;
    this.syncFdFn = options.syncFdFn;
    this.syncDirFn = options.syncDirFn ?? defaultSyncDir;
    this.fsNowMsFn = options.fsNowMsFn ?? defaultFsNowMs;
    this.pidProbeFn = options.pidProbeFn;
    this.lockDir = path.join(this.locksDir, `${name}.lock`);
  }

  get token(): string | null {
    return this._token;
  }

  get owner(): OwnerMetadata | null {
    return this._owner;
  }

  get held(): boolean {
    return this._held;
  }

  private cleanupTmpDir(tmpDir: string, token: string): void {
    try {
      fs.unlinkSync(path.join(tmpDir, `owner-${token}.json`));
    } catch {
      // Best-effort cleanup.
    }
    try {
      fs.rmdirSync(tmpDir);
    } catch {
      // Best-effort cleanup.
    }
  }

  /**
   * Crash-durable token-scoped reconciliation after post-rename `syncDir` or
   * ambiguous `rename` error (C10/A8).
   */
  private reconcileOwnLock(tmpDir: string, token: string): void {
    let unlinkedOwn = false;
    try {
      fs.unlinkSync(path.join(this.lockDir, `owner-${token}.json`));
      unlinkedOwn = true;
    } catch {
      // Lock may not have been published or already reclaimed.
    }
    try {
      fs.rmdirSync(this.lockDir);
    } catch {
      // Ignore ENOENT / ENOTEMPTY / EEXIST if another holder owns it.
    }
    if (unlinkedOwn && isExistingDir(this.lockDir)) {
      try {
        this.syncDirFn(this.lockDir);
      } catch {
        // Best-effort directory sync during reconciliation.
      }
    }
    this.cleanupTmpDir(tmpDir, token);
    if (isExistingDir(this.locksDir)) {
      try {
        this.syncDirFn(this.locksDir);
      } catch {
        // Best-effort final syncDir(locks/).
      }
    }
  }

  /**
   * Inspect `locks/<name>.lock/` and perform token-scoped compare-and-reclaim if stale.
   *
   * Returns `true` if a stale owner was unlinked or the lock dir is already gone/empty
   * so caller can retry `rename` immediately without sleeping.
   */
  private inspectAndMaybeReclaim(localId: LocalIdentity): boolean {
    let entries: string[];
    try {
      entries = fs.readdirSync(this.lockDir);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return true;
      }
      throw IoError.fromNodeError(err, `Failed to list lock directory ${this.lockDir}`);
    }

    if (entries.length === 0) {
      return true;
    }

    const ownerFiles = entries.filter((e) => OWNER_FILENAME_RE.test(e)).sort();
    if (ownerFiles.length === 0) {
      // Unrecognized non-owner entries: never delete online (quiescent GC only).
      return false;
    }

    const fname = ownerFiles[0] as string;
    const match = OWNER_FILENAME_RE.exec(fname);
    if (!match || !match[1]) {
      return false;
    }
    const staleToken = match[1];
    const ownerPath = path.join(this.lockDir, fname);

    let staleOwner: OwnerMetadata;
    let ownerMtimeMs: number;
    try {
      const { bytes, stat } = readBoundedRegularFileWithStat(ownerPath, MAX_OWNER_BYTES);
      staleOwner = parseOwnerMetadata(bytes, { expectedFilename: fname });
      ownerMtimeMs = Number(stat.mtimeNs / 1_000_000n);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return true;
      }
      if (err instanceof StrictJsonError) {
        // Malformed or mismatched owner file: never delete online; wait until timeout.
        return false;
      }
      throw err;
    }

    const nowMs = this.fsNowMsFn(this.locksDir);
    const isStale = evaluateOwnerStale(staleOwner, {
      localIdentity: localId,
      localLocks: this.localLocks,
      fsNowMs: nowMs,
      ownerMtimeMs,
      pidProbeFn: this.pidProbeFn,
      platform: localId.platform,
    });
    if (!isStale) {
      return false;
    }

    // Hardened token-scoped compare-and-reclaim (A4): NEVER rename or rm -rf lockDir!
    try {
      fs.unlinkSync(path.join(this.lockDir, `owner-${staleToken}.json`));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(err, `Failed to unlink stale lock owner ${ownerPath}`);
      }
    }

    try {
      fs.rmdirSync(this.lockDir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTEMPTY" && code !== "EEXIST") {
        throw IoError.fromNodeError(
          err,
          `Failed to rmdir reclaimed lock directory ${this.lockDir}`,
        );
      }
    }

    return true;
  }

  /**
   * Acquire the advisory DirLock atomically, reclaiming proven-stale holders as needed.
   */
  acquire(): OwnerMetadata {
    if (this._held && this._owner !== null) {
      return this._owner;
    }

    ensureDir0700(this.locksDir, { syncParent: true, syncDirFn: this.syncDirFn });

    const localId = this.identity ?? getLocalIdentity();
    const token = newUuidv4();
    const nowIso = utcNowIso();
    const ownerMeta = new OwnerMetadata({
      host: localId.host,
      boot_id: localId.boot_id,
      pid_namespace: localId.pid_namespace,
      pid: localId.pid,
      pid_start: localId.pid_start,
      pid_start_unit: localId.pid_start_unit,
      token,
      created_at: nowIso,
      heartbeat_at: nowIso,
      ttl_ms: this.ttlMs,
    });

    const tmpDir = path.join(this.locksDir, `.tmp-${token}`);
    const tmpOwner = path.join(tmpDir, `owner-${token}.json`);
    try {
      fs.mkdirSync(tmpDir, { mode: 0o700 });
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to create DirLock staging directory ${tmpDir}`);
    }

    try {
      const ownerBytes = canonicalJsonBytes(ownerMeta.toDict());
      writeFileExclusiveAndSync(tmpOwner, ownerBytes, 0o600, { syncFdFn: this.syncFdFn });
      this.syncDirFn(tmpDir);
    } catch (err) {
      this.cleanupTmpDir(tmpDir, token);
      throw err;
    }

    const deadlineMs = performance.now() + this.timeoutMs;
    let attempts = 0;

    while (true) {
      attempts += 1;
      try {
        fs.renameSync(tmpDir, this.lockDir);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code === "EEXIST" || code === "ENOTEMPTY") {
          let retryImmediately: boolean;
          try {
            retryImmediately = this.inspectAndMaybeReclaim(localId);
          } catch (inspectErr) {
            this.cleanupTmpDir(tmpDir, token);
            throw inspectErr;
          }

          if (this.maxAttempts !== null && attempts >= this.maxAttempts) {
            this.cleanupTmpDir(tmpDir, token);
            throw new LockTimeoutError(
              `DirLock '${this.name}' exceeded maxAttempts=${this.maxAttempts}.`,
            );
          }

          const remainingMs = deadlineMs - performance.now();
          if (remainingMs <= 0 && !(retryImmediately && attempts === 1)) {
            this.cleanupTmpDir(tmpDir, token);
            throw new LockTimeoutError(
              `Timed out waiting ${this.timeoutMs}ms for DirLock '${this.name}'.`,
            );
          }

          if (!retryImmediately && remainingMs > 0) {
            const jitterMs = this.pollMinMs + Math.random() * (this.pollMaxMs - this.pollMinMs);
            const sleepMs = Math.min(remainingMs, jitterMs);
            if (sleepMs > 0) {
              sleepSyncMs(sleepMs);
            }
          }
          continue;
        }

        // Ambiguous or unexpected rename error: reconcile own token before throwing IoError.
        this.reconcileOwnLock(tmpDir, token);
        throw IoError.fromNodeError(err, `Failed to publish DirLock '${this.name}' via rename`);
      }

      // rename() succeeded: syncDir(locks/) is mandatory!
      // On failure, execute crash-durable token-scoped reconciliation (C10/A8).
      try {
        this.syncDirFn(this.locksDir);
      } catch (err) {
        this.reconcileOwnLock(tmpDir, token);
        if (err instanceof IoError) {
          throw err;
        }
        throw IoError.fromNodeError(
          err,
          `Failed to sync locks directory after acquiring '${this.name}'`,
        );
      }

      this._token = token;
      this._owner = ownerMeta;
      this._held = true;
      return ownerMeta;
    }
  }

  /**
   * Refresh `owner-<token>.json` mtime via `lutimesSync` (AT_SYMLINK_NOFOLLOW).
   *
   * Returns `true` if refreshed, `false` if already released or reclaimed.
   */
  heartbeat(): boolean {
    if (!this._held || this._token === null) {
      return false;
    }
    const ownerPath = path.join(this.lockDir, `owner-${this._token}.json`);
    const now = new Date();
    try {
      fs.lutimesSync(ownerPath, now, now);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        this._held = false;
        return false;
      }
      throw IoError.fromNodeError(err, `Failed to refresh heartbeat for DirLock '${this.name}'`);
    }
    return true;
  }

  /**
   * Atomically release this holder's lock via token-scoped compare-and-delete.
   */
  release(): void {
    if (this._token === null) {
      return;
    }
    const token = this._token;
    this._token = null;
    this._owner = null;
    this._held = false;

    try {
      fs.unlinkSync(path.join(this.lockDir, `owner-${token}.json`));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw IoError.fromNodeError(err, `Failed to unlink DirLock owner file for '${this.name}'`);
      }
    }

    try {
      fs.rmdirSync(this.lockDir);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTEMPTY" && code !== "EEXIST") {
        throw IoError.fromNodeError(err, `Failed to rmdir DirLock '${this.name}'`);
      }
    }

    if (isExistingDir(this.locksDir)) {
      this.syncDirFn(this.locksDir);
    }
  }

  /**
   * Acquire the lock, run `fn(owner)`, and guarantee token-scoped `release()` in `finally`.
   */
  withLock<T>(fn: (owner: OwnerMetadata) => T): T {
    const owner = this.acquire();
    try {
      return fn(owner);
    } finally {
      this.release();
    }
  }
}

export interface InspectedLockEntry {
  readonly name: string;
  readonly stale: boolean;
  readonly token: string | null;
  readonly host: string | null;
  readonly pid: number | null;
}

export interface InspectLocksOptions {
  localLocks: boolean;
  localIdentity?: LocalIdentity | null;
}

/**
 * Read-only inspection of `locks/<name>.lock/` for `doctor` (zero clock probe writes).
 */
export function inspectLocksReadonly(
  locksDir: string,
  options: InspectLocksOptions,
): InspectedLockEntry[] {
  if (!isExistingDir(locksDir)) {
    return [];
  }

  const localId = options.localIdentity ?? getLocalIdentity();
  const results: InspectedLockEntry[] = [];

  let entries: string[];
  try {
    entries = fs.readdirSync(locksDir).sort();
  } catch {
    return [];
  }

  for (const entry of entries) {
    if (!entry.endsWith(".lock")) {
      continue;
    }
    const lockName = entry.slice(0, -5);
    if (!LOCK_NAME_RE.test(lockName)) {
      continue;
    }
    const lockPath = path.join(locksDir, entry);
    try {
      const lst = fs.lstatSync(lockPath);
      if (!lst.isDirectory() || lst.isSymbolicLink()) {
        continue;
      }
    } catch {
      continue;
    }

    let children: string[];
    try {
      children = fs.readdirSync(lockPath).sort();
    } catch {
      continue;
    }

    const ownerFiles = children.filter((c) => OWNER_FILENAME_RE.test(c));
    if (ownerFiles.length === 0) {
      results.push({ name: lockName, stale: false, token: null, host: null, pid: null });
      continue;
    }

    const fname = ownerFiles[0] as string;
    let owner: OwnerMetadata;
    let ownerMtimeMs: number;
    try {
      const { bytes, stat } = readBoundedRegularFileWithStat(
        path.join(lockPath, fname),
        MAX_OWNER_BYTES,
      );
      owner = parseOwnerMetadata(bytes, { expectedFilename: fname });
      ownerMtimeMs = Number(stat.mtimeNs / 1_000_000n);
    } catch {
      results.push({ name: lockName, stale: false, token: null, host: null, pid: null });
      continue;
    }

    // Zero clock probes: pass ownerMtimeMs as fsNowMs so only instant same-host proofs trigger!
    const verdict = evaluateOwnerStaleDetailed(owner, {
      localIdentity: localId,
      localLocks: options.localLocks,
      fsNowMs: ownerMtimeMs,
      ownerMtimeMs,
      platform: localId.platform,
    });
    results.push({
      name: lockName,
      stale: verdict.stale,
      token: owner.token,
      host: owner.host,
      pid: owner.pid,
    });
  }

  return results;
}
