/**
 * Mount locality classification, OS mount resolution (Linux `/proc/self/mountinfo`
 * and hardened macOS cached `/sbin/mount` per `st_dev`), admission matrix, and
 * cache relocation.
 *
 * Implements `docs/format-spec.md#mount-locality-persistence-separation-and-cache-relocation`
 * and `conformance/probes/node_macos_probe.mjs` (A16, A18, B8, C12, C15).
 */

import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";

import { InvalidArgumentError, IoError, NonLocalMountError } from "./errors.js";
import { sha256Hex } from "./json-strict.js";

// Linux statx(2) mount-ID mask constants (C12).
export const STATX_MNT_ID = 0x00001000; // 32-bit mount ID matching /proc/self/mountinfo field 1
export const STATX_MNT_ID_UNIQUE = 0x00004000; // 64-bit unique mount ID for statmount(2) ONLY

export type MountClassification = "local-disk" | "volatile-local" | "persistent-shared" | "unknown";

export type ResolutionMethod =
  "statfs" | "sbin_mount" | "statx_mountinfo" | "statx_statmount" | "mountinfo_tree" | "unknown";

export type SharingScope = "shared-local" | "process-private-disk" | "process-memory";

export type AdmissionAction =
  "allow" | "relocate" | "allow_qualified" | "refuse" | "refuse_unless_explicit";

export const VALID_RESOLUTION_METHODS: ReadonlySet<string> = new Set<ResolutionMethod>([
  "statfs",
  "sbin_mount",
  "statx_mountinfo",
  "statx_statmount",
  "mountinfo_tree",
  "unknown",
]);

export const LINUX_LOCAL_DISK_FSTYPES: ReadonlySet<string> = new Set([
  "ext2",
  "ext3",
  "ext4",
  "xfs",
  "btrfs",
  "zfs",
  "f2fs",
  "jfs",
  "reiserfs",
  "bcachefs",
  "apfs",
  "ufs",
]);

export const DARWIN_LOCAL_DISK_FSTYPES: ReadonlySet<string> = new Set(["apfs", "hfs"]);

export const VOLATILE_LOCAL_FSTYPES: ReadonlySet<string> = new Set(["tmpfs", "ramfs"]);

export const PERSISTENT_SHARED_FSTYPES: ReadonlySet<string> = new Set([
  "nfs",
  "nfs4",
  "smbfs",
  "cifs",
  "afpfs",
  "9p",
  "virtiofs",
]);

export const EXPLICIT_UNKNOWN_FSTYPES: ReadonlySet<string> = new Set([
  "overlay",
  "overlayfs",
  "fuse",
  "fuseblk",
  "fusefs",
  "macfuse",
  "osxfuse",
  "webdav",
  "sshfs",
  "autofs",
  "devfs",
  "devtmpfs",
  "unknown",
]);

const MOUNTINFO_MAJOR_MINOR_RE = /^\d+:\d+$/;
const MOUNTINFO_DIGITS_RE = /^\d+$/;
const MOUNTINFO_OCTAL_ESCAPE_RE = /\\([0-7]{3})/g;
const MOUNTINFO_BAD_ESCAPE_RE = /\\(?![0-7]{3})/;

// Matches macOS `/sbin/mount` lines:
//   <device> on <mountpoint> (<fstype>, <flag1>, ...)
// Greedy mountpoint matching up to the final parenthesized attribute list handles
// spaces in device names (`map auto_home`) and spaces or parentheses in mountpoints.
const DARWIN_MOUNT_LINE_RE = /^(.+?) on (\/.*) \(([^()]+)\)$/;

export interface MountEntry {
  readonly mountId: number;
  readonly parentId: number;
  readonly majorMinor: string;
  readonly root: string;
  readonly mountPoint: string;
  readonly mountOptions: string;
  readonly optionalFields: readonly string[];
  readonly fstype: string;
  readonly mountSource: string;
  readonly superOptions: string;
}

export interface MountInfoDict {
  fstype: string;
  local_locks: boolean;
  persistent: boolean;
  mount_point: string;
  resolution_method: ResolutionMethod;
}

export interface MountInfoInit {
  fstype: string;
  mountPoint: string;
  classification: MountClassification;
  localLocks: boolean;
  persistent: boolean;
  resolutionMethod: ResolutionMethod;
  deviceId?: number | null;
  mountId?: number | null;
}

export class MountInfo {
  readonly fstype: string;
  readonly mountPoint: string;
  readonly classification: MountClassification;
  readonly localLocks: boolean;
  readonly persistent: boolean;
  readonly resolutionMethod: ResolutionMethod;
  readonly deviceId: number | null;
  readonly mountId: number | null;

  constructor(init: MountInfoInit) {
    this.fstype = init.fstype;
    this.mountPoint = init.mountPoint;
    this.classification = init.classification;
    this.localLocks = init.localLocks;
    this.persistent = init.persistent;
    this.resolutionMethod = init.resolutionMethod;
    this.deviceId = init.deviceId ?? null;
    this.mountId = init.mountId ?? null;
    Object.freeze(this);
  }

  /**
   * Serialize to the exact 5-key mount object in `conformance/schemas/cli-envelopes.json`.
   */
  toDict(): MountInfoDict {
    return {
      fstype: this.fstype,
      local_locks: this.localLocks,
      persistent: this.persistent,
      mount_point: this.mountPoint,
      resolution_method: this.resolutionMethod,
    };
  }
}

export interface RelocationFsinspectDict {
  would_relocate_wal_cache: boolean;
  effective_path: string;
  reloc_hash: string | null;
  sharing_scope: SharingScope;
}

export interface RelocationInfoInit {
  relocated: boolean;
  requestedPath: string;
  effectivePath: string;
  sharingScope: SharingScope;
  relocHash?: string | null;
  diagnostics?: readonly string[];
}

export class RelocationInfo {
  readonly relocated: boolean;
  readonly requestedPath: string;
  readonly effectivePath: string;
  readonly sharingScope: SharingScope;
  readonly relocHash: string | null;
  readonly diagnostics: readonly string[];

  constructor(init: RelocationInfoInit) {
    this.relocated = init.relocated;
    this.requestedPath = init.requestedPath;
    this.effectivePath = init.effectivePath;
    this.sharingScope = init.sharingScope;
    this.relocHash = init.relocHash ?? null;
    this.diagnostics = Object.freeze([...(init.diagnostics ?? [])]);
    Object.freeze(this);
  }

  /**
   * Serialize to the exact 4-key relocation object in `fsinspect` schema.
   */
  toFsinspectDict(): RelocationFsinspectDict {
    return {
      would_relocate_wal_cache: this.relocated,
      effective_path: this.effectivePath,
      reloc_hash: this.relocHash,
      sharing_scope: this.sharingScope,
    };
  }
}

export interface ClassifyFstypeOptions {
  isLocalFlag?: boolean | null;
  platform?: string;
}

export interface FstypeClassificationResult {
  readonly classification: MountClassification;
  readonly localLocks: boolean;
  readonly persistent: boolean;
}

/**
 * Positive-allowlist filesystem classification into `{ classification, localLocks, persistent }`.
 *
 * Fails closed as `{ classification: "unknown", localLocks: false, persistent: false }`
 * for any unrecognized filesystem, FUSE/overlay, or Darwin local/volatile filesystem
 * missing the `local` (`MNT_LOCAL`) flag.
 */
export function classifyFstype(
  fstype: string,
  options?: ClassifyFstypeOptions,
): FstypeClassificationResult {
  const fsName = fstype.trim().toLowerCase();
  const isLocalFlag = options?.isLocalFlag ?? null;
  const platform = options?.platform ?? process.platform;

  if (!fsName || fsName.startsWith("fuse") || EXPLICIT_UNKNOWN_FSTYPES.has(fsName)) {
    return { classification: "unknown", localLocks: false, persistent: false };
  }

  if (PERSISTENT_SHARED_FSTYPES.has(fsName)) {
    return { classification: "persistent-shared", localLocks: false, persistent: true };
  }

  if (VOLATILE_LOCAL_FSTYPES.has(fsName)) {
    if (isLocalFlag === false || (platform === "darwin" && isLocalFlag !== true)) {
      return { classification: "unknown", localLocks: false, persistent: false };
    }
    return { classification: "volatile-local", localLocks: true, persistent: false };
  }

  if (platform === "darwin") {
    if (DARWIN_LOCAL_DISK_FSTYPES.has(fsName) && isLocalFlag === true) {
      return { classification: "local-disk", localLocks: true, persistent: true };
    }
    return { classification: "unknown", localLocks: false, persistent: false };
  }

  if (LINUX_LOCAL_DISK_FSTYPES.has(fsName) && isLocalFlag !== false) {
    return { classification: "local-disk", localLocks: true, persistent: true };
  }

  return { classification: "unknown", localLocks: false, persistent: false };
}

/**
 * Unescape Linux `/proc/self/mountinfo` octal escape sequences (`\040`, `\011`, `\134`).
 */
export function unescapeMountinfoField(raw: string): string {
  if (MOUNTINFO_BAD_ESCAPE_RE.test(raw)) {
    throw new RangeError(
      `Invalid octal escape sequence in mountinfo field: ${JSON.stringify(raw)}`,
    );
  }
  return raw.replace(MOUNTINFO_OCTAL_ESCAPE_RE, (_match, oct: string) =>
    String.fromCharCode(Number.parseInt(oct, 8)),
  );
}

/**
 * Parse Linux `/proc/self/mountinfo` text strictly.
 */
export function parseMountinfo(text: string): MountEntry[] {
  const entries: MountEntry[] = [];
  const lines = text.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNo = idx + 1;
    const rawLine = lines[idx] ?? "";
    const stripped = rawLine.trim();
    if (stripped.length === 0 || stripped.startsWith("#")) {
      continue;
    }

    const sepIdx = rawLine.indexOf(" - ");
    if (sepIdx === -1) {
      throw new RangeError(`mountinfo:${lineNo}: missing ' - ' separator`);
    }

    const leftFields = rawLine.slice(0, sepIdx).trim().split(" ");
    const rightFields = rawLine
      .slice(sepIdx + 3)
      .trim()
      .split(" ");

    if (leftFields.length < 6) {
      throw new RangeError(
        `mountinfo:${lineNo}: expected >= 6 pre-separator fields, got ${leftFields.length}`,
      );
    }
    if (rightFields.length < 3) {
      throw new RangeError(
        `mountinfo:${lineNo}: expected >= 3 post-separator fields, got ${rightFields.length}`,
      );
    }

    const mountIdStr = leftFields[0] ?? "";
    const parentIdStr = leftFields[1] ?? "";
    if (!MOUNTINFO_DIGITS_RE.test(mountIdStr) || !MOUNTINFO_DIGITS_RE.test(parentIdStr)) {
      throw new RangeError(`mountinfo:${lineNo}: mount_id/parent_id must be integers`);
    }
    const mountId = Number.parseInt(mountIdStr, 10);
    const parentId = Number.parseInt(parentIdStr, 10);
    if (!Number.isSafeInteger(mountId) || !Number.isSafeInteger(parentId)) {
      throw new RangeError(`mountinfo:${lineNo}: mount_id/parent_id out of safe integer range`);
    }

    const majorMinor = leftFields[2] ?? "";
    if (!MOUNTINFO_MAJOR_MINOR_RE.test(majorMinor)) {
      throw new RangeError(
        `mountinfo:${lineNo}: invalid major:minor ${JSON.stringify(majorMinor)}`,
      );
    }

    const rootField = unescapeMountinfoField(leftFields[3] ?? "");
    const mountPoint = unescapeMountinfoField(leftFields[4] ?? "");
    if (!mountPoint.startsWith("/")) {
      throw new RangeError(
        `mountinfo:${lineNo}: mount_point must start with '/', got ${JSON.stringify(mountPoint)}`,
      );
    }

    const mountOptions = leftFields[5] ?? "";
    const optionalFields = Object.freeze(leftFields.slice(6).filter((f) => f.length > 0));
    const fstype = unescapeMountinfoField(rightFields[0] ?? "");
    const mountSource = unescapeMountinfoField(rightFields[1] ?? "");
    const superOptions = rightFields.slice(2).join(" ");

    entries.push(
      Object.freeze({
        mountId,
        parentId,
        majorMinor,
        root: rootField,
        mountPoint,
        mountOptions,
        optionalFields,
        fstype,
        mountSource,
        superOptions,
      }),
    );
  }

  return entries;
}

function normalizePosixPath(pathStr: string): string {
  if (!pathStr) {
    return "/";
  }
  const parts = pathStr.split("/").filter((p) => p.length > 0 && p !== ".");
  return `/${parts.join("/")}`;
}

function isPathPrefix(mountPoint: string, targetPath: string): boolean {
  const mp = normalizePosixPath(mountPoint);
  const tp = normalizePosixPath(targetPath);
  if (mp === "/") {
    return true;
  }
  return tp === mp || tp.startsWith(`${mp}/`);
}

function pathComponentCount(pathStr: string): number {
  const norm = normalizePosixPath(pathStr);
  if (norm === "/") {
    return 0;
  }
  return norm.slice(1).split("/").length;
}

function unknownMountInfo(deviceId: number | null = null): MountInfo {
  return new MountInfo({
    fstype: "unknown",
    mountPoint: "/",
    classification: "unknown",
    localLocks: false,
    persistent: false,
    resolutionMethod: "unknown",
    deviceId,
    mountId: null,
  });
}

export interface ResolveMountinfoTopologyOptions {
  mntId?: number | bigint | null;
  deviceId?: number | null;
}

/**
 * Resolve effective Linux mount via 32-bit `STATX_MNT_ID` lookup or visible
 * parent-ID mount tree traversal (including B8 same-mountpoint over-mounts).
 *
 * Refuses 64-bit `STATX_MNT_ID_UNIQUE` values rather than joining them against
 * field 1 of `/proc/self/mountinfo` (C12).
 */
export function resolveMountinfoTopology(
  targetPath: string,
  entries: readonly MountEntry[],
  options?: ResolveMountinfoTopologyOptions,
): MountInfo {
  const deviceId = options?.deviceId ?? null;
  const mntId = options?.mntId ?? null;

  if (entries.length === 0) {
    return unknownMountInfo(deviceId);
  }

  if (mntId !== null) {
    // C12: Reject 64-bit STATX_MNT_ID_UNIQUE values rather than joining against field 1.
    let id32: number;
    if (typeof mntId === "bigint") {
      if (mntId < 0n || mntId > 0xffffffffn) {
        return unknownMountInfo(deviceId);
      }
      id32 = Number(mntId);
    } else if (typeof mntId === "number") {
      if (!Number.isInteger(mntId) || mntId < 0 || mntId > 0xffffffff) {
        return unknownMountInfo(deviceId);
      }
      id32 = mntId;
    } else {
      return unknownMountInfo(deviceId);
    }

    for (const entry of entries) {
      if (entry.mountId === id32) {
        const { classification, localLocks, persistent } = classifyFstype(entry.fstype, {
          platform: "linux",
        });
        return new MountInfo({
          fstype: entry.fstype,
          mountPoint: entry.mountPoint,
          classification,
          localLocks,
          persistent,
          resolutionMethod: "statx_mountinfo",
          deviceId,
          mountId: entry.mountId,
        });
      }
    }
    return unknownMountInfo(deviceId);
  }

  const target = normalizePosixPath(targetPath);
  const byId = new Map<number, MountEntry>();
  for (const entry of entries) {
    byId.set(entry.mountId, entry);
  }

  const children = new Map<number, MountEntry[]>();
  const roots: MountEntry[] = [];
  for (const entry of entries) {
    if (entry.parentId === entry.mountId || !byId.has(entry.parentId)) {
      roots.push(entry);
    } else {
      const list = children.get(entry.parentId);
      if (list) {
        list.push(entry);
      } else {
        children.set(entry.parentId, [entry]);
      }
    }
  }

  const matchingRoots = roots.filter((r) => isPathPrefix(r.mountPoint, target));
  if (matchingRoots.length === 0) {
    return unknownMountInfo(deviceId);
  }

  let minRootDepth = Number.POSITIVE_INFINITY;
  for (const r of matchingRoots) {
    const d = pathComponentCount(r.mountPoint);
    if (d < minRootDepth) {
      minRootDepth = d;
    }
  }
  const shallowestRoots = matchingRoots.filter(
    (r) => pathComponentCount(r.mountPoint) === minRootDepth,
  );
  let current = shallowestRoots[shallowestRoots.length - 1] as MountEntry;

  const visited = new Set<number>();
  while (true) {
    // B8: Follow same-mount-point child over-mounts FIRST to reach topmost stacked mount.
    while (true) {
      visited.add(current.mountId);
      const curMp = normalizePosixPath(current.mountPoint);
      const curChildren = children.get(current.mountId) ?? [];
      const sameMpChildren = curChildren.filter(
        (child) => normalizePosixPath(child.mountPoint) === curMp && !visited.has(child.mountId),
      );
      if (sameMpChildren.length === 0) {
        break;
      }
      current = sameMpChildren[sameMpChildren.length - 1] as MountEntry;
    }

    const curMp = normalizePosixPath(current.mountPoint);
    const curChildren = children.get(current.mountId) ?? [];
    const deeperChildren = curChildren.filter(
      (child) =>
        isPathPrefix(child.mountPoint, target) &&
        normalizePosixPath(child.mountPoint) !== curMp &&
        !visited.has(child.mountId),
    );

    if (deeperChildren.length === 0) {
      const { classification, localLocks, persistent } = classifyFstype(current.fstype, {
        platform: "linux",
      });
      return new MountInfo({
        fstype: current.fstype,
        mountPoint: current.mountPoint,
        classification,
        localLocks,
        persistent,
        resolutionMethod: "mountinfo_tree",
        deviceId,
        mountId: current.mountId,
      });
    }

    let minDepth = Number.POSITIVE_INFINITY;
    for (const c of deeperChildren) {
      const d = pathComponentCount(c.mountPoint);
      if (d < minDepth) {
        minDepth = d;
      }
    }
    const shallowest = deeperChildren.filter((c) => pathComponentCount(c.mountPoint) === minDepth);
    current = shallowest[shallowest.length - 1] as MountEntry;
  }
}

// ---------------------------------------------------------------------------
// Hardened macOS `/sbin/mount` parsing & per-`st_dev` cache (A18)
// ---------------------------------------------------------------------------

export interface DarwinMountLineEntry {
  readonly device: string;
  readonly mountpoint: string;
  readonly fstype: string;
  readonly flags: readonly string[];
  readonly hasLocalFlag: boolean;
}

export interface DarwinParsedMountEntry extends DarwinMountLineEntry {
  readonly classification: FstypeClassificationResult;
}

interface DarwinCachedMountEntry extends DarwinParsedMountEntry {
  readonly stDev: number;
}

export function parseDarwinMountLine(line: string): DarwinMountLineEntry | null {
  const trimmed = line.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const match = DARWIN_MOUNT_LINE_RE.exec(trimmed);
  if (!match) {
    return null;
  }
  const device = match[1] ?? "";
  const mountpoint = match[2] ?? "";
  const rawAttrs = (match[3] ?? "")
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (rawAttrs.length === 0) {
    return null;
  }
  const fstype = (rawAttrs[0] ?? "").toLowerCase();
  const flags = rawAttrs.slice(1).map((flag) => flag.toLowerCase());
  return {
    device,
    mountpoint,
    fstype,
    flags,
    hasLocalFlag: flags.includes("local"),
  };
}

export function parseDarwinMountOutput(stdout: string): {
  parsed: DarwinParsedMountEntry[];
  unparsed: string[];
} {
  const parsed: DarwinParsedMountEntry[] = [];
  const unparsed: string[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    if (rawLine.trim().length === 0) {
      continue;
    }
    const entry = parseDarwinMountLine(rawLine);
    if (entry === null) {
      unparsed.push(rawLine);
    } else {
      parsed.push({
        ...entry,
        classification: classifyFstype(entry.fstype, {
          isLocalFlag: entry.hasLocalFlag,
          platform: "darwin",
        }),
      });
    }
  }
  return { parsed, unparsed };
}

function darwinClassificationSignature(fstype: string, c: FstypeClassificationResult): string {
  return `${fstype}|${c.localLocks}|${c.persistent}|${c.classification}`;
}

export interface DarwinMountCacheDeps {
  execMount?: () => string;
  statSync?: (targetPath: string) => { dev: number };
}

/**
 * Cached read-only Darwin `/sbin/mount` lookup keyed by `st_dev`.
 *
 * Performs ZERO filesystem writes and ZERO `flock`. Fails closed (clearing any
 * prior positive cache entries) on `/sbin/mount` errors, ANY malformed/unparsed
 * line, empty mount tables, or ambiguous conflicting `st_dev` classifications.
 */
export class DarwinMountCache {
  private readonly execMount: () => string;
  private readonly statSync: (targetPath: string) => { dev: number };
  byDev: Map<number, DarwinCachedMountEntry[]> = new Map();
  spawnCount = 0;
  lastUnparsedLines: string[] = [];
  lastConflictingDevs: number[] = [];
  lastRefreshFailedClosed = false;
  lastFailureReason: string | null = null;

  constructor(deps?: DarwinMountCacheDeps) {
    this.execMount =
      deps?.execMount ??
      (() =>
        execFileSync("/sbin/mount", [], {
          encoding: "utf8",
          timeout: 5000,
          stdio: ["ignore", "pipe", "pipe"],
        }));
    this.statSync = deps?.statSync ?? ((p) => fs.statSync(p));
  }

  refresh(): boolean {
    this.spawnCount += 1;
    // Clear prior positive entries first so a failed or uncertain refresh can
    // never leave stale positive cache entries behind.
    this.byDev = new Map();
    this.lastUnparsedLines = [];
    this.lastConflictingDevs = [];
    this.lastRefreshFailedClosed = false;
    this.lastFailureReason = null;

    let stdout: string;
    try {
      stdout = this.execMount();
    } catch (err) {
      this.lastRefreshFailedClosed = true;
      const code = (err as NodeJS.ErrnoException)?.code ?? "unknown";
      this.lastFailureReason = `mount_exec_error:${code}`;
      return false;
    }

    const { parsed, unparsed } = parseDarwinMountOutput(stdout);
    this.lastUnparsedLines = unparsed;

    // Fail closed on ANY malformed/unparsed line; do NOT populate positive cache.
    if (unparsed.length > 0) {
      this.lastRefreshFailedClosed = true;
      this.lastFailureReason = "unparsed_mount_lines";
      return false;
    }

    if (parsed.length === 0) {
      this.lastRefreshFailedClosed = true;
      this.lastFailureReason = "empty_mount_table";
      return false;
    }

    const nextByDev = new Map<number, DarwinCachedMountEntry[]>();
    for (const entry of parsed) {
      try {
        const st = this.statSync(entry.mountpoint);
        const list = nextByDev.get(st.dev);
        const cached: DarwinCachedMountEntry = { ...entry, stDev: st.dev };
        if (list) {
          list.push(cached);
        } else {
          nextByDev.set(st.dev, [cached]);
        }
      } catch {
        // Ignore inaccessible or transient mount points (e.g. automount triggers);
        // target lookups fail closed if their own st_dev cannot be resolved.
      }
    }

    // Fail closed on conflicting classifications sharing one st_dev (benign APFS
    // firmlinked volume groups share identical classification signatures).
    const conflictingDevs: number[] = [];
    for (const [dev, entries] of nextByDev.entries()) {
      const signatures = new Set(
        entries.map((entry) => darwinClassificationSignature(entry.fstype, entry.classification)),
      );
      if (signatures.size > 1) {
        conflictingDevs.push(dev);
      }
    }

    if (conflictingDevs.length > 0) {
      this.lastConflictingDevs = conflictingDevs;
      this.lastRefreshFailedClosed = true;
      this.lastFailureReason = "ambiguous_st_dev_conflict";
      return false;
    }

    this.byDev = nextByDev;
    return true;
  }

  lookupByAncestor(ancestor: string, deviceId: number): MountInfo {
    let candidates = this.byDev.get(deviceId);
    if (!candidates) {
      const refreshed = this.refresh();
      candidates = refreshed ? this.byDev.get(deviceId) : undefined;
    }
    if (!candidates || candidates.length === 0) {
      return unknownMountInfo(deviceId);
    }

    let chosen = candidates[0] as DarwinCachedMountEntry;
    let bestLen = -1;
    for (const entry of candidates) {
      const mp = entry.mountpoint;
      const matchesPrefix = mp === "/" || ancestor === mp || ancestor.startsWith(`${mp}/`);
      if (matchesPrefix && mp.length > bestLen) {
        chosen = entry;
        bestLen = mp.length;
      }
    }

    return new MountInfo({
      fstype: chosen.fstype || "unknown",
      mountPoint: chosen.mountpoint,
      classification: chosen.classification.classification,
      localLocks: chosen.classification.localLocks,
      persistent: chosen.classification.persistent,
      resolutionMethod: "sbin_mount",
      deviceId,
      mountId: null,
    });
  }
}

let defaultDarwinMountCache = new DarwinMountCache();

export function resetDarwinMountCache(): void {
  defaultDarwinMountCache = new DarwinMountCache();
}

// ---------------------------------------------------------------------------
// Ancestor inspection, relocation hash, and live mount resolution
// ---------------------------------------------------------------------------

export interface NearestAncestorResult {
  readonly ancestor: string;
  readonly tail: readonly string[];
  readonly pathExists: boolean;
}

/**
 * Walk upward from `targetPath` via `statSync` to find its nearest existing ancestor.
 *
 * Performs ZERO writes. Propagates OS permission and hardware errors (`EACCES`,
 * `EPERM`, `EIO`) as `IoError`.
 */
export function resolveNearestExistingAncestor(targetPath: string): NearestAncestorResult {
  let cur = path.resolve(targetPath);
  const tailRev: string[] = [];

  while (true) {
    try {
      fs.statSync(cur);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        const parent = path.dirname(cur);
        if (parent === cur) {
          throw IoError.fromNodeError(err, `No existing ancestor found for path ${targetPath}`);
        }
        tailRev.push(path.basename(cur));
        cur = parent;
        continue;
      }
      throw IoError.fromNodeError(err, `Failed to inspect path ${cur}`);
    }

    let resolved: string;
    try {
      resolved = fs.realpathSync(cur);
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to resolve realpath for ${cur}`);
    }

    return {
      ancestor: resolved,
      tail: Object.freeze(tailRev.reverse()),
      pathExists: tailRev.length === 0,
    };
  }
}

export interface CanonicalRelocationHashResult {
  readonly canonicalPath: string;
  readonly relocHash: string;
}

/**
 * Compute canonical path and 32-char lowercase hex SHA-256 relocation hash.
 *
 * Resolves nearest existing ancestor via `realpathSync()` and appends normalized
 * remaining segments so symlinked parents produce identical hashes before and
 * after directory creation.
 */
export function canonicalRelocationHash(targetPath: string): CanonicalRelocationHashResult {
  const { ancestor, tail } = resolveNearestExistingAncestor(targetPath);
  let canonicalPath = tail.length > 0 ? path.join(ancestor, ...tail) : ancestor;
  if (canonicalPath.length > 1) {
    canonicalPath = canonicalPath.replace(/\/+$/, "");
  }
  const relocHash = sha256Hex(Buffer.from(canonicalPath, "utf8")).slice(0, 32);
  return { canonicalPath, relocHash };
}

function resolveMountLinux(ancestor: string, deviceId: number, mountinfoPath: string): MountInfo {
  let entries: MountEntry[];
  try {
    const text = fs.readFileSync(mountinfoPath, "utf8");
    entries = parseMountinfo(text);
  } catch {
    return unknownMountInfo(deviceId);
  }
  return resolveMountinfoTopology(ancestor, entries, { mntId: null, deviceId });
}

export interface ResolveMountOptions {
  platform?: string;
  darwinCache?: DarwinMountCache;
  mountinfoPath?: string;
}

/**
 * Resolve and classify the OS mount for `targetPath` with zero writes and zero `flock`.
 */
export function resolveMount(targetPath: string, options?: ResolveMountOptions): MountInfo {
  const { ancestor } = resolveNearestExistingAncestor(targetPath);
  let deviceId: number;
  try {
    deviceId = fs.statSync(ancestor).dev;
  } catch (err) {
    throw IoError.fromNodeError(err, `Failed to stat ${ancestor}`);
  }

  const platform = options?.platform ?? process.platform;
  if (platform === "darwin") {
    const cache = options?.darwinCache ?? defaultDarwinMountCache;
    return cache.lookupByAncestor(ancestor, deviceId);
  }
  if (platform === "linux") {
    return resolveMountLinux(ancestor, deviceId, options?.mountinfoPath ?? "/proc/self/mountinfo");
  }
  return unknownMountInfo(deviceId);
}

// ---------------------------------------------------------------------------
// Admission matrix & cache relocation
// ---------------------------------------------------------------------------

export interface MountAdmissionOptions {
  engine: string;
  durability: string;
}

/**
 * Return canonical f2.0 admission matrix action for `(mount, engine, durability)`.
 */
export function mountAdmissionAction(
  mount: MountInfo,
  options: MountAdmissionOptions,
): AdmissionAction {
  const { engine, durability } = options;
  if (engine !== "wal" && engine !== "snapshot") {
    throw new InvalidArgumentError(
      `Unsupported engine ${JSON.stringify(engine)}; expected 'wal' or 'snapshot'.`,
    );
  }
  if (durability !== "authoritative" && durability !== "cache") {
    throw new InvalidArgumentError(
      `Unsupported durability ${JSON.stringify(durability)}; expected 'authoritative' or 'cache'.`,
    );
  }

  if (mount.localLocks && mount.persistent) {
    return "allow";
  }
  if (mount.localLocks && !mount.persistent) {
    return durability === "cache" ? "allow" : "refuse";
  }
  if (!mount.localLocks && mount.persistent) {
    if (engine === "wal") {
      return durability === "cache" ? "relocate" : "refuse";
    }
    return "allow_qualified";
  }
  // Unknown / unverified mount: fail closed.
  if (engine === "wal") {
    return durability === "cache" ? "relocate" : "refuse";
  }
  return durability === "cache" ? "refuse_unless_explicit" : "refuse";
}

export interface AdmitMountOptions extends MountAdmissionOptions {
  allowQualifiedShared?: boolean;
  allowUnverifiedSnapshotCache?: boolean;
}

/**
 * Return `true` iff `mount` directly admits `(engine, durability)` in-place without relocation.
 */
export function admitMount(mount: MountInfo, options: AdmitMountOptions): boolean {
  const action = mountAdmissionAction(mount, options);
  if (action === "allow") {
    return true;
  }
  if (action === "allow_qualified") {
    return options.allowQualifiedShared === true;
  }
  if (action === "refuse_unless_explicit") {
    return options.allowUnverifiedSnapshotCache === true;
  }
  return false;
}

function getEffectiveUid(): number {
  return typeof process.geteuid === "function" ? process.geteuid() : 0;
}

function candidateLocalCacheRoots(
  env: Readonly<Record<string, string | undefined>>,
  euid: number,
): string[] {
  const candidates: string[] = [];

  const explicit = (env["FSQLITE_LOCAL_CACHE_ROOT"] ?? "").trim();
  if (explicit) {
    candidates.push(explicit);
  }

  const xdgRuntime = (env["XDG_RUNTIME_DIR"] ?? "").trim();
  if (xdgRuntime) {
    candidates.push(path.join(xdgRuntime, "fsqlite-cache"));
  }

  const xdgCache = (env["XDG_CACHE_HOME"] ?? "").trim();
  if (xdgCache) {
    candidates.push(path.join(xdgCache, "fsqlite-cache"));
  } else {
    const home = (env["HOME"] ?? "").trim();
    if (home) {
      candidates.push(path.join(home, ".cache", "fsqlite-cache"));
    }
  }

  const tmpdir = (env["TMPDIR"] ?? "").trim();
  if (tmpdir) {
    candidates.push(path.join(tmpdir, `fsqlite-cache-${euid}`));
  }

  candidates.push(`/tmp/fsqlite-cache-${euid}`);
  return candidates;
}

function verifyExistingDir0700(dirPath: string, euid: number): boolean {
  const flags =
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_DIRECTORY ?? 0);

  let fd: number;
  try {
    fd = fs.openSync(dirPath, flags);
  } catch {
    return false;
  }

  try {
    const st = fs.fstatSync(fd);
    return st.isDirectory() && st.uid === euid && (st.mode & 0o777) === 0o700;
  } catch {
    return false;
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // Suppress secondary close error.
    }
  }
}

function ensureParentsExist(parentDir: string): boolean {
  const missing: string[] = [];
  let cur = path.resolve(parentDir);

  while (true) {
    try {
      fs.statSync(cur);
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        const parent = path.dirname(cur);
        if (parent === cur) {
          return false;
        }
        missing.push(cur);
        cur = parent;
        continue;
      }
      return false;
    }
  }

  for (let i = missing.length - 1; i >= 0; i -= 1) {
    const dir = missing[i] as string;
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
        return false;
      }
    }
  }
  return true;
}

function ensureAndVerify0700Dir(dirPath: string, euid: number): boolean {
  const resolved = path.resolve(dirPath);
  if (!ensureParentsExist(path.dirname(resolved))) {
    return false;
  }
  try {
    fs.mkdirSync(resolved, { mode: 0o700 });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
      return false;
    }
  }
  return verifyExistingDir0700(resolved, euid);
}

function findVerifiedLocalBaseDir(
  candidates: readonly string[],
  env: Readonly<Record<string, string | undefined>>,
  resolveFn: (dirPath: string) => MountInfo,
): string | null {
  const searchBases: string[] = candidates.map((c) => path.dirname(path.resolve(c)));
  const tmpdir = (env["TMPDIR"] ?? "").trim();
  if (tmpdir) {
    searchBases.push(tmpdir);
  }
  searchBases.push("/tmp");

  const seen = new Set<string>();
  for (const base of searchBases) {
    if (seen.has(base)) {
      continue;
    }
    seen.add(base);
    try {
      if (!fs.statSync(base).isDirectory()) {
        continue;
      }
      const m = resolveFn(base);
      if (m.localLocks) {
        return base;
      }
    } catch {
      continue;
    }
  }
  return null;
}

export interface ResolveRelocationOptions {
  engine: string;
  durability: string;
  allowPrivateFallback?: boolean;
  allowMemoryFallback?: boolean;
  env?: Readonly<Record<string, string | undefined>>;
  mountResolver?: (targetPath: string) => MountInfo;
  createDirs?: boolean;
}

/**
 * Resolve effective backing path and sharing scope per the f2.0 cache relocation contract.
 *
 * Relocates ONLY when `engine === "wal"`, `durability === "cache"`, and
 * `mount.localLocks === false`. Fails closed with `NonLocalMountError` when all
 * shared candidate roots fail verification unless `allowPrivateFallback === true`
 * (`"process-private-disk"`) or `allowMemoryFallback === true` (`"process-memory"`).
 */
export function resolveRelocation(
  requestedPath: string,
  mount: MountInfo,
  options: ResolveRelocationOptions,
): RelocationInfo {
  const { canonicalPath, relocHash } = canonicalRelocationHash(requestedPath);

  if (!(options.engine === "wal" && options.durability === "cache" && !mount.localLocks)) {
    return new RelocationInfo({
      relocated: false,
      requestedPath,
      effectivePath: canonicalPath,
      sharingScope: "shared-local",
      relocHash,
    });
  }

  const activeEnv = options.env ?? process.env;
  const resolveFn = options.mountResolver ?? ((p: string) => resolveMount(p));
  const createDirs = options.createDirs ?? true;
  const euid = getEffectiveUid();
  const candidates = candidateLocalCacheRoots(activeEnv, euid);

  for (const candidateRoot of candidates) {
    let candMount: MountInfo;
    try {
      candMount = resolveFn(candidateRoot);
    } catch {
      continue;
    }
    if (!candMount.localLocks) {
      continue;
    }

    const targetDir = path.join(candidateRoot, relocHash);
    if (createDirs) {
      if (!ensureAndVerify0700Dir(candidateRoot, euid)) {
        continue;
      }
      try {
        if (!resolveFn(candidateRoot).localLocks) {
          continue;
        }
      } catch {
        continue;
      }
      if (!ensureAndVerify0700Dir(targetDir, euid)) {
        continue;
      }
      return new RelocationInfo({
        relocated: true,
        requestedPath,
        effectivePath: targetDir,
        sharingScope: "shared-local",
        relocHash,
      });
    }

    // Read-only dry-run (used by fsinspect): zero writes, but reject pre-squatted dirs!
    let rootOk = true;
    try {
      fs.lstatSync(candidateRoot);
      rootOk = verifyExistingDir0700(candidateRoot, euid);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        rootOk = false;
      }
    }
    if (!rootOk) {
      continue;
    }

    let targetOk = true;
    try {
      fs.lstatSync(targetDir);
      targetOk = verifyExistingDir0700(targetDir, euid);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        targetOk = false;
      }
    }
    if (!targetOk) {
      continue;
    }

    return new RelocationInfo({
      relocated: true,
      requestedPath,
      effectivePath: targetDir,
      sharingScope: "shared-local",
      relocHash,
    });
  }

  // All shared candidate local roots failed verification.
  if (options.allowPrivateFallback === true) {
    const localBase = findVerifiedLocalBaseDir(candidates, activeEnv, resolveFn);
    if (localBase !== null) {
      if (createDirs) {
        let privDir: string | null;
        try {
          privDir = fs.mkdtempSync(path.join(localBase, "fsqlite-private-"));
        } catch {
          privDir = null;
        }
        if (privDir !== null && verifyExistingDir0700(privDir, euid)) {
          return new RelocationInfo({
            relocated: true,
            requestedPath,
            effectivePath: privDir,
            sharingScope: "process-private-disk",
            relocHash,
            diagnostics: [
              "All shared local cache roots failed verification; degraded to process-private disk scope (no cross-process sharing).",
            ],
          });
        }
      } else {
        return new RelocationInfo({
          relocated: true,
          requestedPath,
          effectivePath: path.join(localBase, `fsqlite-private-${relocHash}`),
          sharingScope: "process-private-disk",
          relocHash,
          diagnostics: [
            "All shared local cache roots failed verification; would degrade to process-private disk scope (no cross-process sharing).",
          ],
        });
      }
    }
  }

  if (options.allowMemoryFallback === true) {
    return new RelocationInfo({
      relocated: true,
      requestedPath,
      effectivePath: ":memory:",
      sharingScope: "process-memory",
      relocHash,
      diagnostics: [
        "No verified local disk root available; degraded to process-private :memory: scope.",
      ],
    });
  }

  throw new NonLocalMountError(
    `Cannot relocate WAL cache for ${requestedPath}: all shared candidate local roots failed locality or strict 0700 ownership verification.`,
  );
}
