#!/usr/bin/env node
/**
 * Standalone Node.js / macOS feasibility probe for fsqlite f2.0
 * (Parallel Pre-Freeze Gate #2: Review items A17 & A18 / Open Decision D4).
 *
 * Zero third-party dependencies; runs on Node >= 22.18 / 24.x via:
 *   node conformance/probes/node_macos_probe.mjs [--json] [--iterations N] [--path DIR]
 *
 * Report sections are strictly separated:
 *   1. `measured`: Empirically observed runtime behaviors on this host ONLY:
 *      - Node, libuv, and built-in `node:sqlite` versions (>= 3.51.3 floor).
 *      - `fs.statfsSync(path)` exposed keys (confirming whether Darwin `f_flags`/
 *        `MNT_LOCAL` and `f_fstypename` are absent).
 *      - Read-only `/sbin/mount` parsing, per-`st_dev` cache behavior, separate
 *        `target_volume` and `temp_volume` resolution, cold vs warm lookup latency,
 *        and a read-only `0500` directory probe compared against `temp_volume`.
 *      - Basic `fs.fsyncSync(fd)` checks on regular files (RW and O_RDONLY),
 *        directories (`O_RDONLY | O_DIRECTORY`), closed-fd `EBADF`, and whether
 *        Node stdlib exposes raw `fcntl(2)`.
 *      - Explicit `false` markers for unmeasured live checks (`injected_eio_fallback_measured`,
 *        `injected_allowed_fallbacks_measured`, `flock_syscall_audit_measured`).
 *   2. `synthetic_checks`: Deterministic in-process self-tests verifying positive-allowlist
 *      mount classification, fail-closed handling of mixed valid+malformed `/sbin/mount`
 *      output and ambiguous conflicting `st_dev` buckets, cross-volume target/temp lookup,
 *      libuv build-version audit gating, and dynamic recommendation gating.
 *   3. `source_audit`: Build-labeled libuv `deps/uv/src/unix/fs.c` Darwin fsync source
 *      analysis (NOT a live syscall-fault injection measurement), returning
 *      `"unknown_unverified_build"` when `process.versions.uv` is outside
 *      `AUDITED_LIBUV_VERSIONS`.
 *   4. `gate_assessment`: Dynamically gated D4 status and recommendation.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";

const MIN_SQLITE_VERSION = [3, 51, 3];

// Audited bundled libuv builds whose `deps/uv/src/unix/fs.c` Darwin `uv__fs_fsync`
// fallback sequence (`F_FULLFSYNC` -> `F_BARRIERFSYNC` -> `fsync` without errno
// filtering) was inspected directly in source. Any other build reports
// `"unknown_unverified_build"`.
export const AUDITED_LIBUV_VERSIONS = Object.freeze([
  "1.50.0",
  "1.51.0",
  "1.52.1",
]);

// Positive allowlists for Darwin mount classification (docs/format-spec.md).
// Unknown/unrecognized fstypes (even with the `local` flag), all FUSE variants
// (`fuse`, `fuse.sshfs`, `macfuse`, `osxfuse`, `fusefs`), `webdav`, `autofs`,
// `devfs`, `overlay`, and allowlisted local fstypes missing the `local` flag
// fail closed as `classification="unknown"` (`local_locks=false, persistent=false`).
const DARWIN_LOCAL_PERSISTENT_FSTYPES = new Set(["apfs", "hfs"]);
const DARWIN_VOLATILE_LOCAL_FSTYPES = new Set(["tmpfs", "ramfs"]);
const DARWIN_PERSISTENT_SHARED_FSTYPES = new Set([
  "nfs",
  "nfs4",
  "smbfs",
  "cifs",
  "afpfs",
]);

// Matches macOS `/sbin/mount` lines:
//   <device> on <mountpoint> (<fstype>, <flag1>, ...)
// Greedy mountpoint matching up to the final parenthesized attribute list handles
// spaces in device names (`map auto_home`) and spaces or parentheses in mountpoints.
const DARWIN_MOUNT_LINE_RE = /^(.+?) on (\/.*) \(([^()]+)\)$/;

function parseArgs(argv) {
  const options = {
    json: false,
    iterations: 1000,
    targetPath: os.tmpdir(),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      options.json = true;
    } else if (arg === "--iterations") {
      const next = argv[i + 1];
      if (next === undefined || !/^[1-9][0-9]*$/.test(next)) {
        throw new Error(`Invalid --iterations value: ${String(next)}`);
      }
      options.iterations = Number.parseInt(next, 10);
      i += 1;
    } else if (arg === "--path") {
      const next = argv[i + 1];
      if (next === undefined || next.length === 0) {
        throw new Error("Missing value for --path");
      }
      options.targetPath = next;
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node conformance/probes/node_macos_probe.mjs [--json] [--iterations N] [--path DIR]",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return options;
}

function parseSemverTuple(versionStr) {
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(String(versionStr).trim());
  if (!match) {
    return null;
  }
  return [
    Number.parseInt(match[1], 10),
    Number.parseInt(match[2], 10),
    Number.parseInt(match[3], 10),
  ];
}

function compareTuples(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) {
      return av < bv ? -1 : 1;
    }
  }
  return 0;
}

function round(value, digits = 3) {
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

function percentile(sortedValues, p) {
  if (sortedValues.length === 0) {
    return 0;
  }
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1),
  );
  return sortedValues[idx];
}

function resolveNearestExistingAncestor(inputPath) {
  let current = path.resolve(inputPath);
  while (true) {
    try {
      return fs.realpathSync(current);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        const parent = path.dirname(current);
        if (parent === current) {
          throw err;
        }
        current = parent;
        continue;
      }
      throw err;
    }
  }
}

export function parseDarwinMountLine(line) {
  const trimmed = line.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const match = DARWIN_MOUNT_LINE_RE.exec(trimmed);
  if (!match) {
    return null;
  }
  const device = match[1];
  const mountpoint = match[2];
  const rawAttrs = match[3]
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (rawAttrs.length === 0) {
    return null;
  }
  const fstype = rawAttrs[0].toLowerCase();
  const flags = rawAttrs.slice(1).map((flag) => flag.toLowerCase());
  return {
    device,
    mountpoint,
    fstype,
    flags,
    has_local_flag: flags.includes("local"),
  };
}

/**
 * Positive-allowlist Darwin mount classification.
 *
 * - Only allowlisted local disk fstypes (`apfs`, `hfs`) WITH the Darwin `local`
 *   flag yield `local_locks=true, persistent=true, classification="local-disk"`.
 * - Allowlisted volatile local fstypes (`tmpfs`, `ramfs`) WITH the `local` flag
 *   yield `local_locks=true, persistent=false, classification="volatile-local"`
 *   (refused for authoritative `wal` and `snapshot`; cache-only).
 * - Allowlisted persistent shared fstypes (`nfs`, `nfs4`, `smbfs`, `cifs`, `afpfs`)
 *   yield `local_locks=false, persistent=true, classification="persistent-shared"`
 *   (refused for `wal`; never treated as local persistent).
 * - Every unrecognized fstype (even with `local` flag), every FUSE variant
 *   (`fuse`, `fuse.sshfs`, `macfuse`, `osxfuse`, `fusefs`), `webdav`, `autofs`,
 *   `devfs`, `overlay`, allowlisted local fstypes missing `local`, and malformed
 *   entries fail closed with `local_locks=false, persistent=false, classification="unknown"`.
 */
export function classifyMount(entry) {
  if (
    !entry ||
    typeof entry.fstype !== "string" ||
    entry.fstype.trim().length === 0
  ) {
    return {
      fstype: "unknown",
      local_locks: false,
      persistent: false,
      classification: "unknown",
    };
  }

  const fstype = entry.fstype.trim().toLowerCase();
  const hasLocalFlag = entry.has_local_flag === true;

  if (DARWIN_LOCAL_PERSISTENT_FSTYPES.has(fstype) && hasLocalFlag) {
    return {
      fstype,
      local_locks: true,
      persistent: true,
      classification: "local-disk",
    };
  }

  if (DARWIN_VOLATILE_LOCAL_FSTYPES.has(fstype) && hasLocalFlag) {
    return {
      fstype,
      local_locks: true,
      persistent: false,
      classification: "volatile-local",
    };
  }

  if (DARWIN_PERSISTENT_SHARED_FSTYPES.has(fstype)) {
    return {
      fstype,
      local_locks: false,
      persistent: true,
      classification: "persistent-shared",
    };
  }

  return {
    fstype,
    local_locks: false,
    persistent: false,
    classification: "unknown",
  };
}

export const classifyMountEntry = classifyMount;

export function parseDarwinMountOutput(stdout) {
  const parsed = [];
  const unparsed = [];
  for (const rawLine of String(stdout).split(/\r?\n/)) {
    if (rawLine.trim().length === 0) {
      continue;
    }
    const entry = parseDarwinMountLine(rawLine);
    if (entry === null) {
      unparsed.push(rawLine);
    } else {
      parsed.push({
        ...entry,
        classification: classifyMount(entry),
      });
    }
  }
  return { parsed, unparsed };
}

function classificationSignature(c) {
  return `${c.fstype}|${c.local_locks}|${c.persistent}|${c.classification}`;
}

export class DarwinMountCache {
  constructor(deps = {}) {
    this.execMount =
      deps.execMount ??
      (() =>
        execFileSync("/sbin/mount", [], {
          encoding: "utf8",
          timeout: 5000,
          stdio: ["ignore", "pipe", "pipe"],
        }));
    this.statSync = deps.statSync ?? ((p) => fs.statSync(p));
    this.resolveAncestor =
      deps.resolveAncestor ?? ((p) => resolveNearestExistingAncestor(p));
    this.byDev = new Map();
    this.spawnCount = 0;
    this.lastEntries = [];
    this.lastUnparsedLines = [];
    this.lastConflictingDevs = [];
    this.lastRefreshFailedClosed = false;
    this.lastFailureReason = null;
  }

  refresh() {
    this.spawnCount += 1;
    // Clear any prior positive entries first so a failed or uncertain refresh
    // can never leave stale positive cache entries behind.
    this.byDev = new Map();
    this.lastEntries = [];
    this.lastUnparsedLines = [];
    this.lastConflictingDevs = [];
    this.lastRefreshFailedClosed = false;
    this.lastFailureReason = null;

    let stdout;
    try {
      stdout = this.execMount();
    } catch (err) {
      this.lastRefreshFailedClosed = true;
      this.lastFailureReason = `mount_exec_error:${err?.code ?? "unknown"}`;
      return false;
    }

    const { parsed, unparsed } = parseDarwinMountOutput(stdout);
    this.lastEntries = parsed;
    this.lastUnparsedLines = unparsed;

    // Fail closed on ANY unparsed/malformed line in /sbin/mount output;
    // do NOT populate the positive cache.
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

    const nextByDev = new Map();
    for (const entry of parsed) {
      try {
        const st = this.statSync(entry.mountpoint);
        const list = nextByDev.get(st.dev) ?? [];
        list.push({ ...entry, st_dev: st.dev });
        nextByDev.set(st.dev, list);
      } catch {
        // Ignore inaccessible or transient mount points (e.g. automount triggers);
        // target lookups fail closed if their own st_dev cannot be resolved.
      }
    }

    // Detect ambiguous/conflicting st_dev matches across distinct filesystem
    // classifications. Benign APFS firmlinked volume groups (/ and
    // /System/Volumes/Data) share one st_dev with identical classification;
    // conflicting classifications fail closed without populating the cache.
    const conflictingDevs = [];
    for (const [dev, entries] of nextByDev.entries()) {
      const signatures = new Set(
        entries.map((entry) => classificationSignature(entry.classification)),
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

  lookup(targetPath) {
    const ancestor = this.resolveAncestor(targetPath);
    const st = this.statSync(ancestor);
    let candidates = this.byDev.get(st.dev);
    if (!candidates) {
      const refreshed = this.refresh();
      candidates = refreshed ? this.byDev.get(st.dev) : undefined;
    }
    if (!candidates || candidates.length === 0) {
      return {
        resolved_ancestor: ancestor,
        st_dev: st.dev,
        mountpoint: null,
        device: null,
        fstype: "unknown",
        classification: "unknown",
        flags: [],
        local_locks: false,
        persistent: false,
        resolution_method: "unknown",
        fail_closed_reason: this.lastFailureReason ?? "st_dev_not_found",
      };
    }

    // All entries in `candidates` share an identical classification signature.
    // Prefer the longest matching mountpoint prefix for the same st_dev.
    let chosen = candidates[0];
    let bestLen = -1;
    for (const entry of candidates) {
      const mp = entry.mountpoint;
      const matchesPrefix =
        mp === "/" || ancestor === mp || ancestor.startsWith(`${mp}/`);
      if (matchesPrefix && mp.length > bestLen) {
        chosen = entry;
        bestLen = mp.length;
      }
    }

    return {
      resolved_ancestor: ancestor,
      st_dev: st.dev,
      mountpoint: chosen.mountpoint,
      device: chosen.device,
      fstype: chosen.classification.fstype,
      classification: chosen.classification.classification,
      flags: chosen.flags,
      local_locks: chosen.classification.local_locks,
      persistent: chosen.classification.persistent,
      resolution_method: "sbin_mount",
      fail_closed_reason: null,
    };
  }
}

export function buildLibuvSourceAudit(
  uvVersion = process.versions.uv,
  platform = process.platform,
) {
  const observed = String(uvVersion ?? "");
  const matchesAuditedBuild = AUDITED_LIBUV_VERSIONS.includes(observed);
  const appliesToCurrentPlatform = platform === "darwin";

  if (!matchesAuditedBuild) {
    return {
      live_syscall_fault_injection_performed: false,
      source_location:
        "deps/uv/src/unix/fs.c (uv__fs_fsync / uv__fs_work on __APPLE__)",
      audited_libuv_versions: [...AUDITED_LIBUV_VERSIONS],
      observed_libuv_version: observed,
      matches_audited_libuv_build: false,
      applies_to_current_platform: appliesToCurrentPlatform,
      audit_status: "unknown_unverified_build",
      fallback_chain: "unknown_unverified_build",
      checks_errno_before_fallback: "unknown_unverified_build",
      masks_initial_eio_if_fallback_succeeds: "unknown_unverified_build",
      darwin_eio_non_masking_source_conclusion: "unknown_unverified_build",
      probe_code_uses_flock_api: false,
      explanation:
        `Observed libuv ${observed || "<missing>"} is not in audited_libuv_versions ` +
        `[${AUDITED_LIBUV_VERSIONS.join(", ")}]. Source behavior is reported as ` +
        `"unknown_unverified_build" until deps/uv/src/unix/fs.c for this build is ` +
        "audited or verified with live syscall fault injection.",
    };
  }

  return {
    live_syscall_fault_injection_performed: false,
    source_location:
      "deps/uv/src/unix/fs.c (uv__fs_fsync / uv__fs_work on __APPLE__)",
    audited_libuv_versions: [...AUDITED_LIBUV_VERSIONS],
    observed_libuv_version: observed,
    matches_audited_libuv_build: true,
    applies_to_current_platform: appliesToCurrentPlatform,
    audit_status: "audited_build_no_errno_filtering",
    fallback_chain: [
      "fcntl(fd, F_FULLFSYNC /* 51 */)",
      "fcntl(fd, F_BARRIERFSYNC /* 85 */)",
      "fsync(fd)",
    ],
    checks_errno_before_fallback: false,
    masks_initial_eio_if_fallback_succeeds: true,
    darwin_eio_non_masking_source_conclusion:
      "not_satisfied_in_audited_libuv_source",
    probe_code_uses_flock_api: false,
    explanation:
      `Source audit of libuv ${observed} (deps/uv/src/unix/fs.c on __APPLE__) ` +
      "shows fcntl(fd, F_FULLFSYNC) falling through to fcntl(fd, F_BARRIERFSYNC) " +
      "and then fsync(fd) on ANY non-zero return without filtering errno to " +
      "{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}. This is a source-level conclusion " +
      "for audited builds, NOT a live fault-injection measurement.",
  };
}

function probeRuntimeAndSqlite() {
  const db = new DatabaseSync(":memory:");
  try {
    const row = db
      .prepare(
        "SELECT sqlite_version() AS version, sqlite_source_id() AS source_id",
      )
      .get();
    const compileRows = db.prepare("PRAGMA compile_options").all();
    const compileOptions = compileRows.map((r) => String(r.compile_options));
    const versionStr = String(row.version);
    const parsedTuple = parseSemverTuple(versionStr);
    const meetsFloor =
      parsedTuple !== null &&
      compareTuples(parsedTuple, MIN_SQLITE_VERSION) >= 0;

    return {
      node_version: process.versions.node,
      libuv_version: process.versions.uv,
      platform: process.platform,
      arch: process.arch,
      os_release: os.release(),
      sqlite_process_versions: process.versions.sqlite ?? null,
      sqlite_version: versionStr,
      sqlite_source_id: String(row.source_id),
      min_required_sqlite_version: MIN_SQLITE_VERSION.join("."),
      sqlite_meets_floor: meetsFloor,
      fts5_enabled: compileOptions.includes("ENABLE_FTS5"),
    };
  } finally {
    db.close();
  }
}

function probeStatfs(targetPath) {
  const ancestor = resolveNearestExistingAncestor(targetPath);
  const raw = fs.statfsSync(ancestor);
  const keys = Object.keys(raw).sort();
  const values = {};
  for (const key of keys) {
    const val = raw[key];
    values[key] = typeof val === "bigint" ? val.toString() : val;
  }
  const hasFFlags = keys.includes("flags") || keys.includes("f_flags");
  const hasMntLocal =
    keys.includes("mnt_local") || keys.includes("local") || hasFFlags;
  const hasFFstypename =
    keys.includes("fstypename") || keys.includes("f_fstypename");

  return {
    statfs_probed_path: ancestor,
    statfs_keys: keys,
    statfs_values: values,
    statfs_has_f_flags: hasFFlags,
    statfs_has_mnt_local: hasMntLocal,
    statfs_has_f_fstypename: hasFFstypename,
    statfs_exposes_darwin_mount_metadata: hasFFlags && hasFFstypename,
  };
}

function runSyntheticMountClassificationChecks() {
  const vectors = [
    {
      name: "apfs_local_allowlisted",
      line: "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)",
      expected: {
        fstype: "apfs",
        local_locks: true,
        persistent: true,
        classification: "local-disk",
      },
    },
    {
      name: "hfs_local_allowlisted",
      line: "/dev/disk4s1 on /Volumes/External Drive (1) (hfs, local, nodev, nosuid, journaled)",
      expected: {
        fstype: "hfs",
        local_locks: true,
        persistent: true,
        classification: "local-disk",
      },
    },
    {
      name: "apfs_without_local_fails_closed",
      line: "/dev/disk9s1 on /Volumes/NonLocalAPFS (apfs, nodev, nosuid)",
      expected: {
        fstype: "apfs",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "unclassifiedfs_with_local_fails_closed",
      line: "/dev/disk8s1 on /Volumes/Mystery (unclassifiedfs, local, nodev)",
      expected: {
        fstype: "unclassifiedfs",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "fuse_sshfs_with_local_fails_closed",
      line: "user@host:/srv on /Volumes/RemoteSSH (fuse.sshfs, local, nodev)",
      expected: {
        fstype: "fuse.sshfs",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "nfs_shared_persistent",
      line: "fileserver:/export/home on /Volumes/home (nfs, nodev, nosuid, automounted)",
      expected: {
        fstype: "nfs",
        local_locks: false,
        persistent: true,
        classification: "persistent-shared",
      },
    },
    {
      name: "smbfs_shared_persistent",
      line: "//user@nas/team share on /Volumes/team share (smbfs, nodev, nosuid)",
      expected: {
        fstype: "smbfs",
        local_locks: false,
        persistent: true,
        classification: "persistent-shared",
      },
    },
    {
      name: "webdav_fails_closed",
      line: "https://dav.example.test/files on /Volumes/WebDAV (webdav, nodev, nosuid)",
      expected: {
        fstype: "webdav",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "macfuse_denied_even_with_local_flag",
      line: "macfuse0 on /Volumes/Vault (macfuse, local, synchronous)",
      expected: {
        fstype: "macfuse",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "osxfuse_denied_even_with_local_flag",
      line: "osxfuse0 on /Volumes/Cloud (osxfuse, local, nodev)",
      expected: {
        fstype: "osxfuse",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "fusefs_denied",
      line: "fusefs0 on /Volumes/Fuse (fusefs, nodev, nosuid)",
      expected: {
        fstype: "fusefs",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "autofs_denied",
      line: "map auto_home on /System/Volumes/Data/home (autofs, automounted, nobrowse)",
      expected: {
        fstype: "autofs",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "devfs_with_local_fails_closed",
      line: "devfs on /dev (devfs, local, nobrowse)",
      expected: {
        fstype: "devfs",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "tmpfs_volatile_local",
      line: "tmpfs on /Volumes/Scratch (tmpfs, local, nodev, nosuid)",
      expected: {
        fstype: "tmpfs",
        local_locks: true,
        persistent: false,
        classification: "volatile-local",
      },
    },
    {
      name: "tmpfs_without_local_fails_closed",
      line: "tmpfs on /Volumes/RemoteScratch (tmpfs, nodev, nosuid)",
      expected: {
        fstype: "tmpfs",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
    {
      name: "malformed_line_fails_closed",
      line: "not a valid mount line",
      expected: {
        fstype: "unknown",
        local_locks: false,
        persistent: false,
        classification: "unknown",
      },
    },
  ];

  const results = [];
  let allPassed = true;
  for (const vec of vectors) {
    const parsed = parseDarwinMountLine(vec.line);
    const actual = classifyMount(parsed);
    const passed =
      actual.fstype === vec.expected.fstype &&
      actual.local_locks === vec.expected.local_locks &&
      actual.persistent === vec.expected.persistent &&
      actual.classification === vec.expected.classification;
    if (!passed) {
      allPassed = false;
    }
    results.push({
      name: vec.name,
      parsed_mountpoint: parsed ? parsed.mountpoint : null,
      actual,
      expected: vec.expected,
      passed,
    });
  }
  return { all_passed: allPassed, cases: results };
}

function runSyntheticMountCacheChecks() {
  const cases = [];

  // 1. Mixed valid + malformed /sbin/mount output MUST fail closed and NOT populate cache.
  {
    const stdout = [
      "/dev/disk3s5 on / (apfs, local, journaled)",
      "malformed garbage line without parenthesized attributes",
    ].join("\n");
    const cache = new DarwinMountCache({
      execMount: () => stdout,
      resolveAncestor: (p) => p,
      statSync: () => ({ dev: 1001 }),
    });
    const res = cache.lookup("/");
    const passed =
      cache.byDev.size === 0 &&
      cache.lastRefreshFailedClosed === true &&
      cache.lastUnparsedLines.length === 1 &&
      res.fstype === "unknown" &&
      res.classification === "unknown" &&
      res.local_locks === false &&
      res.persistent === false &&
      res.resolution_method === "unknown";
    cases.push({
      name: "mixed_valid_and_malformed_fails_closed_no_cache",
      cache_size: cache.byDev.size,
      unparsed_lines: cache.lastUnparsedLines.length,
      result: {
        fstype: res.fstype,
        classification: res.classification,
        local_locks: res.local_locks,
        persistent: res.persistent,
        resolution_method: res.resolution_method,
        fail_closed_reason: res.fail_closed_reason,
      },
      passed,
    });
  }

  // 2. Ambiguous conflicting st_dev entries (APFS vs NFS sharing one st_dev) MUST fail closed.
  {
    const stdout = [
      "/dev/disk3s5 on / (apfs, local, journaled)",
      "fileserver:/export on /Volumes/conflict (nfs, nodev, nosuid)",
    ].join("\n");
    const cache = new DarwinMountCache({
      execMount: () => stdout,
      resolveAncestor: (p) => p,
      statSync: () => ({ dev: 4242 }),
    });
    const res = cache.lookup("/");
    const passed =
      cache.byDev.size === 0 &&
      cache.lastRefreshFailedClosed === true &&
      cache.lastConflictingDevs.includes(4242) &&
      res.fstype === "unknown" &&
      res.classification === "unknown" &&
      res.local_locks === false &&
      res.persistent === false &&
      res.resolution_method === "unknown";
    cases.push({
      name: "ambiguous_conflicting_st_dev_apfs_vs_nfs_fails_closed",
      cache_size: cache.byDev.size,
      conflicting_devs: cache.lastConflictingDevs,
      result: {
        fstype: res.fstype,
        classification: res.classification,
        local_locks: res.local_locks,
        persistent: res.persistent,
        resolution_method: res.resolution_method,
        fail_closed_reason: res.fail_closed_reason,
      },
      passed,
    });
  }

  // 3. Ambiguous conflicting st_dev (APFS vs unclassifiedfs sharing one st_dev) MUST fail closed.
  {
    const stdout = [
      "/dev/disk3s5 on / (apfs, local, journaled)",
      "/dev/disk9s1 on /Volumes/mystery (unclassifiedfs, local)",
    ].join("\n");
    const cache = new DarwinMountCache({
      execMount: () => stdout,
      resolveAncestor: (p) => p,
      statSync: () => ({ dev: 5151 }),
    });
    const res = cache.lookup("/");
    const passed =
      cache.byDev.size === 0 &&
      cache.lastRefreshFailedClosed === true &&
      cache.lastConflictingDevs.includes(5151) &&
      res.local_locks === false &&
      res.persistent === false &&
      res.classification === "unknown" &&
      res.resolution_method === "unknown";
    cases.push({
      name: "ambiguous_conflicting_st_dev_apfs_vs_unknown_fails_closed",
      cache_size: cache.byDev.size,
      conflicting_devs: cache.lastConflictingDevs,
      result: {
        fstype: res.fstype,
        classification: res.classification,
        local_locks: res.local_locks,
        persistent: res.persistent,
        resolution_method: res.resolution_method,
        fail_closed_reason: res.fail_closed_reason,
      },
      passed,
    });
  }

  // 4. Benign APFS firmlinked volume group (/ and /System/Volumes/Data sharing st_dev with identical classification).
  {
    const stdout = [
      "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
      "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)",
    ].join("\n");
    const cache = new DarwinMountCache({
      execMount: () => stdout,
      resolveAncestor: (p) => p,
      statSync: () => ({ dev: 16777230 }),
    });
    const res = cache.lookup("/System/Volumes/Data/app/store");
    const passed =
      cache.byDev.size === 1 &&
      cache.lastRefreshFailedClosed === false &&
      res.fstype === "apfs" &&
      res.classification === "local-disk" &&
      res.local_locks === true &&
      res.persistent === true &&
      res.mountpoint === "/System/Volumes/Data" &&
      res.resolution_method === "sbin_mount";
    cases.push({
      name: "consistent_apfs_firmlink_shared_st_dev_resolves",
      cache_size: cache.byDev.size,
      result: {
        fstype: res.fstype,
        classification: res.classification,
        local_locks: res.local_locks,
        persistent: res.persistent,
        mountpoint: res.mountpoint,
        resolution_method: res.resolution_method,
      },
      passed,
    });
  }

  // 5. Cross-volume lookup: target on APFS (/) and temp baseline on HFS (/Volumes/TempHFS).
  {
    const stdout = [
      "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
      "/dev/disk4s1 on /Volumes/TempHFS (hfs, local, nodev, nosuid, journaled)",
    ].join("\n");
    const cache = new DarwinMountCache({
      execMount: () => stdout,
      resolveAncestor: (p) =>
        p.startsWith("/Volumes/TempHFS") ? "/Volumes/TempHFS/ro-dir" : "/",
      statSync: (p) =>
        p.startsWith("/Volumes/TempHFS") ? { dev: 200 } : { dev: 100 },
    });
    const targetRes = cache.lookup("/");
    const tempBaseline = cache.lookup("/Volumes/TempHFS");
    const roChild = cache.lookup("/Volumes/TempHFS/ro-dir/does-not-exist");
    const passed =
      cache.spawnCount === 1 &&
      targetRes.fstype === "apfs" &&
      tempBaseline.fstype === "hfs" &&
      roChild.fstype === tempBaseline.fstype &&
      roChild.st_dev === tempBaseline.st_dev &&
      roChild.classification === tempBaseline.classification &&
      targetRes.st_dev !== tempBaseline.st_dev;
    cases.push({
      name: "cross_volume_apfs_target_vs_hfs_temp_baseline",
      spawn_count: cache.spawnCount,
      target_fstype: targetRes.fstype,
      temp_baseline_fstype: tempBaseline.fstype,
      ro_child_fstype: roChild.fstype,
      passed,
    });
  }

  // 6. /sbin/mount execution failure MUST fail closed and leave cache empty.
  {
    const cache = new DarwinMountCache({
      execMount: () => {
        const err = new Error("spawn EACCES");
        err.code = "EACCES";
        throw err;
      },
      resolveAncestor: (p) => p,
      statSync: () => ({ dev: 1001 }),
    });
    const res = cache.lookup("/");
    const passed =
      cache.byDev.size === 0 &&
      cache.lastRefreshFailedClosed === true &&
      res.fstype === "unknown" &&
      res.classification === "unknown" &&
      res.local_locks === false &&
      res.persistent === false &&
      res.resolution_method === "unknown";
    cases.push({
      name: "mount_exec_error_fails_closed_no_cache",
      cache_size: cache.byDev.size,
      fail_closed_reason: res.fail_closed_reason,
      passed,
    });
  }

  return {
    all_passed: cases.every((c) => c.passed),
    cases,
  };
}

export function computeGateAssessment({
  platform,
  sqliteMeetsFloor,
  fsyncBasicMeasuredOk,
  mountProbePassed,
  syntheticSelfTestsPassed,
  sourceAudit,
}) {
  const failingChecks = [];
  if (!sqliteMeetsFloor) {
    failingChecks.push("sqlite_meets_floor");
  }
  if (!fsyncBasicMeasuredOk) {
    failingChecks.push("fsync_basic_measured");
  }
  if (!syntheticSelfTestsPassed) {
    failingChecks.push("synthetic_self_tests");
  }
  if (platform === "darwin" && !mountProbePassed) {
    failingChecks.push("darwin_mount_probe");
  }

  const allMeasuredBasicChecksPassed =
    sqliteMeetsFloor &&
    fsyncBasicMeasuredOk &&
    (platform !== "darwin" || mountProbePassed);

  if (failingChecks.length > 0) {
    return {
      all_measured_basic_checks_passed: allMeasuredBasicChecksPassed,
      mount_probe_passed: platform === "darwin" ? mountProbePassed : null,
      synthetic_self_tests_passed: syntheticSelfTestsPassed,
      live_eio_injection_gate_status: "pending_unmeasured",
      live_nfs_fuse_mount_coverage_status: "pending_unmeasured",
      d4_recommendation_ready: false,
      d4_recommendation_status: "blocked_probe_failure",
      failing_checks: failingChecks,
      d4_recommendation:
        `BLOCKED: Cannot recommend /sbin/mount adoption or D4 scope narrowing on this host; ` +
        `failing checks: [${failingChecks.join(", ")}].`,
    };
  }

  if (platform !== "darwin") {
    return {
      all_measured_basic_checks_passed: allMeasuredBasicChecksPassed,
      mount_probe_passed: null,
      synthetic_self_tests_passed: syntheticSelfTestsPassed,
      live_eio_injection_gate_status: "pending_unmeasured",
      live_nfs_fuse_mount_coverage_status: "pending_unmeasured",
      d4_recommendation_ready: false,
      d4_recommendation_status: "incomplete_non_darwin_host",
      failing_checks: [],
      d4_recommendation:
        `Synthetic self-tests and basic runtime checks passed on ${platform}, ` +
        "but live macOS /sbin/mount and Darwin fsync measurements require running on darwin.",
    };
  }

  if (!sourceAudit.matches_audited_libuv_build) {
    return {
      all_measured_basic_checks_passed: allMeasuredBasicChecksPassed,
      mount_probe_passed: mountProbePassed,
      synthetic_self_tests_passed: syntheticSelfTestsPassed,
      live_eio_injection_gate_status: "pending_unmeasured",
      live_nfs_fuse_mount_coverage_status: "pending_unmeasured",
      d4_recommendation_ready: false,
      d4_recommendation_status: "pending_unverified_libuv_build",
      failing_checks: [],
      d4_recommendation:
        `Measured /sbin/mount (cached per st_dev) and basic fsync checks passed, ` +
        `but observed libuv ${sourceAudit.observed_libuv_version} is outside ` +
        `audited_libuv_versions [${sourceAudit.audited_libuv_versions.join(", ")}] ` +
        `(unknown_unverified_build). Audit deps/uv/src/unix/fs.c or run live Darwin ` +
        "fault-injection tests before finalizing Open Decision D4.",
    };
  }

  return {
    all_measured_basic_checks_passed: allMeasuredBasicChecksPassed,
    mount_probe_passed: mountProbePassed,
    synthetic_self_tests_passed: syntheticSelfTestsPassed,
    live_eio_injection_gate_status: "pending_unmeasured",
    live_nfs_fuse_mount_coverage_status: "pending_unmeasured",
    d4_recommendation_ready: true,
    d4_recommendation_status: "conditional_d4_scope_narrowing_eligible",
    failing_checks: [],
    d4_recommendation:
      "Measured read-only /sbin/mount cached per st_dev and fail-closed synthetic " +
      "checks passed on this host (live NFS/FUSE mounts and syscall-level flock " +
      "auditing remain unmeasured). For audited libuv " +
      `${sourceAudit.observed_libuv_version}, source audit of deps/uv/src/unix/fs.c ` +
      "shows unconditional F_FULLFSYNC -> F_BARRIERFSYNC -> fsync fallback without " +
      "errno filtering (live EIO fault injection remains unmeasured). Under Open " +
      "Decision D4, either adopt explicit source-based narrowing of Node.js/macOS " +
      "authoritative durability support (defaulting to durability='cache' or " +
      "requiring explicit opt-in acknowledgment while preserving full authoritative " +
      "parity on Linux and on macOS via Python/Rust), or keep the Phase 3 " +
      "authoritative macOS gate pending until live Node 22/24 injected-EIO vs " +
      "{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY} file/dir tests and real NFS/FUSE " +
      "mount coverage are recorded.",
  };
}

function runSyntheticSourceAuditAndGatingChecks() {
  const cases = [];

  const audited = buildLibuvSourceAudit("1.52.1", "darwin");
  cases.push({
    name: "source_audit_matches_audited_libuv_1_52_1",
    observed_status: audited.audit_status,
    passed:
      audited.matches_audited_libuv_build === true &&
      audited.checks_errno_before_fallback === false &&
      audited.masks_initial_eio_if_fallback_succeeds === true &&
      audited.darwin_eio_non_masking_source_conclusion ===
        "not_satisfied_in_audited_libuv_source",
  });

  const unverified = buildLibuvSourceAudit("9.99.0", "darwin");
  cases.push({
    name: "source_audit_unverified_build_reports_unknown",
    observed_status: unverified.audit_status,
    passed:
      unverified.matches_audited_libuv_build === false &&
      unverified.audit_status === "unknown_unverified_build" &&
      unverified.fallback_chain === "unknown_unverified_build" &&
      unverified.checks_errno_before_fallback === "unknown_unverified_build" &&
      unverified.masks_initial_eio_if_fallback_succeeds ===
        "unknown_unverified_build" &&
      unverified.darwin_eio_non_masking_source_conclusion ===
        "unknown_unverified_build",
  });

  const blockedMount = computeGateAssessment({
    platform: "darwin",
    sqliteMeetsFloor: true,
    fsyncBasicMeasuredOk: true,
    mountProbePassed: false,
    syntheticSelfTestsPassed: true,
    sourceAudit: audited,
  });
  cases.push({
    name: "recommendation_blocked_when_mount_probe_fails",
    observed_status: blockedMount.d4_recommendation_status,
    passed:
      blockedMount.d4_recommendation_ready === false &&
      blockedMount.d4_recommendation_status === "blocked_probe_failure" &&
      blockedMount.failing_checks.includes("darwin_mount_probe"),
  });

  const blockedSynth = computeGateAssessment({
    platform: "darwin",
    sqliteMeetsFloor: true,
    fsyncBasicMeasuredOk: true,
    mountProbePassed: true,
    syntheticSelfTestsPassed: false,
    sourceAudit: audited,
  });
  cases.push({
    name: "recommendation_blocked_when_synthetic_checks_fail",
    observed_status: blockedSynth.d4_recommendation_status,
    passed:
      blockedSynth.d4_recommendation_ready === false &&
      blockedSynth.d4_recommendation_status === "blocked_probe_failure" &&
      blockedSynth.failing_checks.includes("synthetic_self_tests"),
  });

  const pendingBuild = computeGateAssessment({
    platform: "darwin",
    sqliteMeetsFloor: true,
    fsyncBasicMeasuredOk: true,
    mountProbePassed: true,
    syntheticSelfTestsPassed: true,
    sourceAudit: unverified,
  });
  cases.push({
    name: "recommendation_pending_when_libuv_build_unverified",
    observed_status: pendingBuild.d4_recommendation_status,
    passed:
      pendingBuild.d4_recommendation_ready === false &&
      pendingBuild.d4_recommendation_status ===
        "pending_unverified_libuv_build",
  });

  return {
    all_passed: cases.every((c) => c.passed),
    cases,
  };
}

function probeMountLookup(targetPath, iterations) {
  if (process.platform !== "darwin") {
    return {
      platform: process.platform,
      supported_on_platform: "darwin",
      note:
        "Linux implementations use /proc/self/mountinfo (matched via statx STATX_MNT_ID " +
        "or visible parent-ID mount topology) or statmount(2) with STATX_MNT_ID_UNIQUE " +
        "rather than /sbin/mount.",
    };
  }

  const cache = new DarwinMountCache();

  // Cold lookup: spawns `/sbin/mount` once and populates the per-st_dev cache
  // (failing closed without populating the cache if output is uncertain).
  const coldStart = performance.now();
  const coldResult = cache.lookup(targetPath);
  const coldMs = performance.now() - coldStart;

  // Warm cached lookups over `iterations` calls (only when cold refresh succeeded).
  let warmLatency;
  if (
    !cache.lastRefreshFailedClosed &&
    coldResult.resolution_method === "sbin_mount"
  ) {
    const warmSamplesUs = new Array(iterations);
    const warmBatchStart = performance.now();
    for (let i = 0; i < iterations; i += 1) {
      const t0 = performance.now();
      const res = cache.lookup(targetPath);
      const t1 = performance.now();
      warmSamplesUs[i] = (t1 - t0) * 1000;
      if (
        res.st_dev !== coldResult.st_dev ||
        res.fstype !== coldResult.fstype ||
        res.classification !== coldResult.classification ||
        res.local_locks !== coldResult.local_locks ||
        res.persistent !== coldResult.persistent
      ) {
        throw new Error("Inconsistent cached mount lookup result");
      }
    }
    const warmTotalMs = performance.now() - warmBatchStart;
    const sortedWarmUs = [...warmSamplesUs].sort((a, b) => a - b);
    warmLatency = {
      cold_spawn_ms: round(coldMs, 3),
      warm_iterations: iterations,
      warm_total_ms: round(warmTotalMs, 3),
      warm_mean_us: round((warmTotalMs * 1000) / iterations, 3),
      warm_p50_us: round(percentile(sortedWarmUs, 50), 3),
      warm_p95_us: round(percentile(sortedWarmUs, 95), 3),
      warm_max_us: round(sortedWarmUs[sortedWarmUs.length - 1] ?? 0, 3),
      speedup_cold_vs_warm_mean: round(
        (coldMs * 1000) / Math.max(0.001, (warmTotalMs * 1000) / iterations),
        1,
      ),
    };
  } else {
    warmLatency = {
      cold_spawn_ms: round(coldMs, 3),
      warm_iterations: 0,
      warm_skipped_reason:
        coldResult.fail_closed_reason ?? "cold_lookup_failed_closed",
    };
  }

  // Establish the temp-root volume baseline separately from target_volume so
  // cross-volume runs (e.g. `--path /` on APFS with TMPDIR on HFS) compare
  // the read-only temp fixture against its own temp-root baseline.
  const tempRoot = os.tmpdir();
  const tempBaseline = cache.lookup(tempRoot);

  // Read-only `0500` directory probe: verify zero writes and baseline parity
  // against temp_volume (NOT target_volume).
  const roProbeBase = fs.mkdtempSync(
    path.join(tempRoot, "fsqlite-mount-ro-"),
  );
  let roZeroFilesCreated = false;
  let roMatchedBaseline = false;
  let roLookup = null;
  try {
    fs.chmodSync(roProbeBase, 0o500);
    const missingChild = path.join(roProbeBase, "does-not-exist", "nested");
    roLookup = cache.lookup(missingChild);
    const entriesAfter = fs.readdirSync(roProbeBase);
    roZeroFilesCreated = entriesAfter.length === 0;
    roMatchedBaseline =
      tempBaseline.resolution_method === "sbin_mount" &&
      roLookup.resolution_method === "sbin_mount" &&
      roLookup.st_dev === tempBaseline.st_dev &&
      roLookup.fstype === tempBaseline.fstype &&
      roLookup.classification === tempBaseline.classification &&
      roLookup.local_locks === tempBaseline.local_locks &&
      roLookup.persistent === tempBaseline.persistent;
  } finally {
    fs.chmodSync(roProbeBase, 0o700);
    fs.rmSync(roProbeBase, { recursive: true, force: true });
  }

  const roCheckPassed = roZeroFilesCreated && roMatchedBaseline;

  return {
    platform: process.platform,
    command: "/sbin/mount",
    total_mounts_parsed: cache.lastEntries.length,
    unparsed_lines_count: cache.lastUnparsedLines.length,
    conflicting_st_dev_count: cache.lastConflictingDevs.length,
    refresh_failed_closed: cache.lastRefreshFailedClosed,
    refresh_failure_reason: cache.lastFailureReason,
    cached_st_dev_buckets: cache.byDev.size,
    spawn_count_total: cache.spawnCount,
    target_volume: {
      requested_path: targetPath,
      resolved_ancestor: coldResult.resolved_ancestor,
      fstype: coldResult.fstype,
      classification: coldResult.classification,
      local_locks: coldResult.local_locks,
      persistent: coldResult.persistent,
      mountpoint: coldResult.mountpoint,
      st_dev: coldResult.st_dev,
      has_local_flag: coldResult.flags.includes("local"),
      resolution_method: coldResult.resolution_method,
      fail_closed_reason: coldResult.fail_closed_reason,
    },
    temp_volume: {
      temp_root: tempRoot,
      resolved_ancestor: tempBaseline.resolved_ancestor,
      fstype: tempBaseline.fstype,
      classification: tempBaseline.classification,
      local_locks: tempBaseline.local_locks,
      persistent: tempBaseline.persistent,
      mountpoint: tempBaseline.mountpoint,
      st_dev: tempBaseline.st_dev,
      has_local_flag: tempBaseline.flags.includes("local"),
      resolution_method: tempBaseline.resolution_method,
      fail_closed_reason: tempBaseline.fail_closed_reason,
      same_volume_as_target: tempBaseline.st_dev === coldResult.st_dev,
    },
    latency: warmLatency,
    readonly_dir_probe: {
      ok: roCheckPassed,
      compared_against: "temp_volume",
      zero_files_created: roZeroFilesCreated,
      matched_temp_baseline: roMatchedBaseline,
      observed_st_dev: roLookup ? roLookup.st_dev : null,
      observed_fstype: roLookup ? roLookup.fstype : null,
      observed_classification: roLookup ? roLookup.classification : null,
      observed_resolution_method: roLookup ? roLookup.resolution_method : null,
    },
  };
}

function probeFsyncBehavior() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fsqlite-fsync-probe-"));
  const filePath = path.join(tmpDir, "payload.bin");
  const payload = Buffer.alloc(4096, 0x5a);
  const oDirectory = fs.constants.O_DIRECTORY ?? 0;
  const oNoFollow = fs.constants.O_NOFOLLOW ?? 0;

  try {
    // 1. Regular file RW fsync (5 samples).
    const rwLatenciesMs = [];
    const rwFd = fs.openSync(
      filePath,
      fs.constants.O_CREAT | fs.constants.O_RDWR | fs.constants.O_EXCL,
      0o600,
    );
    let rwOk = false;
    let rwError = null;
    try {
      for (let i = 0; i < 5; i += 1) {
        fs.writeSync(rwFd, payload, 0, payload.length, 0);
        const t0 = performance.now();
        fs.fsyncSync(rwFd);
        rwLatenciesMs.push(round(performance.now() - t0, 3));
      }
      rwOk = true;
    } catch (err) {
      rwError = { code: err?.code ?? null, message: String(err) };
    } finally {
      fs.closeSync(rwFd);
    }

    // 2. Regular file O_RDONLY | O_NOFOLLOW fsync (CasBlobs EEXIST dedup barrier).
    let roFileOk = false;
    let roFileLatencyMs = null;
    let roFileError = null;
    const roFd = fs.openSync(filePath, fs.constants.O_RDONLY | oNoFollow);
    try {
      const t0 = performance.now();
      fs.fsyncSync(roFd);
      roFileLatencyMs = round(performance.now() - t0, 3);
      roFileOk = true;
    } catch (err) {
      roFileError = { code: err?.code ?? null, message: String(err) };
    } finally {
      fs.closeSync(roFd);
    }

    // 3. Directory fd (O_RDONLY | O_DIRECTORY) fsync.
    let dirOk = false;
    const dirLatenciesMs = [];
    let dirError = null;
    const dirFd = fs.openSync(tmpDir, fs.constants.O_RDONLY | oDirectory);
    try {
      for (let i = 0; i < 5; i += 1) {
        const t0 = performance.now();
        fs.fsyncSync(dirFd);
        dirLatenciesMs.push(round(performance.now() - t0, 3));
      }
      dirOk = true;
    } catch (err) {
      dirError = { code: err?.code ?? null, message: String(err) };
    } finally {
      fs.closeSync(dirFd);
    }

    // 4. Invalid fd EBADF propagation check (using the now-closed dirFd).
    let ebadfPropagated = false;
    let ebadfObservedCode = null;
    try {
      fs.fsyncSync(dirFd);
    } catch (err) {
      ebadfObservedCode = err?.code ?? null;
      ebadfPropagated = ebadfObservedCode === "EBADF";
    }

    const rawFcntlExposed =
      typeof fs.fcntl === "function" || typeof fs.fcntlSync === "function";

    return {
      o_directory_constant: oDirectory,
      o_nofollow_constant: oNoFollow,
      node_stdlib_exposes_raw_fcntl: rawFcntlExposed,
      fsync_regular_file_rw: {
        ok: rwOk,
        latencies_ms: rwLatenciesMs,
        median_ms: round(
          percentile(
            [...rwLatenciesMs].sort((a, b) => a - b),
            50,
          ),
          3,
        ),
        error: rwError,
      },
      fsync_regular_file_ro: {
        ok: roFileOk,
        latency_ms: roFileLatencyMs,
        error: roFileError,
      },
      fsync_directory_ro: {
        ok: dirOk,
        flags_used: "O_RDONLY | O_DIRECTORY",
        latencies_ms: dirLatenciesMs,
        median_ms: round(
          percentile(
            [...dirLatenciesMs].sort((a, b) => a - b),
            50,
          ),
          3,
        ),
        error: dirError,
      },
      fsync_ebadf_propagated: ebadfPropagated,
      fsync_ebadf_observed_code: ebadfObservedCode,
      // Explicitly mark live fault-injection and syscall-audit checks as unmeasured.
      injected_eio_fallback_measured: false,
      injected_allowed_fallbacks_measured: false,
      flock_syscall_audit_measured: false,
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function buildReport(options) {
  const runtime = probeRuntimeAndSqlite();
  const statfs = probeStatfs(options.targetPath);
  const mount = probeMountLookup(options.targetPath, options.iterations);
  const fsync = probeFsyncBehavior();

  const mountClassificationChecks = runSyntheticMountClassificationChecks();
  const mountCacheChecks = runSyntheticMountCacheChecks();
  const sourceAuditAndGatingChecks = runSyntheticSourceAuditAndGatingChecks();

  const syntheticChecks = {
    all_passed:
      mountClassificationChecks.all_passed &&
      mountCacheChecks.all_passed &&
      sourceAuditAndGatingChecks.all_passed,
    mount_classification: mountClassificationChecks,
    mount_cache_fail_closed: mountCacheChecks,
    source_audit_and_gating: sourceAuditAndGatingChecks,
  };

  const sourceAudit = buildLibuvSourceAudit(
    runtime.libuv_version,
    runtime.platform,
  );

  const mountProbePassed =
    process.platform === "darwin"
      ? mount.unparsed_lines_count === 0 &&
        mount.conflicting_st_dev_count === 0 &&
        mount.refresh_failed_closed === false &&
        mount.spawn_count_total === 1 &&
        mount.target_volume.resolution_method === "sbin_mount" &&
        mount.temp_volume.resolution_method === "sbin_mount" &&
        mount.readonly_dir_probe.ok === true
      : false;

  const fsyncBasicMeasuredOk =
    fsync.fsync_regular_file_rw.ok &&
    fsync.fsync_regular_file_ro.ok &&
    fsync.fsync_directory_ro.ok &&
    fsync.fsync_ebadf_propagated;

  const gateAssessment = computeGateAssessment({
    platform: runtime.platform,
    sqliteMeetsFloor: runtime.sqlite_meets_floor,
    fsyncBasicMeasuredOk,
    mountProbePassed,
    syntheticSelfTestsPassed: syntheticChecks.all_passed,
    sourceAudit,
  });

  const measured = {
    ...runtime,
    ...statfs,
    ...fsync,
    mount,
  };

  return {
    probe: "fsqlite-node-macos-a17-d4",
    format_version: "f2.0",
    measured,
    synthetic_checks: syntheticChecks,
    source_audit: sourceAudit,
    gate_assessment: gateAssessment,
  };
}

function formatHumanSummary(report) {
  const m = report.measured;
  const s = report.source_audit;
  const g = report.gate_assessment;
  const lines = [];

  lines.push("fsqlite Node/macOS Feasibility Probe (A17 & A18 / Open Decision D4)");
  lines.push("===================================================================");
  lines.push("");
  lines.push("[Measured Runtime Results]");
  lines.push(
    `  Runtime: Node ${m.node_version}, libuv ${m.libuv_version}, ` +
      `${m.platform}/${m.arch} (OS ${m.os_release})`,
  );
  lines.push(
    `  node:sqlite: SQLite ${m.sqlite_version} ` +
      `(floor >= ${m.min_required_sqlite_version}: ` +
      `${m.sqlite_meets_floor ? "PASS" : "FAIL"}, FTS5=${m.fts5_enabled})`,
  );
  lines.push(
    `  fs.statfsSync keys: [${m.statfs_keys.join(", ")}] ` +
      `(has_f_flags=${m.statfs_has_f_flags}, has_f_fstypename=${m.statfs_has_f_fstypename})`,
  );
  if (m.mount.target_volume) {
    const tv = m.mount.target_volume;
    const tmpv = m.mount.temp_volume;
    lines.push(
      `  /sbin/mount: parsed=${m.mount.total_mounts_parsed}, ` +
        `unparsed=${m.mount.unparsed_lines_count}, ` +
        `conflicting_st_dev=${m.mount.conflicting_st_dev_count}, ` +
        `spawns=${m.mount.spawn_count_total}`,
    );
    lines.push(
      `  target_volume: ${tv.fstype} [${tv.classification}] ` +
        `(local_locks=${tv.local_locks}, persistent=${tv.persistent}, ` +
        `st_dev=${tv.st_dev}, method=${tv.resolution_method})`,
    );
    lines.push(
      `  temp_volume:   ${tmpv.fstype} [${tmpv.classification}] ` +
        `(local_locks=${tmpv.local_locks}, persistent=${tmpv.persistent}, ` +
        `st_dev=${tmpv.st_dev}, same_as_target=${tmpv.same_volume_as_target})`,
    );
    if (m.mount.latency.warm_iterations > 0) {
      lines.push(
        `  latency: cold=${m.mount.latency.cold_spawn_ms} ms, ` +
          `warm (${m.mount.latency.warm_iterations}x) mean=${m.mount.latency.warm_mean_us} us, ` +
          `p50=${m.mount.latency.warm_p50_us} us, p95=${m.mount.latency.warm_p95_us} us ` +
          `(${m.mount.latency.speedup_cold_vs_warm_mean}x speedup)`,
      );
    } else {
      lines.push(
        `  latency: cold=${m.mount.latency.cold_spawn_ms} ms ` +
          `(warm skipped: ${m.mount.latency.warm_skipped_reason})`,
      );
    }
    lines.push(
      `  readonly 0500 dir probe (vs temp_volume): ok=${m.mount.readonly_dir_probe.ok} ` +
        `(zero_files_created=${m.mount.readonly_dir_probe.zero_files_created}, ` +
        `matched_temp_baseline=${m.mount.readonly_dir_probe.matched_temp_baseline})`,
    );
  } else {
    lines.push(`  Mount lookup: ${m.mount.note}`);
  }
  lines.push(
    `  fs.fsyncSync: file_rw=${m.fsync_regular_file_rw.ok} ` +
      `(median ${m.fsync_regular_file_rw.median_ms} ms), ` +
      `file_ro=${m.fsync_regular_file_ro.ok} ` +
      `(${m.fsync_regular_file_ro.latency_ms} ms), ` +
      `dir_ro=${m.fsync_directory_ro.ok} ` +
      `(median ${m.fsync_directory_ro.median_ms} ms), ` +
      `ebadf=${m.fsync_ebadf_propagated}, ` +
      `raw_fcntl=${m.node_stdlib_exposes_raw_fcntl}`,
  );
  lines.push(
    `  unmeasured live checks: injected_eio_fallback=${m.injected_eio_fallback_measured}, ` +
      `injected_allowed_fallbacks=${m.injected_allowed_fallbacks_measured}, ` +
      `flock_syscall_audit=${m.flock_syscall_audit_measured}`,
  );

  lines.push("");
  lines.push("[Synthetic Self-Tests]");
  lines.push(
    `  all_passed=${report.synthetic_checks.all_passed} ` +
      `(classification=${report.synthetic_checks.mount_classification.cases.length}, ` +
      `cache_fail_closed=${report.synthetic_checks.mount_cache_fail_closed.cases.length}, ` +
      `source_audit_and_gating=${report.synthetic_checks.source_audit_and_gating.cases.length})`,
  );

  lines.push("");
  lines.push("[Source Audit (NOT a Live Syscall Fault-Injection Measurement)]");
  lines.push(
    `  libuv=${s.observed_libuv_version} ` +
      `(audited=[${s.audited_libuv_versions.join(", ")}], ` +
      `matches_audited_build=${s.matches_audited_libuv_build}, ` +
      `status=${s.audit_status})`,
  );
  lines.push(
    `  darwin_eio_non_masking_source_conclusion=${s.darwin_eio_non_masking_source_conclusion}`,
  );

  lines.push("");
  lines.push("[Gate Assessment]");
  lines.push(
    `  status=${g.d4_recommendation_status}, ready=${g.d4_recommendation_ready}`,
  );
  lines.push(`  D4 recommendation: ${g.d4_recommendation}`);
  return lines.join("\n");
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  const report = buildReport(options);
  if (options.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatHumanSummary(report));
  }
  if (
    !report.synthetic_checks.all_passed ||
    report.gate_assessment.d4_recommendation_status === "blocked_probe_failure"
  ) {
    process.exitCode = 1;
  }
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) ===
    path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  main();
}
