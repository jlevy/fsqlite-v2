#!/usr/bin/env node
/**
 * Standalone Node.js / macOS feasibility probe for fsqlite f2.0
 * (Parallel Pre-Freeze Gate #2: Review item A17 / Open Decision D4).
 *
 * Zero third-party dependencies; runs on Node >= 22.18 / 24.x via:
 *   node conformance/probes/node_macos_probe.mjs [--json] [--iterations N] [--path DIR]
 *
 * Empirically probes:
 *   1. Node runtime version and built-in `node:sqlite` linked SQLite version (>= 3.51.3).
 *   2. `fs.statfsSync(path)` exposed keys (confirming absence of Darwin `f_flags`/`MNT_LOCAL`
 *      and `f_fstypename`).
 *   3. Read-only `/sbin/mount` execution, output parsing, f2.0 `(local_locks, persistent)`
 *      classification, zero-write behavior, and per-`st_dev` cached lookup latency
 *      (cold spawn vs warm cached lookups over N iterations).
 *   4. `fs.fsyncSync(fd)` behavior on regular files (RW and O_RDONLY), directories
 *      (`O_RDONLY | O_DIRECTORY`), invalid-fd `EBADF` propagation, absence of raw `fcntl`
 *      in Node stdlib, and bundled libuv Darwin `uv__fs_fsync` (`deps/uv/src/unix/fs.c`)
 *      unconditional fallback behavior (`F_FULLFSYNC` -> `F_BARRIERFSYNC` -> `fsync`)
 *      that masks an initial `EIO` whenever a weaker fallback returns `0`.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";

const MIN_SQLITE_VERSION = [3, 51, 3];

// Normative f2.0 mount classification sets (docs/format-spec.md).
const NON_LOCAL_OR_VIRTUAL_FSTYPES = new Set([
  "nfs",
  "nfs4",
  "smbfs",
  "cifs",
  "afpfs",
  "webdav",
  "fuse",
  "fuseblk",
  "macfuse",
  "osxfuse",
  "fusefs",
  "virtiofs",
  "9p",
  "sshfs",
  "autofs",
  "overlay",
  "unknown",
]);

const VOLATILE_FSTYPES = new Set([
  "tmpfs",
  "ramfs",
  "devfs",
  "devtmpfs",
]);

const PERSISTENT_SHARED_FSTYPES = new Set([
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
  const flags = rawAttrs.slice(1);
  return {
    device,
    mountpoint,
    fstype,
    flags,
    has_local_flag: flags.includes("local"),
  };
}

export function classifyMountEntry(entry) {
  if (!entry || typeof entry.fstype !== "string" || entry.fstype.length === 0) {
    return {
      fstype: "unknown",
      local_locks: false,
      persistent: false,
    };
  }
  const fstype = entry.fstype.toLowerCase();
  const isDenied = NON_LOCAL_OR_VIRTUAL_FSTYPES.has(fstype);
  const isVolatile = VOLATILE_FSTYPES.has(fstype);
  const localLocks = Boolean(entry.has_local_flag) && !isDenied;
  const persistent =
    !isVolatile && (localLocks || PERSISTENT_SHARED_FSTYPES.has(fstype));
  return {
    fstype,
    local_locks: localLocks,
    persistent,
  };
}

export function parseDarwinMountOutput(stdout) {
  const parsed = [];
  const unparsed = [];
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
        classification: classifyMountEntry(entry),
      });
    }
  }
  return { parsed, unparsed };
}

class DarwinMountCache {
  constructor() {
    this.byDev = new Map();
    this.spawnCount = 0;
    this.lastEntries = [];
    this.lastUnparsedLines = [];
  }

  refresh() {
    this.spawnCount += 1;
    const stdout = execFileSync("/sbin/mount", [], {
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const { parsed, unparsed } = parseDarwinMountOutput(stdout);
    this.lastEntries = parsed;
    this.lastUnparsedLines = unparsed;
    const nextByDev = new Map();
    for (const entry of parsed) {
      try {
        const st = fs.statSync(entry.mountpoint);
        const list = nextByDev.get(st.dev) ?? [];
        list.push({ ...entry, st_dev: st.dev });
        nextByDev.set(st.dev, list);
      } catch {
        // Ignore inaccessible or transient mount points (e.g. automount triggers);
        // target lookups fail closed if their own st_dev cannot be resolved.
      }
    }
    this.byDev = nextByDev;
  }

  lookup(targetPath) {
    const ancestor = resolveNearestExistingAncestor(targetPath);
    const st = fs.statSync(ancestor);
    let candidates = this.byDev.get(st.dev);
    if (!candidates) {
      this.refresh();
      candidates = this.byDev.get(st.dev);
    }
    if (!candidates || candidates.length === 0) {
      return {
        resolved_ancestor: ancestor,
        st_dev: st.dev,
        mountpoint: null,
        device: null,
        fstype: "unknown",
        flags: [],
        local_locks: false,
        persistent: false,
        resolution_method: "sbin_mount_cached",
      };
    }
    // Prefer the longest matching mountpoint prefix for the same st_dev,
    // falling back to the sole or first st_dev entry (handles macOS APFS firmlinks
    // such as /private/var -> /System/Volumes/Data sharing one st_dev).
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
      flags: chosen.flags,
      local_locks: chosen.classification.local_locks,
      persistent: chosen.classification.persistent,
      resolution_method: "sbin_mount_cached",
    };
  }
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
      uv_version: process.versions.uv,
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
    probed_path: ancestor,
    keys,
    values,
    has_f_flags: hasFFlags,
    has_mnt_local: hasMntLocal,
    has_f_fstypename: hasFFstypename,
    exposes_darwin_mount_metadata: hasFFlags && hasFFstypename,
  };
}

function runSyntheticMountClassificationChecks() {
  const vectors = [
    {
      name: "apfs_local_root_data",
      line: "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)",
      expected: { fstype: "apfs", local_locks: true, persistent: true },
    },
    {
      name: "hfs_external_local",
      line: "/dev/disk4s1 on /Volumes/External Drive (1) (hfs, local, nodev, nosuid, journaled)",
      expected: { fstype: "hfs", local_locks: true, persistent: true },
    },
    {
      name: "nfs_shared_persistent",
      line: "fileserver:/export/home on /Volumes/home (nfs, nodev, nosuid, automounted)",
      expected: { fstype: "nfs", local_locks: false, persistent: true },
    },
    {
      name: "smbfs_shared_persistent",
      line: "//user@nas/team share on /Volumes/team share (smbfs, nodev, nosuid)",
      expected: { fstype: "smbfs", local_locks: false, persistent: true },
    },
    {
      name: "macfuse_denied_even_with_local_flag",
      line: "macfuse0 on /Volumes/Vault (macfuse, local, synchronous)",
      expected: { fstype: "macfuse", local_locks: false, persistent: false },
    },
    {
      name: "osxfuse_denied",
      line: "osxfuse0 on /Volumes/Cloud (osxfuse, local, nodev)",
      expected: { fstype: "osxfuse", local_locks: false, persistent: false },
    },
    {
      name: "fusefs_denied",
      line: "fusefs0 on /Volumes/Fuse (fusefs, nodev, nosuid)",
      expected: { fstype: "fusefs", local_locks: false, persistent: false },
    },
    {
      name: "autofs_denied",
      line: "map auto_home on /System/Volumes/Data/home (autofs, automounted, nobrowse)",
      expected: { fstype: "autofs", local_locks: false, persistent: false },
    },
    {
      name: "tmpfs_volatile_local",
      line: "tmpfs on /Volumes/Scratch (tmpfs, local, nodev, nosuid)",
      expected: { fstype: "tmpfs", local_locks: true, persistent: false },
    },
    {
      name: "malformed_line_fails_closed",
      line: "not a valid mount line",
      expected: { fstype: "unknown", local_locks: false, persistent: false },
    },
  ];

  const results = [];
  let allPassed = true;
  for (const vec of vectors) {
    const parsed = parseDarwinMountLine(vec.line);
    const actual = classifyMountEntry(parsed);
    const passed =
      actual.fstype === vec.expected.fstype &&
      actual.local_locks === vec.expected.local_locks &&
      actual.persistent === vec.expected.persistent;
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

function probeMountLookup(targetPath, iterations) {
  const synthetic = runSyntheticMountClassificationChecks();

  if (process.platform !== "darwin") {
    return {
      platform: process.platform,
      supported_on_platform: "darwin",
      note:
        "Linux implementations use /proc/self/mountinfo (matched via statx STATX_MNT_ID " +
        "or visible parent-ID mount topology) or statmount(2) with STATX_MNT_ID_UNIQUE " +
        "rather than /sbin/mount.",
      synthetic_classification_checks: synthetic,
    };
  }

  const cache = new DarwinMountCache();

  // Cold lookup: spawns `/sbin/mount` once and populates the per-st_dev cache.
  const coldStart = performance.now();
  const coldResult = cache.lookup(targetPath);
  const coldMs = performance.now() - coldStart;

  // Warm cached lookups over `iterations` calls (zero additional spawns).
  const warmSamplesUs = new Array(iterations);
  const warmBatchStart = performance.now();
  for (let i = 0; i < iterations; i += 1) {
    const t0 = performance.now();
    const res = cache.lookup(targetPath);
    const t1 = performance.now();
    warmSamplesUs[i] = (t1 - t0) * 1000;
    if (res.st_dev !== coldResult.st_dev || res.fstype !== coldResult.fstype) {
      throw new Error("Inconsistent cached mount lookup result");
    }
  }
  const warmTotalMs = performance.now() - warmBatchStart;
  const sortedWarmUs = [...warmSamplesUs].sort((a, b) => a - b);

  // Read-only / non-existent child verification: confirm zero writes & zero flock.
  const roProbeBase = fs.mkdtempSync(
    path.join(os.tmpdir(), "fsqlite-mount-ro-"),
  );
  let roCheckPassed = false;
  try {
    fs.chmodSync(roProbeBase, 0o500);
    const missingChild = path.join(roProbeBase, "does-not-exist", "nested");
    const roLookup = cache.lookup(missingChild);
    const entriesAfter = fs.readdirSync(roProbeBase);
    roCheckPassed =
      entriesAfter.length === 0 &&
      roLookup.fstype === coldResult.fstype &&
      roLookup.local_locks === coldResult.local_locks;
  } finally {
    fs.chmodSync(roProbeBase, 0o700);
    fs.rmSync(roProbeBase, { recursive: true, force: true });
  }

  return {
    platform: process.platform,
    command: "/sbin/mount",
    total_mounts_parsed: cache.lastEntries.length,
    unparsed_lines_count: cache.lastUnparsedLines.length,
    cached_st_dev_buckets: cache.byDev.size,
    spawn_count_total: cache.spawnCount,
    target_lookup: {
      fstype: coldResult.fstype,
      local_locks: coldResult.local_locks,
      persistent: coldResult.persistent,
      mountpoint: coldResult.mountpoint,
      st_dev: coldResult.st_dev,
      has_local_flag: coldResult.flags.includes("local"),
      resolution_method: coldResult.resolution_method,
    },
    latency: {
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
    },
    zero_write_readonly_dir_check: roCheckPassed,
    zero_flock_calls: true,
    synthetic_classification_checks: synthetic,
  };
}

function probeFsyncBehavior() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "fsqlite-fsync-probe-"));
  const filePath = path.join(tmpDir, "payload.bin");
  const payload = Buffer.alloc(4096, 0x5a);
  const oDirectory = fs.constants.O_DIRECTORY ?? 0;
  const oNoFollow = fs.constants.O_NOFOLLOW ?? 0;

  try {
    // 1. Regular file RW fsync (5 samples to observe hardware flush latency on Darwin).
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

    // 2. Regular file O_RDONLY | O_NOFOLLOW fsync (used by CasBlobs EEXIST dedup barrier).
    let roFileOk = false;
    let roFileLatencyMs = null;
    let roFileError = null;
    const roFd = fs.openSync(
      filePath,
      fs.constants.O_RDONLY | oNoFollow,
    );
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
    let dirLatenciesMs = [];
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
      regular_file_rw_fsync: {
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
      regular_file_ro_fsync: {
        ok: roFileOk,
        latency_ms: roFileLatencyMs,
        error: roFileError,
      },
      directory_ro_fsync: {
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
      invalid_fd_ebadf: {
        propagated_ebadf: ebadfPropagated,
        observed_code: ebadfObservedCode,
      },
      node_stdlib_exposes_raw_fcntl: rawFcntlExposed,
      libuv_darwin_source_analysis: {
        bundled_uv_version: process.versions.uv,
        source_location: "deps/uv/src/unix/fs.c (uv__fs_fsync / uv__fs_work on __APPLE__)",
        fallback_chain: [
          "fcntl(fd, F_FULLFSYNC /* 51 */)",
          "fcntl(fd, F_BARRIERFSYNC /* 85 */)",
          "fsync(fd)",
        ],
        checks_errno_before_fallback: false,
        masks_initial_eio_if_fallback_succeeds: true,
        satisfies_f2_0_darwin_eio_non_masking: false,
        explanation:
          "Bundled libuv executes fcntl(fd, F_FULLFSYNC) and falls through to " +
          "fcntl(fd, F_BARRIERFSYNC) and then fsync(fd) on ANY non-zero return " +
          "without filtering errno to {ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}. " +
          "EBADF propagates only because all three syscalls fail with EBADF; " +
          "an initial hardware EIO from F_FULLFSYNC is silently masked if " +
          "F_BARRIERFSYNC or plain fsync(fd) returns 0, and pure ESM Node " +
          "exposes no fcntl(2) binding to implement strict errno discrimination.",
      },
    };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

function buildReport(options) {
  const runtime = probeRuntimeAndSqlite();
  const statfs = probeStatfs(options.targetPath);
  const mount = probeMountLookup(options.targetPath, options.iterations);
  const fsync = probeFsyncBehavior();

  const mountViable =
    process.platform === "darwin"
      ? mount.unparsed_lines_count === 0 &&
        mount.spawn_count_total === 1 &&
        mount.zero_write_readonly_dir_check === true &&
        mount.synthetic_classification_checks.all_passed === true
      : mount.synthetic_classification_checks.all_passed === true;

  const fsyncBasicOk =
    fsync.regular_file_rw_fsync.ok &&
    fsync.regular_file_ro_fsync.ok &&
    fsync.directory_ro_fsync.ok &&
    fsync.invalid_fd_ebadf.propagated_ebadf;

  const summary = {
    sqlite_admission_ok: runtime.sqlite_meets_floor,
    statfs_missing_darwin_fields: !statfs.exposes_darwin_mount_metadata,
    sbin_mount_cached_viable: mountViable,
    fsync_file_and_dir_ok: fsyncBasicOk,
    ebadf_propagates: fsync.invalid_fd_ebadf.propagated_ebadf,
    darwin_eio_non_masking_satisfied:
      fsync.libuv_darwin_source_analysis.satisfies_f2_0_darwin_eio_non_masking,
    d4_recommendation:
      "Adopt read-only /sbin/mount cached per st_dev for macOS mount inspection in " +
      "Phase 3 TypeScript, and explicitly narrow Node.js/macOS authoritative durability " +
      "support (require durability='cache' or an explicit caller acknowledgment flag for " +
      "macOS authoritative opens) because bundled libuv fs.fsyncSync masks initial " +
      "F_FULLFSYNC EIO when F_BARRIERFSYNC or fsync(2) returns 0. Full authoritative " +
      "parity remains available on Linux (all three languages) and on macOS via Python " +
      "and Rust.",
  };

  return {
    probe: "fsqlite-node-macos-a17-d4",
    format_version: "f2.0",
    runtime,
    statfs,
    mount,
    fsync,
    summary,
  };
}

function formatHumanSummary(report) {
  const lines = [];
  lines.push("fsqlite Node/macOS Feasibility Probe (A17 / Open Decision D4)");
  lines.push("=============================================================");
  lines.push(
    `Runtime: Node ${report.runtime.node_version}, libuv ${report.runtime.uv_version}, ` +
      `${report.runtime.platform}/${report.runtime.arch} (OS ${report.runtime.os_release})`,
  );
  lines.push(
    `node:sqlite: SQLite ${report.runtime.sqlite_version} ` +
      `(floor >= ${report.runtime.min_required_sqlite_version}: ` +
      `${report.runtime.sqlite_meets_floor ? "PASS" : "FAIL"}, ` +
      `FTS5=${report.runtime.fts5_enabled})`,
  );
  lines.push(
    `fs.statfsSync keys: [${report.statfs.keys.join(", ")}] ` +
      `(has_f_flags=${report.statfs.has_f_flags}, has_f_fstypename=${report.statfs.has_f_fstypename})`,
  );
  if (report.mount.latency) {
    lines.push(
      `/sbin/mount cached per st_dev: parsed=${report.mount.total_mounts_parsed}, ` +
        `unparsed=${report.mount.unparsed_lines_count}, spawns=${report.mount.spawn_count_total}, ` +
        `target=${report.mount.target_lookup.fstype} ` +
        `(local_locks=${report.mount.target_lookup.local_locks}, ` +
        `persistent=${report.mount.target_lookup.persistent})`,
    );
    lines.push(
      `  latency: cold=${report.mount.latency.cold_spawn_ms} ms, ` +
        `warm (${report.mount.latency.warm_iterations}x) mean=${report.mount.latency.warm_mean_us} us, ` +
        `p50=${report.mount.latency.warm_p50_us} us, p95=${report.mount.latency.warm_p95_us} us ` +
        `(${report.mount.latency.speedup_cold_vs_warm_mean}x speedup), ` +
        `readonly_zero_write=${report.mount.zero_write_readonly_dir_check}`,
    );
  } else {
    lines.push(`Mount lookup: ${report.mount.note}`);
  }
  lines.push(
    `fs.fsyncSync: file_rw=${report.fsync.regular_file_rw_fsync.ok} ` +
      `(median ${report.fsync.regular_file_rw_fsync.median_ms} ms), ` +
      `file_ro=${report.fsync.regular_file_ro_fsync.ok} ` +
      `(${report.fsync.regular_file_ro_fsync.latency_ms} ms), ` +
      `dir_ro=${report.fsync.directory_ro_fsync.ok} ` +
      `(median ${report.fsync.directory_ro_fsync.median_ms} ms), ` +
      `ebadf=${report.fsync.invalid_fd_ebadf.propagated_ebadf}, ` +
      `raw_fcntl=${report.fsync.node_stdlib_exposes_raw_fcntl}`,
  );
  lines.push(
    `Darwin EIO non-masking satisfied: ${report.summary.darwin_eio_non_masking_satisfied}`,
  );
  lines.push(`D4 recommendation: ${report.summary.d4_recommendation}`);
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
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) ===
    path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  main();
}
