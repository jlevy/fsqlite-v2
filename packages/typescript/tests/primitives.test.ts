/**
 * Comprehensive conformance and live tests for fsqlite f2.0 foundational TypeScript primitives.
 */

import * as assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  DirLock,
  OWNER_REQUIRED_KEYS,
  OwnerMetadata,
  encodeDarwinPidStart,
  evaluateOwnerStale,
  evaluateOwnerStaleDetailed,
  getLocalIdentity,
  inspectLocksReadonly,
  normalizeBootId,
  parseLinuxPidNamespace,
  parseLinuxProcStat,
  parseOwnerMetadata,
  validateOwnerDict,
} from "../src/dirlock.js";
import type { LocalIdentity, PidProbeResult, PidStartUnit } from "../src/dirlock.js";
import {
  DARWIN_LIBUV_FSYNC_CAVEAT,
  canonicalPublishCreateOnly,
  ensureDir0700,
  fsNowMs,
  fsNowNs,
  getDarwinDurabilityMetadata,
  syncDir,
  syncFd,
  syncFile,
} from "../src/durability.js";
import {
  CommitOutcomeUnknownError,
  ERROR_REGISTRY,
  FsqliteError,
  InvalidArgumentError,
  InvalidDescriptorError,
  IoError,
  LockTimeoutError,
  NonLocalMountError,
  UnsupportedFormatError,
} from "../src/errors.js";
import {
  APP_ID,
  FORMAT_VERSION,
  MAX_DESCRIPTOR_BYTES,
  NonRegularFileError,
  SAFE_INT_MAX,
  SAFE_INT_MIN,
  StoreDescriptor,
  StrictJsonError,
  canonicalJsonBytes,
  isValidRfc3339Utc,
  isValidUuidv4,
  newUuidv4,
  parseDescriptorBytes,
  parseJsonStrictBytes,
  readBoundedRegularFile,
  readBoundedRegularFileWithStat,
  utcNowIso,
} from "../src/json-strict.js";
import {
  DarwinMountCache,
  MountInfo,
  admitMount,
  canonicalRelocationHash,
  classifyFstype,
  mountAdmissionAction,
  parseDarwinMountLine,
  parseMountinfo,
  resolveMount,
  resolveMountinfoTopology,
  resolveRelocation,
} from "../src/mount.js";

function findRepoRoot(): string {
  let cur = path.dirname(fileURLToPath(import.meta.url));
  while (true) {
    if (fs.existsSync(path.join(cur, "conformance", "schemas", "error-taxonomy.json"))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      throw new Error("Unable to locate fsqlite-v2 repository root containing conformance/");
    }
    cur = parent;
  }
}

const REPO_ROOT = findRepoRoot();
const CONFORMANCE_DIR = path.join(REPO_ROOT, "conformance");
const SCHEMAS_DIR = path.join(CONFORMANCE_DIR, "schemas");
const FIXTURES_DIR = path.join(CONFORMANCE_DIR, "fixtures");

function withTempDir(fn: (tmpDir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fsqlite-ts-primitives-"));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function makeNodeErrnoError(
  code: string,
  errnoNum: number,
  message: string,
): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = code;
  err.errno = errnoNum;
  return err;
}

// ---------------------------------------------------------------------------
// 1. Error taxonomy conformance tests (all 20 canonical errors)
// ---------------------------------------------------------------------------

interface ErrorTaxonomyEntry {
  library_error: string;
  json_code: string;
  exit_code: number;
  envelope_state: string;
  retryable_in_write_retryable: boolean;
  required_details: string[];
}

describe("1. Error taxonomy conformance", () => {
  it("matches all 20 entries in conformance/schemas/error-taxonomy.json and cli-envelopes.json", () => {
    const taxonomy = JSON.parse(
      fs.readFileSync(path.join(SCHEMAS_DIR, "error-taxonomy.json"), "utf8"),
    ) as { errors: ErrorTaxonomyEntry[] };
    const envelopes = JSON.parse(
      fs.readFileSync(path.join(SCHEMAS_DIR, "cli-envelopes.json"), "utf8"),
    ) as { shared_objects: { error: { required_keys: string[] } } };

    const expectedErrorKeys = envelopes.shared_objects.error.required_keys;
    assert.deepEqual(expectedErrorKeys, ["code", "name", "message", "details"]);

    const schemaErrors = taxonomy.errors;
    assert.equal(schemaErrors.length, 20);
    assert.equal(Object.keys(ERROR_REGISTRY).length, 20);

    for (const entry of schemaErrors) {
      const ctor = ERROR_REGISTRY[entry.json_code];
      assert.ok(ctor, `Missing error class for code ${entry.json_code}`);
      assert.equal(ctor.errorName, entry.library_error);
      assert.equal(ctor.code, entry.json_code);
      assert.equal(ctor.exitCode, entry.exit_code);
      assert.equal(ctor.envelopeState, entry.envelope_state);
      assert.equal(ctor.retryableInWriteRetryable, entry.retryable_in_write_retryable);

      let err: FsqliteError;
      if (ctor === CommitOutcomeUnknownError) {
        err = new CommitOutcomeUnknownError("indeterminate", {
          attemptId: newUuidv4(),
          version: 43,
        });
      } else if (ctor === UnsupportedFormatError) {
        err = new UnsupportedFormatError("future format", { formatVersion: "f3.0" });
      } else {
        err = new ctor("diagnostic message");
      }

      assert.ok(err instanceof Error);
      assert.ok(err instanceof FsqliteError);
      assert.ok(err instanceof ctor);

      const payload = err.toDict();
      assert.deepEqual(Object.keys(payload), expectedErrorKeys);
      assert.equal(payload.code, entry.json_code);
      assert.equal(payload.name, entry.library_error);
      assert.equal(typeof payload.message, "string");
      assert.ok(payload.message.length >= 1);
      assert.equal(typeof payload.details, "object");
      assert.notEqual(payload.details, null);
      for (const reqKey of entry.required_details) {
        assert.ok(
          reqKey in payload.details,
          `Missing required detail ${reqKey} on ${entry.json_code}`,
        );
      }
    }
  });

  it("validates CommitOutcomeUnknownError, UnsupportedFormatError, and IoError.fromNodeError", () => {
    const aid = newUuidv4();
    const err1 = new CommitOutcomeUnknownError("lost reply", {
      attemptId: aid,
      targetVersion: 7,
    });
    assert.equal(err1.attemptId, aid);
    assert.equal(err1.version, 7);
    assert.equal(err1.targetVersion, 7);
    assert.deepEqual(err1.details, { attempt_id: aid, version: 7 });
    assert.equal(err1.exitCode, 1);

    assert.throws(() => new CommitOutcomeUnknownError("bad", { attemptId: aid }), RangeError);
    assert.throws(
      () => new CommitOutcomeUnknownError("bad", { attemptId: aid, version: 0 }),
      RangeError,
    );

    const err2 = new UnsupportedFormatError(undefined, { format: "f9.9" });
    assert.equal(err2.formatVersion, "f9.9");
    assert.deepEqual(err2.details, { format: "f9.9" });
    assert.equal(err2.exitCode, 4);

    const rawErr = makeNodeErrnoError("EIO", -5, "disk failure");
    rawErr.syscall = "fsync";
    rawErr.path = "/tmp/test.db";
    const ioErr = IoError.fromNodeError(rawErr, "sync failed");
    assert.equal(ioErr.code, "IO_ERROR");
    assert.equal(ioErr.errorName, "IoError");
    assert.equal(ioErr.details["errno"], -5);
    assert.equal(ioErr.details["errno_code"], "EIO");
    assert.equal(ioErr.details["syscall"], "fsync");
    assert.equal(ioErr.details["path"], "/tmp/test.db");
    assert.ok(ioErr.message.includes("sync failed"));
  });
});

// ---------------------------------------------------------------------------
// 2. Strict JSON & descriptor conformance vectors (all 27 raw-byte files)
// ---------------------------------------------------------------------------

interface StrictJsonCase {
  id: string;
  file: string;
  descriptor_valid: boolean;
  expected_exit_code: number;
  expected_error_code: string | null;
  expected_error_name: string | null;
  expected_error_details: Record<string, unknown> | null;
}

describe("2. Strict JSON & descriptor conformance (27 vectors + E10 numeric profile)", () => {
  const casesData = JSON.parse(
    fs.readFileSync(path.join(FIXTURES_DIR, "strict-json", "cases.json"), "utf8"),
  ) as { cases: StrictJsonCase[] };
  assert.equal(casesData.cases.length, 27);

  for (const testCase of casesData.cases) {
    it(`descriptor vector: ${testCase.id}`, () => {
      const raw = fs.readFileSync(path.join(FIXTURES_DIR, "strict-json", testCase.file));

      if (testCase.descriptor_valid) {
        const desc = parseDescriptorBytes(raw);
        assert.ok(desc instanceof StoreDescriptor);
        assert.equal(desc.format, FORMAT_VERSION);
        assert.equal(desc.app_id, APP_ID);
        assert.ok(isValidUuidv4(desc.store_id));
        assert.ok(isValidRfc3339Utc(desc.created_at));
        assert.equal(desc.toDict().format, "f2.0");
        return;
      }

      let caught: unknown;
      try {
        parseDescriptorBytes(raw);
      } catch (err) {
        caught = err;
      }
      assert.ok(caught instanceof FsqliteError, `Expected FsqliteError for ${testCase.id}`);
      assert.equal(caught.code, testCase.expected_error_code);
      assert.equal(caught.errorName, testCase.expected_error_name);
      assert.equal(caught.exitCode, testCase.expected_exit_code);
      assert.deepEqual(caught.details, testCase.expected_error_details);
      if (testCase.expected_error_code === "INVALID_DESCRIPTOR") {
        assert.ok(caught instanceof InvalidDescriptorError);
      } else if (testCase.expected_error_code === "UNSUPPORTED_FORMAT") {
        assert.ok(caught instanceof UnsupportedFormatError);
      }
    });
  }

  it("enforces E10 Cross-Language JSON Numeric Profile from conformance/fixtures/schedules/schedules.json", () => {
    const schedules = JSON.parse(
      fs.readFileSync(path.join(FIXTURES_DIR, "schedules", "schedules.json"), "utf8"),
    ) as {
      cross_language_numeric_profile: {
        min_safe_integer: number;
        max_safe_integer: number;
        accepted_boundary_tokens: string[];
        rejected_tokens: string[];
      };
    };
    const profile = schedules.cross_language_numeric_profile;
    assert.equal(profile.min_safe_integer, SAFE_INT_MIN);
    assert.equal(profile.max_safe_integer, SAFE_INT_MAX);

    for (const token of profile.accepted_boundary_tokens) {
      const parsed = parseJsonStrictBytes(Buffer.from(`{"n": ${token}}`, "ascii")) as {
        n: number;
      };
      assert.equal(parsed.n, Number(token));
      assert.ok(Number.isSafeInteger(parsed.n));
    }

    for (const token of [...profile.rejected_tokens, "1e400", "-1e400"]) {
      assert.throws(
        () => parseJsonStrictBytes(Buffer.from(`{"n": ${token}}`, "ascii")),
        StrictJsonError,
        `Token ${token} must be rejected`,
      );
    }

    // Negative zero normalization in non-schema payloads: -0 / -0.0 -> +0.
    const negZero = parseJsonStrictBytes(
      Buffer.from('{"i": -0, "f": -0.0, "arr": [-0, -0.0]}', "ascii"),
    ) as { i: number; f: number; arr: number[] };
    assert.ok(Object.is(negZero.i, 0));
    assert.ok(Object.is(negZero.f, 0));
    assert.ok(Object.is(negZero.arr[0], 0));
    assert.ok(Object.is(negZero.arr[1], 0));

    // Exact schema integer tokens reject -0, .0, exponents, strings, booleans, null.
    for (const bad of ["-0", "1.0", "1e0", "1.17986542e9", '"1"', "true", "false", "null"]) {
      assert.throws(
        () =>
          parseJsonStrictBytes(Buffer.from(`{"version": ${bad}}`, "ascii"), {
            schemaIntKeys: new Set(["version"]),
          }),
        StrictJsonError,
        `Schema int token ${bad} must be rejected`,
      );
    }

    const good = parseJsonStrictBytes(
      Buffer.from('{"version": 0, "pid_start": null, "nested": {"version": 42}}', "ascii"),
      {
        schemaIntKeys: new Set(["version"]),
        nullableSchemaIntKeys: new Set(["pid_start"]),
      },
    );
    assert.deepEqual(good, { version: 0, pid_start: null, nested: { version: 42 } });
  });

  it("enforces string, duplicate-key, UTF-8, canonical JSON, and bounded regular-file guards", () => {
    // Reject NUL byte, lone surrogates, nested duplicate keys, __proto__ duplicates, invalid UTF-8, trailing garbage.
    const badPayloads: Buffer[] = [
      Buffer.from('{"a": "hello\\u0000world"}', "utf8"),
      Buffer.from('{"a\\u0000b": 1}', "utf8"),
      Buffer.from('{"a": "\\uD800"}', "utf8"),
      Buffer.from('{"a": "\\uDC00"}', "utf8"),
      Buffer.from('{"a": "\\uD800x"}', "utf8"),
      Buffer.from('{"a": 1, "a": 2}', "utf8"),
      Buffer.from('{"nested": {"k": 1, "k": 2}}', "utf8"),
      Buffer.from('{"__proto__": 1, "__proto__": 2}', "utf8"),
      Buffer.from([0xff, 0xfe]),
      Buffer.from('{"a": 1} trailing', "utf8"),
      Buffer.from('{"a": 01}', "utf8"),
      Buffer.from('{"a": 1.}', "utf8"),
      Buffer.from('{"a": "raw\nnewline"}', "utf8"),
    ];
    for (const raw of badPayloads) {
      assert.throws(() => parseJsonStrictBytes(raw), StrictJsonError);
    }

    // Valid surrogate pair decodes cleanly.
    const emoji = parseJsonStrictBytes(Buffer.from('{"e": "\\uD83D\\uDE00"}', "utf8")) as {
      e: string;
    };
    assert.equal(emoji.e, "\u{1F600}");

    // Single __proto__ key is preserved as own data property without polluting Object.prototype.
    const protoParsed = parseJsonStrictBytes(
      Buffer.from('{"__proto__": {"polluted": true}}', "utf8"),
    ) as Record<string, unknown>;
    assert.equal(Object.getPrototypeOf(protoParsed), Object.prototype);
    assert.deepEqual(protoParsed["__proto__"], { polluted: true });

    // Calendar validation on RFC 3339 timestamps.
    assert.ok(isValidRfc3339Utc(utcNowIso()));
    assert.ok(isValidRfc3339Utc("2026-12-15T23:00:00.123456789Z"));
    assert.ok(isValidRfc3339Utc("2024-02-29T00:00:00Z"));
    assert.equal(isValidRfc3339Utc("2026-02-30T00:00:00Z"), false);
    assert.equal(isValidRfc3339Utc("2025-02-29T00:00:00Z"), false);
    assert.equal(isValidRfc3339Utc("2026-12-15T23:00:00+00:00"), false);

    // Canonical JSON bytes normalization.
    const canon = canonicalJsonBytes({ b: -0, a: 1, c: [true, null, "ok"] });
    assert.equal(canon.toString("utf8"), '{"a":1,"b":0,"c":[true,null,"ok"]}');
    assert.throws(() => canonicalJsonBytes({ n: Number.NaN }), StrictJsonError);
    assert.throws(() => canonicalJsonBytes({ n: Number.POSITIVE_INFINITY }), StrictJsonError);
    assert.throws(() => canonicalJsonBytes({ n: 9007199254740992 }), StrictJsonError);
    assert.throws(() => canonicalJsonBytes({ u: undefined }), StrictJsonError);
    assert.throws(() => canonicalJsonBytes({ s: "\uD800" }), StrictJsonError);

    // Bounded O_NOFOLLOW regular file reads.
    withTempDir((tmpDir) => {
      const reg = path.join(tmpDir, "desc.json");
      fs.writeFileSync(reg, Buffer.from('{"ok":true}', "utf8"));
      const raw = readBoundedRegularFile(reg, MAX_DESCRIPTOR_BYTES);
      assert.equal(raw.toString("utf8"), '{"ok":true}');
      const withStat = readBoundedRegularFileWithStat(reg, MAX_DESCRIPTOR_BYTES);
      assert.ok(withStat.stat.isFile());

      const link = path.join(tmpDir, "link.json");
      fs.symlinkSync(reg, link);
      assert.throws(() => readBoundedRegularFile(link, MAX_DESCRIPTOR_BYTES), NonRegularFileError);

      const sub = path.join(tmpDir, "adir");
      fs.mkdirSync(sub);
      assert.throws(() => readBoundedRegularFile(sub, MAX_DESCRIPTOR_BYTES), NonRegularFileError);

      const big = path.join(tmpDir, "big.json");
      fs.writeFileSync(big, Buffer.alloc(101, 0x20));
      assert.throws(() => readBoundedRegularFile(big, 100), StrictJsonError);

      assert.throws(
        () => readBoundedRegularFile(path.join(tmpDir, "missing.json"), 100),
        (err: unknown) => (err as NodeJS.ErrnoException).code === "ENOENT",
      );

      // Non-root EACCES must propagate as IoError (never downgraded to StrictJsonError).
      if (typeof process.geteuid === "function" && process.geteuid() !== 0) {
        const unreadable = path.join(tmpDir, "unreadable.json");
        fs.writeFileSync(unreadable, "{}");
        fs.chmodSync(unreadable, 0o000);
        try {
          assert.throws(() => readBoundedRegularFile(unreadable, 100), IoError);
        } finally {
          fs.chmodSync(unreadable, 0o600);
        }
      }
    });
  });
});

// ---------------------------------------------------------------------------
// 3. Durability barriers, Darwin caveat metadata, fsNowMs, and F9 publish
// ---------------------------------------------------------------------------

describe("3. Durability barriers, Darwin caveat metadata, and F9 create-only publish", () => {
  it("reports honest D4/A17 Darwin libuv fsync caveat metadata", () => {
    assert.equal(DARWIN_LIBUV_FSYNC_CAVEAT, process.platform === "darwin");

    const audited = getDarwinDurabilityMetadata("1.52.1", "darwin");
    assert.equal(audited.darwinLibuvFsyncCaveat, true);
    assert.equal(audited.matchesAuditedLibuvBuild, true);
    assert.equal(audited.auditStatus, "audited_build_no_errno_filtering");
    assert.equal(audited.checksErrnoBeforeFallback, false);
    assert.equal(audited.masksInitialEioIfFallbackSucceeds, true);

    const unknown = getDarwinDurabilityMetadata("9.99.9", "darwin");
    assert.equal(unknown.matchesAuditedLibuvBuild, false);
    assert.equal(unknown.auditStatus, "unknown_unverified_build");
    assert.equal(unknown.checksErrnoBeforeFallback, "unknown_unverified_build");
  });

  it("wraps fsync errors as IoError and verifies live syncFile, syncDir, ensureDir0700, fsNowMs, and F9", () => {
    const seenFds: number[] = [];
    syncFd(19, { fsyncFn: (fd) => seenFds.push(fd) });
    assert.deepEqual(seenFds, [19]);

    assert.throws(
      () =>
        syncFd(19, {
          fsyncFn: () => {
            throw makeNodeErrnoError("EIO", -5, "hardware I/O failure");
          },
        }),
      (err: unknown) => err instanceof IoError && err.details["errno_code"] === "EIO",
    );

    withTempDir((tmpDir) => {
      // ensureDir0700
      const nested = path.join(tmpDir, "sub0700");
      assert.equal(ensureDir0700(nested), true);
      assert.equal(ensureDir0700(nested), false);
      assert.equal(fs.statSync(nested).mode & 0o777, 0o700);

      // Live syncFile and syncDir
      const sampleFile = path.join(nested, "f.bin");
      fs.writeFileSync(sampleFile, Buffer.from("abc"));
      syncFile(sampleFile);
      syncDir(nested);

      // Live fsNowNs / fsNowMs leaves zero leftover .clock-* files.
      const clockDir = path.join(tmpDir, "clock");
      fs.mkdirSync(clockDir, { mode: 0o700 });
      const nowNs = fsNowNs(clockDir);
      assert.ok(nowNs > 1_600_000_000_000_000_000n);
      const nowMs = fsNowMs(clockDir);
      assert.ok(nowMs > 1_600_000_000_000);
      assert.deepEqual(fs.readdirSync(clockDir), []);

      // F9 canonical publish: verify exact syscall order and permissions.
      const pubDir = path.join(tmpDir, "pub");
      fs.mkdirSync(pubDir, { mode: 0o700 });
      const events: string[] = [];

      const res = canonicalPublishCreateOnly(
        pubDir,
        "fsqlite.json",
        Buffer.from('{"hello":"world"}', "utf8"),
        {
          tempPrefix: "fsqlite.json.tmp",
          syncFdFn: (fd) => {
            events.push("syncFd");
            syncFd(fd);
          },
          linkFn: (src, dst) => {
            events.push("link");
            fs.linkSync(src, dst);
          },
          syncDirFn: (d) => {
            events.push("syncDir");
            // Before syncDir finishes, staged temp file MUST still exist!
            const tmps = fs.readdirSync(d).filter((n) => n.startsWith("fsqlite.json.tmp."));
            assert.equal(tmps.length, 1);
            syncDir(d);
          },
        },
      );
      assert.equal(res.published, true);
      assert.deepEqual(events, ["syncFd", "link", "syncDir"]);
      assert.equal(fs.existsSync(res.tmpPath), false);
      const target = path.join(pubDir, "fsqlite.json");
      assert.equal(fs.readFileSync(target, "utf8"), '{"hello":"world"}');
      assert.equal(fs.statSync(target).mode & 0o777, 0o600);

      // EEXIST preserves existing target and preserves tmpPath by default for reconciliation.
      const res2 = canonicalPublishCreateOnly(
        pubDir,
        "fsqlite.json",
        Buffer.from('{"hello":"second"}', "utf8"),
        { tempPrefix: "fsqlite.json.tmp" },
      );
      assert.equal(res2.published, false);
      assert.equal(fs.existsSync(res2.tmpPath), true);
      assert.equal(fs.readFileSync(target, "utf8"), '{"hello":"world"}');
      fs.unlinkSync(res2.tmpPath);

      // Failed post-link syncDir MUST preserve tmpPath and target as crash evidence!
      assert.throws(
        () =>
          canonicalPublishCreateOnly(pubDir, "second.json", Buffer.from("{}"), {
            tempPrefix: "second.json.tmp",
            syncDirFn: () => {
              throw new IoError("injected syncDir EIO", { errno_code: "EIO" });
            },
          }),
        IoError,
      );
      assert.equal(fs.existsSync(path.join(pubDir, "second.json")), true);
      assert.equal(
        fs.readdirSync(pubDir).filter((n) => n.startsWith("second.json.tmp.")).length,
        1,
      );

      // Ambiguous link() error preserves tmpPath; deterministic EOPNOTSUPP cleans it up.
      assert.throws(
        () =>
          canonicalPublishCreateOnly(pubDir, "ambig.json", Buffer.from("{}"), {
            tempPrefix: "ambig.json.tmp",
            linkFn: () => {
              throw makeNodeErrnoError("EIO", -5, "lost RPC reply");
            },
          }),
        IoError,
      );
      assert.equal(fs.readdirSync(pubDir).filter((n) => n.startsWith("ambig.json.tmp.")).length, 1);

      assert.throws(
        () =>
          canonicalPublishCreateOnly(pubDir, "nolink.json", Buffer.from("{}"), {
            tempPrefix: "nolink.json.tmp",
            linkFn: () => {
              throw makeNodeErrnoError("EOPNOTSUPP", -95, "no hard links");
            },
          }),
        IoError,
      );
      assert.equal(
        fs.readdirSync(pubDir).filter((n) => n.startsWith("nolink.json.tmp.")).length,
        0,
      );
    });
  });
});

// ---------------------------------------------------------------------------
// 4. Mount topology, Darwin /sbin/mount cache, admission matrix, relocation
// ---------------------------------------------------------------------------

interface MountinfoCase {
  id: string;
  file: string;
  target_path: string;
  statx_mnt_id: number;
  statx_mnt_id_unique_negative?: number;
  expected: {
    mount_id: number;
    mount_point: string;
    fstype: string;
    classification: string;
    local_locks: boolean;
    persistent: boolean;
    admission: Record<string, { action: string }>;
  };
}

describe("4. Mount topology (all 14 mountinfo vectors), Darwin cache, and relocation", () => {
  const casesData = JSON.parse(
    fs.readFileSync(path.join(FIXTURES_DIR, "mountinfo", "cases.json"), "utf8"),
  ) as { cases: MountinfoCase[] };
  assert.equal(casesData.cases.length, 14);

  for (const testCase of casesData.cases) {
    it(`mountinfo vector: ${testCase.id}`, () => {
      const text = fs.readFileSync(path.join(FIXTURES_DIR, "mountinfo", testCase.file), "utf8");
      const entries = parseMountinfo(text);
      const expected = testCase.expected;

      // Option 1: STATX_MNT_ID direct field-1 lookup.
      const viaStatx = resolveMountinfoTopology(testCase.target_path, entries, {
        mntId: testCase.statx_mnt_id,
      });
      assert.equal(viaStatx.resolutionMethod, "statx_mountinfo");
      assert.equal(viaStatx.mountId, expected.mount_id);
      assert.equal(viaStatx.mountPoint, expected.mount_point);
      assert.equal(viaStatx.fstype, expected.fstype);
      assert.equal(viaStatx.classification, expected.classification);
      assert.equal(viaStatx.localLocks, expected.local_locks);
      assert.equal(viaStatx.persistent, expected.persistent);

      // Option 2: Visible parent-ID mount tree traversal (B8 over-mounts & hidden children).
      const viaTree = resolveMountinfoTopology(testCase.target_path, entries, { mntId: null });
      assert.equal(viaTree.resolutionMethod, "mountinfo_tree");
      assert.equal(viaTree.mountId, expected.mount_id);
      assert.equal(viaTree.mountPoint, expected.mount_point);
      assert.equal(viaTree.fstype, expected.fstype);
      assert.equal(viaTree.classification, expected.classification);
      assert.equal(viaTree.localLocks, expected.local_locks);
      assert.equal(viaTree.persistent, expected.persistent);

      // C12 negative check: 64-bit STATX_MNT_ID_UNIQUE must NEVER match field 1.
      if (testCase.statx_mnt_id_unique_negative !== undefined) {
        const negNum = resolveMountinfoTopology(testCase.target_path, entries, {
          mntId: testCase.statx_mnt_id_unique_negative,
        });
        assert.equal(negNum.classification, "unknown");
        assert.equal(negNum.localLocks, false);
        assert.equal(negNum.persistent, false);
        assert.equal(negNum.resolutionMethod, "unknown");

        const negBig = resolveMountinfoTopology(testCase.target_path, entries, {
          mntId: 9223372036854776010n,
        });
        assert.equal(negBig.classification, "unknown");
        assert.equal(negBig.resolutionMethod, "unknown");
      }

      // Full 4-cell admission matrix verification.
      for (const [modeKey, expectedAdm] of Object.entries(expected.admission)) {
        const [engine, durability] = modeKey.split("+") as [string, string];
        const action = mountAdmissionAction(viaTree, { engine, durability });
        assert.equal(action, expectedAdm.action);
        if (action === "allow") {
          assert.equal(admitMount(viaTree, { engine, durability }), true);
        } else if (action === "allow_qualified") {
          assert.equal(admitMount(viaTree, { engine, durability }), false);
          assert.equal(
            admitMount(viaTree, { engine, durability, allowQualifiedShared: true }),
            true,
          );
        } else {
          assert.equal(admitMount(viaTree, { engine, durability }), false);
        }
      }
    });
  }

  it("verifies Darwin positive allowlist, hardened /sbin/mount cache, and live resolveMount", () => {
    assert.deepEqual(classifyFstype("apfs", { isLocalFlag: true, platform: "darwin" }), {
      classification: "local-disk",
      localLocks: true,
      persistent: true,
    });
    assert.deepEqual(classifyFstype("hfs", { isLocalFlag: true, platform: "darwin" }), {
      classification: "local-disk",
      localLocks: true,
      persistent: true,
    });
    assert.deepEqual(classifyFstype("apfs", { isLocalFlag: false, platform: "darwin" }), {
      classification: "unknown",
      localLocks: false,
      persistent: false,
    });
    assert.deepEqual(classifyFstype("apfs", { isLocalFlag: null, platform: "darwin" }), {
      classification: "unknown",
      localLocks: false,
      persistent: false,
    });
    assert.deepEqual(classifyFstype("tmpfs", { isLocalFlag: true, platform: "darwin" }), {
      classification: "volatile-local",
      localLocks: true,
      persistent: false,
    });
    assert.deepEqual(classifyFstype("tmpfs", { isLocalFlag: false, platform: "darwin" }), {
      classification: "unknown",
      localLocks: false,
      persistent: false,
    });
    for (const denied of [
      "macfuse",
      "osxfuse",
      "fusefs",
      "fuse.sshfs",
      "webdav",
      "autofs",
      "devfs",
      "overlay",
      "unclassifiedfs",
    ]) {
      assert.deepEqual(classifyFstype(denied, { isLocalFlag: true, platform: "darwin" }), {
        classification: "unknown",
        localLocks: false,
        persistent: false,
      });
    }
    for (const shared of ["nfs", "nfs4", "smbfs", "cifs", "afpfs", "9p", "virtiofs"]) {
      assert.deepEqual(classifyFstype(shared, { isLocalFlag: true, platform: "darwin" }), {
        classification: "persistent-shared",
        localLocks: false,
        persistent: true,
      });
    }

    // Parse macOS /sbin/mount line with spaces and parentheses in mountpoint.
    const parsedLine = parseDarwinMountLine(
      "/dev/disk4s1 on /Volumes/External Drive (1) (hfs, local, nodev, nosuid, journaled)",
    );
    assert.ok(parsedLine);
    assert.equal(parsedLine.mountpoint, "/Volumes/External Drive (1)");
    assert.equal(parsedLine.fstype, "hfs");
    assert.equal(parsedLine.hasLocalFlag, true);

    // 1. Mixed valid + malformed /sbin/mount output fails closed and refuses to cache.
    const malformedCache = new DarwinMountCache({
      execMount: () =>
        [
          "/dev/disk3s5 on / (apfs, local, journaled)",
          "malformed garbage line without parenthesized attributes",
        ].join("\n"),
      statSync: () => ({ dev: 1001 }),
    });
    const malformedRes = malformedCache.lookupByAncestor("/", 1001);
    assert.equal(malformedCache.byDev.size, 0);
    assert.equal(malformedCache.lastRefreshFailedClosed, true);
    assert.equal(malformedCache.lastFailureReason, "unparsed_mount_lines");
    assert.equal(malformedRes.classification, "unknown");
    assert.equal(malformedRes.localLocks, false);
    assert.equal(malformedRes.resolutionMethod, "unknown");

    // 2. Ambiguous conflicting st_dev (APFS vs NFS sharing one st_dev) fails closed.
    const conflictCache = new DarwinMountCache({
      execMount: () =>
        [
          "/dev/disk3s5 on / (apfs, local, journaled)",
          "fileserver:/export on /Volumes/conflict (nfs, nodev, nosuid)",
        ].join("\n"),
      statSync: () => ({ dev: 4242 }),
    });
    const conflictRes = conflictCache.lookupByAncestor("/", 4242);
    assert.equal(conflictCache.byDev.size, 0);
    assert.equal(conflictCache.lastRefreshFailedClosed, true);
    assert.equal(conflictCache.lastFailureReason, "ambiguous_st_dev_conflict");
    assert.equal(conflictRes.classification, "unknown");
    assert.equal(conflictRes.resolutionMethod, "unknown");

    // 3. Benign APFS firmlinked volume group sharing st_dev caches and picks longest prefix.
    const firmlinkCache = new DarwinMountCache({
      execMount: () =>
        [
          "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)",
          "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)",
        ].join("\n"),
      statSync: () => ({ dev: 16777234 }),
    });
    const firmlinkRes1 = firmlinkCache.lookupByAncestor("/System/Volumes/Data/tmp", 16777234);
    const firmlinkRes2 = firmlinkCache.lookupByAncestor("/System/Volumes/Data/var", 16777234);
    assert.equal(firmlinkCache.spawnCount, 1);
    assert.equal(firmlinkRes1.mountPoint, "/System/Volumes/Data");
    assert.equal(firmlinkRes1.classification, "local-disk");
    assert.equal(firmlinkRes1.localLocks, true);
    assert.equal(firmlinkRes1.persistent, true);
    assert.equal(firmlinkRes1.resolutionMethod, "sbin_mount");
    assert.equal(firmlinkRes2.mountPoint, "/System/Volumes/Data");

    // Live resolveMount on non-existent child performs zero writes.
    withTempDir((tmpDir) => {
      const missingChild = path.join(tmpDir, "does", "not", "exist");
      const info = resolveMount(missingChild);
      assert.equal(fs.existsSync(path.join(tmpDir, "does")), false);
      assert.deepEqual(Object.keys(info.toDict()).sort(), [
        "fstype",
        "local_locks",
        "mount_point",
        "persistent",
        "resolution_method",
      ]);
      if (process.platform === "darwin") {
        assert.equal(info.resolutionMethod, "sbin_mount");
        assert.equal(info.localLocks, true);
      } else if (process.platform === "linux") {
        assert.equal(info.resolutionMethod, "mountinfo_tree");
        assert.equal(info.localLocks, true);
      }
      assert.notEqual(info.deviceId, null);
    });
  });

  it("verifies canonicalRelocationHash, 0700 checks, cache relocation, and malformed mountinfo", () => {
    withTempDir((tmpDir) => {
      const realParent = path.join(tmpDir, "real_parent");
      fs.mkdirSync(realParent);
      const symParent = path.join(tmpDir, "sym_parent");
      fs.symlinkSync(realParent, symParent);

      const beforeSym = canonicalRelocationHash(path.join(symParent, "future", "store"));
      const beforeReal = canonicalRelocationHash(path.join(realParent, "future", "store"));
      assert.equal(beforeSym.canonicalPath, beforeReal.canonicalPath);
      assert.equal(beforeSym.relocHash, beforeReal.relocHash);
      assert.equal(beforeSym.relocHash.length, 32);

      fs.mkdirSync(path.join(realParent, "future", "store"), { recursive: true });
      const afterSym = canonicalRelocationHash(path.join(symParent, "future", "store"));
      assert.equal(afterSym.canonicalPath, beforeSym.canonicalPath);
      assert.equal(afterSym.relocHash, beforeSym.relocHash);

      const nfsMount = new MountInfo({
        fstype: "nfs4",
        mountPoint: "/mnt/nfs",
        classification: "persistent-shared",
        localLocks: false,
        persistent: true,
        resolutionMethod: "mountinfo_tree",
      });
      const localMount = new MountInfo({
        fstype: "ext4",
        mountPoint: "/",
        classification: "local-disk",
        localLocks: true,
        persistent: true,
        resolutionMethod: "mountinfo_tree",
      });

      // Shared relocation via FSQLITE_LOCAL_CACHE_ROOT across distinct user envs.
      const sharedRoot = path.join(tmpDir, "shared_cache_root");
      const relocA = resolveRelocation(path.join(realParent, "future", "store"), nfsMount, {
        engine: "wal",
        durability: "cache",
        env: { FSQLITE_LOCAL_CACHE_ROOT: sharedRoot, TMPDIR: path.join(tmpDir, "t1") },
        mountResolver: () => localMount,
      });
      const relocB = resolveRelocation(path.join(symParent, "future", "store"), nfsMount, {
        engine: "wal",
        durability: "cache",
        env: { FSQLITE_LOCAL_CACHE_ROOT: sharedRoot, TMPDIR: path.join(tmpDir, "t2") },
        mountResolver: () => localMount,
      });
      assert.equal(relocA.relocated, true);
      assert.equal(relocA.sharingScope, "shared-local");
      assert.equal(relocA.effectivePath, relocB.effectivePath);
      assert.equal(fs.statSync(relocA.effectivePath).mode & 0o777, 0o700);
      assert.equal(fs.statSync(sharedRoot).mode & 0o777, 0o700);

      // Pre-squatted 0755 root MUST be rejected and fall through to next candidate (C15).
      const badRoot = path.join(tmpDir, "squatted_0755");
      fs.mkdirSync(badRoot, { mode: 0o755 });
      fs.chmodSync(badRoot, 0o755);
      const goodXdg = path.join(tmpDir, "good_xdg");
      const relocFallback = resolveRelocation(path.join(realParent, "future", "store"), nfsMount, {
        engine: "wal",
        durability: "cache",
        env: { FSQLITE_LOCAL_CACHE_ROOT: badRoot, XDG_RUNTIME_DIR: goodXdg },
        mountResolver: () => localMount,
      });
      assert.equal(relocFallback.sharingScope, "shared-local");
      assert.ok(relocFallback.effectivePath.startsWith(path.join(goodXdg, "fsqlite-cache")));

      // Symlink candidate root MUST also be rejected.
      const symRoot = path.join(tmpDir, "sym_root");
      fs.symlinkSync(sharedRoot, symRoot);
      const relocSym = resolveRelocation(path.join(realParent, "future", "store"), nfsMount, {
        engine: "wal",
        durability: "cache",
        env: { FSQLITE_LOCAL_CACHE_ROOT: symRoot, XDG_RUNTIME_DIR: goodXdg },
        mountResolver: () => localMount,
      });
      assert.ok(relocSym.effectivePath.startsWith(path.join(goodXdg, "fsqlite-cache")));

      // When ALL shared candidates fail verification: fail closed with NonLocalMountError!
      assert.throws(
        () =>
          resolveRelocation(path.join(realParent, "future", "store"), nfsMount, {
            engine: "wal",
            durability: "cache",
            env: { FSQLITE_LOCAL_CACHE_ROOT: badRoot },
            mountResolver: () => nfsMount,
          }),
        NonLocalMountError,
      );

      // Opt-in allowPrivateFallback -> process-private-disk (0700).
      const privBase = path.join(tmpDir, "priv_base");
      fs.mkdirSync(privBase);
      const euid = typeof process.geteuid === "function" ? process.geteuid() : 0;
      const squattedTmp = path.join(privBase, `fsqlite-cache-${euid}`);
      fs.mkdirSync(squattedTmp);
      fs.chmodSync(squattedTmp, 0o755);

      const relocPriv = resolveRelocation(path.join(realParent, "future", "store"), nfsMount, {
        engine: "wal",
        durability: "cache",
        allowPrivateFallback: true,
        env: { TMPDIR: privBase },
        mountResolver: (p) => (p.startsWith(privBase) ? localMount : nfsMount),
      });
      assert.equal(relocPriv.relocated, true);
      assert.equal(relocPriv.sharingScope, "process-private-disk");
      assert.equal(fs.statSync(relocPriv.effectivePath).mode & 0o777, 0o700);
      assert.ok(relocPriv.diagnostics.length >= 1);

      // Opt-in allowMemoryFallback -> :memory: / process-memory.
      const relocMem = resolveRelocation(path.join(realParent, "future", "store"), nfsMount, {
        engine: "wal",
        durability: "cache",
        allowMemoryFallback: true,
        env: {},
        mountResolver: () => nfsMount,
      });
      assert.equal(relocMem.relocated, true);
      assert.equal(relocMem.effectivePath, ":memory:");
      assert.equal(relocMem.sharingScope, "process-memory");

      // Dry-run createDirs=false performs zero writes (fsinspect contract).
      const dryRoot = path.join(tmpDir, "dry_run_cache_root");
      const relocDry = resolveRelocation(path.join(realParent, "future", "store"), nfsMount, {
        engine: "wal",
        durability: "cache",
        env: { FSQLITE_LOCAL_CACHE_ROOT: dryRoot },
        mountResolver: () => localMount,
        createDirs: false,
      });
      assert.equal(relocDry.relocated, true);
      assert.equal(relocDry.sharingScope, "shared-local");
      assert.equal(fs.existsSync(dryRoot), false);
      assert.deepEqual(Object.keys(relocDry.toFsinspectDict()).sort(), [
        "effective_path",
        "reloc_hash",
        "sharing_scope",
        "would_relocate_wal_cache",
      ]);

      // Malformed mountinfo input throws RangeError.
      assert.throws(() => parseMountinfo("29 1 259:2 / / rw ext4 /dev/sda1 rw\n"), /separator/);
      assert.throws(
        () => parseMountinfo("29 1 259:2 / /bad\\999path rw - ext4 /dev/sda1 rw\n"),
        /escape/,
      );
    });
  });
});

// ---------------------------------------------------------------------------
// 5. DirLock conformance vectors (all 35 cases) and live contention tests
// ---------------------------------------------------------------------------

interface DirlockWireVector {
  id: string;
  platform: string;
  valid: boolean;
  filename: string;
  source_inputs?: {
    sysctl_kern_bootsessionuuid?: string;
    kp_proc_p_starttime_tv_sec?: number;
    kp_proc_p_starttime_tv_usec?: number;
    proc_boot_id?: string;
    proc_ns_pid_readlink?: string;
  };
  owner: Record<string, unknown>;
}

interface DirlockProcStatVector {
  id: string;
  raw_stat?: string;
  expected_pid?: number;
  expected_comm?: string;
  expected_state?: string;
  expected_pid_start?: number;
  raw_pid_ns_readlink?: string;
  expected_pid_namespace?: string;
}

interface DirlockDecisionCase {
  id: string;
  platform: string;
  local_locks: boolean;
  local_identity: {
    host: string;
    boot_id: string | null;
    pid_namespace: string | null;
    pid_start_unit: PidStartUnit | null;
  };
  owner: {
    host: string;
    boot_id: string | null;
    pid_namespace: string | null;
    pid: number;
    pid_start: number | null;
    pid_start_unit: PidStartUnit | null;
    ttl_ms: number;
  };
  os_probe: {
    kill_0_result: PidProbeResult["kill0Result"];
    observed_pid_start: number | null;
    observed_pid_start_unit?: PidStartUnit | null;
  };
  clock: {
    fs_now_ms: number;
    owner_mtime_ms: number;
  };
  expected: {
    stale: boolean;
    allow_instant_reclaim: boolean;
  };
}

describe("5. DirLock conformance (all 35 vectors) and live lifecycle/reclaim", () => {
  const dirlockData = JSON.parse(
    fs.readFileSync(path.join(FIXTURES_DIR, "dirlock", "cases.json"), "utf8"),
  ) as {
    wire_vectors: DirlockWireVector[];
    linux_proc_stat_vectors: DirlockProcStatVector[];
    decision_cases: DirlockDecisionCase[];
  };
  const totalCases =
    dirlockData.wire_vectors.length +
    dirlockData.linux_proc_stat_vectors.length +
    dirlockData.decision_cases.length;
  assert.equal(totalCases, 35);

  for (const vec of dirlockData.wire_vectors) {
    it(`dirlock wire vector: ${vec.id}`, () => {
      const raw = Buffer.from(JSON.stringify(vec.owner), "utf8");
      if (vec.valid) {
        const parsed = parseOwnerMetadata(raw, { expectedFilename: vec.filename });
        assert.ok(parsed instanceof OwnerMetadata);
        assert.deepEqual(new Set(Object.keys(parsed.toDict())), OWNER_REQUIRED_KEYS);

        const src = vec.source_inputs ?? {};
        if (src.sysctl_kern_bootsessionuuid !== undefined) {
          assert.equal(normalizeBootId(src.sysctl_kern_bootsessionuuid), parsed.boot_id);
        }
        if (
          src.kp_proc_p_starttime_tv_sec !== undefined &&
          src.kp_proc_p_starttime_tv_usec !== undefined
        ) {
          const us = encodeDarwinPidStart(
            src.kp_proc_p_starttime_tv_sec,
            src.kp_proc_p_starttime_tv_usec,
          );
          assert.equal(us, parsed.pid_start);
          assert.equal(parsed.pid_start_unit, "darwin_epoch_us");
        }
        if (src.proc_boot_id !== undefined) {
          assert.equal(normalizeBootId(src.proc_boot_id), parsed.boot_id);
        }
        if (src.proc_ns_pid_readlink !== undefined) {
          assert.equal(parseLinuxPidNamespace(src.proc_ns_pid_readlink), parsed.pid_namespace);
        }
      } else {
        assert.throws(
          () => parseOwnerMetadata(raw, { expectedFilename: vec.filename }),
          StrictJsonError,
        );
        assert.throws(
          () => validateOwnerDict(vec.owner, { expectedFilename: vec.filename }),
          StrictJsonError,
        );
      }
    });
  }

  for (const vec of dirlockData.linux_proc_stat_vectors) {
    it(`dirlock linux proc stat vector: ${vec.id}`, () => {
      if (vec.raw_stat !== undefined) {
        const parsed = parseLinuxProcStat(vec.raw_stat);
        assert.equal(parsed.pid, vec.expected_pid);
        assert.equal(parsed.comm, vec.expected_comm);
        assert.equal(parsed.state, vec.expected_state);
        assert.equal(parsed.starttime, vec.expected_pid_start);
      } else if (vec.raw_pid_ns_readlink !== undefined) {
        assert.equal(parseLinuxPidNamespace(vec.raw_pid_ns_readlink), vec.expected_pid_namespace);
      }
    });
  }

  for (const dc of dirlockData.decision_cases) {
    it(`dirlock stale decision vector: ${dc.id}`, () => {
      const probeResult: PidProbeResult = {
        kill0Result: dc.os_probe.kill_0_result,
        observedPidStart: dc.os_probe.observed_pid_start,
        observedPidStartUnit: dc.os_probe.observed_pid_start_unit ?? null,
      };
      const evalOpts = {
        localIdentity: dc.local_identity,
        localLocks: dc.local_locks,
        fsNowMs: dc.clock.fs_now_ms,
        ownerMtimeMs: dc.clock.owner_mtime_ms,
        pidProbeFn: () => probeResult,
        platform: dc.platform,
      };
      const verdict = evaluateOwnerStaleDetailed(dc.owner, evalOpts);
      assert.equal(verdict.stale, dc.expected.stale);
      assert.equal(verdict.allowInstantReclaim, dc.expected.allow_instant_reclaim);
      assert.equal(evaluateOwnerStale(dc.owner, evalOpts), dc.expected.stale);
    });
  }

  it("verifies live identity, DirLock lifecycle, heartbeat, contention, and readonly inspection", () => {
    const ident = getLocalIdentity();
    assert.ok(ident.host.length > 0);
    assert.equal(ident.pid, process.pid);
    if (process.platform === "darwin") {
      assert.equal(ident.platform, "darwin");
      assert.equal(ident.pid_namespace, null);
      assert.equal(ident.pid_start, null);
      assert.equal(ident.pid_start_unit, null);
    } else if (process.platform === "linux") {
      assert.equal(ident.platform, "linux");
      assert.notEqual(ident.pid_start, null);
      assert.equal(ident.pid_start_unit, "linux_jiffies");
    }

    withTempDir((tmpDir) => {
      const locksDir = path.join(tmpDir, "locks");

      assert.throws(
        () => new DirLock(locksDir, "../escape", { localLocks: true }),
        InvalidArgumentError,
      );
      assert.throws(
        () => new DirLock(locksDir, "gc", { localLocks: true, ttlMs: 500 }),
        InvalidArgumentError,
      );

      const lock1 = new DirLock(locksDir, "gc", {
        localLocks: true,
        ttlMs: 5000,
        timeoutMs: 500,
      });
      lock1.withLock((acquired) => {
        assert.equal(lock1.held, true);
        assert.equal(lock1.token, acquired.token);

        const ownerFile = path.join(locksDir, "gc.lock", `owner-${acquired.token}.json`);
        assert.ok(fs.statSync(ownerFile).isFile());
        assert.equal(fs.statSync(ownerFile).mode & 0o777, 0o600);
        assert.equal(fs.statSync(path.join(locksDir, "gc.lock")).mode & 0o777, 0o700);

        const parsed = parseOwnerMetadata(fs.readFileSync(ownerFile), {
          expectedFilename: path.basename(ownerFile),
        });
        assert.equal(parsed.token, acquired.token);

        const inspected = inspectLocksReadonly(locksDir, { localLocks: true });
        assert.equal(inspected.length, 1);
        assert.equal(inspected[0]?.name, "gc");
        assert.equal(inspected[0]?.stale, false);
        assert.equal(inspected[0]?.token, acquired.token);

        const beforeNs = fs.statSync(ownerFile, { bigint: true }).mtimeNs;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
        assert.equal(lock1.heartbeat(), true);
        assert.ok(fs.statSync(ownerFile, { bigint: true }).mtimeNs >= beforeNs);

        const lock2 = new DirLock(locksDir, "gc", {
          localLocks: true,
          ttlMs: 5000,
          timeoutMs: 60,
          pollMinMs: 10,
          pollMaxMs: 20,
        });
        assert.throws(() => lock2.acquire(), LockTimeoutError);
        assert.deepEqual(
          fs.readdirSync(locksDir).filter((n) => n.startsWith(".tmp-")),
          [],
        );
      });

      assert.equal(fs.existsSync(path.join(locksDir, "gc.lock")), false);
    });
  });

  it("reclaims dead local PID owner, protects new owner from suspended holder, and enforces TTL / B3 / C10", () => {
    withTempDir((tmpDir) => {
      // 1. Dead-PID reclaim & suspended-holder protection.
      const locksDir = path.join(tmpDir, "locks-dead");
      const child = spawnSync(process.execPath, ["-e", ""], { stdio: "ignore" });
      assert.ok(typeof child.pid === "number" && child.pid > 0);
      const deadPid = child.pid;

      const ident = getLocalIdentity();
      const deadToken = newUuidv4();
      const lockDir = path.join(locksDir, "init.lock");
      fs.mkdirSync(lockDir, { recursive: true, mode: 0o700 });
      const deadOwner = new OwnerMetadata({
        host: ident.host,
        boot_id: ident.boot_id,
        pid_namespace: ident.pid_namespace,
        pid: deadPid,
        pid_start: ident.pid_start,
        pid_start_unit: ident.pid_start_unit,
        token: deadToken,
        created_at: utcNowIso(),
        heartbeat_at: utcNowIso(),
        ttl_ms: 60_000,
      });
      fs.writeFileSync(
        path.join(lockDir, `owner-${deadToken}.json`),
        canonicalJsonBytes(deadOwner.toDict()),
        { mode: 0o600 },
      );

      const lockNew = new DirLock(locksDir, "init", {
        localLocks: true,
        ttlMs: 60_000,
        timeoutMs: 2000,
      });
      const acquired = lockNew.acquire();
      assert.equal(lockNew.held, true);
      assert.notEqual(acquired.token, deadToken);
      assert.equal(fs.existsSync(path.join(lockDir, `owner-${deadToken}.json`)), false);
      assert.ok(fs.statSync(path.join(lockDir, `owner-${acquired.token}.json`)).isFile());

      // Simulate suspended old holder trying heartbeat/release with deadToken: must NOT touch new owner!
      const staleHandle = new DirLock(locksDir, "init", { localLocks: true });
      (staleHandle as unknown as { _token: string; _held: boolean })._token = deadToken;
      (staleHandle as unknown as { _token: string; _held: boolean })._held = true;
      assert.equal(staleHandle.heartbeat(), false);
      staleHandle.release();
      assert.ok(fs.statSync(path.join(lockDir, `owner-${acquired.token}.json`)).isFile());
      lockNew.release();
      assert.equal(fs.existsSync(lockDir), false);

      // 2. TTL boundary reclaim on cross-host lock.
      const ttlLocksDir = path.join(tmpDir, "locks-ttl");
      const ttlLockDir = path.join(ttlLocksDir, "maintenance.lock");
      fs.mkdirSync(ttlLockDir, { recursive: true, mode: 0o700 });
      const remoteToken = newUuidv4();
      const remoteOwner = new OwnerMetadata({
        host: "remote-host.invalid",
        boot_id: newUuidv4(),
        pid_namespace: null,
        pid: 4242,
        pid_start: null,
        pid_start_unit: null,
        token: remoteToken,
        created_at: utcNowIso(),
        heartbeat_at: utcNowIso(),
        ttl_ms: 1000,
      });
      const remoteFile = path.join(ttlLockDir, `owner-${remoteToken}.json`);
      fs.writeFileSync(remoteFile, canonicalJsonBytes(remoteOwner.toDict()), { mode: 0o600 });
      const mtimeMs = Number(fs.statSync(remoteFile, { bigint: true }).mtimeNs / 1_000_000n);

      const lockBoundary = new DirLock(ttlLocksDir, "maintenance", {
        localLocks: false,
        timeoutMs: 0,
        maxAttempts: 1,
        fsNowMsFn: () => mtimeMs + 1000,
      });
      assert.throws(() => lockBoundary.acquire(), LockTimeoutError);
      assert.equal(fs.existsSync(remoteFile), true);

      const lockExpired = new DirLock(ttlLocksDir, "maintenance", {
        localLocks: false,
        timeoutMs: 1000,
        fsNowMsFn: () => mtimeMs + 1001,
      });
      lockExpired.withLock(() => {
        assert.equal(lockExpired.held, true);
        assert.equal(fs.existsSync(remoteFile), false);
      });

      // 3. C10/A8 post-rename syncDir(locks/) failure cleans up own token so contender acquires immediately.
      const c10LocksDir = path.join(tmpDir, "locks-c10");
      fs.mkdirSync(c10LocksDir, { mode: 0o700 });
      let failedOnce = false;
      const faultySyncDir = (dirPath: string): void => {
        if (
          dirPath === c10LocksDir &&
          !failedOnce &&
          fs.existsSync(path.join(c10LocksDir, "gc.lock"))
        ) {
          failedOnce = true;
          throw new IoError("injected post-rename syncDir failure", { errno_code: "EIO" });
        }
        syncDir(dirPath);
      };
      const c10Lock1 = new DirLock(c10LocksDir, "gc", {
        localLocks: true,
        syncDirFn: faultySyncDir,
      });
      assert.throws(() => c10Lock1.acquire(), IoError);
      assert.equal(failedOnce, true);
      assert.equal(c10Lock1.held, false);
      assert.equal(fs.existsSync(path.join(c10LocksDir, "gc.lock")), false);
      assert.deepEqual(fs.readdirSync(c10LocksDir), []);

      const c10Lock2 = new DirLock(c10LocksDir, "gc", { localLocks: true, timeoutMs: 500 });
      c10Lock2.withLock(() => {
        assert.equal(c10Lock2.held, true);
      });

      // 4. Unrecognized non-owner entries MUST NOT be deleted online.
      const strayLocksDir = path.join(tmpDir, "locks-stray");
      const strayLockDir = path.join(strayLocksDir, "gc.lock");
      fs.mkdirSync(strayLockDir, { recursive: true, mode: 0o700 });
      const strayFile = path.join(strayLockDir, "unrecognized.txt");
      fs.writeFileSync(strayFile, "keep me for quiescent gc");
      const fakeId: LocalIdentity = {
        platform: "linux",
        host: "h",
        boot_id: newUuidv4(),
        pid_namespace: "1234",
        pid: 99,
        pid_start: 100,
        pid_start_unit: "linux_jiffies",
      };
      const strayLock = new DirLock(strayLocksDir, "gc", {
        localLocks: true,
        timeoutMs: 20,
        maxAttempts: 2,
        pollMinMs: 1,
        pollMaxMs: 2,
        identity: fakeId,
      });
      assert.throws(() => strayLock.acquire(), LockTimeoutError);
      assert.equal(fs.existsSync(strayFile), true);

      // 5. B3 live boot_id gating: localLocks=false refuses within TTL, localLocks=true reclaims!
      const b3LocksDir = path.join(tmpDir, "locks-b3");
      const b3LockDir = path.join(b3LocksDir, "gc.lock");
      fs.mkdirSync(b3LockDir, { recursive: true, mode: 0o700 });
      const b3LocalId: LocalIdentity = {
        platform: "linux",
        host: "shared-hostname",
        boot_id: "22222222-2222-4222-8222-222222222222",
        pid_namespace: "4026531836",
        pid: process.pid,
        pid_start: 5000,
        pid_start_unit: "linux_jiffies",
      };
      const priorToken = newUuidv4();
      const priorOwner = new OwnerMetadata({
        host: "shared-hostname",
        boot_id: "11111111-1111-4111-8111-111111111111",
        pid_namespace: "4026531836",
        pid: process.pid,
        pid_start: 5000,
        pid_start_unit: "linux_jiffies",
        token: priorToken,
        created_at: utcNowIso(),
        heartbeat_at: utcNowIso(),
        ttl_ms: 60_000,
      });
      const b3OwnerFile = path.join(b3LockDir, `owner-${priorToken}.json`);
      fs.writeFileSync(b3OwnerFile, canonicalJsonBytes(priorOwner.toDict()), { mode: 0o600 });
      const b3MtimeMs = Number(fs.statSync(b3OwnerFile, { bigint: true }).mtimeNs / 1_000_000n);

      const sharedLock = new DirLock(b3LocksDir, "gc", {
        localLocks: false,
        timeoutMs: 0,
        maxAttempts: 1,
        identity: b3LocalId,
        fsNowMsFn: () => b3MtimeMs + 5000,
      });
      assert.throws(() => sharedLock.acquire(), LockTimeoutError);
      assert.equal(fs.existsSync(b3OwnerFile), true);

      const localLock = new DirLock(b3LocksDir, "gc", {
        localLocks: true,
        timeoutMs: 1000,
        identity: b3LocalId,
        fsNowMsFn: () => b3MtimeMs + 5000,
      });
      localLock.withLock(() => {
        assert.equal(localLock.held, true);
        assert.equal(fs.existsSync(b3OwnerFile), false);
      });
    });
  });
});
