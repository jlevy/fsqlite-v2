/**
 * Phase 3 verification suite for fsqlite f2.0 TypeScript:
 * 1. Full 147-vector black-box conformance suite (`conformance/runner.py --suite all`)
 * 2. `pnpm pack` clean isolated tarball smoke test (zero workspace deps, ESM import + CLI)
 * 3. Bidirectional Python <-> TypeScript interoperability suite (WAL, SnapshotStore CAS,
 *    CasBlobs GC A10, live foreign-runtime DirLock A18, lossless ProjectionManifest >= 2^63 F8,
 *    and seal() interop)
 * 4. Direct unit coverage for recognize.ts, gc.ts, cli.ts, and index.ts
 */

import * as assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { PUBLISHED_SUBCOMMANDS, main as cliMain } from "../src/cli.js";
import * as fsqlite from "../src/index.js";
import {
  APP_ID,
  CasBlobs,
  DirLock,
  InvalidArgumentError,
  LockTimeoutError,
  MountInfo,
  NonLocalMountError,
  ProjectionManifest,
  QuiescenceRequiredError,
  UnsupportedSqliteVersionError,
  VERSION,
  compactStore,
  decodeU64Be,
  doctorStore,
  encodeU64Be,
  gcStore,
  initSnapshotStore,
  initWalStore,
  inspectFilesystem,
  openSnapshotStore,
  openWalStore,
  recognizeStore,
  sealStore,
  sha256Hex,
  statsStore,
  utcNowIso,
  validateStore,
} from "../src/index.js";

// ---------------------------------------------------------------------------
// Path resolution & helper utilities
// ---------------------------------------------------------------------------

function findPackageRoot(): string {
  let cur = path.dirname(fileURLToPath(import.meta.url));
  while (true) {
    const pkgPath = path.join(cur, "package.json");
    if (fs.existsSync(pkgPath)) {
      const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as { name?: string };
      if (parsed.name === "fsqlite") {
        return cur;
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      throw new Error("Unable to locate packages/typescript root directory.");
    }
    cur = parent;
  }
}

const PKG_ROOT = findPackageRoot();
const REPO_ROOT = path.resolve(PKG_ROOT, "..", "..");
const PYTHON_PKG_DIR = path.join(REPO_ROOT, "packages", "python");
const CONFORMANCE_RUNNER = path.join(REPO_ROOT, "conformance", "runner.py");
const DIST_CLI_JS = path.join(PKG_ROOT, "dist", "cli.js");

function restorePermsRecursive(target: string): void {
  try {
    const st = fs.lstatSync(target);
    if (st.isSymbolicLink()) return;
    if (st.isDirectory()) {
      fs.chmodSync(target, 0o700);
      for (const entry of fs.readdirSync(target)) {
        restorePermsRecursive(path.join(target, entry));
      }
    } else {
      fs.chmodSync(target, 0o600);
    }
  } catch {
    // Ignore cleanup errors.
  }
}

function withTempDir<T>(prefix: string, fn: (tmpDir: string) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    restorePermsRecursive(dir);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function withTempDirAsync<T>(prefix: string, fn: (tmpDir: string) => Promise<T>): Promise<T> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  try {
    return await fn(dir);
  } finally {
    restorePermsRecursive(dir);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function runPythonFsqlite(script: string, args: readonly string[] = []): string {
  const proc = spawnSync(
    "uv",
    ["run", "--directory", PYTHON_PKG_DIR, "--frozen", "python", "-c", script, ...args],
    {
      encoding: "utf8",
      timeout: 60_000,
    },
  );
  if (proc.error) {
    throw proc.error;
  }
  assert.equal(
    proc.status,
    0,
    `Python helper failed (exit=${String(proc.status)}):\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`,
  );
  return proc.stdout;
}

function runCliInProcess(argv: readonly string[]): {
  exitCode: number;
  stdout: string;
  stderr: string;
} {
  let stdout = "";
  let stderr = "";
  const exitCode = cliMain(argv, {
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
  });
  return { exitCode, stdout, stderr };
}

function makeFakeRemoteMount(): MountInfo {
  return new MountInfo({
    fstype: "nfs4",
    mountPoint: "/mnt/nfs",
    classification: "persistent-shared",
    localLocks: false,
    persistent: true,
    resolutionMethod: "mountinfo_tree",
  });
}

// ---------------------------------------------------------------------------
// Test 1: Full Black-Box Conformance Suite (147/147 vectors)
// ---------------------------------------------------------------------------

describe("Test 1: Full Black-Box Conformance Suite", () => {
  it("passes 100% of conformance/runner.py --suite all with zero failures/skips/uncovered", () => {
    assert.ok(fs.existsSync(DIST_CLI_JS), `Expected built CLI at ${DIST_CLI_JS}`);
    assert.ok(fs.existsSync(CONFORMANCE_RUNNER), `Expected runner at ${CONFORMANCE_RUNNER}`);

    const proc = spawnSync(
      "python3",
      [CONFORMANCE_RUNNER, "--cli", process.execPath, DIST_CLI_JS, "--suite", "all", "--json"],
      {
        encoding: "utf8",
        timeout: 180_000,
        maxBuffer: 20 * 1024 * 1024,
      },
    );
    if (proc.error) {
      throw proc.error;
    }

    assert.equal(
      proc.status,
      0,
      `Conformance runner exited ${String(proc.status)}:\nSTDERR:\n${proc.stderr}\nSTDOUT:\n${proc.stdout.slice(0, 4000)}`,
    );

    const report = JSON.parse(proc.stdout) as {
      ok: boolean;
      passed: number;
      failed: number;
      skipped: number;
      uncovered_commands: string[];
    };

    assert.equal(report.ok, true);
    assert.equal(report.failed, 0);
    assert.equal(report.skipped, 0);
    assert.deepEqual(report.uncovered_commands, []);
    assert.ok(report.passed >= 147, `Expected >= 147 passing vectors, got ${report.passed}`);
  });
});

// ---------------------------------------------------------------------------
// Test 2: pnpm pack Clean Tarball Smoke Test
// ---------------------------------------------------------------------------

describe("Test 2: pnpm pack clean tarball smoke test", () => {
  it("packs, unpacks in isolation with zero runtime deps, imports ESM API, and runs CLI", () => {
    withTempDir("fsqlite-pack-smoke-", (tmpDir) => {
      const packDir = path.join(tmpDir, "pack");
      const unpackDir = path.join(tmpDir, "unpacked");
      const probeDir = path.join(tmpDir, "probe-target");
      fs.mkdirSync(packDir, { mode: 0o700 });
      fs.mkdirSync(unpackDir, { mode: 0o700 });
      fs.mkdirSync(probeDir, { mode: 0o700 });

      const packProc = spawnSync("pnpm", ["pack", "--pack-destination", packDir], {
        cwd: PKG_ROOT,
        encoding: "utf8",
        timeout: 60_000,
      });
      if (packProc.error) {
        throw packProc.error;
      }
      assert.equal(packProc.status, 0, `pnpm pack failed:\n${packProc.stdout}\n${packProc.stderr}`);

      const tgzFiles = fs.readdirSync(packDir).filter((f) => f.endsWith(".tgz"));
      assert.equal(tgzFiles.length, 1, `Expected 1 .tgz tarball, found ${tgzFiles.join(", ")}`);
      const tgzPath = path.join(packDir, tgzFiles[0] as string);

      const tarProc = spawnSync("tar", ["-xzf", tgzPath, "-C", unpackDir], {
        encoding: "utf8",
        timeout: 30_000,
      });
      if (tarProc.error) {
        throw tarProc.error;
      }
      assert.equal(tarProc.status, 0, `tar extract failed:\n${tarProc.stderr}`);

      const pkgDir = path.join(unpackDir, "package");
      const pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8")) as {
        name: string;
        type: string;
        dependencies?: Record<string, string>;
        bin?: Record<string, string>;
      };

      assert.equal(pkgJson.name, "fsqlite");
      assert.equal(pkgJson.type, "module");
      assert.deepEqual(Object.keys(pkgJson.dependencies ?? {}), []);
      assert.equal(pkgJson.bin?.["fsqlite"], "./dist/cli.js");

      const unpackedCli = path.join(pkgDir, "dist", "cli.js");
      const unpackedIndex = path.join(pkgDir, "dist", "index.js");
      assert.ok(fs.existsSync(unpackedCli), "dist/cli.js missing from packed tarball");
      assert.ok(fs.existsSync(unpackedIndex), "dist/index.js missing from packed tarball");
      assert.ok(
        fs.readFileSync(unpackedCli, "utf8").startsWith("#!/usr/bin/env node\n"),
        "dist/cli.js must start with #!/usr/bin/env node",
      );

      // Isolated ESM import test outside workspace directory (zero workspace deps).
      const isolatedStore = path.join(tmpDir, "isolated-store");
      const esmImportUrl = pathToFileURL(unpackedIndex).href;
      const esmScript = `
        import assert from "node:assert/strict";
        import * as mod from ${JSON.stringify(esmImportUrl)};
        const store = mod.initWalStore(${JSON.stringify(isolatedStore)}, { schemaVersion: 1 });
        store.write((tx) => {
          tx.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);");
          tx.execute("INSERT INTO kv VALUES ('hello', 'packed');");
        });
        store.close();
        const val = mod.validateStore(${JSON.stringify(isolatedStore)}, { deep: true });
        assert.equal(val.ok, true);
        assert.equal(val.state, "healthy");
        assert.equal(val.checks.verified_sqlite_integrity, true);
        const gcPreview = mod.gcStore(${JSON.stringify(isolatedStore)}, { dryRun: true });
        assert.equal(gcPreview.ok, true);
        console.log("ESM_OK");
      `;
      const esmProc = spawnSync(process.execPath, ["--input-type=module", "-e", esmScript], {
        cwd: unpackDir,
        encoding: "utf8",
        timeout: 30_000,
      });
      if (esmProc.error) {
        throw esmProc.error;
      }
      assert.equal(
        esmProc.status,
        0,
        `Isolated ESM import failed:\n${esmProc.stdout}\n${esmProc.stderr}`,
      );
      assert.ok(esmProc.stdout.includes("ESM_OK"));

      // Isolated CLI smoke test: fsinspect <tmp> --json
      const cliProc = spawnSync(process.execPath, [unpackedCli, "fsinspect", probeDir, "--json"], {
        cwd: unpackDir,
        encoding: "utf8",
        timeout: 30_000,
      });
      if (cliProc.error) {
        throw cliProc.error;
      }
      assert.equal(
        cliProc.status,
        0,
        `Unpacked CLI fsinspect failed:\n${cliProc.stdout}\n${cliProc.stderr}`,
      );
      const env = JSON.parse(cliProc.stdout) as {
        ok: boolean;
        store: unknown;
        path_exists: boolean;
        mount: { fstype: string; local_locks: boolean; persistent: boolean };
        relocation: { reloc_hash: string; sharing_scope: string };
      };
      assert.equal(env.ok, true);
      assert.equal(env.store, null);
      assert.equal(env.path_exists, true);
      assert.equal(typeof env.mount.fstype, "string");
      assert.match(env.relocation.reloc_hash, /^[0-9a-f]{32}$/);
    });
  });
});

// ---------------------------------------------------------------------------
// Test 3: Bidirectional Python <-> TypeScript Interoperability Suite
// ---------------------------------------------------------------------------

describe("Test 3: Bidirectional Python <-> TypeScript interoperability", () => {
  it("3a. WAL interop: Python init/write -> TS open/read/write/compact(vacuum) -> Python read & deep validate", () => {
    withTempDir("fsqlite-interop-wal-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "wal-store");

      // Step 1: Python creates WAL store and writes initial rows.
      runPythonFsqlite(
        `
import sys
from fsqlite import init_wal_store

store_dir = sys.argv[1]
with init_wal_store(store_dir, schema_version=3) as store:
    def setup(tx):
        tx.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, author TEXT NOT NULL, val TEXT NOT NULL);")
        tx.execute("INSERT INTO items VALUES (1, 'python', 'alpha');")
        tx.execute("INSERT INTO items VALUES (2, 'python', 'beta');")
    store.write(setup)
`,
        [storeDir],
      );

      // Step 2: TypeScript opens WAL store, reads Python rows, inserts TS rows, runs compact(vacuum: true).
      const tsStore = openWalStore(storeDir, { schemaVersion: 3 });
      try {
        const pyRows = tsStore.read((rtx) =>
          rtx.fetchall("SELECT id, author, val FROM items ORDER BY id ASC;"),
        );
        assert.deepEqual(pyRows, [
          [1, "python", "alpha"],
          [2, "python", "beta"],
        ]);

        tsStore.write((tx) => {
          tx.execute("INSERT INTO items VALUES (3, 'typescript', 'gamma');");
          tx.execute("DELETE FROM items WHERE id = 2;");
        });

        const cmp = tsStore.compact({ vacuum: true });
        assert.equal(cmp.vacuum, true);
        assert.equal(cmp.optimize_ran, true);
        assert.equal(cmp.checkpoint_complete, true);
        assert.equal(cmp.epoch_rotated, true);
        assert.equal(cmp.vacuum_state, 0);
      } finally {
        tsStore.close();
      }

      // Step 3: Python reads final rows & runs validate_store(deep=True).
      const pyOut = runPythonFsqlite(
        `
import json, sys
from fsqlite import open_wal_store, validate_store

store_dir = sys.argv[1]
with open_wal_store(store_dir, schema_version=3) as store:
    rows = store.read(lambda rtx: rtx.fetchall("SELECT id, author, val FROM items ORDER BY id ASC;"))
val = validate_store(store_dir, deep=True)
print(json.dumps({"rows": [list(r) for r in rows], "val": val}))
`,
        [storeDir],
      );

      const parsed = JSON.parse(pyOut) as {
        rows: unknown[][];
        val: { ok: boolean; state: string; checks: { verified_sqlite_integrity: boolean } };
      };
      assert.deepEqual(parsed.rows, [
        [1, "python", "alpha"],
        [3, "typescript", "gamma"],
      ]);
      assert.equal(parsed.val.ok, true);
      assert.equal(parsed.val.state, "healthy");
      assert.equal(parsed.val.checks.verified_sqlite_integrity, true);
    });
  });

  it("3b. SnapshotStore CAS interop: Python init -> TS write -> Python write & read_latest -> TS deep validate", () => {
    withTempDir("fsqlite-interop-snap-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "snap-store");

      // Step 1: Python initializes snapshot store (gen 1) and commits gen 2.
      runPythonFsqlite(
        `
import sys
from fsqlite import init_snapshot_store

store_dir = sys.argv[1]
with init_snapshot_store(store_dir, schema_version=2) as store:
    def gen2(tx):
        tx.execute("CREATE TABLE log (seq INTEGER PRIMARY KEY, lang TEXT NOT NULL);")
        tx.execute("INSERT INTO log VALUES (1, 'python-gen2');")
    ver, _ = store.write(gen2)
    assert ver == 2, f"expected ver=2, got {ver}"
`,
        [storeDir],
      );

      // Step 2: TypeScript opens SnapshotStore, reads gen 2, writes gen 3.
      const tsSnap = openSnapshotStore(storeDir, { schemaVersion: 2 });
      try {
        const rowsBefore = tsSnap.readLatest((rtx) =>
          rtx.fetchall("SELECT seq, lang FROM log ORDER BY seq ASC;"),
        );
        assert.deepEqual(rowsBefore, [[1, "python-gen2"]]);

        const writeRes = tsSnap.write((tx) => {
          tx.execute("INSERT INTO log VALUES (2, 'typescript-gen3');");
          return "ts-ok";
        });
        assert.equal(writeRes.version, 3);
        assert.equal(writeRes.result, "ts-ok");
      } finally {
        tsSnap.close();
      }

      // Step 3: Python writes gen 4 and reads latest.
      const pyOut = runPythonFsqlite(
        `
import json, sys
from fsqlite import open_snapshot_store

store_dir = sys.argv[1]
with open_snapshot_store(store_dir, schema_version=2) as store:
    ver, _ = store.write(lambda tx: tx.execute("INSERT INTO log VALUES (3, 'python-gen4');"))
    assert ver == 4, f"expected ver=4, got {ver}"
    rows = store.read_latest(lambda rtx: rtx.fetchall("SELECT seq, lang FROM log ORDER BY seq ASC;"))
print(json.dumps({"ver": ver, "rows": [list(r) for r in rows]}))
`,
        [storeDir],
      );
      const pyParsed = JSON.parse(pyOut) as { ver: number; rows: unknown[][] };
      assert.equal(pyParsed.ver, 4);
      assert.deepEqual(pyParsed.rows, [
        [1, "python-gen2"],
        [2, "typescript-gen3"],
        [3, "python-gen4"],
      ]);

      // Step 4: TypeScript deep-validates entire 4-generation receipt chain & snapshots.
      const val = validateStore(storeDir, { deep: true });
      assert.equal(val.ok, true);
      assert.equal(val.state, "healthy");
      assert.equal(val.checks.verified_checksums, true);
      assert.equal(val.checks.verified_sqlite_integrity, true);
      assert.equal(val.checks.present_snapshots, 4);
      assert.equal(val.checks.reclaimed_snapshots, 0);
      assert.equal(val.checks.foreign_key_violations, 0);
    });
  });

  it("3c. Cross-language CasBlobs GC interop (A10): Python live+orphan -> TS quiescent GC -> Python --deep --blobs validate", () => {
    withTempDir("fsqlite-interop-cas-gc-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "cas-store");

      // Step 1: Python creates WAL CAS store, registers docs.body_hash, puts 1 live blob + 1 orphan blob.
      const pySetupOut = runPythonFsqlite(
        `
import json, sys
from fsqlite import CasBlobs, init_wal_store

store_dir = sys.argv[1]
with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas", schema_version=1) as store:
    cas = CasBlobs(store_dir)
    def setup(tx):
        tx.execute("CREATE TABLE docs (id INTEGER PRIMARY KEY, body_hash TEXT NOT NULL);")
        cas.register_column(tx, "docs", "body_hash", nullable=False)
    store.write(setup)

    live_bytes = b"live payload across python and typescript"
    live_hash, _ = cas.put_and_commit(
        store,
        live_bytes,
        lambda tx, h: tx.execute("INSERT INTO docs VALUES (1, ?);", (h,)),
    )

    # Publish an unreferenced orphan CAS blob cleanly through CasBlobs.put_staged() + cleanup_temp()
    orphan_bytes = b"orphan payload to be swept by typescript gc"
    staged = cas.put_staged(orphan_bytes)
    orphan_hash = staged.sha256
    staged.cleanup_temp()

print(json.dumps({
    "live_hash": live_hash,
    "orphan_hash": orphan_hash,
    "live_path": str(cas.path_for(live_hash)),
    "orphan_path": str(cas.path_for(orphan_hash)),
}))
`,
        [storeDir],
      );

      const { live_hash, orphan_hash, live_path, orphan_path } = JSON.parse(pySetupOut) as {
        live_hash: string;
        orphan_hash: string;
        live_path: string;
        orphan_path: string;
      };
      assert.ok(fs.existsSync(live_path), "live CAS blob should exist before GC");
      assert.ok(fs.existsSync(orphan_path), "orphan CAS blob should exist before GC");

      // Step 2: TypeScript runs destructive quiescent GC.
      const gcRes = gcStore(storeDir, { dryRun: false, quiescent: true });
      assert.equal(gcRes.ok, true);
      assert.equal(gcRes.state, "healthy");
      assert.ok(gcRes.gc !== null);
      assert.equal(gcRes.gc.reclaimable_blobs, 1);
      assert.equal(gcRes.gc.deleted_blobs, 1);

      assert.ok(fs.existsSync(live_path), "live CAS blob MUST remain intact after GC");
      assert.ok(!fs.existsSync(orphan_path), "orphan CAS blob MUST be deleted after GC");
      assert.equal(
        new CasBlobs(storeDir).get(live_hash, { verify: true }).toString("utf8"),
        "live payload across python and typescript",
      );
      assert.equal(new CasBlobs(storeDir).exists(orphan_hash), false);

      // Step 3: Python runs validate_store(deep=True, verify_blobs=True).
      const pyValOut = runPythonFsqlite(
        `
import json, sys
from fsqlite import validate_store

val = validate_store(sys.argv[1], deep=True, verify_blobs=True)
print(json.dumps(val))
`,
        [storeDir],
      );
      const pyVal = JSON.parse(pyValOut) as {
        ok: boolean;
        state: string;
        checks: { verified_sqlite_integrity: boolean; verified_blobs: boolean };
      };
      assert.equal(pyVal.ok, true);
      assert.equal(pyVal.state, "healthy");
      assert.equal(pyVal.checks.verified_sqlite_integrity, true);
      assert.equal(pyVal.checks.verified_blobs, true);
    });
  });

  it("3d. Live foreign-runtime DirLock interop (A18): live Python holder blocks TypeScript; release unblocks", async () => {
    await withTempDirAsync("fsqlite-interop-dirlock-", async (tmpDir) => {
      const locksDir = path.join(tmpDir, "locks");
      fs.mkdirSync(locksDir, { mode: 0o700 });

      const pyHoldScript = `
import sys
from fsqlite import DirLock

locks_dir = sys.argv[1]
lock = DirLock(locks_dir, "maintenance", local_locks=True, ttl_ms=30000, timeout_ms=5000)
lock.acquire()
sys.stdout.write("LOCKED\\n")
sys.stdout.flush()
sys.stdin.read()
lock.release()
sys.stdout.write("RELEASED\\n")
sys.stdout.flush()
`;

      const child = spawn(
        "uv",
        ["run", "--directory", PYTHON_PKG_DIR, "--frozen", "python", "-c", pyHoldScript, locksDir],
        { stdio: ["pipe", "pipe", "pipe"] },
      );

      let stderrBuf = "";
      child.stderr.on("data", (chunk: Buffer) => {
        stderrBuf += chunk.toString("utf8");
      });

      try {
        // Wait for Python process to signal LOCKED.
        await new Promise<void>((resolve, reject) => {
          let stdoutBuf = "";
          const onData = (chunk: Buffer): void => {
            stdoutBuf += chunk.toString("utf8");
            if (stdoutBuf.includes("LOCKED\n")) {
              child.stdout.off("data", onData);
              resolve();
            }
          };
          child.stdout.on("data", onData);
          child.once("exit", (code) => {
            if (!stdoutBuf.includes("LOCKED\n")) {
              reject(
                new Error(`Python lock holder exited early (code=${String(code)}): ${stderrBuf}`),
              );
            }
          });
        });

        // While Python holds maintenance.lock, TypeScript MUST NOT steal it -> LockTimeoutError!
        const tsContender = new DirLock(locksDir, "maintenance", {
          localLocks: true,
          timeoutMs: 250,
          pollMinMs: 20,
          pollMaxMs: 40,
        });
        assert.throws(() => tsContender.acquire(), LockTimeoutError);

        // Ask Python to release cleanly by closing stdin.
        child.stdin.end();
        const exitCode = await new Promise<number | null>((resolve) => {
          child.once("exit", (code) => resolve(code));
        });
        assert.equal(exitCode, 0, `Python lock holder exit error: ${stderrBuf}`);
      } finally {
        if (child.exitCode === null) {
          child.kill("SIGKILL");
        }
      }

      // Now TypeScript acquires and releases cleanly!
      const tsAfter = new DirLock(locksDir, "maintenance", {
        localLocks: true,
        timeoutMs: 1_000,
      });
      const acquired = tsAfter.withLock((owner) => owner.token);
      assert.match(acquired, /^[0-9a-f-]{36}$/);
      assert.equal(fs.existsSync(path.join(locksDir, "maintenance.lock")), false);
    });
  });

  it("3e. Lossless ProjectionManifest >= 2^63 unsigned dev/ino & nanosecond round-trip (F8)", () => {
    withTempDir("fsqlite-interop-manifest-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "proj-store");
      const tsDev = (1n << 63n) + 1n; // 9223372036854775809
      const tsIno = (1n << 64n) - 7n; // 18446744073709551609
      const tsNs = 1797781183000000001n;

      const pyDev = (1n << 63n) + 42n;
      const pyIno = (1n << 64n) - 1n; // UINT64_MAX
      const pyNs = 1797781183000000002n; // adjacent nanosecond!

      const digestA = sha256Hex("file-a");
      const digestB = sha256Hex("file-b");

      // Step 1: TypeScript inserts >= 2^63 dev/ino & nanosecond timestamp via ProjectionManifest.
      const store = initWalStore(storeDir, { blobsMode: "projection", schemaVersion: 1 });
      try {
        store.write((tx) => {
          ProjectionManifest.upsertEntry(tx, {
            relPath: "a.txt",
            dev: tsDev,
            ino: tsIno,
            ctimeNs: tsNs,
            sizeBytes: 123n,
            mtimeNs: tsNs,
            contentSha256: digestA,
            indexedAt: utcNowIso(),
            racy: 0,
          });
        });
      } finally {
        store.close();
      }

      // Step 2: Python reads exact values via decode_u64_be and inserts adjacent nanosecond row.
      const pyOut = runPythonFsqlite(
        `
import json, sys
from fsqlite import ProjectionManifest, decode_u64_be, encode_u64_be, open_wal_store

store_dir, digest_b = sys.argv[1], sys.argv[2]
with open_wal_store(store_dir) as store:
    def read_raw(rtx):
        row = rtx.fetchone(
            "SELECT dev, ino, ctime_ns, mtime_ns FROM fsqlite_source_manifest WHERE rel_path = 'a.txt';"
        )
        assert row is not None
        return {
            "dev": str(decode_u64_be(row[0])),
            "ino": str(decode_u64_be(row[1])),
            "ctime_ns": str(row[2]),
            "mtime_ns": str(row[3]),
        }
    got = store.read(read_raw)
    assert got["dev"] == str((1 << 63) + 1), got
    assert got["ino"] == str((1 << 64) - 7), got
    assert got["ctime_ns"] == "1797781183000000001", got
    assert got["mtime_ns"] == "1797781183000000001", got

    def write_b(tx):
        tx.execute(
            "INSERT INTO fsqlite_source_manifest "
            "(rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, content_sha256, indexed_at, racy) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
            (
                "b.txt",
                encode_u64_be((1 << 63) + 42),
                encode_u64_be((1 << 64) - 1),
                1797781183000000002,
                456,
                1797781183000000002,
                digest_b,
                "2026-12-20T00:00:00Z",
                0,
            ),
        )
    store.write(write_b)

print(json.dumps(got))
`,
        [storeDir, digestB],
      );
      const pyGot = JSON.parse(pyOut) as {
        dev: string;
        ino: string;
        ctime_ns: string;
        mtime_ns: string;
      };
      assert.equal(pyGot.dev, tsDev.toString());
      assert.equal(pyGot.ino, tsIno.toString());
      assert.equal(pyGot.mtime_ns, tsNs.toString());

      // Step 3: TypeScript reads BOTH rows back via ProjectionManifest with zero precision loss!
      const tsReopen = openWalStore(storeDir);
      try {
        const entryA = tsReopen.read((rtx) => ProjectionManifest.getEntry(rtx, "a.txt"));
        const entryB = tsReopen.read((rtx) => ProjectionManifest.getEntry(rtx, "b.txt"));
        assert.ok(entryA !== null);
        assert.ok(entryB !== null);
        assert.equal(entryA.dev, tsDev);
        assert.equal(entryA.ino, tsIno);
        assert.equal(entryA.mtimeNs, tsNs);
        assert.equal(entryA.ctimeNs, tsNs);

        assert.equal(entryB.dev, pyDev);
        assert.equal(entryB.ino, pyIno);
        assert.equal(entryB.mtimeNs, pyNs);
        assert.equal(entryB.ctimeNs, pyNs);
        assert.equal(entryB.mtimeNs - entryA.mtimeNs, 1n);

        // Sanity-check encodeU64Be / decodeU64Be helpers directly too.
        assert.equal(decodeU64Be(encodeU64Be(pyIno)), pyIno);
      } finally {
        tsReopen.close();
      }
    });
  });

  it("3f. Cross-language seal() interop: TS seals WAL store -> Python verifies 0600, DELETE journal, app_id, rows", () => {
    withTempDir("fsqlite-interop-seal-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "wal-src");
      const sealedDest = path.join(tmpDir, "exported.sqlite");

      const store = initWalStore(storeDir, { schemaVersion: 7 });
      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, label TEXT NOT NULL);");
          tx.execute("INSERT INTO records VALUES (10, 'sealed-from-ts');");
          tx.execute("INSERT INTO records VALUES (20, 'verified-by-py');");
        });
      } finally {
        store.close();
      }

      const sealEnv = sealStore(storeDir, sealedDest);
      assert.equal(sealEnv.ok, true);
      assert.equal(sealEnv.state, "healthy");
      assert.ok(sealEnv.seal !== null);
      assert.equal(sealEnv.seal.export_scope, "database-only");
      assert.equal(sealEnv.seal.has_external_blobs, false);
      assert.equal(sealEnv.seal.foreign_key_violations, 0);

      const pyOut = runPythonFsqlite(
        `
import json, os, sqlite3, stat, sys

dest = sys.argv[1]
mode = stat.S_IMODE(os.stat(dest).st_mode)
conn = sqlite3.connect(f"file:{dest}?mode=ro", uri=True)
try:
    jm = conn.execute("PRAGMA journal_mode;").fetchone()[0].lower()
    app_id = conn.execute("PRAGMA application_id;").fetchone()[0]
    uv = conn.execute("PRAGMA user_version;").fetchone()[0]
    qc = conn.execute("PRAGMA quick_check;").fetchall()
    rows = conn.execute("SELECT id, label FROM records ORDER BY id ASC;").fetchall()
finally:
    conn.close()
print(json.dumps({
    "mode": mode,
    "journal_mode": jm,
    "application_id": app_id,
    "user_version": uv,
    "quick_check": [list(r) for r in qc],
    "rows": [list(r) for r in rows],
}))
`,
        [sealedDest],
      );

      const parsed = JSON.parse(pyOut) as {
        mode: number;
        journal_mode: string;
        application_id: number;
        user_version: number;
        quick_check: string[][];
        rows: unknown[][];
      };
      assert.equal(parsed.mode, 0o600);
      assert.equal(parsed.journal_mode, "delete");
      assert.equal(parsed.application_id, APP_ID);
      assert.equal(parsed.user_version, 7);
      assert.deepEqual(parsed.quick_check, [["ok"]]);
      assert.deepEqual(parsed.rows, [
        [10, "sealed-from-ts"],
        [20, "verified-by-py"],
      ]);
    });
  });
});

// ---------------------------------------------------------------------------
// Test 4: Direct Library & CLI Unit Coverage (recognize, gc, cli, index)
// ---------------------------------------------------------------------------

describe("Test 4: Direct recognize, gc, cli, and index coverage", () => {
  it("exports complete public API surface from index.ts", () => {
    assert.equal(VERSION, "0.1.0");
    assert.equal(typeof fsqlite.inspectFilesystem, "function");
    assert.equal(typeof fsqlite.recognizeStore, "function");
    assert.equal(typeof fsqlite.validateStore, "function");
    assert.equal(typeof fsqlite.statsStore, "function");
    assert.equal(typeof fsqlite.doctorStore, "function");
    assert.equal(typeof fsqlite.compactStore, "function");
    assert.equal(typeof fsqlite.sealStore, "function");
    assert.equal(typeof fsqlite.gcStore, "function");
    assert.deepEqual(
      [...PUBLISHED_SUBCOMMANDS],
      ["info", "validate", "fsinspect", "stats", "doctor", "compact", "gc", "seal"],
    );
  });

  it("reuses open registry connection during in-process recognize/validate/stats/doctor", () => {
    withTempDir("fsqlite-ts-registry-reuse-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "wal");
      const store = initWalStore(storeDir, { schemaVersion: 4 });
      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE t (id INTEGER PRIMARY KEY);");
          tx.execute("INSERT INTO t VALUES (1);");
        });

        // Calling info, validate --deep, stats, doctor while LocalStore is open MUST borrow registry!
        const info = recognizeStore(storeDir);
        assert.equal(info.ok, true);
        assert.equal(info.user_version, 4);
        assert.ok(info.revision !== null);
        assert.equal(info.revision.revision, 1);

        const val = validateStore(storeDir, { deep: true });
        assert.equal(val.ok, true);
        assert.equal(val.checks.verified_sqlite_integrity, true);

        const st = statsStore(storeDir);
        assert.equal(st.ok, true);
        assert.ok(st.stats !== null && st.stats.page_size !== null && st.stats.page_size >= 512);

        const doc = doctorStore(storeDir);
        assert.equal(doc.ok, true);
        assert.equal(doc.sqlite_version_supported, true);

        // Original handle remains completely usable and unaffected!
        const count = store.read((rtx) => rtx.fetchone("SELECT COUNT(*) FROM t;"));
        assert.deepEqual(count, [1]);
      } finally {
        store.close();
      }
    });
  });

  it("enforces B6 header-only fallback on disallowed mount or SQLite < 3.51.3 in info/doctor while validate fails closed", () => {
    withTempDir("fsqlite-ts-b6-gates-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "wal");
      const store = initWalStore(storeDir, { schemaVersion: 5 });
      store.close();

      const remoteResolver = (): MountInfo => makeFakeRemoteMount();

      // info falls back to header-only on disallowed mount
      const infoRemote = recognizeStore(storeDir, { mountResolver: remoteResolver });
      assert.equal(infoRemote.ok, true);
      assert.equal(infoRemote.user_version, 5);
      assert.equal(infoRemote.revision, null);
      assert.ok(infoRemote.diagnostics.length >= 1);

      // doctor falls back to header-only with warning finding
      const docRemote = doctorStore(storeDir, {
        mountResolver: remoteResolver,
        sqliteVersionOverride: [3, 50, 0],
      });
      assert.equal(docRemote.ok, true);
      assert.equal(docRemote.sqlite_version_supported, false);
      const codes = new Set(docRemote.findings.map((f) => f.code));
      assert.ok(codes.has("NON_LOCAL_MOUNT"));
      assert.ok(codes.has("UNSUPPORTED_SQLITE_VERSION"));

      // validate fails closed on disallowed mount or SQLite < 3.51.3
      assert.throws(
        () => validateStore(storeDir, { mountResolver: remoteResolver }),
        NonLocalMountError,
      );
      assert.throws(
        () => validateStore(storeDir, { sqliteVersionOverride: [3, 50, 0] }),
        UnsupportedSqliteVersionError,
      );
    });
  });

  it("reports A14 foreign key violations cleanly while healthy and rejects D6/F2 invalid options", () => {
    withTempDir("fsqlite-ts-fk-d6-f2-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "wal-fk");
      const store = initWalStore(storeDir, { blobsMode: "none", schemaVersion: 1 });
      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY);");
          tx.execute(
            "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id));",
          );
        });
      } finally {
        store.close();
      }

      // Inject a caller FK violation out-of-band via python sqlite3 (with foreign_keys=OFF).
      runPythonFsqlite(
        `
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("PRAGMA foreign_keys = OFF;")
conn.execute("INSERT INTO child VALUES (1, 999);")
conn.commit()
conn.close()
`,
        [path.join(storeDir, "data.sqlite")],
      );

      const val = validateStore(storeDir, { deep: true });
      assert.equal(val.ok, true);
      assert.equal(val.state, "healthy");
      assert.equal(val.checks.verified_sqlite_integrity, true);
      assert.equal(val.checks.foreign_key_violations, 1);

      // D6 combinations
      assert.throws(
        () => validateStore(storeDir, { deep: false, verifyBlobs: true }),
        InvalidArgumentError,
      );
      assert.throws(
        () => validateStore(storeDir, { deep: true, verifyBlobs: true }),
        InvalidArgumentError,
      );

      // F2 runtime options validation + QuiescenceRequiredError
      assert.throws(
        () => gcStore(storeDir, false as unknown as Record<string, unknown>),
        InvalidArgumentError,
      );
      assert.throws(() => gcStore(storeDir, { retain: 0 }), InvalidArgumentError);
      assert.throws(
        () => gcStore(storeDir, { dryRun: false, quiescent: false }),
        QuiescenceRequiredError,
      );
    });
  });

  it("supports strictly read-only 0555/0444 snapshot inspection and seal, plus quiescent GC locks/.tmp-* cleanup", () => {
    withTempDir("fsqlite-ts-snap-ro-gc-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "snap");
      const snap = initSnapshotStore(storeDir, { schemaVersion: 1 });
      try {
        snap.write((tx) => {
          tx.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);");
          tx.execute("INSERT INTO notes VALUES (1, 'gen2');");
        });
        snap.write((tx) => {
          tx.execute("INSERT INTO notes VALUES (2, 'gen3');");
        });
      } finally {
        snap.close();
      }

      // Plant abandoned locks/.tmp-<uuid>/owner file + top-level leftover staging file.
      const locksDir = path.join(storeDir, "locks");
      fs.mkdirSync(locksDir, { recursive: true, mode: 0o700 });
      const abandonedLockTmp = path.join(locksDir, ".tmp-abandoned-token");
      fs.mkdirSync(abandonedLockTmp, { mode: 0o700 });
      fs.writeFileSync(path.join(abandonedLockTmp, "owner-stale.json"), "{}");
      fs.writeFileSync(path.join(storeDir, "fsqlite.json.tmp.leftover"), "{}");

      // Run quiescent GC retaining 1 snapshot (retires gen 1 & gen 2 payloads, preserves all 3 receipts!).
      const gcRes = gcStore(storeDir, { dryRun: false, quiescent: true, retain: 1 });
      assert.equal(gcRes.ok, true);
      assert.ok(gcRes.gc !== null);
      assert.equal(gcRes.gc.deleted_snapshots, 2);
      assert.equal(gcRes.gc.deleted_staging, 2);
      assert.equal(gcRes.gc.retained_receipts, 3);
      assert.equal(fs.existsSync(abandonedLockTmp), false);

      // Lock down entire snapshot store tree to 0555 dirs / 0444 files.
      const lockDown = (p: string): void => {
        const st = fs.lstatSync(p);
        if (st.isDirectory()) {
          for (const entry of fs.readdirSync(p)) {
            lockDown(path.join(p, entry));
          }
          fs.chmodSync(p, 0o555);
        } else {
          fs.chmodSync(p, 0o444);
        }
      };
      lockDown(storeDir);

      // info, validate --deep, stats, doctor, and seal MUST all succeed with zero writes!
      const info = recognizeStore(storeDir);
      assert.equal(info.ok, true);
      assert.equal(info.head_version, 3);

      const val = validateStore(storeDir, { deep: true });
      assert.equal(val.ok, true);
      assert.equal(val.checks.present_snapshots, 1);
      assert.equal(val.checks.reclaimed_snapshots, 2);

      const st = statsStore(storeDir);
      assert.equal(st.ok, true);
      assert.equal(st.stats?.snapshot_count, 1);
      assert.equal(st.stats?.receipt_count, 3);

      const doc = doctorStore(storeDir);
      assert.equal(doc.ok, true);

      const sealDest = path.join(tmpDir, "snap-sealed.sqlite");
      const sealed = sealStore(storeDir, sealDest);
      assert.equal(sealed.ok, true);
      assert.ok(fs.existsSync(sealDest));
      assert.equal(fs.statSync(sealDest).mode & 0o777, 0o600);
    });
  });

  it("handles human-readable output, --help, --retain validation, and invalid flag JSON envelopes in cli.ts", () => {
    withTempDir("fsqlite-ts-cli-unit-", (tmpDir) => {
      const storeDir = path.join(tmpDir, "wal");
      const store = initWalStore(storeDir, { schemaVersion: 1 });
      store.close();

      // --help exits 0
      const helpRes = runCliInProcess(["--help"]);
      assert.equal(helpRes.exitCode, 0);
      assert.ok(helpRes.stdout.includes("usage: fsqlite"));

      // Human-readable output across all 8 subcommands
      assert.equal(runCliInProcess(["fsinspect", storeDir]).exitCode, 0);
      assert.equal(runCliInProcess(["info", storeDir]).exitCode, 0);
      assert.equal(runCliInProcess(["validate", storeDir, "--deep"]).exitCode, 0);
      assert.equal(runCliInProcess(["stats", storeDir]).exitCode, 0);
      assert.equal(runCliInProcess(["doctor", storeDir]).exitCode, 0);
      assert.equal(runCliInProcess(["compact", storeDir]).exitCode, 0);
      assert.equal(runCliInProcess(["gc", storeDir]).exitCode, 0);
      assert.equal(
        runCliInProcess(["seal", storeDir, path.join(tmpDir, "human.sqlite")]).exitCode,
        0,
      );

      // Invalid --retain value like "2abc" must fail closed with INVALID_ARGUMENT
      const badRetain = runCliInProcess(["gc", storeDir, "--retain", "2abc", "--json"]);
      assert.equal(badRetain.exitCode, 1);
      const badRetainEnv = JSON.parse(badRetain.stdout) as { error: { code: string } };
      assert.equal(badRetainEnv.error.code, "INVALID_ARGUMENT");

      // Unknown flag with --json emits structured INVALID_ARGUMENT envelope
      const badFlag = runCliInProcess(["info", storeDir, "--bogus-flag", "--json"]);
      assert.equal(badFlag.exitCode, 1);
      const badFlagEnv = JSON.parse(badFlag.stdout) as {
        ok: boolean;
        state: string;
        error: { code: string; name: string };
      };
      assert.equal(badFlagEnv.ok, false);
      assert.equal(badFlagEnv.state, "error");
      assert.equal(badFlagEnv.error.code, "INVALID_ARGUMENT");
      assert.equal(badFlagEnv.error.name, "InvalidArgumentError");

      // Missing subcommand with --json
      const noSub = runCliInProcess(["--json"]);
      assert.equal(noSub.exitCode, 1);
      assert.equal(
        (JSON.parse(noSub.stdout) as { error: { code: string } }).error.code,
        "INVALID_ARGUMENT",
      );

      // compact on snapshot store fails with InvalidArgumentError
      const snapDir = path.join(tmpDir, "snap");
      const snap = initSnapshotStore(snapDir);
      snap.close();
      assert.throws(() => compactStore(snapDir), InvalidArgumentError);
      assert.equal(inspectFilesystem(path.join(tmpDir, "nonexistent-child")).store, null);
    });
  });
});
