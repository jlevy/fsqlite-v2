/**
 * Comprehensive unit, invariant, and stress tests for fsqlite f2.0 TypeScript storage engines:
 * - LocalStore (WAL): wal.ts
 * - Hybrid Blobs (CacheBlobs, CasBlobs, ProjectionManifest): blobs.ts
 * - SnapshotStore (CAS immutable snapshots): snapshot.ts
 * - InboxCoalescer (append-only inbox coalescing): inbox.ts
 */

import * as assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  CacheBlobs,
  CasBlobs,
  ProjectionManifest,
  decodeU64Be,
  encodeU64Be,
  normalizeRelPath,
} from "../src/blobs.js";
import { syncDir, syncFile } from "../src/durability.js";
import {
  CommitOutcomeUnknownError,
  CorruptStoreError,
  GuestReadRequiresExportError,
  HandleOwnershipError,
  InvalidArgumentError,
  IoError,
  NewerSchemaError,
  NonLocalMountError,
  ReadOnlyTransactionError,
  StoreAlreadyExistsError,
  StoreConfigConflictError,
  TransactionAbortedError,
  UnsupportedSqliteVersionError,
  WriteConflictError,
} from "../src/errors.js";
import {
  InboxCoalescer,
  appendEnvelope,
  drainInbox,
  generateEnvelopeId,
  pruneApplied,
} from "../src/inbox.js";
import {
  APP_ID,
  FORMAT_VERSION,
  MAX_INBOX_BYTES,
  SAFE_INT_MAX,
  SAFE_INT_MIN,
  canonicalJsonBytes,
  newUuidv4,
  sha256Hex,
  utcNowIso,
} from "../src/json-strict.js";
import { MountInfo } from "../src/mount.js";
import {
  CommitManifest,
  SnapshotStore,
  discoverSnapshotHead,
  initSnapshotStore,
  openOrCreateSnapshotStore,
  openSnapshotStore,
  validateCommitReceipt,
} from "../src/snapshot.js";
import {
  MIN_SQLITE_VERSION,
  borrowRegistryConnection,
  checkSqliteVersion,
  initWalStore,
  openOrCreateWalStore,
  openWalStore,
  readOnlyGuest,
  readSqliteHeaderReadonly,
  registryInodeCount,
  validateGuardedSql,
} from "../src/wal.js";

function withTempDir(fn: (tmpDir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fsqlite-ts-engines-"));
  try {
    fn(dir);
  } finally {
    // Ensure chmod'd 0555/0444 subtrees can always be removed cleanly.
    const restorePerms = (p: string): void => {
      try {
        const st = fs.lstatSync(p);
        if (st.isSymbolicLink()) return;
        if (st.isDirectory()) {
          fs.chmodSync(p, 0o700);
          for (const entry of fs.readdirSync(p)) {
            restorePerms(path.join(p, entry));
          }
        } else {
          fs.chmodSync(p, 0o600);
        }
      } catch {
        // Ignore cleanup errors.
      }
    };
    restorePerms(dir);
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function fakeLocalMount(mountPoint = "/"): MountInfo {
  return new MountInfo({
    fstype: process.platform === "darwin" ? "apfs" : "ext4",
    mountPoint,
    classification: "local-disk",
    localLocks: true,
    persistent: true,
    resolutionMethod: "sbin_mount",
  });
}

function fakeSharedMount(mountPoint = "/mnt/nfs"): MountInfo {
  return new MountInfo({
    fstype: "nfs4",
    mountPoint,
    classification: "persistent-shared",
    localLocks: false,
    persistent: true,
    resolutionMethod: "mountinfo_tree",
  });
}

function makeNodeErrnoError(code: string, message: string): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

// ===========================================================================
// 1. LocalStore (WAL engine) tests
// ===========================================================================

describe("LocalStore (WAL engine)", () => {
  it("enforces A14 SQLite >= 3.51.3 admission and supports attestedBackport", () => {
    assert.deepEqual(MIN_SQLITE_VERSION, [3, 51, 3]);
    const live = checkSqliteVersion();
    assert.ok(live[0] >= 3);

    assert.deepEqual(checkSqliteVersion([3, 51, 3]), [3, 51, 3]);
    assert.deepEqual(checkSqliteVersion([3, 52, 0]), [3, 52, 0]);

    assert.throws(
      () => checkSqliteVersion([3, 51, 2]),
      (err: unknown) =>
        err instanceof UnsupportedSqliteVersionError &&
        err.code === "UNSUPPORTED_SQLITE_VERSION" &&
        err.details["sqlite_version"] === "3.51.2",
    );

    assert.deepEqual(checkSqliteVersion([3, 50, 4], { attestedBackport: true }), [3, 50, 4]);

    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "old-sqlite");
      assert.throws(
        () => initWalStore(storeDir, { sqliteVersionOverride: [3, 51, 2] }),
        UnsupportedSqliteVersionError,
      );
      assert.equal(fs.existsSync(storeDir), false);
    });
  });

  it("enforces E12 pre-step rejection of durability='cache' + blobsMode='cas'", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "forbidden-e12");
      assert.throws(
        () => initWalStore(storeDir, { durability: "cache", blobsMode: "cas" }),
        InvalidArgumentError,
      );
      assert.equal(fs.existsSync(storeDir), false);
    });
  });

  it("initializes, pre-creates B5 blobs dirs, surfaces D4 Darwin metadata, adopts, and enforces A4 ceiling", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "wal-store");
      const store = initWalStore(storeDir, {
        durability: "authoritative",
        blobsMode: "cas",
        schemaVersion: 2,
      });

      try {
        assert.equal(store.engine, "wal");
        assert.equal(store.durability, "authoritative");
        assert.equal(store.blobsMode, "cas");
        assert.equal(store.descriptor.format, FORMAT_VERSION);
        assert.equal(store.descriptor.app_id, APP_ID);
        assert.equal(store.darwinDurabilityMetadata.platform, process.platform);
        assert.equal(
          store.darwinDurabilityMetadata.darwinLibuvFsyncCaveat,
          process.platform === "darwin",
        );

        // B5: pre-created blobs/ subtree and no leftover init.intent.json
        assert.equal(fs.existsSync(path.join(storeDir, "fsqlite.json")), true);
        assert.equal(fs.existsSync(path.join(storeDir, "init.intent.json")), false);
        assert.equal(fs.existsSync(path.join(storeDir, "blobs", ".trash")), true);
        assert.equal(fs.existsSync(path.join(storeDir, "blobs", "cas")), true);

        // Registry reuse & borrowRegistryConnection
        const st = fs.lstatSync(path.join(storeDir, "data.sqlite"), { bigint: true });
        const borrowed = borrowRegistryConnection(st.dev, st.ino, (entry) => entry?.storeId);
        assert.equal(borrowed, store.storeId);

        const countBefore = registryInodeCount();
        const second = openWalStore(storeDir, { schemaVersion: 2 });
        assert.equal(registryInodeCount(), countBefore);
        assert.equal(second.storeId, store.storeId);
        second.close();

        // existOk: false throws StoreAlreadyExistsError
        assert.throws(
          () => initWalStore(storeDir, { blobsMode: "cas", schemaVersion: 2, existOk: false }),
          StoreAlreadyExistsError,
        );

        // Config conflict throws StoreConfigConflictError
        assert.throws(
          () =>
            openOrCreateWalStore(storeDir, {
              durability: "authoritative",
              blobsMode: "none",
              schemaVersion: 2,
            }),
          StoreConfigConflictError,
        );

        // A4: schemaVersion ceiling enforced on adoption and open
        assert.throws(
          () =>
            openOrCreateWalStore(storeDir, {
              durability: "authoritative",
              blobsMode: "cas",
              schemaVersion: 1,
            }),
          NewerSchemaError,
        );
        assert.throws(() => openWalStore(storeDir, { schemaVersion: 1 }), NewerSchemaError);

        // Compatible adoption succeeds and syncs storeDir (C4/D2)
        const syncedDirs: string[] = [];
        const adopted = initWalStore(storeDir, {
          durability: "authoritative",
          blobsMode: "cas",
          schemaVersion: 3,
          existOk: true,
          syncDirFn: (d) => {
            syncedDirs.push(d);
            syncDir(d);
          },
        });
        assert.equal(adopted.storeId, store.storeId);
        assert.ok(syncedDirs.includes(storeDir));
        adopted.close();
      } finally {
        store.close();
      }

      // Header inspection after registry closed
      const hdr = readSqliteHeaderReadonly(path.join(storeDir, "data.sqlite"));
      assert.equal(hdr.applicationId, APP_ID);
      assert.equal(hdr.userVersion, 2);
    });
  });

  it("recovers crashed init.intent.json with mandatory E3 syncDir barrier", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "crashed-init");
      fs.mkdirSync(storeDir, { mode: 0o700 });
      const intentStoreId = newUuidv4();
      const intent = {
        format: "f2.0",
        store_id: intentStoreId,
        engine: "wal",
        durability: "authoritative",
        blobs_mode: "none",
        app_id: APP_ID,
        schema_version: 1,
        attempt_id: newUuidv4(),
        created_at: utcNowIso(),
      };
      fs.writeFileSync(path.join(storeDir, "init.intent.json"), canonicalJsonBytes(intent));

      // existOk=false refuses in-flight init
      assert.throws(
        () => initWalStore(storeDir, { schemaVersion: 1, existOk: false }),
        StoreAlreadyExistsError,
      );

      // Mismatched options refuse with StoreConfigConflictError
      assert.throws(
        () => initWalStore(storeDir, { schemaVersion: 2, existOk: true }),
        StoreConfigConflictError,
      );

      const events: string[] = [];
      const store = initWalStore(storeDir, {
        schemaVersion: 1,
        existOk: true,
        syncDirFn: (d) => {
          events.push(`syncDir:${path.basename(d)}`);
          syncDir(d);
        },
        linkFn: (src, dst) => {
          events.push(`link:${path.basename(dst)}`);
          fs.linkSync(src, dst);
        },
      });
      try {
        assert.equal(store.storeId, intentStoreId);
        const firstSyncIdx = events.indexOf(`syncDir:${path.basename(storeDir)}`);
        const dataLinkIdx = events.indexOf("link:data.sqlite");
        assert.ok(firstSyncIdx >= 0 && dataLinkIdx > firstSyncIdx);
      } finally {
        store.close();
      }
    });
  });

  it("enforces F5/F10/E13 SQL scanner guards, C9 ReadTx guards, C3 OR ROLLBACK & RAISE(ROLLBACK), and F3 deferred FK", () => {
    // Direct scanner unit checks (Node 22+ compatible without setAuthorizer)
    for (const bad of [
      "",
      "   -- comment only\n",
      "SELECT 1; SELECT 2;",
      "SELECT 1\x00",
      "/* unterminated",
      "ATTACH DATABASE ':memory:' AS x;",
      "DETACH DATABASE x;",
      "BEGIN IMMEDIATE;",
      "COMMIT;",
      "END;",
      "ROLLBACK;",
      "SAVEPOINT sp1;",
      "RELEASE sp1;",
    ]) {
      assert.throws(() => validateGuardedSql(bad), InvalidArgumentError, `Should reject: ${bad}`);
    }

    for (const badRead of [
      "INSERT INTO t VALUES (1);",
      "UPDATE t SET x = 1;",
      "DELETE FROM t;",
      "CREATE TABLE x (id INT);",
      "DROP TABLE t;",
      "PRAGMA query_only = OFF;",
      "PRAGMA query_only(0);",
      "PRAGMA optimize;",
      "PRAGMA wal_checkpoint(TRUNCATE);",
    ]) {
      assert.throws(
        () => validateGuardedSql(badRead, { readOnly: true }),
        ReadOnlyTransactionError,
        `ReadTx should reject: ${badRead}`,
      );
    }

    assert.equal(validateGuardedSql("PRAGMA table_info('t');", { readOnly: true }), "PRAGMA");

    withTempDir((tmp) => {
      const store = initWalStore(path.join(tmp, "guards"));
      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, u INTEGER UNIQUE);");
          tx.execute("INSERT INTO items (id, u) VALUES (1, 100);");
          // Single CREATE TRIGGER with semicolons inside BEGIN ... END MUST be allowed!
          tx.execute(`
            CREATE TRIGGER guard_neg BEFORE INSERT ON items
            WHEN NEW.u < 0
            BEGIN
              SELECT RAISE(ROLLBACK, 'negative value forbidden');
            END;
          `);
          tx.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY);");
          tx.execute(
            "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);",
          );
        });

        // C9: ReadTx blocks mutating statements & query_only escape
        store.read((rtx) => {
          assert.equal(rtx.scalar("SELECT u FROM items WHERE id = 1;"), 100);
          assert.throws(
            () => rtx.execute("INSERT INTO items VALUES (2, 200);"),
            ReadOnlyTransactionError,
          );
          assert.throws(() => rtx.execute("PRAGMA query_only = OFF;"), ReadOnlyTransactionError);
          assert.throws(
            () => rtx.execute("ATTACH DATABASE ':memory:' AS a;"),
            InvalidArgumentError,
          );
        });

        // C3a: Caught INSERT OR ROLLBACK permanently invalidates Tx
        assert.throws(() => {
          store.write((tx) => {
            tx.execute("INSERT INTO items (id, u) VALUES (2, 200);");
            try {
              tx.execute("INSERT OR ROLLBACK INTO items (id, u) VALUES (3, 100);");
            } catch {
              // Swallowed by caller!
            }
            // Any subsequent statement MUST fail closed with TransactionAbortedError!
            assert.throws(
              () => tx.execute("INSERT INTO items (id, u) VALUES (4, 400);"),
              TransactionAbortedError,
            );
            return "should-not-commit";
          });
        }, TransactionAbortedError);

        // Verify zero rows leaked after OR ROLLBACK
        assert.equal(
          store.read((rtx) => rtx.scalar("SELECT COUNT(*) FROM items;")),
          1,
        );

        // C3b: Caught RAISE(ROLLBACK) trigger permanently invalidates Tx
        assert.throws(() => {
          store.write((tx) => {
            tx.execute("INSERT INTO items (id, u) VALUES (5, 500);");
            try {
              tx.execute("INSERT INTO items (id, u) VALUES (6, -1);");
            } catch {
              // Swallowed trigger rollback!
            }
            return "swallowed";
          });
        }, TransactionAbortedError);

        assert.equal(
          store.read((rtx) => rtx.scalar("SELECT COUNT(*) FROM items;")),
          1,
        );

        // F3: Deferred FK failure on COMMIT rolls back cleanly, preserves SQLite constraint error,
        // and writeRetryable NEVER retries it!
        let fkInvocations = 0;
        assert.throws(
          () => {
            store.writeRetryable(
              (tx) => {
                fkInvocations += 1;
                tx.execute("INSERT INTO child (id, pid) VALUES (1, 999);");
              },
              { maxRetries: 4 },
            );
          },
          (err: unknown) =>
            err instanceof Error &&
            !(err instanceof WriteConflictError) &&
            err.message.toLowerCase().includes("foreign key"),
        );
        assert.equal(fkInvocations, 1);

        // Connection must remain healthy for subsequent writes after F3 rollback!
        store.write((tx) => {
          tx.execute("INSERT INTO parent (id) VALUES (42);");
          tx.execute("INSERT INTO child (id, pid) VALUES (1, 42);");
        });
        assert.equal(
          store.read((rtx) => rtx.scalar("SELECT pid FROM child WHERE id = 1;")),
          42,
        );

        // F8: executeBigInt on ReadTx & Tx
        store.write((tx) => {
          tx.execute("CREATE TABLE bigs (id INTEGER PRIMARY KEY, ns INTEGER);");
          tx.execute("INSERT INTO bigs (id, ns) VALUES (?, ?);", [1, 1797781183000000001n]);
        });
        const nsVal = store.read((rtx) =>
          rtx.executeBigInt("SELECT ns FROM bigs WHERE id = 1;").scalar(),
        );
        assert.equal(nsVal, 1797781183000000001n);
      } finally {
        store.close();
      }
    });
  });

  it("enforces A12 write single-invocation vs writeRetryable opt-in retries", () => {
    withTempDir((tmp) => {
      const store = initWalStore(path.join(tmp, "retry"));
      try {
        store.write((tx) => tx.execute("CREATE TABLE c (id INTEGER PRIMARY KEY, v INT);"));

        let singleCalls = 0;
        assert.throws(() => {
          store.write(() => {
            singleCalls += 1;
            throw new WriteConflictError("simulated conflict");
          });
        }, WriteConflictError);
        assert.equal(singleCalls, 1);

        let retryCalls = 0;
        const val = store.writeRetryable(
          (tx) => {
            retryCalls += 1;
            if (retryCalls < 3) {
              throw new WriteConflictError("transient conflict");
            }
            tx.execute("INSERT INTO c (id, v) VALUES (1, ?);", [retryCalls]);
            return retryCalls;
          },
          { maxRetries: 5 },
        );
        assert.equal(val, 3);
        assert.equal(retryCalls, 3);
      } finally {
        store.close();
      }
    });
  });

  it("enforces A15/C7 cachedProjection and compact({ vacuum: true }) pre/post epoch rotation + crash recovery", () => {
    withTempDir((tmp) => {
      const store = initWalStore(path.join(tmp, "compact-wal"));
      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);");
          tx.execute("INSERT INTO kv VALUES ('a', '1');");
        });

        let computeCount = 0;
        const load = (): number =>
          store.cachedProjection("kv-count", (rtx) => {
            computeCount += 1;
            return Number(rtx.scalar("SELECT COUNT(*) FROM kv;"));
          });

        assert.equal(load(), 1);
        assert.equal(load(), 1);
        assert.equal(computeCount, 1); // Cache hit!

        store.write((tx) => tx.execute("INSERT INTO kv VALUES ('b', '2');"));
        assert.equal(load(), 2);
        assert.equal(computeCount, 2); // Invalidated by revision bump!

        const revBefore = store.revision();
        const epochsSeen: string[] = [revBefore.epoch];

        // Normal compact(vacuum=false)
        const c1 = store.compact({ vacuum: false });
        assert.equal(c1.optimize_ran, true);
        assert.equal(c1.vacuum, false);
        assert.equal(c1.epoch_rotated, false);
        assert.equal(c1.vacuum_state, 0);
        assert.equal(c1.checkpoint_complete, true);

        // Simulated mid-VACUUM crash leaving vacuum_state = 1 (C7)
        assert.throws(() => {
          store.compact({
            vacuum: true,
            _beforeVacuumHook: () => {
              throw new Error("simulated crash before VACUUM");
            },
          });
        }, /simulated crash before VACUUM/);

        const midRev = store.revision();
        assert.equal(midRev.vacuum_state, 1);
        assert.notEqual(midRev.epoch, revBefore.epoch);
        epochsSeen.push(midRev.epoch);

        // C7: While vacuum_state === 1, cachedProjection bypasses BOTH reuse AND fill!
        assert.equal(load(), 2);
        assert.equal(load(), 2);
        assert.equal(computeCount, 4); // Both calls recomputed!

        // Subsequent compact({ vacuum: false }) recovers vacuum_state = 1 -> 0 with second epoch rotation!
        const c2 = store.compact({ vacuum: false });
        assert.equal(c2.vacuum, true);
        assert.equal(c2.epoch_rotated, true);
        assert.equal(c2.vacuum_state, 0);
        assert.equal(c2.checkpoint_complete, true);
        assert.equal(c2.wal_bytes, 0);

        const revAfter = store.revision();
        assert.equal(revAfter.vacuum_state, 0);
        assert.ok(!epochsSeen.includes(revAfter.epoch));
        assert.ok(revAfter.revision >= revBefore.revision + 3);

        // Cache resumes working cleanly once vacuum_state === 0
        assert.equal(load(), 2);
        assert.equal(load(), 2);
        assert.equal(computeCount, 5);
      } finally {
        store.close();
      }
    });
  });

  it("supports live readOnlyGuest, fails closed on 0555 live WAL, and exports 0600 DELETE seal()", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "guest-seal-wal");
      const store = initWalStore(storeDir, { blobsMode: "cas", schemaVersion: 7 });
      const sealDest = path.join(tmp, "exported.sqlite");

      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);");
          tx.execute("INSERT INTO notes VALUES (1, 'hello');");
        });

        // Live coordinated guest read while store is open
        const liveBody = readOnlyGuest(storeDir, (rtx) =>
          rtx.scalar("SELECT body FROM notes WHERE id = 1;"),
        );
        assert.equal(liveBody, "hello");

        // Reject seal destination inside storeDir
        assert.throws(() => store.seal(path.join(storeDir, "inside.sqlite")), InvalidArgumentError);

        // Seal to external path
        const sealRes = store.seal(sealDest);
        assert.equal(sealRes.export_scope, "database-only");
        assert.equal(sealRes.has_external_blobs, true);
        assert.equal(sealRes.warnings.length, 1);
        assert.equal(sealRes.foreign_key_violations, 0);
        assert.ok(sealRes.bytes > 0);
        assert.equal(fs.statSync(sealDest).mode & 0o777, 0o600);

        // Reject overwriting existing seal destination
        assert.throws(() => store.seal(sealDest), InvalidArgumentError);
      } finally {
        store.close();
      }

      // 0555 live WAL directory without -shm fails closed with GuestReadRequiresExportError!
      for (const sidecar of ["data.sqlite-wal", "data.sqlite-shm"]) {
        const p = path.join(storeDir, sidecar);
        if (fs.existsSync(p)) fs.unlinkSync(p);
      }
      fs.chmodSync(path.join(storeDir, "data.sqlite"), 0o444);
      fs.chmodSync(storeDir, 0o555);
      try {
        assert.throws(
          () => readOnlyGuest(storeDir, (rtx) => rtx.scalar("SELECT COUNT(*) FROM notes;")),
          GuestReadRequiresExportError,
        );
      } finally {
        fs.chmodSync(storeDir, 0o700);
        fs.chmodSync(path.join(storeDir, "data.sqlite"), 0o600);
      }

      // Frozen sealed file inside 0555/0444 dir succeeds with frozen=true!
      const roSealDir = path.join(tmp, "ro-seal-dir");
      fs.mkdirSync(roSealDir, { mode: 0o700 });
      const roSealPath = path.join(roSealDir, "frozen.sqlite");
      fs.copyFileSync(sealDest, roSealPath);
      fs.chmodSync(roSealPath, 0o444);
      fs.chmodSync(roSealDir, 0o555);
      try {
        const frozenBody = readOnlyGuest(
          roSealPath,
          (rtx) => rtx.scalar("SELECT body FROM notes WHERE id = 1;"),
          { frozen: true, schemaVersion: 7 },
        );
        assert.equal(frozenBody, "hello");
      } finally {
        fs.chmodSync(roSealDir, 0o700);
        fs.chmodSync(roSealPath, 0o600);
      }
    });
  });

  it("relocates WAL cache on shared mounts to verified local 0700 dir and falls back to :memory: when allowed", () => {
    withTempDir((tmp) => {
      // Relocate WAL cache from simulated shared mount to verified local 0700 cache root
      const sharedDir = path.join(tmp, "shared-mount-path");
      const localCacheRoot = path.join(tmp, "local-cache-root");
      const relocStore = initWalStore(sharedDir, {
        durability: "cache",
        blobsMode: "none",
        mountResolver: (p) =>
          path.resolve(p).startsWith(path.resolve(localCacheRoot))
            ? fakeLocalMount(localCacheRoot)
            : fakeSharedMount(),
        env: { FSQLITE_LOCAL_CACHE_ROOT: localCacheRoot },
      });
      try {
        assert.equal(relocStore.relocated, true);
        assert.equal(relocStore.sharingScope, "shared-local");
        assert.ok(relocStore.effectivePath.startsWith(localCacheRoot));
        relocStore.write((tx) => {
          tx.execute("CREATE TABLE r (x INT);");
          tx.execute("INSERT INTO r VALUES (99);");
        });
        assert.equal(
          relocStore.read((rtx) => rtx.scalar("SELECT x FROM r;")),
          99,
        );
      } finally {
        relocStore.close();
      }

      const reqDir = path.join(tmp, "shared-cache");
      const memStore = initWalStore(reqDir, {
        durability: "cache",
        blobsMode: "none",
        allowMemoryFallback: true,
        mountResolver: () => fakeSharedMount(),
        env: { FSQLITE_LOCAL_CACHE_ROOT: path.join(tmp, "no-local") },
      });
      try {
        assert.equal(memStore.relocated, true);
        assert.equal(memStore.sharingScope, "process-memory");
        assert.equal(memStore.effectivePath, ":memory:");
        memStore.write((tx) => {
          tx.execute("CREATE TABLE m (x INT);");
          tx.execute("INSERT INTO m VALUES (7);");
        });
        assert.equal(
          memStore.read((rtx) => rtx.scalar("SELECT x FROM m;")),
          7,
        );
      } finally {
        memStore.close();
      }

      // Authoritative WAL on shared mount fails closed with NonLocalMountError
      assert.throws(
        () =>
          initWalStore(path.join(tmp, "shared-auth"), {
            durability: "authoritative",
            mountResolver: () => fakeSharedMount(),
          }),
        NonLocalMountError,
      );
    });
  });
});

// ===========================================================================
// 2. Hybrid Blobs (CacheBlobs, CasBlobs, ProjectionManifest) tests
// ===========================================================================

describe("Hybrid Blobs (CacheBlobs, CasBlobs, ProjectionManifest)", () => {
  it("supports CacheBlobs put/get/exists/delete and rejects symlinks & invalid keys", () => {
    withTempDir((tmp) => {
      const store = initWalStore(path.join(tmp, "cache-blobs"), {
        durability: "cache",
        blobsMode: "cache",
      });
      try {
        const blobs = new CacheBlobs(store.effectivePath);
        assert.equal(blobs.get("missing-key"), null);
        assert.equal(blobs.exists("missing-key"), false);

        const target = blobs.put("item_1.bin", Buffer.from("cached-payload"), { durable: true });
        assert.equal(fs.statSync(target).mode & 0o777, 0o600);
        assert.equal(blobs.exists("item_1.bin"), true);
        assert.deepEqual(blobs.get("item_1.bin"), Buffer.from("cached-payload"));

        // Invalid keys and shards rejected
        assert.throws(() => blobs.put("../escape", Buffer.from("x")), InvalidArgumentError);
        assert.throws(() => blobs.put("UPPER", Buffer.from("x")), InvalidArgumentError);
        assert.throws(
          () => blobs.put("ok-key", Buffer.from("x"), { shard: "ZZ" }),
          InvalidArgumentError,
        );

        // Symlink target fails closed via O_NOFOLLOW
        const outside = path.join(tmp, "outside.txt");
        fs.writeFileSync(outside, "secret");
        const symPath = blobs.pathFor("sym-key", { shard: "ab" });
        fs.mkdirSync(path.dirname(symPath), { recursive: true, mode: 0o700 });
        fs.symlinkSync(outside, symPath);
        assert.throws(() => blobs.get("sym-key", { shard: "ab" }), CorruptStoreError);
        assert.throws(() => blobs.delete("sym-key", { shard: "ab" }), CorruptStoreError);

        assert.equal(blobs.delete("item_1.bin"), true);
        assert.equal(blobs.delete("item_1.bin"), false);
      } finally {
        store.close();
      }
    });
  });

  it("enforces CasBlobs E12, registerColumn, A6 dual-path durability barriers, and temp retention", () => {
    withTempDir((tmp) => {
      // E12: non-cas store rejected
      const nonCas = initWalStore(path.join(tmp, "non-cas"), { blobsMode: "none" });
      try {
        assert.throws(() => new CasBlobs(nonCas.effectivePath), InvalidArgumentError);
      } finally {
        nonCas.close();
      }

      const storeDir = path.join(tmp, "cas-store");
      const store = initWalStore(storeDir, {
        durability: "authoritative",
        blobsMode: "cas",
      });
      try {
        const events: string[] = [];
        const cas = new CasBlobs(storeDir, {
          syncFileFn: (p) => {
            events.push(`syncFile:${path.basename(p)}`);
            syncFile(p);
          },
          syncDirFn: (d) => {
            events.push(`syncDir:${path.basename(d)}`);
            syncDir(d);
          },
        });

        // Register & unregister columns
        store.write((tx) => {
          tx.execute("CREATE TABLE docs (id INTEGER PRIMARY KEY, content_hash TEXT NOT NULL);");
          cas.registerColumn(tx, "docs", "content_hash");
          assert.throws(() => cas.registerColumn(tx, "docs", "missing_col"), InvalidArgumentError);
          assert.throws(() => cas.registerColumn(tx, "fsqlite_meta", "key"), InvalidArgumentError);
        });

        const payload = Buffer.from("authoritative-cas-blob-data");
        const digest = sha256Hex(payload);

        // Path 1: New link durability barriers + retained tmpPath
        events.length = 0;
        const staged1 = cas.putStaged(payload);
        assert.equal(staged1.sha256, digest);
        assert.equal(staged1.deduplicated, false);
        assert.equal(fs.existsSync(staged1.tmpPath), true); // Retained until post-commit!
        assert.ok(events.includes(`syncDir:${digest.slice(0, 2)}`));
        assert.ok(events.includes("syncDir:cas"));
        assert.equal(staged1.cleanupTemp(), true);
        assert.equal(fs.existsSync(staged1.tmpPath), false);

        // Path 2 (A6): EEXIST dedup MUST execute syncFile(target) + syncDir(shard) + syncDir(cas)!
        events.length = 0;
        const staged2 = cas.putStaged(payload);
        assert.equal(staged2.deduplicated, true);
        assert.equal(fs.existsSync(staged2.tmpPath), true);
        assert.deepEqual(events, [
          `syncFile:${digest}`,
          `syncDir:${digest.slice(0, 2)}`,
          "syncDir:cas",
        ]);
        staged2.cleanupTemp();

        // putAndCommit retains blobs/.tmp-<uuid> DURING commitFn and unlinks strictly AFTER commit
        const payload2 = Buffer.from("second-cas-payload");
        let tmpCountDuringTx = 0;
        const { sha256: h2, result: insertedId } = cas.putAndCommit(store, payload2, (tx, h) => {
          tmpCountDuringTx = fs
            .readdirSync(path.join(storeDir, "blobs"))
            .filter((f) => f.startsWith(".tmp-")).length;
          tx.execute("INSERT INTO docs (id, content_hash) VALUES (1, ?);", [h]);
          return 1;
        });
        assert.equal(insertedId, 1);
        assert.equal(tmpCountDuringTx, 1);
        const tmpCountAfter = fs
          .readdirSync(path.join(storeDir, "blobs"))
          .filter((f) => f.startsWith(".tmp-")).length;
        assert.equal(tmpCountAfter, 0);
        assert.deepEqual(cas.get(h2, { verify: true }), payload2);

        // Detect tampered CAS blob on get() and on EEXIST dedup
        fs.writeFileSync(cas.pathFor(h2), Buffer.from("corrupted-content!!"));
        assert.throws(() => cas.get(h2, { verify: true }), CorruptStoreError);
        assert.throws(() => cas.putStaged(payload2), CorruptStoreError);
      } finally {
        store.close();
      }
    });
  });

  it("enforces ProjectionManifest F8 u64/bigint round-trip, F7 source-clock, C16 racy re-hash, and A27 stability retry", () => {
    // F8: unsigned 64-bit encoding including 2^63 + 1 and 2^64 - 1
    const highBitValues = [0n, 1n, (1n << 63n) - 1n, 1n << 63n, (1n << 63n) + 1n, (1n << 64n) - 1n];
    for (const v of highBitValues) {
      const encoded = encodeU64Be(v);
      assert.equal(encoded.byteLength, 8);
      assert.equal(decodeU64Be(encoded), v);
    }
    assert.throws(() => encodeU64Be(-1n), InvalidArgumentError);
    assert.throws(() => encodeU64Be(1n << 64n), InvalidArgumentError);

    withTempDir((tmp) => {
      const store = initWalStore(path.join(tmp, "proj-store"), { blobsMode: "projection" });
      const srcRoot = path.join(tmp, "src-tree");
      fs.mkdirSync(path.join(srcRoot, "sub"), { recursive: true, mode: 0o700 });

      try {
        // F8: Lossless SQLite round-trip of dev=2^63+1, ino=2^64-1, and adjacent nanoseconds!
        const devHigh = (1n << 63n) + 1n;
        const inoMax = (1n << 64n) - 1n;
        const ns1 = 1797781183000000001n;
        const ns2 = 1797781183000000002n;
        const dummyHash = sha256Hex("hello");

        store.write((tx) => {
          ProjectionManifest.upsertEntry(tx, {
            relPath: "a.txt",
            dev: devHigh,
            ino: inoMax,
            ctimeNs: ns1,
            sizeBytes: 123n,
            mtimeNs: ns1,
            contentSha256: dummyHash,
            indexedAt: utcNowIso(),
            racy: 0,
          });
          ProjectionManifest.upsertEntry(tx, {
            relPath: "b.txt",
            dev: devHigh,
            ino: inoMax - 1n,
            ctimeNs: ns2,
            sizeBytes: 456n,
            mtimeNs: ns2,
            contentSha256: dummyHash,
            indexedAt: utcNowIso(),
            racy: 1,
          });
        });

        store.read((rtx) => {
          const e1 = ProjectionManifest.getEntry(rtx, "a.txt");
          const e2 = ProjectionManifest.getEntry(rtx, "b.txt");
          assert.ok(e1 !== null && e2 !== null);
          assert.equal(e1.dev, devHigh);
          assert.equal(e1.ino, inoMax);
          assert.equal(e1.ctimeNs, ns1);
          assert.equal(e1.mtimeNs, ns1);
          assert.equal(e2.ctimeNs, ns2);
          assert.equal(e2.mtimeNs, ns2);
          assert.notEqual(e1.mtimeNs, e2.mtimeNs);
          assert.equal(ProjectionManifest.listEntries(rtx).length, 2);
        });

        // Clean manifest for live syncTree tests
        store.write((tx) => {
          tx.execute("DELETE FROM fsqlite_source_manifest;");
          tx.execute("CREATE TABLE docs (rel_path TEXT PRIMARY KEY, sha TEXT NOT NULL);");
        });

        const fileA = path.join(srcRoot, "sub", "alpha.txt");
        fs.writeFileSync(fileA, "version-1");

        // normalizeRelPath validation
        assert.equal(normalizeRelPath(srcRoot, fileA), "sub/alpha.txt");
        assert.throws(() => normalizeRelPath(srcRoot, "../escape.txt"), InvalidArgumentError);
        assert.throws(() => normalizeRelPath(srcRoot, "sub\\alpha.txt"), InvalidArgumentError);
        assert.throws(() => normalizeRelPath(srcRoot, "/etc/passwd"), InvalidArgumentError);

        const indexFn = (
          tx: Parameters<Parameters<typeof store.write>[0]>[0],
          rel: string,
          _data: Buffer,
          sha: string,
        ): void => {
          tx.execute(
            "INSERT INTO docs (rel_path, sha) VALUES (?, ?) ON CONFLICT(rel_path) DO UPDATE SET sha = excluded.sha;",
            [rel, sha],
          );
        };

        // F7: No verified source clock (clockSampler returns null) -> racy=1
        const st1 = ProjectionManifest.syncTree(store, srcRoot, indexFn, {
          clockSampler: () => null,
        });
        assert.equal(st1.indexed, 1);
        assert.equal(st1.racy, 1);
        assert.equal(st1.skipped, 0);

        // C16/E9: Even when verified clock advances well past G, racy=1 MUST be re-hashed once!
        const fileStat = fs.lstatSync(fileA, { bigint: true });
        const futureNs =
          (fileStat.mtimeNs > fileStat.ctimeNs ? fileStat.mtimeNs : fileStat.ctimeNs) +
          10_000_000_000n;

        const st2 = ProjectionManifest.syncTree(store, srcRoot, indexFn, {
          clockSampler: () => futureNs,
          clockGranularityNs: 1_000_000_000n,
        });
        assert.equal(st2.indexed, 1);
        assert.equal(st2.racy, 0);
        assert.equal(st2.skipped, 0);

        // Now racy===0 and verified clock > max(mtime, ctime) + G -> skipped!
        const st3 = ProjectionManifest.syncTree(store, srcRoot, indexFn, {
          clockSampler: () => futureNs,
          clockGranularityNs: 1_000_000_000n,
        });
        assert.equal(st3.indexed, 0);
        assert.equal(st3.skipped, 1);

        // A27: Pre/post lstat stability retry loop
        const fileB = path.join(srcRoot, "flaky.txt");
        fs.writeFileSync(fileB, "initial");
        let mutatedOnce = false;
        const st4 = ProjectionManifest.syncTree(store, srcRoot, indexFn, {
          clockSampler: () => futureNs,
          maxRetries: 2,
          _afterReadHook: (rel, attempt) => {
            if (rel === "flaky.txt" && attempt === 0 && !mutatedOnce) {
              mutatedOnce = true;
              fs.writeFileSync(fileB, "stabilized-content-longer");
            }
          },
        });
        assert.equal(st4.retries, 1);
        assert.equal(st4.indexed, 1);
        assert.equal(
          store.read((rtx) => rtx.scalar("SELECT sha FROM docs WHERE rel_path = 'flaky.txt';")),
          sha256Hex("stabilized-content-longer"),
        );

        // Persistent instability past maxRetries -> WriteConflictError
        let counter = 0;
        assert.throws(() => {
          ProjectionManifest.syncTree(store, srcRoot, indexFn, {
            clockSampler: () => null,
            maxRetries: 2,
            _afterReadHook: (rel) => {
              if (rel === "flaky.txt") {
                counter += 1;
                fs.writeFileSync(fileB, `mut-${counter}-${"x".repeat(counter)}`);
              }
            },
          });
        }, WriteConflictError);

        // Deletion tracking via onDelete callback
        fs.unlinkSync(fileB);
        const deletedList: string[] = [];
        const stDel = ProjectionManifest.syncTree(store, srcRoot, indexFn, {
          clockSampler: () => futureNs,
          onDelete: (tx, rel) => {
            deletedList.push(rel);
            tx.execute("DELETE FROM docs WHERE rel_path = ?;", [rel]);
          },
        });
        assert.equal(stDel.deleted, 1);
        assert.deepEqual(deletedList, ["flaky.txt"]);
        assert.equal(
          store.read((rtx) => ProjectionManifest.getEntry(rtx, "flaky.txt")),
          null,
        );
      } finally {
        store.close();
      }
    });
  });
});

// ===========================================================================
// 3. SnapshotStore tests
// ===========================================================================

describe("SnapshotStore (lock-free CAS immutable snapshots)", () => {
  it("initializes, supports 0555/0444 read-only reads, A7/F6 revalidation, E1 Branch B, E8 adoption, and A4 ceiling", () => {
    withTempDir((tmp) => {
      // E12: cache + cas rejected
      assert.throws(
        () =>
          initSnapshotStore(path.join(tmp, "bad-e12"), {
            durability: "cache",
            blobsMode: "cas",
          }),
        InvalidArgumentError,
      );

      // E1: Branch B fresh-UUID rebuild preserves pre-existing foreign snapshot/staging files
      const branchBDir = path.join(tmp, "branch-b");
      fs.mkdirSync(path.join(branchBDir, "snapshots"), { recursive: true, mode: 0o700 });
      fs.mkdirSync(path.join(branchBDir, "commits"), { recursive: true, mode: 0o700 });
      const foreignAttempt = newUuidv4();
      const foreignSnap = path.join(
        branchBDir,
        "snapshots",
        `000000000001-${foreignAttempt}.sqlite`,
      );
      fs.writeFileSync(foreignSnap, Buffer.from("foreign-in-flight-artifact"));
      fs.writeFileSync(
        path.join(branchBDir, "init.intent.json"),
        canonicalJsonBytes({
          format: "f2.0",
          store_id: newUuidv4(),
          engine: "snapshot",
          durability: "authoritative",
          blobs_mode: "none",
          app_id: APP_ID,
          schema_version: 1,
          attempt_id: foreignAttempt,
          created_at: utcNowIso(),
        }),
      );

      const s1 = initSnapshotStore(branchBDir, { schemaVersion: 1, existOk: true });
      try {
        // Foreign file MUST remain completely untouched!
        assert.equal(fs.existsSync(foreignSnap), true);
        assert.equal(s1.revision().version, 1);

        // Commit gen 2 and gen 3
        const w2 = s1.write((tx) => {
          tx.execute("CREATE TABLE counter (id INTEGER PRIMARY KEY, val INTEGER NOT NULL);");
          tx.execute("INSERT INTO counter VALUES (1, 10);");
          return "gen2";
        });
        assert.equal(w2.version, 2);
        assert.equal(w2.result, "gen2");

        const w3 = s1.write((tx) => {
          tx.execute("UPDATE counter SET val = 20 WHERE id = 1;");
          tx.execute("PRAGMA user_version = 3;");
          return "gen3";
        });
        assert.equal(w3.version, 3);
      } finally {
        s1.close();
      }

      // E8: Simulate legal offline GC reclaiming generation 1 snapshot while keeping commits/000000000001.json
      const gen1Manifest = validateCommitReceipt(
        fs.readFileSync(path.join(branchBDir, "commits", "000000000001.json")),
        {
          expectedVersion: 1,
          expectedStoreId: JSON.parse(
            fs.readFileSync(path.join(branchBDir, "fsqlite.json"), "utf8"),
          ).store_id as string,
        },
      );
      fs.unlinkSync(path.join(branchBDir, "snapshots", gen1Manifest.snapshot));

      // A4: schema ceiling rejected on adoption when HEAD user_version == 3 > 2
      assert.throws(
        () => openOrCreateSnapshotStore(branchBDir, { schemaVersion: 2 }),
        NewerSchemaError,
      );

      // E8: Adoption succeeds even with reclaimed gen-1 snapshot when ceiling >= 3!
      const adopted = openOrCreateSnapshotStore(branchBDir, { schemaVersion: 3 });
      try {
        assert.equal(adopted.revision().version, 3);
        // F6: Stale head candidate 1 (missing snapshot!) automatically revalidates to HEAD 3!
        const valViaF6 = adopted._readWithStaleHeadCandidate(
          (rtx) => rtx.scalar("SELECT val FROM counter WHERE id = 1;"),
          1,
        );
        assert.equal(valViaF6, 20);
      } finally {
        adopted.close();
      }

      // 0555/0444 strictly read-only open + read() + readLatest() (ZERO writes!)
      const setReadOnlyRecursive = (p: string): void => {
        const st = fs.lstatSync(p);
        if (st.isDirectory()) {
          for (const entry of fs.readdirSync(p)) {
            setReadOnlyRecursive(path.join(p, entry));
          }
          fs.chmodSync(p, 0o555);
        } else {
          fs.chmodSync(p, 0o444);
        }
      };
      setReadOnlyRecursive(branchBDir);
      const roStore = openSnapshotStore(branchBDir, { schemaVersion: 3 });
      try {
        assert.equal(discoverSnapshotHead(branchBDir), 3);
        assert.equal(
          roStore.read((rtx) => rtx.scalar("SELECT val FROM counter WHERE id = 1;")),
          20,
        );
        assert.equal(
          roStore.readLatest((rtx) => rtx.scalar("SELECT val FROM counter WHERE id = 1;")),
          20,
        );
        // C9: ReadTx inside SnapshotStore blocks DML
        roStore.read((rtx) => {
          assert.throws(
            () => rtx.execute("UPDATE counter SET val = 999 WHERE id = 1;"),
            ReadOnlyTransactionError,
          );
        });
      } finally {
        roStore.close();
      }
    });
  });

  it("enforces A1 superseded-win counter == 2 (never 3), F1 predecessor sync barrier, and C5 tampered base rejection", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "a1-f1-c5");
      const store = initSnapshotStore(storeDir);

      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE cnt (id INTEGER PRIMARY KEY, n INTEGER NOT NULL);");
          tx.execute("INSERT INTO cnt VALUES (1, 0);");
        }); // gen 2

        // F1: Verify predecessor syncDir(commits/) happens STRICTLY BEFORE commit link(2)!
        const ordering: string[] = [];
        const res3 = store.write(
          (tx) => {
            tx.execute("UPDATE cnt SET n = n + 1 WHERE id = 1;");
            return "ok";
          },
          {
            _syncDirFn: (d) => {
              ordering.push(`syncDir:${path.basename(d)}`);
              syncDir(d);
            },
            _commitLinkFn: (src, dst) => {
              ordering.push(`commitLink:${path.basename(dst)}`);
              fs.linkSync(src, dst);
            },
          },
        );
        assert.equal(res3.version, 3); // n == 1
        const linkIdx = ordering.indexOf("commitLink:000000000003.json");
        assert.ok(linkIdx > 0);
        // Predecessor syncDir(commits/) MUST occur strictly before commitLink AND post-link syncDir(commits/) after!
        assert.ok(ordering.slice(0, linkIdx).includes("syncDir:commits"));
        assert.ok(ordering.slice(linkIdx + 1).includes("syncDir:commits"));

        // F1 failure aborts strictly BEFORE commitLink!
        let commitLinkCalled = false;
        assert.throws(() => {
          store.write((tx) => tx.execute("UPDATE cnt SET n = n + 1 WHERE id = 1;"), {
            _syncDirFn: (d) => {
              if (path.basename(d) === "commits") {
                throw new IoError("simulated F1 predecessor sync failure");
              }
              syncDir(d);
            },
            _commitLinkFn: (src, dst) => {
              commitLinkCalled = true;
              fs.linkSync(src, dst);
            },
          });
        }, IoError);
        assert.equal(commitLinkCalled, false);
        assert.equal(store.revision().version, 3);

        // A1: Superseded-win! Writer A wins gen 4 via link(), then BEFORE A's post-link syncDir,
        // concurrent Writer B builds on gen 4 and publishes gen 5! A MUST return gen 4 cleanly
        // (NEVER retrying), so final counter is 1 + 1 (A) + 1 (B) = 3 (or starting at 0 -> 2!).
        // Reset counter to 0 in gen 4 first so A makes 1 and B makes 2 (never 3!):
        store.write((tx) => tx.execute("UPDATE cnt SET n = 0 WHERE id = 1;")); // gen 4: n = 0
        const writerB = openSnapshotStore(storeDir);
        let aCalls = 0;
        let bCalls = 0;
        try {
          const resA = store.write(
            (tx) => {
              aCalls += 1;
              tx.execute("UPDATE cnt SET n = n + 1 WHERE id = 1;");
              return "A";
            },
            {
              _postLinkBeforeSyncHook: () => {
                // Immediately after A's link(gen 5) succeeded, B commits gen 6 on top of A's gen 5!
                const resB = writerB.write((tx) => {
                  bCalls += 1;
                  tx.execute("UPDATE cnt SET n = n + 1 WHERE id = 1;");
                  return "B";
                });
                assert.equal(resB.version, 6);
              },
            },
          );
          assert.equal(resA.version, 5);
          assert.equal(aCalls, 1);
          assert.equal(bCalls, 1);
          // Final counter MUST be 2, NEVER 3!
          assert.equal(
            store.readLatest((rtx) => rtx.scalar("SELECT n FROM cnt WHERE id = 1;")),
            2,
          );
        } finally {
          writerB.close();
        }

        // C5: Tampered base snapshot rejected BEFORE callback fn is invoked!
        const headVer = store.revision().version;
        const headManifest = validateCommitReceipt(
          fs.readFileSync(
            path.join(storeDir, "commits", `${String(headVer).padStart(12, "0")}.json`),
          ),
          { expectedVersion: headVer, expectedStoreId: store.storeId },
        );
        const snapPath = path.join(storeDir, "snapshots", headManifest.snapshot);
        const snapBytes = fs.readFileSync(snapPath);
        const tampered = Buffer.from(snapBytes);
        tampered[tampered.byteLength - 1] = (tampered[tampered.byteLength - 1] ?? 0) ^ 0xff;
        fs.writeFileSync(snapPath, tampered);

        let callbackInvoked = false;
        assert.throws(() => {
          store.write((tx) => {
            callbackInvoked = true;
            tx.execute("UPDATE cnt SET n = 999 WHERE id = 1;");
          });
        }, CorruptStoreError);
        assert.equal(callbackInvoked, false);
      } finally {
        store.close();
      }
    });
  });

  it("enforces A2/F4 EEXIST & ambiguous link reconciliation, CommitOutcomeUnknownError, and F3 deferred FK", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "reconcile-snap");
      const store = initSnapshotStore(storeDir);

      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE p (id INTEGER PRIMARY KEY);");
          tx.execute(
            "CREATE TABLE c (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES p(id) DEFERRABLE INITIALLY DEFERRED);",
          );
          tx.execute("INSERT INTO p VALUES (1);");
        }); // gen 2

        // F3: Deferred FK failure on COMMIT publishes ZERO snapshots and is NEVER retried!
        const beforeSnaps = fs.readdirSync(path.join(storeDir, "snapshots")).length;
        let fkCalls = 0;
        assert.throws(() => {
          store.writeRetryable(
            (tx) => {
              fkCalls += 1;
              tx.execute("INSERT INTO c VALUES (1, 999);");
            },
            { maxRetries: 3 },
          );
        }, /foreign key/i);
        assert.equal(fkCalls, 1);
        assert.equal(store.revision().version, 2);
        assert.equal(fs.readdirSync(path.join(storeDir, "snapshots")).length, beforeSnaps);

        // A2a: Ambiguous link() error (ETIMEDOUT) when own link actually succeeded -> reconciles as WON!
        const ownAttempt = newUuidv4();
        const wonRes = store.write(
          (tx) => {
            tx.execute("INSERT INTO p VALUES (2);");
            return "recovered-win";
          },
          {
            _attemptIdOverride: ownAttempt,
            _commitLinkFn: (src, dst) => {
              fs.linkSync(src, dst);
              throw makeNodeErrnoError("ETIMEDOUT", "simulated RPC timeout after server commit");
            },
          },
        );
        assert.equal(wonRes.version, 3);
        assert.equal(wonRes.result, "recovered-win");
        assert.equal(
          store.readLatest((rtx) => rtx.scalar("SELECT COUNT(*) FROM p;")),
          2,
        );

        // A2b: Valid foreign winner on EEXIST -> cleans own losing files and throws WriteConflictError
        const other = openSnapshotStore(storeDir);
        const losingAttempt = newUuidv4();
        try {
          assert.throws(() => {
            store.write(
              (tx) => {
                tx.execute("INSERT INTO p VALUES (3);");
              },
              {
                _attemptIdOverride: losingAttempt,
                _beforeCommitLinkHook: () => {
                  other.write((tx) => tx.execute("INSERT INTO p VALUES (100);"));
                },
              },
            );
          }, WriteConflictError);
          // Own losing snapshot & temp manifest MUST be cleaned up!
          assert.equal(
            fs.existsSync(path.join(storeDir, "snapshots", `000000000004-${losingAttempt}.sqlite`)),
            false,
          );
          assert.equal(
            fs.existsSync(path.join(storeDir, "commits", `.tmp-${losingAttempt}.json`)),
            false,
          );
        } finally {
          other.close();
        }

        // A2c/F4: Corrupt / F4-mismatched receipt on EEXIST -> CommitOutcomeUnknownError & ALL files preserved!
        const badAttempt = newUuidv4();
        const forgedOtherAttempt = newUuidv4();
        assert.throws(
          () => {
            store.write(
              (tx) => {
                tx.execute("INSERT INTO p VALUES (4);");
              },
              {
                _attemptIdOverride: badAttempt,
                _beforeCommitLinkHook: (targetVer) => {
                  // Write a receipt whose snapshot fails F4 exact derived filename binding!
                  const forged = new CommitManifest({
                    version: targetVer,
                    attempt_id: badAttempt,
                    snapshot: `${String(targetVer).padStart(12, "0")}-${forgedOtherAttempt}.sqlite`,
                    parent_snapshot: null,
                    store_id: store.storeId,
                    schema_version: 0,
                    sha256: "a".repeat(64),
                    bytes: 4096,
                    created_at: utcNowIso(),
                    writer_id: "forger:1",
                  });
                  fs.writeFileSync(
                    path.join(storeDir, "commits", `${String(targetVer).padStart(12, "0")}.json`),
                    canonicalJsonBytes(forged.toDict()),
                  );
                },
              },
            );
          },
          (err: unknown) =>
            err instanceof CommitOutcomeUnknownError &&
            err.attemptId === badAttempt &&
            err.version === 5,
        );
        // ALL files preserved as evidence!
        assert.equal(
          fs.existsSync(path.join(storeDir, "snapshots", `000000000005-${badAttempt}.sqlite`)),
          true,
        );
        assert.equal(
          fs.existsSync(path.join(storeDir, "commits", `.tmp-${badAttempt}.json`)),
          true,
        );

        // Post-link syncDir(commits/) failure -> CommitOutcomeUnknownError preserving ALL files!
        const storeDir2 = path.join(tmp, "post-link-sync-fail");
        const s2 = initSnapshotStore(storeDir2);
        try {
          const syncFailAttempt = newUuidv4();
          let commitsSyncCount = 0;
          assert.throws(
            () => {
              s2.write(
                (tx) => {
                  tx.execute("CREATE TABLE z (id INTEGER PRIMARY KEY);");
                  tx.execute("INSERT INTO z VALUES (1);");
                },
                {
                  _attemptIdOverride: syncFailAttempt,
                  _syncDirFn: (d) => {
                    if (path.basename(d) === "commits") {
                      commitsSyncCount += 1;
                      if (commitsSyncCount === 2) {
                        throw new IoError("simulated post-link syncDir failure");
                      }
                    }
                    syncDir(d);
                  },
                },
              );
            },
            (err: unknown) =>
              err instanceof CommitOutcomeUnknownError &&
              err.attemptId === syncFailAttempt &&
              err.version === 2,
          );
          assert.equal(fs.existsSync(path.join(storeDir2, "commits", "000000000002.json")), true);
          assert.equal(
            fs.existsSync(path.join(storeDir2, "commits", `.tmp-${syncFailAttempt}.json`)),
            true,
          );
          assert.equal(
            fs.existsSync(
              path.join(storeDir2, "snapshots", `000000000002-${syncFailAttempt}.sqlite`),
            ),
            true,
          );
        } finally {
          s2.close();
        }
      } finally {
        store.close();
      }
    });
  });

  it("exports standalone 0600 DELETE database via SnapshotStore.seal()", () => {
    withTempDir((tmp) => {
      const store = initSnapshotStore(path.join(tmp, "snap-seal"));
      const dest = path.join(tmp, "snap-export.sqlite");
      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE t (k TEXT PRIMARY KEY);");
          tx.execute("INSERT INTO t VALUES ('sealed');");
        });
        const res = store.seal(dest);
        assert.equal(res.export_scope, "database-only");
        assert.equal(res.has_external_blobs, false);
        assert.equal(res.foreign_key_violations, 0);
        assert.equal(fs.statSync(dest).mode & 0o777, 0o600);
        const val = readOnlyGuest(dest, (rtx) => rtx.scalar("SELECT k FROM t;"), { frozen: true });
        assert.equal(val, "sealed");
      } finally {
        store.close();
      }
    });
  });
});

// ===========================================================================
// 4. InboxCoalescer tests (E10, E5, C1, A5, F1)
// ===========================================================================

describe("InboxCoalescer (appendEnvelope, drainInbox, pruneApplied)", () => {
  it("enforces E10 numeric profile, size cap, id===stem, O_NOFOLLOW, and quarantine", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "inbox-e10");
      const store = initSnapshotStore(storeDir);

      try {
        // E10: Accepts safe integer boundaries & normalizes -0 -> 0
        const okEnv = appendEnvelope(storeDir, {
          min: SAFE_INT_MIN,
          max: SAFE_INT_MAX,
          negZero: -0,
          frac: 1.5,
        });
        const rawText = fs.readFileSync(okEnv.path, "utf8");
        assert.ok(rawText.includes('"negZero":0'));
        assert.ok(!rawText.includes('"negZero":-0'));

        // E10: Rejects 9007199254740991.5 (rounds to 2^53), 2^53, NaN, Infinity
        assert.throws(
          () => appendEnvelope(storeDir, { bad: Number("9007199254740991.5") }),
          InvalidArgumentError,
        );
        assert.throws(
          () => appendEnvelope(storeDir, { bad: SAFE_INT_MAX + 1 }),
          InvalidArgumentError,
        );
        assert.throws(() => appendEnvelope(storeDir, { bad: Number.NaN }), InvalidArgumentError);
        assert.throws(
          () => appendEnvelope(storeDir, { bad: Number.POSITIVE_INFINITY }),
          InvalidArgumentError,
        );

        // Rejects payload > 1 MiB
        assert.throws(
          () => appendEnvelope(storeDir, { big: "a".repeat(MAX_INBOX_BYTES + 16) }),
          InvalidArgumentError,
        );

        // Raw malformed envelope with 9007199254740991.5 on disk fails closed by default
        const badRawId = generateEnvelopeId();
        const badRawPath = path.join(storeDir, "inbox", `${badRawId}.json`);
        fs.writeFileSync(
          badRawPath,
          `{"id":"${badRawId}","created_at":"${utcNowIso()}","producer":"p:1","kind":"event","payload":9007199254740991.5}`,
        );
        assert.throws(() => drainInbox(store, () => undefined), InvalidArgumentError);

        // id !== stem mismatch rejected & quarantined when quarantineMalformed=true
        const stemId = generateEnvelopeId();
        const wrongId = generateEnvelopeId();
        fs.writeFileSync(
          path.join(storeDir, "inbox", `${stemId}.json`),
          canonicalJsonBytes({
            id: wrongId,
            created_at: utcNowIso(),
            producer: "p:1",
            kind: "event",
            payload: 1,
          }),
        );

        // Symlink envelope rejected via O_NOFOLLOW
        const symTarget = path.join(tmp, "outside-env.json");
        const symId = generateEnvelopeId();
        fs.writeFileSync(
          symTarget,
          canonicalJsonBytes({
            id: symId,
            created_at: utcNowIso(),
            producer: "p:1",
            kind: "event",
            payload: 1,
          }),
        );
        const symEnvPath = path.join(storeDir, "inbox", `${symId}.json`);
        fs.symlinkSync(symTarget, symEnvPath);
        assert.throws(() => drainInbox(store, () => undefined), InvalidArgumentError);
        fs.unlinkSync(symEnvPath);

        const drained = drainInbox(
          store,
          (tx, id, payload) => {
            tx.execute("CREATE TABLE IF NOT EXISTS log (id TEXT PRIMARY KEY, body TEXT);");
            tx.execute("INSERT INTO log VALUES (?, ?);", [id, JSON.stringify(payload)]);
          },
          { quarantineMalformed: true },
        );
        assert.equal(drained.quarantinedFiles.length, 2);
        assert.deepEqual(drained.appliedIds, [okEnv.id]);
        assert.equal(drained.committedVersion, 2);
        assert.equal(fs.readdirSync(path.join(storeDir, "inbox", ".quarantine")).length, 2);
      } finally {
        store.close();
      }
    });
  });

  it("enforces E5 verified-snapshot + C1 syncDir(commits/) fast-path unlink and A5/C1 pruneApplied", () => {
    withTempDir((tmp) => {
      const storeDir = path.join(tmp, "inbox-e5-c1-a5");
      const store = initSnapshotStore(storeDir);
      const coalescer = new InboxCoalescer(store);

      try {
        store.write((tx) => {
          tx.execute("CREATE TABLE events (id TEXT PRIMARY KEY, n INTEGER NOT NULL);");
        }); // gen 2

        const e1 = coalescer.append({ n: 10 }, { envelopeId: "env-00000001" });
        const e2 = coalescer.append({ n: 20 }, { envelopeId: "env-00000002" });

        // Simulate crash AFTER commit BEFORE unlink by saving e1's bytes and restoring it!
        const savedE1 = fs.readFileSync(e1.path);
        let applyCalls = 0;
        const applyFn = (
          tx: Parameters<Parameters<typeof store.write>[0]>[0],
          eid: string,
          payload: unknown,
        ): void => {
          applyCalls += 1;
          const rec = payload as { n: number };
          tx.execute("INSERT INTO events (id, n) VALUES (?, ?);", [eid, rec.n]);
        };

        const d1 = drainInbox(store, applyFn, { nowMs: 1_000_000 });
        assert.equal(d1.committedVersion, 3);
        assert.deepEqual(d1.appliedIds, [e1.id, e2.id]);
        assert.equal(applyCalls, 2);
        assert.equal(fs.existsSync(e1.path), false);
        assert.equal(fs.existsSync(e2.path), false);

        // Restore e1 into inbox/ to simulate crash-before-unlink recovery!
        fs.writeFileSync(e1.path, savedE1);

        // Fast-path idempotent unlink MUST execute syncDir(commits/) (C1) and NOT publish gen 4!
        const syncLog: string[] = [];
        const d2 = drainInbox(store, applyFn, {
          syncDirFn: (d) => {
            syncLog.push(path.basename(d));
            syncDir(d);
          },
        });
        assert.equal(d2.committedVersion, null);
        assert.equal(d2.fastPathUnlinked, true);
        assert.deepEqual(d2.appliedIds, []);
        assert.deepEqual(d2.skippedAlreadyAppliedIds, [e1.id]);
        assert.deepEqual(d2.unlinkedIds, [e1.id]);
        assert.equal(applyCalls, 2); // Never double-applied!
        assert.equal(store.revision().version, 3);
        assert.ok(syncLog.indexOf("commits") >= 0);
        assert.ok(syncLog.indexOf("inbox") > syncLog.indexOf("commits"));

        // A5: Default pruneApplied (replayWindowMs: null) retains ALL rows & publishes 0 generations!
        const pDefault = coalescer.pruneApplied();
        assert.equal(pDefault.committedVersion, null);
        assert.deepEqual(pDefault.prunedIds, []);
        assert.equal(pDefault.retainedCount, 2);
        assert.equal(store.revision().version, 3);

        // Within replay window -> retains all rows
        const pWithin = coalescer.pruneApplied({ replayWindowMs: 60_000, nowMs: 1_059_999 });
        assert.equal(pWithin.committedVersion, null);
        assert.equal(pWithin.retainedCount, 2);

        // If e1's inbox file still exists, e1 MUST NOT be pruned, while absent expired e2 IS pruned
        // strictly AFTER syncDir(inbox/) (C1)!
        fs.writeFileSync(e1.path, savedE1);
        const pruneSyncs: string[] = [];
        const pExpired = pruneApplied(store, {
          replayWindowMs: 60_000,
          nowMs: 1_060_000,
          syncDirFn: (d) => {
            pruneSyncs.push(path.basename(d));
            syncDir(d);
          },
        });
        assert.equal(pExpired.committedVersion, 4);
        assert.deepEqual(pExpired.prunedIds, [e2.id]);
        assert.equal(pExpired.retainedCount, 1);
        assert.equal(pruneSyncs[0], "inbox"); // C1: syncDir(inbox/) BEFORE commits!
        assert.ok(pruneSyncs.includes("commits"));

        // E5: Tampered HEAD snapshot prevents fast-path unlink and preserves inbox file!
        const head4 = validateCommitReceipt(
          fs.readFileSync(path.join(storeDir, "commits", "000000000004.json")),
          { expectedVersion: 4, expectedStoreId: store.storeId },
        );
        const snap4Path = path.join(storeDir, "snapshots", head4.snapshot);
        const buf4 = fs.readFileSync(snap4Path);
        buf4[buf4.byteLength - 1] = (buf4[buf4.byteLength - 1] ?? 0) ^ 0xff;
        fs.writeFileSync(snap4Path, buf4);

        assert.throws(() => drainInbox(store, applyFn), CorruptStoreError);
        assert.equal(fs.existsSync(e1.path), true);
      } finally {
        store.close();
      }
    });
  });

  it("handles handle-ownership errors cleanly on closed handles", () => {
    withTempDir((tmp) => {
      const wal = initWalStore(path.join(tmp, "closed-wal"));
      wal.close();
      assert.throws(() => wal.read((rtx) => rtx.scalar("SELECT 1;")), HandleOwnershipError);
      assert.throws(() => wal.write(() => 1), HandleOwnershipError);

      const snap = initSnapshotStore(path.join(tmp, "closed-snap"));
      assert.ok(snap instanceof SnapshotStore);
      snap.close();
      assert.throws(() => snap.read((rtx) => rtx.scalar("SELECT 1;")), HandleOwnershipError);
      assert.throws(() => snap.write(() => 1), HandleOwnershipError);
    });
  });

  it("stress-tests multi-process WAL and SnapshotStore concurrent writers cleanly", () => {
    withTempDir((tmp) => {
      const distSrcDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src");
      const walModuleUrl = pathToFileURL(path.join(distSrcDir, "wal.js")).href;
      const snapModuleUrl = pathToFileURL(path.join(distSrcDir, "snapshot.js")).href;

      // 1. Multi-process WAL stress (child process writes while parent verifies)
      const walDir = path.join(tmp, "mp-wal");
      const wal = initWalStore(walDir);
      wal.write((tx) => {
        tx.execute("CREATE TABLE log (worker TEXT NOT NULL, seq INTEGER NOT NULL);");
      });
      try {
        const walChildCode = `
          import { openWalStore } from ${JSON.stringify(walModuleUrl)};
          const s = openWalStore(${JSON.stringify(walDir)});
          for (let i = 0; i < 15; i += 1) {
            s.writeRetryable((tx) => {
              tx.execute("INSERT INTO log (worker, seq) VALUES ('child', ?);", [i]);
            });
          }
          s.close();
        `;
        const child = spawnSync(process.execPath, ["--input-type=module", "-e", walChildCode], {
          encoding: "utf8",
        });
        assert.equal(child.status, 0, `WAL child failed: ${child.stderr}`);
        for (let i = 0; i < 15; i += 1) {
          wal.writeRetryable((tx) => {
            tx.execute("INSERT INTO log (worker, seq) VALUES ('parent', ?);", [i]);
          });
        }
        assert.equal(
          wal.read((rtx) => rtx.scalar("SELECT COUNT(*) FROM log;")),
          30,
        );
      } finally {
        wal.close();
      }

      // 2. Multi-process SnapshotStore CAS writeRetryable stress
      const snapDir = path.join(tmp, "mp-snap");
      const snap = initSnapshotStore(snapDir);
      snap.write((tx) => {
        tx.execute("CREATE TABLE log (worker TEXT NOT NULL, seq INTEGER NOT NULL);");
      });
      try {
        const snapChildCode = `
          import { openSnapshotStore } from ${JSON.stringify(snapModuleUrl)};
          const s = openSnapshotStore(${JSON.stringify(snapDir)});
          for (let i = 0; i < 5; i += 1) {
            s.writeRetryable((tx) => {
              tx.execute("INSERT INTO log (worker, seq) VALUES ('child', ?);", [i]);
            }, { maxRetries: 12 });
          }
          s.close();
        `;
        const child = spawnSync(process.execPath, ["--input-type=module", "-e", snapChildCode], {
          encoding: "utf8",
        });
        assert.equal(child.status, 0, `Snapshot child failed: ${child.stderr}`);
        for (let i = 0; i < 5; i += 1) {
          snap.writeRetryable(
            (tx) => {
              tx.execute("INSERT INTO log (worker, seq) VALUES ('parent', ?);", [i]);
            },
            { maxRetries: 12 },
          );
        }
        assert.equal(
          snap.readLatest((rtx) => rtx.scalar("SELECT COUNT(*) FROM log;")),
          10,
        );
        assert.equal(snap.revision().version, 12);
      } finally {
        snap.close();
      }
    });
  });
});
