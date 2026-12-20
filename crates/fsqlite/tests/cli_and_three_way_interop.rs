//! Phase 4 verification suite for `fsqlite` `f2.0` Rust:
//! 1. Full 147-vector black-box conformance suite (`conformance/runner.py --suite all --json`)
//! 2. Three-way Python <-> TypeScript <-> Rust interoperability suite:
//!    - 2a. WAL interop (Python init/write -> TS write/compact -> Rust write/compact(vacuum) -> 3-way deep validate)
//!    - 2b. SnapshotStore CAS interop (Rust Gen 1 -> Python Gen 2 -> TS Gen 3 -> Rust Gen 4 -> 3-way deep validate)
//!    - 2c. CasBlobs GC interop (`A10`: Python + TS live & orphan blobs -> Rust CLI `gc --apply --quiescent` -> 3-way `--deep --blobs` validate)
//!    - 2d. Live foreign-runtime DirLock handoff (`A18`: live Rust lock blocks Python & TS; handoff Rust -> Python -> TS -> Rust)
//!    - 2e. Lossless ProjectionManifest `>= 2^63` unsigned `dev`/`ino` & adjacent nanosecond round-trip (`F8`)
//!    - 2f. `inbox/` drain + `0600` `seal()` interop (Python & TS append -> Rust `InboxCoalescer` drain + `seal` -> Python & TS verify)
//! 3. Direct library & CLI unit coverage (`recognize.rs`, `gc.rs`, `fsqlite` CLI)

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Once};

use fsqlite::blobs::{CasBlobs, ManifestEntry, ProjectionManifest};
use fsqlite::dirlock::{DirLock, DirLockOptions};
use fsqlite::gc::{GcOptions, gc_store};
use fsqlite::inbox::{DrainInboxOptions, InboxCoalescer};
use fsqlite::json_strict::{APP_ID, new_uuidv4, sha256_hex, utc_now_iso};
use fsqlite::mount::{MountClassification, MountInfo};
use fsqlite::recognize::{
    InspectHooks, ValidateOptions, doctor_store, doctor_store_with_hooks, recognize_store,
    recognize_store_with_hooks, seal_store, stats_store, validate_store, validate_store_with_hooks,
};
use fsqlite::snapshot::{SnapshotOpenOptions, init_snapshot_store, open_snapshot_store};
use fsqlite::wal::{CompactOptions, WalOpenOptions, init_wal_store, open_wal_store};
use fsqlite::{ErrorKind, PUBLISHED_SUBCOMMANDS, SqlValue, run_cli_args};
use serde_json::Value;

// ---------------------------------------------------------------------------
// Workspace path & subprocess helpers
// ---------------------------------------------------------------------------

static TS_BUILD_ONCE: Once = Once::new();

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .expect("crates/ parent")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn fsqlite_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fsqlite"))
}

fn ensure_typescript_built(root: &Path) -> PathBuf {
    let ts_pkg = root.join("packages").join("typescript");
    let dist_index = ts_pkg.join("dist").join("index.js");
    let dist_cli = ts_pkg.join("dist").join("cli.js");

    TS_BUILD_ONCE.call_once(|| {
        if !dist_index.is_file() || !dist_cli.is_file() {
            let output = Command::new("pnpm")
                .args(["--dir", &ts_pkg.to_string_lossy(), "build"])
                .output()
                .expect("failed to execute `pnpm --dir packages/typescript build`");
            assert!(
                output.status.success(),
                "pnpm TypeScript build failed (exit={:?}):\nSTDOUT:\n{}\nSTDERR:\n{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        }
    });

    assert!(
        dist_index.is_file(),
        "Expected built TypeScript index at {}",
        dist_index.display()
    );
    dist_index
}

fn run_python_fsqlite(root: &Path, script: &str, args: &[&str]) -> String {
    let py_pkg = root.join("packages").join("python");
    let output = Command::new("uv")
        .arg("run")
        .arg("--directory")
        .arg(&py_pkg)
        .arg("--frozen")
        .arg("python")
        .arg("-c")
        .arg(script)
        .args(args)
        .output()
        .expect("failed to execute Python fsqlite helper via uv");
    assert!(
        output.status.success(),
        "Python helper failed (exit={:?}):\nSTDOUT:\n{}\nSTDERR:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8(output.stdout).expect("Python stdout must be UTF-8")
}

fn run_ts_fsqlite(root: &Path, script: &str, args: &[&str]) -> String {
    let dist_index = ensure_typescript_built(root);
    let output = Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(script)
        .arg("--")
        .args(args)
        .env("FSQLITE_TS_INDEX", &dist_index)
        .output()
        .expect("failed to execute Node/TypeScript fsqlite helper");
    assert!(
        output.status.success(),
        "TypeScript helper failed (exit={:?}):\nSTDOUT:\n{}\nSTDERR:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8(output.stdout).expect("TypeScript stdout must be UTF-8")
}

fn restore_perms_recursive(target: &Path) {
    let Ok(meta) = fs::symlink_metadata(target) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.file_type().is_dir() {
        let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(target) {
            for ent in rd.flatten() {
                restore_perms_recursive(&ent.path());
            }
        }
    } else {
        let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
    }
}

fn lock_down_readonly_recursive(target: &Path) {
    let meta = fs::symlink_metadata(target).expect("lstat for readonly lockdown");
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.file_type().is_dir() {
        for ent in fs::read_dir(target).expect("read_dir for lockdown") {
            let ent = ent.expect("dir entry");
            lock_down_readonly_recursive(&ent.path());
        }
        fs::set_permissions(target, fs::Permissions::from_mode(0o555)).expect("chmod 0555 dir");
    } else {
        fs::set_permissions(target, fs::Permissions::from_mode(0o444)).expect("chmod 0444 file");
    }
}

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}{}", new_uuidv4()));
        fs::create_dir_all(&dir).expect("create temp test dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700 temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        restore_perms_recursive(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_cli_in_process(argv: &[&str]) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_args(argv, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).expect("utf-8 stdout"),
        String::from_utf8(err).expect("utf-8 stderr"),
    )
}

fn make_fake_remote_mount() -> MountInfo {
    MountInfo {
        fstype: "nfs4".to_owned(),
        mount_point: "/mnt/nfs".to_owned(),
        classification: MountClassification::PersistentShared,
        local_locks: false,
        persistent: true,
        resolution_method: "mountinfo_tree".to_owned(),
        device_id: None,
        mount_id: None,
    }
}

// ---------------------------------------------------------------------------
// Test 1: Full 147-Vector Black-Box Conformance Suite
// ---------------------------------------------------------------------------

#[test]
fn test_1_full_147_vector_black_box_conformance_suite() {
    let root = repo_root();
    let runner = root.join("conformance").join("runner.py");
    let bin = fsqlite_bin();
    assert!(runner.is_file(), "Missing runner at {}", runner.display());
    assert!(bin.is_file(), "Missing binary at {}", bin.display());

    let output = Command::new("python3")
        .arg(&runner)
        .arg("--cli")
        .arg(&bin)
        .arg("--suite")
        .arg("all")
        .arg("--json")
        .output()
        .expect("failed to execute conformance/runner.py");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Conformance runner exited {:?}:\nSTDERR:\n{stderr}\nSTDOUT:\n{}",
        output.status.code(),
        &stdout[..stdout.len().min(4000)],
    );

    let report: Value =
        serde_json::from_str(&stdout).expect("conformance runner stdout must be valid JSON");
    assert_eq!(report["ok"], Value::Bool(true), "report.ok must be true");
    assert_eq!(report["failed"].as_u64(), Some(0), "failed must be 0");
    assert_eq!(report["skipped"].as_u64(), Some(0), "skipped must be 0");
    let uncovered = report["uncovered_commands"]
        .as_array()
        .expect("uncovered_commands array");
    assert!(
        uncovered.is_empty(),
        "uncovered_commands must be empty, got {uncovered:?}"
    );
    let passed = report["passed"].as_u64().expect("passed count");
    assert!(
        passed >= 147,
        "Expected >= 147 passing conformance vectors, got {passed}"
    );
}

// ---------------------------------------------------------------------------
// Test 2: THREE-WAY Python <-> TypeScript <-> Rust Interoperability Suite
// ---------------------------------------------------------------------------

#[test]
fn test_2a_three_way_wal_interop() {
    let root = repo_root();
    let tmp = TempTestDir::new("fsqlite-3way-wal-");
    let store_dir = tmp.path().join("wal-store");
    let store_str = store_dir.to_string_lossy().into_owned();

    // 1. Python creates WAL store & inserts row 1.
    run_python_fsqlite(
        &root,
        r#"
import sys
from fsqlite import init_wal_store

store_dir = sys.argv[1]
with init_wal_store(store_dir, schema_version=3) as store:
    def setup(tx):
        tx.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, author TEXT NOT NULL, val TEXT NOT NULL);")
        tx.execute("INSERT INTO items VALUES (1, 'python', 'alpha');")
    store.write(setup)
"#,
        &[&store_str],
    );

    // 2. TypeScript opens, verifies row 1, inserts row 2, & compacts.
    run_ts_fsqlite(
        &root,
        r#"
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const storeDir = process.argv[1];
const store = mod.openWalStore(storeDir, { schemaVersion: 3 });
try {
  const before = store.read((rtx) => rtx.fetchall("SELECT id, author, val FROM items ORDER BY id ASC;"));
  assert.deepEqual(before, [[1, "python", "alpha"]]);
  store.write((tx) => {
    tx.execute("INSERT INTO items VALUES (2, 'typescript', 'beta');");
  });
  const cmp = store.compact({ vacuum: false });
  assert.equal(cmp.optimize_ran, true);
  assert.equal(cmp.checkpoint_complete, true);
} finally {
  store.close();
}
"#,
        &[&store_str],
    );

    // 3. Rust opens, verifies rows 1 & 2, inserts row 3, & runs compact(vacuum: true).
    let rs_store = open_wal_store(
        &store_dir,
        WalOpenOptions::default().with_schema_version(Some(3)),
    )
    .expect("Rust open_wal_store");
    let before_rs = rs_store
        .read(|rtx| rtx.query_rows("SELECT id, author, val FROM items ORDER BY id ASC;", []))
        .expect("Rust read");
    assert_eq!(
        before_rs,
        vec![
            vec![
                SqlValue::Integer(1),
                SqlValue::Text("python".to_owned()),
                SqlValue::Text("alpha".to_owned()),
            ],
            vec![
                SqlValue::Integer(2),
                SqlValue::Text("typescript".to_owned()),
                SqlValue::Text("beta".to_owned()),
            ],
        ]
    );
    rs_store
        .write(|tx| {
            tx.execute(
                "INSERT INTO items VALUES (?1, ?2, ?3);",
                (3_i64, "rust", "gamma"),
            )?;
            Ok(())
        })
        .expect("Rust write row 3");
    let cmp = rs_store
        .compact(CompactOptions {
            vacuum: true,
            ..CompactOptions::default()
        })
        .expect("Rust compact(vacuum=true)");
    assert!(cmp.vacuum);
    assert!(cmp.optimize_ran);
    assert!(cmp.checkpoint_complete);
    assert!(cmp.epoch_rotated);
    assert_eq!(cmp.vacuum_state, 0);
    rs_store.close().expect("Rust close");

    // 4. Rust, Python, AND TypeScript ALL run validate --deep (healthy) and read all 3 rows!
    let rs_val = validate_store(
        &store_dir,
        ValidateOptions {
            deep: true,
            verify_blobs: false,
        },
    )
    .expect("Rust validate --deep");
    assert_eq!(rs_val["ok"], Value::Bool(true));
    assert_eq!(rs_val["state"], Value::String("healthy".to_owned()));
    assert_eq!(
        rs_val["checks"]["verified_sqlite_integrity"],
        Value::Bool(true)
    );

    let rs_reopen = open_wal_store(
        &store_dir,
        WalOpenOptions::default().with_schema_version(Some(3)),
    )
    .expect("Rust reopen");
    let rs_rows = rs_reopen
        .read(|rtx| rtx.query_rows("SELECT id, author, val FROM items ORDER BY id ASC;", []))
        .expect("Rust final read");
    rs_reopen.close().expect("Rust close final");
    assert_eq!(rs_rows.len(), 3);
    assert_eq!(rs_rows[2][1], SqlValue::Text("rust".to_owned()));

    let py_out = run_python_fsqlite(
        &root,
        r#"
import json, sys
from fsqlite import open_wal_store, validate_store

store_dir = sys.argv[1]
val = validate_store(store_dir, deep=True)
with open_wal_store(store_dir, schema_version=3) as store:
    rows = store.read(lambda rtx: rtx.fetchall("SELECT id, author, val FROM items ORDER BY id ASC;"))
print(json.dumps({"ok": val["ok"], "state": val["state"], "integrity": val["checks"]["verified_sqlite_integrity"], "rows": [list(r) for r in rows]}))
"#,
        &[&store_str],
    );
    let py_json: Value = serde_json::from_str(&py_out).expect("parse Python output");
    assert_eq!(py_json["ok"], Value::Bool(true));
    assert_eq!(py_json["state"], Value::String("healthy".to_owned()));
    assert_eq!(py_json["integrity"], Value::Bool(true));
    assert_eq!(
        py_json["rows"],
        serde_json::json!([
            [1, "python", "alpha"],
            [2, "typescript", "beta"],
            [3, "rust", "gamma"],
        ])
    );

    let ts_out = run_ts_fsqlite(
        &root,
        r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const storeDir = process.argv[1];
const val = mod.validateStore(storeDir, { deep: true });
const store = mod.openWalStore(storeDir, { schemaVersion: 3 });
let rows;
try {
  rows = store.read((rtx) => rtx.fetchall("SELECT id, author, val FROM items ORDER BY id ASC;"));
} finally {
  store.close();
}
console.log(JSON.stringify({ ok: val.ok, state: val.state, integrity: val.checks.verified_sqlite_integrity, rows }));
"#,
        &[&store_str],
    );
    let ts_json: Value = serde_json::from_str(&ts_out).expect("parse TS output");
    assert_eq!(ts_json["ok"], Value::Bool(true));
    assert_eq!(ts_json["state"], Value::String("healthy".to_owned()));
    assert_eq!(ts_json["integrity"], Value::Bool(true));
    assert_eq!(
        ts_json["rows"],
        serde_json::json!([
            [1, "python", "alpha"],
            [2, "typescript", "beta"],
            [3, "rust", "gamma"],
        ])
    );
}

#[test]
fn test_2b_three_way_snapshot_store_cas_interop() {
    let root = repo_root();
    let tmp = TempTestDir::new("fsqlite-3way-snap-");
    let store_dir = tmp.path().join("snap-store");
    let store_str = store_dir.to_string_lossy().into_owned();

    // 1. Rust initializes Gen 1.
    let rs_init = init_snapshot_store(
        &store_dir,
        SnapshotOpenOptions::default().with_schema_version(Some(2)),
    )
    .expect("Rust init_snapshot_store");
    rs_init.close().expect("close gen1");

    // 2. Python writes Gen 2.
    run_python_fsqlite(
        &root,
        r#"
import sys
from fsqlite import open_snapshot_store

with open_snapshot_store(sys.argv[1], schema_version=2) as store:
    def gen2(tx):
        tx.execute("CREATE TABLE counter (id INTEGER PRIMARY KEY, val INTEGER NOT NULL);")
        tx.execute("INSERT INTO counter VALUES (1, 10);")
    ver, _ = store.write(gen2)
    assert ver == 2, f"expected ver=2, got {ver}"
"#,
        &[&store_str],
    );

    // 3. TypeScript reads Gen 2 and writes Gen 3.
    run_ts_fsqlite(
        &root,
        r#"
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const snap = mod.openSnapshotStore(process.argv[1], { schemaVersion: 2 });
try {
  const row = snap.readLatest((rtx) => rtx.fetchone("SELECT val FROM counter WHERE id = 1;"));
  assert.deepEqual(row, [10]);
  const res = snap.write((tx) => {
    tx.execute("UPDATE counter SET val = 25 WHERE id = 1;");
  });
  assert.equal(res.version, 3);
} finally {
  snap.close();
}
"#,
        &[&store_str],
    );

    // 4. Rust reads Gen 3 and writes Gen 4.
    let rs_snap = open_snapshot_store(
        &store_dir,
        SnapshotOpenOptions::default().with_schema_version(Some(2)),
    )
    .expect("Rust open_snapshot_store");
    let before = rs_snap
        .read_latest(|rtx| rtx.scalar("SELECT val FROM counter WHERE id = 1;", []))
        .expect("Rust read_latest gen3");
    assert_eq!(before, Some(SqlValue::Integer(25)));

    let (ver4, ()) = rs_snap
        .write(|tx| {
            tx.execute("UPDATE counter SET val = ?1 WHERE id = 1;", [42_i64])?;
            Ok(())
        })
        .expect("Rust write gen4");
    assert_eq!(ver4, 4);
    let after_rs = rs_snap
        .read_latest(|rtx| rtx.scalar("SELECT val FROM counter WHERE id = 1;", []))
        .expect("Rust read_latest gen4");
    assert_eq!(after_rs, Some(SqlValue::Integer(42)));
    rs_snap.close().expect("Rust close snap");

    // 5. Rust, Python, AND TypeScript ALL run validate --deep (present_snapshots == 4) & read 42!
    let rs_val = validate_store(
        &store_dir,
        ValidateOptions {
            deep: true,
            verify_blobs: false,
        },
    )
    .expect("Rust deep validate");
    assert_eq!(rs_val["ok"], Value::Bool(true));
    assert_eq!(rs_val["state"], Value::String("healthy".to_owned()));
    assert_eq!(rs_val["checks"]["verified_checksums"], Value::Bool(true));
    assert_eq!(
        rs_val["checks"]["verified_sqlite_integrity"],
        Value::Bool(true)
    );
    assert_eq!(rs_val["checks"]["present_snapshots"].as_u64(), Some(4));
    assert_eq!(rs_val["checks"]["reclaimed_snapshots"].as_u64(), Some(0));

    let py_out = run_python_fsqlite(
        &root,
        r#"
import json, sys
from fsqlite import open_snapshot_store, validate_store

val = validate_store(sys.argv[1], deep=True)
with open_snapshot_store(sys.argv[1], schema_version=2) as store:
    row = store.read_latest(lambda rtx: rtx.fetchone("SELECT val FROM counter WHERE id = 1;"))
print(json.dumps({"ok": val["ok"], "state": val["state"], "present": val["checks"]["present_snapshots"], "val": row[0]}))
"#,
        &[&store_str],
    );
    let py_json: Value = serde_json::from_str(&py_out).expect("parse py snap output");
    assert_eq!(py_json["ok"], Value::Bool(true));
    assert_eq!(py_json["state"], Value::String("healthy".to_owned()));
    assert_eq!(py_json["present"].as_u64(), Some(4));
    assert_eq!(py_json["val"].as_i64(), Some(42));

    let ts_out = run_ts_fsqlite(
        &root,
        r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const val = mod.validateStore(process.argv[1], { deep: true });
const snap = mod.openSnapshotStore(process.argv[1], { schemaVersion: 2 });
let row;
try {
  row = snap.readLatest((rtx) => rtx.fetchone("SELECT val FROM counter WHERE id = 1;"));
} finally {
  snap.close();
}
console.log(JSON.stringify({ ok: val.ok, state: val.state, present: val.checks.present_snapshots, val: row[0] }));
"#,
        &[&store_str],
    );
    let ts_json: Value = serde_json::from_str(&ts_out).expect("parse ts snap output");
    assert_eq!(ts_json["ok"], Value::Bool(true));
    assert_eq!(ts_json["state"], Value::String("healthy".to_owned()));
    assert_eq!(ts_json["present"].as_u64(), Some(4));
    assert_eq!(ts_json["val"].as_i64(), Some(42));
}

#[test]
fn test_2c_three_way_cas_blobs_gc_interop() {
    let root = repo_root();
    let tmp = TempTestDir::new("fsqlite-3way-cas-");
    let store_dir = tmp.path().join("cas-store");
    let store_str = store_dir.to_string_lossy().into_owned();

    // 1. Python initializes authoritative WAL+CAS store, registers docs.body_hash,
    //    writes live blob #1 + orphan blob #1.
    let py_setup = run_python_fsqlite(
        &root,
        r#"
import json, sys
from fsqlite import CasBlobs, init_wal_store

store_dir = sys.argv[1]
with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas", schema_version=1) as store:
    cas = CasBlobs(store_dir)
    def setup(tx):
        tx.execute("CREATE TABLE docs (id INTEGER PRIMARY KEY, body_hash TEXT NOT NULL);")
        cas.register_column(tx, "docs", "body_hash", nullable=False)
    store.write(setup)

    live1, _ = cas.put_and_commit(
        store,
        b"live blob #1 from python",
        lambda tx, h: tx.execute("INSERT INTO docs VALUES (1, ?);", (h,)),
    )
    staged1 = cas.put_staged(b"orphan blob #1 from python")
    orphan1 = staged1.sha256
    staged1.cleanup_temp()

print(json.dumps({"live1": live1, "orphan1": orphan1}))
"#,
        &[&store_str],
    );
    let py_hashes: Value = serde_json::from_str(&py_setup).expect("parse py hashes");
    let live1 = py_hashes["live1"].as_str().expect("live1").to_owned();
    let orphan1 = py_hashes["orphan1"].as_str().expect("orphan1").to_owned();

    // 2. TypeScript writes live blob #2 + orphan blob #2.
    let ts_setup = run_ts_fsqlite(
        &root,
        r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const storeDir = process.argv[1];
const store = mod.openWalStore(storeDir, { schemaVersion: 1 });
const cas = new mod.CasBlobs(storeDir);
try {
  const { sha256: live2 } = cas.putAndCommit(
    store,
    Buffer.from("live blob #2 from typescript", "utf8"),
    (tx, h) => {
      tx.execute("INSERT INTO docs VALUES (2, ?);", [h]);
    },
  );
  const staged2 = cas.putStaged(Buffer.from("orphan blob #2 from typescript", "utf8"));
  const orphan2 = staged2.sha256;
  staged2.cleanupTemp();
  console.log(JSON.stringify({ live2, orphan2 }));
} finally {
  store.close();
}
"#,
        &[&store_str],
    );
    let ts_hashes: Value = serde_json::from_str(&ts_setup).expect("parse ts hashes");
    let live2 = ts_hashes["live2"].as_str().expect("live2").to_owned();
    let orphan2 = ts_hashes["orphan2"].as_str().expect("orphan2").to_owned();

    // 3. Rust runs native CLI `fsqlite gc <store> --apply --quiescent --json`!
    let gc_out = Command::new(fsqlite_bin())
        .args(["gc", &store_str, "--apply", "--quiescent", "--json"])
        .output()
        .expect("execute native Rust fsqlite gc CLI");
    assert!(
        gc_out.status.success(),
        "Rust fsqlite gc failed: stdout={} stderr={}",
        String::from_utf8_lossy(&gc_out.stdout),
        String::from_utf8_lossy(&gc_out.stderr),
    );
    let gc_env: Value = serde_json::from_slice(&gc_out.stdout).expect("parse gc JSON");
    assert_eq!(gc_env["ok"], Value::Bool(true));
    assert_eq!(gc_env["state"], Value::String("healthy".to_owned()));
    assert_eq!(gc_env["gc"]["reclaimable_blobs"].as_u64(), Some(2));
    assert_eq!(gc_env["gc"]["deleted_blobs"].as_u64(), Some(2));

    // Verify BOTH live blobs survive & BOTH orphan blobs are deleted.
    let rs_cas = CasBlobs::new(&store_dir).expect("Rust CasBlobs");
    assert_eq!(
        rs_cas.get(&live1, true).expect("get live1"),
        b"live blob #1 from python"
    );
    assert_eq!(
        rs_cas.get(&live2, true).expect("get live2"),
        b"live blob #2 from typescript"
    );
    assert!(!rs_cas.exists(&orphan1).expect("exists orphan1"));
    assert!(!rs_cas.exists(&orphan2).expect("exists orphan2"));

    // 4. Rust, Python, AND TypeScript ALL pass validate --deep --blobs (healthy)!
    let rs_val = validate_store(
        &store_dir,
        ValidateOptions {
            deep: true,
            verify_blobs: true,
        },
    )
    .expect("Rust validate --deep --blobs");
    assert_eq!(rs_val["ok"], Value::Bool(true));
    assert_eq!(rs_val["state"], Value::String("healthy".to_owned()));
    assert_eq!(rs_val["checks"]["verified_blobs"], Value::Bool(true));

    let py_val_out = run_python_fsqlite(
        &root,
        r#"
import json, sys
from fsqlite import validate_store
print(json.dumps(validate_store(sys.argv[1], deep=True, verify_blobs=True)))
"#,
        &[&store_str],
    );
    let py_val: Value = serde_json::from_str(&py_val_out).expect("parse py val");
    assert_eq!(py_val["ok"], Value::Bool(true));
    assert_eq!(py_val["state"], Value::String("healthy".to_owned()));
    assert_eq!(py_val["checks"]["verified_blobs"], Value::Bool(true));

    let ts_val_out = run_ts_fsqlite(
        &root,
        r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
console.log(JSON.stringify(mod.validateStore(process.argv[1], { deep: true, verifyBlobs: true })));
"#,
        &[&store_str],
    );
    let ts_val: Value = serde_json::from_str(&ts_val_out).expect("parse ts val");
    assert_eq!(ts_val["ok"], Value::Bool(true));
    assert_eq!(ts_val["state"], Value::String("healthy".to_owned()));
    assert_eq!(ts_val["checks"]["verified_blobs"], Value::Bool(true));
}

#[test]
fn test_2d_three_way_live_foreign_runtime_dirlock_handoff() {
    let root = repo_root();
    let tmp = TempTestDir::new("fsqlite-3way-lock-");
    let locks_dir = tmp.path().join("locks");
    fs::create_dir(&locks_dir).expect("mkdir locks");
    fs::set_permissions(&locks_dir, fs::Permissions::from_mode(0o700)).expect("chmod locks");
    let locks_str = locks_dir.to_string_lossy().into_owned();

    // 1. Live Rust DirLock holds locks/maintenance.lock.
    let mut rs_lock_opts = DirLockOptions::new(true);
    rs_lock_opts.ttl_ms = 30_000;
    rs_lock_opts.timeout_ms = 2_000;
    let mut rs_lock =
        DirLock::new(&locks_dir, "maintenance", rs_lock_opts).expect("construct Rust DirLock");
    rs_lock.acquire().expect("Rust acquire DirLock");

    // 2. While Rust holds it, BOTH Python AND TypeScript MUST fail with LockTimeoutError!
    let py_blocked = run_python_fsqlite(
        &root,
        r#"
import sys
from fsqlite import DirLock, LockTimeoutError

lock = DirLock(sys.argv[1], "maintenance", local_locks=True, timeout_ms=200, poll_min_ms=20, poll_max_ms=40)
try:
    lock.acquire()
    raise AssertionError("Python unexpectedly stole live Rust DirLock!")
except LockTimeoutError:
    print("PYTHON_BLOCKED_OK")
"#,
        &[&locks_str],
    );
    assert!(py_blocked.contains("PYTHON_BLOCKED_OK"), "{py_blocked}");

    let ts_blocked = run_ts_fsqlite(
        &root,
        r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const lock = new mod.DirLock(process.argv[1], "maintenance", {
  localLocks: true,
  timeoutMs: 200,
  pollMinMs: 20,
  pollMaxMs: 40,
});
let blocked = false;
try {
  lock.acquire();
} catch (err) {
  if (err instanceof mod.LockTimeoutError) {
    blocked = true;
  } else {
    throw err;
  }
}
if (!blocked) {
  throw new Error("TypeScript unexpectedly stole live Rust DirLock!");
}
console.log("TS_BLOCKED_OK");
"#,
        &[&locks_str],
    );
    assert!(ts_blocked.contains("TS_BLOCKED_OK"), "{ts_blocked}");

    // 3. Rust releases cleanly.
    rs_lock.release().expect("Rust release DirLock");
    assert!(!locks_dir.join("maintenance.lock").exists());

    // 4. Python acquires & releases cleanly.
    let py_handoff = run_python_fsqlite(
        &root,
        r#"
import sys
from fsqlite import DirLock

with DirLock(sys.argv[1], "maintenance", local_locks=True, timeout_ms=1000) as lock:
    assert lock.token is not None
print("PYTHON_HANDOFF_OK")
"#,
        &[&locks_str],
    );
    assert!(py_handoff.contains("PYTHON_HANDOFF_OK"), "{py_handoff}");
    assert!(!locks_dir.join("maintenance.lock").exists());

    // 5. TypeScript acquires & releases cleanly.
    let ts_handoff = run_ts_fsqlite(
        &root,
        r#"
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const lock = new mod.DirLock(process.argv[1], "maintenance", { localLocks: true, timeoutMs: 1000 });
const tok = lock.withLock((owner) => owner.token);
assert.match(tok, /^[0-9a-f-]{36}$/);
console.log("TS_HANDOFF_OK");
"#,
        &[&locks_str],
    );
    assert!(ts_handoff.contains("TS_HANDOFF_OK"), "{ts_handoff}");
    assert!(!locks_dir.join("maintenance.lock").exists());

    // 6. Rust re-acquires & releases cleanly after foreign-runtime handoff.
    let mut rs_lock2 =
        DirLock::new(&locks_dir, "maintenance", DirLockOptions::new(true)).expect("rs lock2");
    rs_lock2.acquire().expect("Rust re-acquire");
    rs_lock2.release().expect("Rust release2");
    assert!(!locks_dir.join("maintenance.lock").exists());
}

#[test]
fn test_2e_three_way_lossless_projection_manifest_u64_and_ns() {
    let root = repo_root();
    let tmp = TempTestDir::new("fsqlite-3way-manifest-");
    let store_dir = tmp.path().join("proj-store");
    let store_str = store_dir.to_string_lossy().into_owned();

    let rs_dev: u64 = (1_u64 << 63) + 1;
    let rs_ino: u64 = u64::MAX - 5;
    let rs_ns: i64 = 1_797_781_183_000_000_001;

    let py_dev: u64 = (1_u64 << 63) + 2;
    let py_ino: u64 = u64::MAX - 2;
    let py_ns: i64 = 1_797_781_183_000_000_002;

    let ts_dev: u64 = (1_u64 << 63) + 3;
    let ts_ino: u64 = u64::MAX;
    let ts_ns: i64 = 1_797_781_183_000_000_003;

    let digest_a = sha256_hex(b"rust-a");
    let digest_b = sha256_hex(b"python-b");
    let digest_c = sha256_hex(b"typescript-c");

    // 1. Rust initializes projection WAL store & inserts a.txt with >= 2^63 dev/ino and ns timestamp.
    let rs_store = init_wal_store(
        &store_dir,
        WalOpenOptions::default()
            .with_blobs_mode("projection")
            .with_schema_version(Some(1)),
    )
    .expect("Rust init projection store");
    rs_store
        .write(|tx| {
            ProjectionManifest::upsert_entry(
                tx,
                &ManifestEntry {
                    rel_path: "a.txt".to_owned(),
                    dev: rs_dev,
                    ino: rs_ino,
                    ctime_ns: rs_ns,
                    size_bytes: 100,
                    mtime_ns: rs_ns,
                    content_sha256: digest_a.clone(),
                    indexed_at: utc_now_iso(),
                    racy: 0,
                },
            )
        })
        .expect("Rust upsert a.txt");
    rs_store.close().expect("Rust close");

    // 2. Python reads a.txt losslessly & inserts b.txt with adjacent nanosecond.
    run_python_fsqlite(
        &root,
        r#"
import sys
from fsqlite import decode_u64_be, encode_u64_be, open_wal_store

store_dir, digest_b = sys.argv[1], sys.argv[2]
with open_wal_store(store_dir) as store:
    def check_a(rtx):
        row = rtx.fetchone(
            "SELECT dev, ino, ctime_ns, mtime_ns FROM fsqlite_source_manifest WHERE rel_path = 'a.txt';"
        )
        assert row is not None
        assert decode_u64_be(row[0]) == (1 << 63) + 1
        assert decode_u64_be(row[1]) == (1 << 64) - 6
        assert row[2] == 1797781183000000001
        assert row[3] == 1797781183000000001
    store.read(check_a)

    def write_b(tx):
        tx.execute(
            "INSERT INTO fsqlite_source_manifest "
            "(rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, content_sha256, indexed_at, racy) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
            (
                "b.txt",
                encode_u64_be((1 << 63) + 2),
                encode_u64_be((1 << 64) - 3),
                1797781183000000002,
                200,
                1797781183000000002,
                digest_b,
                "2026-12-20T00:00:00Z",
                0,
            ),
        )
    store.write(write_b)
"#,
        &[&store_str, &digest_b],
    );

    // 3. TypeScript reads a.txt & b.txt as exact BigInt & inserts c.txt with adjacent nanosecond.
    run_ts_fsqlite(
        &root,
        r#"
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
const [storeDir, digestC] = [process.argv[1], process.argv[2]];
const store = mod.openWalStore(storeDir);
try {
  const a = store.read((rtx) => mod.ProjectionManifest.getEntry(rtx, "a.txt"));
  const b = store.read((rtx) => mod.ProjectionManifest.getEntry(rtx, "b.txt"));
  assert.ok(a && b);
  assert.equal(a.dev, (1n << 63n) + 1n);
  assert.equal(a.ino, (1n << 64n) - 6n);
  assert.equal(a.mtimeNs, 1797781183000000001n);
  assert.equal(b.dev, (1n << 63n) + 2n);
  assert.equal(b.ino, (1n << 64n) - 3n);
  assert.equal(b.mtimeNs, 1797781183000000002n);

  store.write((tx) => {
    mod.ProjectionManifest.upsertEntry(tx, {
      relPath: "c.txt",
      dev: (1n << 63n) + 3n,
      ino: (1n << 64n) - 1n,
      ctimeNs: 1797781183000000003n,
      sizeBytes: 300n,
      mtimeNs: 1797781183000000003n,
      contentSha256: digestC,
      indexedAt: mod.utcNowIso(),
      racy: 0,
    });
  });
} finally {
  store.close();
}
"#,
        &[&store_str, &digest_c],
    );

    // 4. Rust reads ALL THREE rows back losslessly!
    let rs_reopen = open_wal_store(&store_dir, WalOpenOptions::default()).expect("Rust reopen");
    let entries = rs_reopen
        .read(ProjectionManifest::list_entries_read)
        .expect("Rust list_entries_read");
    rs_reopen.close().expect("Rust close final");

    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].rel_path, "a.txt");
    assert_eq!(entries[0].dev, rs_dev);
    assert_eq!(entries[0].ino, rs_ino);
    assert_eq!(entries[0].mtime_ns, rs_ns);
    assert_eq!(entries[0].content_sha256, digest_a);

    assert_eq!(entries[1].rel_path, "b.txt");
    assert_eq!(entries[1].dev, py_dev);
    assert_eq!(entries[1].ino, py_ino);
    assert_eq!(entries[1].mtime_ns, py_ns);
    assert_eq!(entries[1].content_sha256, digest_b);

    assert_eq!(entries[2].rel_path, "c.txt");
    assert_eq!(entries[2].dev, ts_dev);
    assert_eq!(entries[2].ino, ts_ino);
    assert_eq!(entries[2].mtime_ns, ts_ns);
    assert_eq!(entries[2].content_sha256, digest_c);

    assert_eq!(entries[1].mtime_ns - entries[0].mtime_ns, 1);
    assert_eq!(entries[2].mtime_ns - entries[1].mtime_ns, 1);
}

#[test]
fn test_2f_three_way_inbox_drain_and_seal_interop() {
    let root = repo_root();
    let tmp = TempTestDir::new("fsqlite-3way-inbox-seal-");
    let store_dir = tmp.path().join("snap-inbox");
    let sealed_dest = tmp.path().join("sealed-events.sqlite");
    let store_str = store_dir.to_string_lossy().into_owned();
    let dest_str = sealed_dest.to_string_lossy().into_owned();

    // 1. Rust initializes SnapshotStore and creates events table in Gen 2.
    let rs_snap = init_snapshot_store(
        &store_dir,
        SnapshotOpenOptions::default().with_schema_version(Some(5)),
    )
    .expect("Rust init snapshot store");
    let (ver2, ()) = rs_snap
        .write(|tx| {
            tx.execute(
                "CREATE TABLE events (envelope_id TEXT PRIMARY KEY, src TEXT NOT NULL, note TEXT NOT NULL);",
                [],
            )?;
            Ok(())
        })
        .expect("Rust create events table");
    assert_eq!(ver2, 2);

    // 2. Python appends an inbox envelope.
    run_python_fsqlite(
        &root,
        r#"
import sys
from fsqlite import append_envelope

append_envelope(sys.argv[1], {"src": "python", "note": "from-py"}, producer="py-worker")
"#,
        &[&store_str],
    );

    // 3. TypeScript appends an inbox envelope.
    run_ts_fsqlite(
        &root,
        r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.FSQLITE_TS_INDEX).href);
mod.appendEnvelope(process.argv[1], { src: "typescript", note: "from-ts" }, { producer: "ts-worker" });
"#,
        &[&store_str],
    );

    // 4. Rust drains BOTH envelopes via InboxCoalescer into Gen 3.
    let coalescer = InboxCoalescer::new(&rs_snap);
    let drain_res = coalescer
        .drain(DrainInboxOptions::default(), |tx, env_id, payload| {
            let src = payload["src"].as_str().unwrap_or("unknown");
            let note = payload["note"].as_str().unwrap_or("");
            tx.execute(
                "INSERT INTO events (envelope_id, src, note) VALUES (?1, ?2, ?3);",
                (env_id, src, note),
            )?;
            Ok(())
        })
        .expect("Rust InboxCoalescer drain");
    assert_eq!(drain_res.applied_ids.len(), 2);
    assert_eq!(drain_res.committed_version, Some(3));
    rs_snap.close().expect("Rust close snapshot store");

    // 5. Rust seals store to standalone 0600 DELETE-journal SQLite file.
    let seal_env = seal_store(&store_dir, &sealed_dest).expect("Rust seal_store");
    assert_eq!(seal_env["ok"], Value::Bool(true));
    assert_eq!(seal_env["state"], Value::String("healthy".to_owned()));
    assert_eq!(
        seal_env["seal"]["export_scope"],
        Value::String("database-only".to_owned())
    );
    assert_eq!(seal_env["seal"]["has_external_blobs"], Value::Bool(false));
    assert_eq!(seal_env["seal"]["foreign_key_violations"].as_u64(), Some(0));

    // 6. Python verifies 0600 mode, DELETE journal, application_id, quick_check, and exact rows.
    let py_verify = run_python_fsqlite(
        &root,
        r#"
import json, os, sqlite3, stat, sys

dest = sys.argv[1]
mode = stat.S_IMODE(os.stat(dest).st_mode)
conn = sqlite3.connect(f"file:{dest}?mode=ro", uri=True)
try:
    jm = conn.execute("PRAGMA journal_mode;").fetchone()[0].lower()
    app_id = conn.execute("PRAGMA application_id;").fetchone()[0]
    uv = conn.execute("PRAGMA user_version;").fetchone()[0]
    qc = conn.execute("PRAGMA quick_check;").fetchall()
    rows = conn.execute("SELECT src, note FROM events ORDER BY src ASC;").fetchall()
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
"#,
        &[&dest_str],
    );
    let py_v: Value = serde_json::from_str(&py_verify).expect("parse py seal verify");
    assert_eq!(py_v["mode"].as_u64(), Some(0o600));
    assert_eq!(py_v["journal_mode"], Value::String("delete".to_owned()));
    assert_eq!(py_v["application_id"].as_i64(), Some(APP_ID));
    assert_eq!(py_v["user_version"].as_i64(), Some(5));
    assert_eq!(py_v["quick_check"], serde_json::json!([["ok"]]));
    assert_eq!(
        py_v["rows"],
        serde_json::json!([["python", "from-py"], ["typescript", "from-ts"]])
    );

    // 7. TypeScript ALSO verifies 0600 mode, DELETE journal, application_id, and exact rows!
    let ts_verify = run_ts_fsqlite(
        &root,
        r#"
import * as fs from "node:fs";
import { DatabaseSync } from "node:sqlite";

const dest = process.argv[1];
const mode = fs.statSync(dest).mode & 0o777;
const db = new DatabaseSync(dest, { readOnly: true });
try {
  const jm = String(db.prepare("PRAGMA journal_mode;").get().journal_mode).toLowerCase();
  const appId = Number(db.prepare("PRAGMA application_id;").get().application_id);
  const uv = Number(db.prepare("PRAGMA user_version;").get().user_version);
  const rows = db.prepare("SELECT src, note FROM events ORDER BY src ASC;").all().map((r) => [r.src, r.note]);
  console.log(JSON.stringify({ mode, journal_mode: jm, application_id: appId, user_version: uv, rows }));
} finally {
  db.close();
}
"#,
        &[&dest_str],
    );
    let ts_v: Value = serde_json::from_str(&ts_verify).expect("parse ts seal verify");
    assert_eq!(ts_v["mode"].as_u64(), Some(0o600));
    assert_eq!(ts_v["journal_mode"], Value::String("delete".to_owned()));
    assert_eq!(ts_v["application_id"].as_i64(), Some(APP_ID));
    assert_eq!(ts_v["user_version"].as_i64(), Some(5));
    assert_eq!(
        ts_v["rows"],
        serde_json::json!([["python", "from-py"], ["typescript", "from-ts"]])
    );
}

// ---------------------------------------------------------------------------
// Test 3: Direct Rust recognize.rs, gc.rs, & CLI coverage
// ---------------------------------------------------------------------------

#[test]
fn test_3a_registry_reuse_and_b6_header_only_fallback_gates() {
    let tmp = TempTestDir::new("fsqlite-rs-reg-b6-");
    let store_dir = tmp.path().join("wal");

    let store = init_wal_store(
        &store_dir,
        WalOpenOptions::default().with_schema_version(Some(4)),
    )
    .expect("init wal");
    store
        .write(|tx| {
            tx.execute("CREATE TABLE t (id INTEGER PRIMARY KEY);", [])?;
            tx.execute("INSERT INTO t VALUES (1);", [])?;
            Ok(())
        })
        .expect("write");

    // In-process inspection while LocalStore is open MUST borrow registry without closing locks.
    let info = recognize_store(&store_dir).expect("recognize while open");
    assert_eq!(info["ok"], Value::Bool(true));
    assert_eq!(info["user_version"].as_i64(), Some(4));
    assert_eq!(info["revision"]["revision"].as_i64(), Some(1));

    let val = validate_store(
        &store_dir,
        ValidateOptions {
            deep: true,
            verify_blobs: false,
        },
    )
    .expect("validate while open");
    assert_eq!(val["ok"], Value::Bool(true));
    assert_eq!(
        val["checks"]["verified_sqlite_integrity"],
        Value::Bool(true)
    );

    let st = stats_store(&store_dir).expect("stats while open");
    assert_eq!(st["ok"], Value::Bool(true));
    assert!(st["stats"]["page_size"].as_i64().unwrap_or(0) >= 512);

    let doc = doctor_store(&store_dir).expect("doctor while open");
    assert_eq!(doc["ok"], Value::Bool(true));
    assert_eq!(doc["sqlite_version_supported"], Value::Bool(true));

    // Handle remains fully usable.
    let count = store
        .read(|rtx| rtx.scalar("SELECT COUNT(*) FROM t;", []))
        .expect("read after inspect");
    assert_eq!(count, Some(SqlValue::Integer(1)));
    store.close().expect("close");

    // Cold path B6 gates: disallowed mount & SQLite < 3.51.3 -> header-only fallback in info/doctor,
    // fail closed in validate!
    let remote_hooks = InspectHooks {
        mount_resolver: Some(Arc::new(|_| Ok(make_fake_remote_mount()))),
        sqlite_version_override: Some((3, 50, 0)),
        ..InspectHooks::default()
    };

    let info_remote =
        recognize_store_with_hooks(&store_dir, &remote_hooks).expect("info header-only fallback");
    assert_eq!(info_remote["ok"], Value::Bool(true));
    assert_eq!(info_remote["user_version"].as_i64(), Some(4));
    assert!(info_remote["revision"].is_null());
    assert!(
        info_remote["diagnostics"]
            .as_array()
            .is_some_and(|d| d.len() >= 2)
    );

    let doc_remote =
        doctor_store_with_hooks(&store_dir, &remote_hooks).expect("doctor header-only fallback");
    assert_eq!(doc_remote["ok"], Value::Bool(true));
    assert_eq!(doc_remote["sqlite_version_supported"], Value::Bool(false));
    let codes: HashSet<&str> = doc_remote["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["code"].as_str())
        .collect();
    assert!(codes.contains("NON_LOCAL_MOUNT"));
    assert!(codes.contains("UNSUPPORTED_SQLITE_VERSION"));

    let val_mount_err = validate_store_with_hooks(
        &store_dir,
        ValidateOptions::default(),
        &InspectHooks {
            mount_resolver: Some(Arc::new(|_| Ok(make_fake_remote_mount()))),
            ..InspectHooks::default()
        },
    )
    .expect_err("validate must fail closed on remote mount");
    assert_eq!(val_mount_err.kind, ErrorKind::NonLocalMount);

    let val_sqlite_err = validate_store_with_hooks(
        &store_dir,
        ValidateOptions::default(),
        &InspectHooks {
            sqlite_version_override: Some((3, 50, 0)),
            ..InspectHooks::default()
        },
    )
    .expect_err("validate must fail closed on old SQLite");
    assert_eq!(val_sqlite_err.kind, ErrorKind::UnsupportedSqliteVersion);
}

#[test]
fn test_3b_readonly_0555_snapshot_and_quiescent_gc_and_cli_surface() {
    let tmp = TempTestDir::new("fsqlite-rs-snap-cli-");
    let store_dir = tmp.path().join("snap");

    assert_eq!(
        PUBLISHED_SUBCOMMANDS,
        [
            "info",
            "validate",
            "fsinspect",
            "stats",
            "doctor",
            "compact",
            "gc",
            "seal"
        ]
    );

    let snap = init_snapshot_store(
        &store_dir,
        SnapshotOpenOptions::default().with_schema_version(Some(1)),
    )
    .expect("init snap");
    snap.write(|tx| {
        tx.execute(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL);",
            [],
        )?;
        tx.execute("INSERT INTO notes VALUES (1, 'gen2');", [])?;
        Ok(())
    })
    .expect("gen2");
    snap.write(|tx| {
        tx.execute("INSERT INTO notes VALUES (2, 'gen3');", [])?;
        Ok(())
    })
    .expect("gen3");
    snap.close().expect("close snap");

    // F2 / D6 validation checks before GC.
    let err_retain = gc_store(
        &store_dir,
        GcOptions {
            dry_run: true,
            quiescent: false,
            retain: 0,
        },
    )
    .expect_err("retain=0 must fail");
    assert_eq!(err_retain.kind, ErrorKind::InvalidArgument);

    let err_quiesce = gc_store(
        &store_dir,
        GcOptions {
            dry_run: false,
            quiescent: false,
            retain: 1,
        },
    )
    .expect_err("destructive without quiescent must fail");
    assert_eq!(err_quiesce.kind, ErrorKind::QuiescenceRequired);

    // Plant abandoned locks/.tmp-<uuid>/owner + leftover top-level staging file.
    let locks_dir = store_dir.join("locks");
    fs::create_dir_all(&locks_dir).expect("mkdir locks");
    let abandoned_lock_tmp = locks_dir.join(".tmp-abandoned-token");
    fs::create_dir(&abandoned_lock_tmp).expect("mkdir abandoned lock tmp");
    fs::write(abandoned_lock_tmp.join("owner-stale.json"), "{}").expect("write owner");
    fs::write(store_dir.join("fsqlite.json.tmp.leftover"), "{}").expect("write leftover");

    // Run quiescent GC retaining 1 snapshot (retires gen 1 & 2 payloads, preserves all 3 receipts).
    let gc_res = gc_store(
        &store_dir,
        GcOptions {
            dry_run: false,
            quiescent: true,
            retain: 1,
        },
    )
    .expect("quiescent gc");
    assert_eq!(gc_res["ok"], Value::Bool(true));
    assert_eq!(gc_res["gc"]["deleted_snapshots"].as_u64(), Some(2));
    assert_eq!(gc_res["gc"]["deleted_staging"].as_u64(), Some(2));
    assert_eq!(gc_res["gc"]["retained_receipts"].as_u64(), Some(3));
    assert!(!abandoned_lock_tmp.exists());

    // Lock down entire snapshot store tree to 0555/0444.
    lock_down_readonly_recursive(&store_dir);

    let info = recognize_store(&store_dir).expect("ro info");
    assert_eq!(info["ok"], Value::Bool(true));
    assert_eq!(info["head_version"].as_u64(), Some(3));

    let val = validate_store(
        &store_dir,
        ValidateOptions {
            deep: true,
            verify_blobs: false,
        },
    )
    .expect("ro validate --deep");
    assert_eq!(val["ok"], Value::Bool(true));
    assert_eq!(val["checks"]["present_snapshots"].as_u64(), Some(1));
    assert_eq!(val["checks"]["reclaimed_snapshots"].as_u64(), Some(2));

    let st = stats_store(&store_dir).expect("ro stats");
    assert_eq!(st["ok"], Value::Bool(true));
    assert_eq!(st["stats"]["snapshot_count"].as_u64(), Some(1));
    assert_eq!(st["stats"]["receipt_count"].as_u64(), Some(3));

    let doc = doctor_store(&store_dir).expect("ro doctor");
    assert_eq!(doc["ok"], Value::Bool(true));

    let seal_dest = tmp.path().join("snap-sealed.sqlite");
    let sealed = seal_store(&store_dir, &seal_dest).expect("ro seal");
    assert_eq!(sealed["ok"], Value::Bool(true));
    assert_eq!(
        fs::metadata(&seal_dest)
            .expect("stat seal")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // CLI unit coverage: --help, --version, human output, and JSON error envelopes on bad flags.
    let (code_h, out_h, _) = run_cli_in_process(&["--help"]);
    assert_eq!(code_h, 0);
    assert!(out_h.contains("usage: fsqlite"));

    let (code_v, out_v, _) = run_cli_in_process(&["--version"]);
    assert_eq!(code_v, 0);
    assert!(out_v.contains("fsqlite 0.1.0"));

    let store_s = store_dir.to_string_lossy().into_owned();
    assert_eq!(run_cli_in_process(&["fsinspect", &store_s]).0, 0);
    assert_eq!(run_cli_in_process(&["info", &store_s]).0, 0);
    assert_eq!(run_cli_in_process(&["validate", &store_s, "--deep"]).0, 0);
    assert_eq!(run_cli_in_process(&["stats", &store_s]).0, 0);
    assert_eq!(run_cli_in_process(&["doctor", &store_s]).0, 0);
    assert_eq!(run_cli_in_process(&["gc", &store_s]).0, 0);

    let (code_bad_flag, out_bad_flag, _) =
        run_cli_in_process(&["validate", &store_s, "--unknown-flag", "--json"]);
    assert_eq!(code_bad_flag, 1);
    let bad_env: Value = serde_json::from_str(&out_bad_flag).expect("json error envelope");
    assert_eq!(
        bad_env["error"]["code"],
        Value::String("INVALID_ARGUMENT".to_owned())
    );

    let (code_bad_retain, out_bad_retain, _) =
        run_cli_in_process(&["gc", &store_s, "--retain", "0", "--json"]);
    assert_eq!(code_bad_retain, 1);
    let bad_ret_env: Value = serde_json::from_str(&out_bad_retain).expect("retain json error");
    assert_eq!(
        bad_ret_env["error"]["code"],
        Value::String("INVALID_ARGUMENT".to_owned())
    );
}

#[test]
fn test_3c_a14_foreign_key_violations_d6_and_human_compact_seal() {
    let root = repo_root();
    let tmp = TempTestDir::new("fsqlite-rs-fk-d6-");
    let store_dir = tmp.path().join("wal-fk");

    let store = init_wal_store(
        &store_dir,
        WalOpenOptions::default()
            .with_blobs_mode("none")
            .with_schema_version(Some(1)),
    )
    .expect("init wal-fk");
    store
        .write(|tx| {
            tx.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY);", [])?;
            tx.execute(
                "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id));",
                [],
            )?;
            Ok(())
        })
        .expect("create fk tables");
    store.close().expect("close wal-fk");

    // Inject a caller FK violation out-of-band via Python sqlite3 (with foreign_keys=OFF).
    let db_str = store_dir.join("data.sqlite").to_string_lossy().into_owned();
    run_python_fsqlite(
        &root,
        r#"
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("PRAGMA foreign_keys = OFF;")
conn.execute("INSERT INTO child VALUES (1, 999);")
conn.commit()
conn.close()
"#,
        &[&db_str],
    );

    // A14: foreign_key_violations reported distinctly while healthy!
    let val = validate_store(
        &store_dir,
        ValidateOptions {
            deep: true,
            verify_blobs: false,
        },
    )
    .expect("deep validate with FK violation");
    assert_eq!(val["ok"], Value::Bool(true));
    assert_eq!(val["state"], Value::String("healthy".to_owned()));
    assert_eq!(
        val["checks"]["verified_sqlite_integrity"],
        Value::Bool(true)
    );
    assert_eq!(val["checks"]["foreign_key_violations"].as_u64(), Some(1));

    // D6: --blobs without --deep & --deep --blobs on non-CAS both reject with InvalidArgument.
    let err_no_deep = validate_store(
        &store_dir,
        ValidateOptions {
            deep: false,
            verify_blobs: true,
        },
    )
    .expect_err("--blobs without --deep");
    assert_eq!(err_no_deep.kind, ErrorKind::InvalidArgument);

    let err_non_cas = validate_store(
        &store_dir,
        ValidateOptions {
            deep: true,
            verify_blobs: true,
        },
    )
    .expect_err("--deep --blobs on non-CAS");
    assert_eq!(err_non_cas.kind, ErrorKind::InvalidArgument);

    // Human-readable compact & seal CLI subcommands.
    let store_s = store_dir.to_string_lossy().into_owned();
    let seal_dest_s = tmp
        .path()
        .join("human-sealed.sqlite")
        .to_string_lossy()
        .into_owned();
    let (cmp_code, cmp_out, _) = run_cli_in_process(&["compact", &store_s, "--vacuum"]);
    assert_eq!(cmp_code, 0);
    assert!(cmp_out.contains("compact: vacuum=true"));

    let (seal_code, seal_out, _) = run_cli_in_process(&["seal", &store_s, &seal_dest_s]);
    assert_eq!(seal_code, 0);
    assert!(seal_out.contains("sealed:"));
    assert!(seal_out.contains("fk_violations=1"));
}
