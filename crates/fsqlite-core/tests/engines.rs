//! Comprehensive integration test suite for `fsqlite-core` `f2.0` storage engines:
//! `wal.rs`, `blobs.rs`, `snapshot.rs`, and `inbox.rs`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use rusqlite::types::Value as SqlValue;
use serde_json::{Value, json};

use fsqlite_core::blobs::{
    BlobHooks, CacheBlobs, CasBlobs, ManifestEntry, ProjectionManifest, SyncTreeHooks,
    SyncTreeOptions, decode_u64_be, encode_u64_be, normalize_rel_path, validate_cache_key,
    validate_sha256_hex, validate_shard,
};
use fsqlite_core::durability::{sync_dir, sync_fd, sync_file};
use fsqlite_core::errors::{ErrorKind, FsqliteError};
use fsqlite_core::inbox::{
    AppendEnvelopeOptions, DrainInboxOptions, InboxCoalescer, InboxHooks, PruneAppliedOptions,
    append_envelope, drain_inbox, drain_inbox_with_hooks, generate_envelope_id, prune_applied,
    prune_applied_with_hooks,
};
use fsqlite_core::json_strict::{
    APP_ID, MAX_INBOX_BYTES, SAFE_INT_MAX, SAFE_INT_MIN, canonical_json_bytes, new_uuidv4,
    sha256_hex, utc_now_iso,
};
use fsqlite_core::mount::{MountClassification, MountInfo, SharingScope};
use fsqlite_core::snapshot::{
    CommitManifest, SnapshotHooks, SnapshotOpenOptions, SnapshotWriteHooks, discover_snapshot_head,
    init_snapshot_store, init_snapshot_store_with_hooks, load_verified_receipt_chain,
    open_or_create_snapshot_store, open_or_create_snapshot_store_with_hooks, open_snapshot_store,
    open_snapshot_store_with_hooks, read_commit_manifest, validate_commit_receipt,
};
use fsqlite_core::wal::{
    CompactOptions, InitIntent, SQLITE_CONSTRAINT_FOREIGNKEY, WalHooks, WalOpenOptions,
    borrow_registry_connection, check_process_not_forked, check_sqlite_version_with,
    init_wal_store, init_wal_store_with_hooks, open_or_create_wal_store,
    open_or_create_wal_store_with_hooks, open_wal_store, read_only_guest,
    read_sqlite_header_readonly, registry_inode_count, registry_refcount_for_inode,
    validate_guarded_sql,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "fsqlite-engines-{prefix}-{}-{}",
            std::process::id(),
            new_uuidv4()
        ));
        fs::create_dir_all(&base).expect("create temp test dir");
        Self { path: base }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        restore_tree_writable(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn restore_tree_writable(root: &Path) {
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o700));
            if let Ok(rd) = fs::read_dir(root) {
                for ent in rd.flatten() {
                    restore_tree_writable(&ent.path());
                }
            }
        } else if meta.file_type().is_file() {
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o600));
        }
    }
}

fn chmod_tree_readonly(root: &Path) {
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_dir() {
            if let Ok(rd) = fs::read_dir(root) {
                for ent in rd.flatten() {
                    chmod_tree_readonly(&ent.path());
                }
            }
            fs::set_permissions(root, fs::Permissions::from_mode(0o555)).expect("chmod 0555 dir");
        } else if meta.file_type().is_file() {
            fs::set_permissions(root, fs::Permissions::from_mode(0o444)).expect("chmod 0444 file");
        }
    }
}

fn fake_nfs_mount() -> MountInfo {
    MountInfo {
        fstype: "nfs4".to_owned(),
        mount_point: "/mnt/shared".to_owned(),
        classification: MountClassification::PersistentShared,
        local_locks: false,
        persistent: true,
        resolution_method: "mountinfo_tree".to_owned(),
        device_id: Some(99),
        mount_id: Some(42),
    }
}

fn fake_unknown_mount() -> MountInfo {
    MountInfo {
        fstype: "fuse.custom".to_owned(),
        mount_point: "/mnt/fuse".to_owned(),
        classification: MountClassification::Unknown,
        local_locks: false,
        persistent: false,
        resolution_method: "unknown".to_owned(),
        device_id: Some(100),
        mount_id: None,
    }
}

// ===========================================================================
// PART 1: LocalStore (WAL Engine)
// ===========================================================================

#[test]
fn test_wal_init_open_adoption_e12_and_schema_ceiling() {
    let tmp = TempDir::new("wal-init");

    // E12: durability='cache' + blobs_mode='cas' MUST fail closed BEFORE touching disk!
    let forbidden_dir = tmp.path().join("forbidden-cache-cas");
    let err = init_wal_store(
        &forbidden_dir,
        WalOpenOptions::default()
            .with_durability("cache")
            .with_blobs_mode("cas"),
    )
    .expect_err("cache+cas must fail");
    assert_eq!(err.kind, ErrorKind::InvalidArgument);
    assert!(!forbidden_dir.exists());

    // SQLite version floor admission & attested backport override (A14).
    let ver_err =
        check_sqlite_version_with(Some((3, 51, 2)), false).expect_err("3.51.2 must be rejected");
    assert_eq!(ver_err.kind, ErrorKind::UnsupportedSqliteVersion);
    assert_eq!(
        check_sqlite_version_with(Some((3, 51, 2)), true).expect("attested backport"),
        (3, 51, 2)
    );

    // Canonical init with blobs_mode='cas' and schema_version=Some(1).
    let store_dir = tmp.path().join("cas-wal");
    let store = init_wal_store(
        &store_dir,
        WalOpenOptions::default()
            .with_blobs_mode("cas")
            .with_schema_version(Some(1)),
    )
    .expect("init cas wal");

    assert_eq!(store.engine(), "wal");
    assert_eq!(store.durability(), "authoritative");
    assert_eq!(store.blobs_mode(), "cas");
    assert!(!store.relocated());
    assert_eq!(store.sharing_scope(), SharingScope::SharedLocal);

    // Canonical files & pre-created blobs/ subtree (B5) with 0600/0700 permissions.
    assert!(store_dir.join("fsqlite.json").is_file());
    assert!(!store_dir.join("init.intent.json").exists());
    assert!(store_dir.join("data.sqlite").is_file());
    assert!(store_dir.join("blobs").is_dir());
    assert!(store_dir.join("blobs/.trash").is_dir());
    assert!(store_dir.join("blobs/cas").is_dir());
    assert_eq!(
        fs::metadata(store_dir.join("fsqlite.json")).unwrap().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(store_dir.join("data.sqlite")).unwrap().mode() & 0o777,
        0o600
    );

    let (epoch, rev, vac) = store.revision().expect("initial revision");
    assert_eq!(epoch.len(), 36);
    assert_eq!(rev, 0);
    assert_eq!(vac, 0);

    // exist_ok=false -> StoreAlreadyExists.
    let dup_err = init_wal_store(
        &store_dir,
        WalOpenOptions::default()
            .with_blobs_mode("cas")
            .with_schema_version(Some(1)),
    )
    .expect_err("duplicate init must fail");
    assert_eq!(dup_err.kind, ErrorKind::StoreAlreadyExists);

    // open_or_create with conflicting blobs_mode -> StoreConfigConflict.
    let conflict_err = open_or_create_wal_store(
        &store_dir,
        WalOpenOptions::default()
            .with_blobs_mode("none")
            .with_schema_version(Some(1)),
    )
    .expect_err("config conflict must fail");
    assert_eq!(conflict_err.kind, ErrorKind::StoreConfigConflict);

    // Bump caller schema user_version from 1 -> 2.
    store
        .write(|tx| {
            tx.execute("PRAGMA user_version = 2", [])?;
            Ok(())
        })
        .expect("migrate to v2");

    // A4/A13: Existing handle with ceiling=1 refuses subsequent read/write with NewerSchema!
    let r_err = store
        .read(|rtx| rtx.scalar("SELECT 1", []))
        .expect_err("stale ceiling must reject read");
    assert_eq!(r_err.kind, ErrorKind::NewerSchema);
    let w_err = store
        .write(|tx| tx.execute("SELECT 1", []))
        .expect_err("stale ceiling must reject write");
    assert_eq!(w_err.kind, ErrorKind::NewerSchema);

    // Adopting / opening with schema_version=Some(1) fails with NewerSchema; Some(2) succeeds!
    let adopt_err = open_or_create_wal_store(
        &store_dir,
        WalOpenOptions::default()
            .with_blobs_mode("cas")
            .with_schema_version(Some(1)),
    )
    .expect_err("adoption ceiling must fail");
    assert_eq!(adopt_err.kind, ErrorKind::NewerSchema);

    let adopted = open_or_create_wal_store(
        &store_dir,
        WalOpenOptions::default()
            .with_blobs_mode("cas")
            .with_schema_version(Some(2)),
    )
    .expect("adoption with ceiling 2 succeeds");
    assert_eq!(
        adopted
            .read(|rtx| rtx.scalar("PRAGMA user_version", []))
            .unwrap(),
        Some(SqlValue::Integer(2))
    );

    adopted.close().unwrap();
    store.close().unwrap();

    // Header check works cleanly once closed.
    let hdr = read_sqlite_header_readonly(&store_dir.join("data.sqlite")).expect("read header");
    assert_eq!(i64::from(hdr.application_id), APP_ID);
    assert_eq!(hdr.user_version, 2);
}

#[test]
fn test_wal_mount_relocation_and_init_intent_crash_adoption_e3() {
    let tmp = TempDir::new("wal-reloc-e3");
    let nfs_target = tmp.path().join("nfs-mount-target");
    let local_cache_root = tmp.path().join("local-cache-root");

    // 1. Authoritative WAL on NFS fails closed with NonLocalMount.
    let nfs_hooks = WalHooks {
        mount_resolver: Some(Arc::new(|_| Ok(fake_nfs_mount()))),
        ..WalHooks::default()
    };
    let err = init_wal_store_with_hooks(&nfs_target, WalOpenOptions::default(), nfs_hooks)
        .expect_err("authoritative wal on nfs must refuse");
    assert_eq!(err.kind, ErrorKind::NonLocalMount);

    // 2. Cache WAL on NFS relocates cleanly to verified local FSQLITE_LOCAL_CACHE_ROOT.
    let mut env = HashMap::new();
    env.insert(
        "FSQLITE_LOCAL_CACHE_ROOT".to_owned(),
        local_cache_root.to_string_lossy().into_owned(),
    );
    let target_clone = nfs_target.clone();
    let reloc_hooks = WalHooks {
        mount_resolver: Some(Arc::new(move |p: &Path| {
            if p == target_clone {
                Ok(fake_nfs_mount())
            } else {
                fsqlite_core::mount::resolve_mount(p)
            }
        })),
        env: Some(env),
        ..WalHooks::default()
    };
    let relocated_store = init_wal_store_with_hooks(
        &nfs_target,
        WalOpenOptions::default().with_durability("cache"),
        reloc_hooks,
    )
    .expect("cache wal should relocate");
    assert!(relocated_store.relocated());
    assert_eq!(relocated_store.sharing_scope(), SharingScope::SharedLocal);
    assert!(
        relocated_store
            .effective_path()
            .starts_with(&local_cache_root)
    );
    assert!(!nfs_target.exists());
    relocated_store.close().unwrap();

    // 3. Process-memory fallback when all local roots fail and allow_memory_fallback=true.
    let mem_hooks = WalHooks {
        mount_resolver: Some(Arc::new(|_| Ok(fake_unknown_mount()))),
        ..WalHooks::default()
    };
    let mem_store = init_wal_store_with_hooks(
        &tmp.path().join("mem-fallback"),
        WalOpenOptions::default()
            .with_durability("cache")
            .with_allow_memory_fallback(true),
        mem_hooks,
    )
    .expect("memory fallback");
    assert!(mem_store.relocated());
    assert_eq!(mem_store.sharing_scope(), SharingScope::ProcessMemory);
    mem_store
        .write(|tx| {
            tx.execute("CREATE TABLE m(id INTEGER PRIMARY KEY)", [])?;
            tx.execute("INSERT INTO m VALUES (7)", [])?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        mem_store
            .read(|rtx| rtx.scalar("SELECT id FROM m", []))
            .unwrap(),
        Some(SqlValue::Integer(7))
    );
    mem_store.close().unwrap();

    // 4. E3 crash-recovery adoption of pre-existing init.intent.json executes sync_dir(<store_dir>).
    let intent_dir = tmp.path().join("crashed-intent");
    fs::create_dir_all(&intent_dir).unwrap();
    let expected_store_id = new_uuidv4();
    let intent = InitIntent {
        format: "f2.0".to_owned(),
        store_id: expected_store_id.clone(),
        engine: "wal".to_owned(),
        durability: "authoritative".to_owned(),
        blobs_mode: "none".to_owned(),
        app_id: APP_ID,
        schema_version: Some(0),
        attempt_id: new_uuidv4(),
        created_at: utc_now_iso(),
    };
    fs::write(
        intent_dir.join("init.intent.json"),
        canonical_json_bytes(&intent.to_json_value()).unwrap(),
    )
    .unwrap();

    let synced_dirs: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let synced_clone = Arc::clone(&synced_dirs);
    let adopt_hooks = WalHooks {
        sync_dir_fn: Some(Arc::new(move |p: &Path| {
            synced_clone.lock().unwrap().push(p.to_path_buf());
            sync_dir(p)
        })),
        ..WalHooks::default()
    };

    let recovered = open_or_create_wal_store_with_hooks(
        &intent_dir,
        WalOpenOptions::default().with_schema_version(Some(0)),
        adopt_hooks,
    )
    .expect("adopt init.intent.json");
    assert_eq!(recovered.store_id(), expected_store_id);
    assert!(intent_dir.join("fsqlite.json").is_file());
    assert!(!intent_dir.join("init.intent.json").exists());
    assert!(
        synced_dirs.lock().unwrap().iter().any(|p| p == &intent_dir),
        "E3 requires sync_dir(<store_dir>) on intent adoption"
    );
    recovered.close().unwrap();
}

#[test]
fn test_wal_guarded_sql_tx_readtx_c3_c9_f3_f5_f10() {
    let tmp = TempDir::new("wal-guards");
    let store_dir = tmp.path().join("guards");
    let store = init_wal_store(&store_dir, WalOpenOptions::default()).expect("init");

    // F5 / F10: SQL scanner rejects forbidden statements, NUL, empty, and multi-statement SQL.
    for bad in [
        "",
        "   -- just comment\n/* block */ ",
        "; SELECT 1",
        "SELECT 1; SELECT 2",
        "SELECT 1\0",
        "/* unclosed comment",
        "ATTACH DATABASE ':memory:' AS x",
        "/* sneaky */ DETACH DATABASE x",
        "-- line\nBEGIN IMMEDIATE",
        "COMMIT",
        "END TRANSACTION",
        "ROLLBACK",
        "SAVEPOINT sp1",
        "RELEASE sp1",
        "CREATE TRIGGER t AFTER INSERT ON x BEGIN SELECT 1; END; DROP TABLE x",
    ] {
        let Err(err) = validate_guarded_sql(bad, false) else {
            panic!("must reject {bad:?}");
        };
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "for {bad:?}");
    }

    // Semicolons inside literals, quoted idents, comments, and single CREATE TRIGGER body are allowed!
    for ok in [
        "SELECT 'a; b; ''c;''' AS s -- ; comment",
        "SELECT \"col;name\", `col;2`, [col;3] FROM t",
        "CREATE TRIGGER tr AFTER INSERT ON items BEGIN SELECT CASE WHEN 1=1 THEN 1 END; SELECT 2; END;",
        "CREATE TEMP TRIGGER tr2 BEFORE DELETE ON items BEGIN SELECT 1; END",
    ] {
        validate_guarded_sql(ok, false)
            .unwrap_or_else(|e| panic!("must allow {ok:?}, got error {e:?}"));
    }

    // Seed tables + RAISE(ROLLBACK) trigger + deferred foreign key.
    store
        .write(|tx| {
            tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT)", [])?;
            tx.execute("INSERT INTO items VALUES (1, 'seed')", [])?;
            tx.execute(
                "CREATE TRIGGER forbid_bad BEFORE INSERT ON items
                 WHEN NEW.val = 'forbidden'
                 BEGIN
                     SELECT RAISE(ROLLBACK, 'forbidden value');
                 END",
                [],
            )?;
            tx.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)", [])?;
            tx.execute(
                "CREATE TABLE child(\
                 id INTEGER PRIMARY KEY, \
                 pid INTEGER NOT NULL REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)",
                [],
            )?;
            tx.execute("INSERT INTO parent VALUES (1)", [])?;
            Ok(())
        })
        .expect("seed");
    let rev_before = store.revision().unwrap();

    // C3 Case 1: Caught INSERT OR ROLLBACK -> subsequent SQL refused with TransactionAborted.
    let err = store
        .write(|tx| {
            tx.execute("INSERT INTO items VALUES (2, 'staged')", [])?;
            let dup = tx
                .execute("INSERT OR ROLLBACK INTO items VALUES (1, 'dup')", [])
                .expect_err("dup must fail");
            assert_eq!(dup.kind, ErrorKind::InvalidArgument);
            let next = tx
                .execute("INSERT INTO items VALUES (3, 'must-not-autocommit')", [])
                .expect_err("subsequent sql after rollback must fail");
            assert_eq!(next.kind, ErrorKind::TransactionAborted);
            Ok(())
        })
        .expect_err("tx must abort");
    assert_eq!(err.kind, ErrorKind::TransactionAborted);

    // C3 Case 2: Caught INSERT OR ROLLBACK followed by normal Ok(()) return -> pre-commit aborts!
    let err = store
        .write(|tx| {
            tx.execute("INSERT INTO items VALUES (4, 'staged')", [])?;
            let _ = tx.execute("INSERT OR ROLLBACK INTO items VALUES (1, 'dup')", []);
            Ok("ignored")
        })
        .expect_err("normal return after auto-rollback must abort");
    assert_eq!(err.kind, ErrorKind::TransactionAborted);

    // C3 Case 3: Caught RAISE(ROLLBACK) trigger invalidates handle immediately.
    let err = store
        .write(|tx| {
            tx.execute("INSERT INTO items VALUES (5, 'staged')", [])?;
            let trig = tx
                .execute("INSERT INTO items VALUES (6, 'forbidden')", [])
                .expect_err("trigger rollback");
            assert_eq!(trig.kind, ErrorKind::InvalidArgument);
            let next = tx
                .execute("INSERT INTO items VALUES (7, 'no-autocommit')", [])
                .expect_err("must be invalidated");
            assert_eq!(next.kind, ErrorKind::TransactionAborted);
            Ok(())
        })
        .expect_err("trigger rollback must abort");
    assert_eq!(err.kind, ErrorKind::TransactionAborted);

    // Zero committed changes and zero revision bumps!
    assert_eq!(store.revision().unwrap(), rev_before);
    assert_eq!(
        store
            .read(|rtx| rtx.query_rows("SELECT id, val FROM items ORDER BY id", []))
            .unwrap(),
        vec![vec![
            SqlValue::Integer(1),
            SqlValue::Text("seed".to_owned())
        ]]
    );

    // C9: ReadTx rejects all mutating DML/DDL/CTE/PRAGMA with ReadOnlyTransaction.
    let mutating_stmts = [
        "INSERT INTO items VALUES (2, 'bad')",
        "UPDATE items SET val = 'mutated' WHERE id = 1",
        "DELETE FROM items WHERE id = 1",
        "REPLACE INTO items VALUES (1, 'replaced')",
        "WITH c AS (SELECT 2 AS id, 'cte' AS val) INSERT INTO items SELECT id, val FROM c",
        "CREATE TABLE evil(id INTEGER PRIMARY KEY)",
        "ALTER TABLE items ADD COLUMN extra INT",
        "DROP TABLE items",
        "VACUUM",
        "REINDEX",
        "ANALYZE",
        "PRAGMA query_only = OFF",
        "PRAGMA query_only = 0",
        "PRAGMA main.query_only = 0",
        "PRAGMA query_only(0)",
        "PRAGMA user_version = 99",
        "PRAGMA user_version(99)",
        "PRAGMA wal_checkpoint(TRUNCATE)",
        "PRAGMA optimize",
    ];
    store
        .read(|rtx| {
            for stmt in mutating_stmts {
                let err = rtx
                    .execute(stmt, [])
                    .expect_err(&format!("ReadTx must reject {stmt}"));
                assert_eq!(
                    err.kind,
                    ErrorKind::ReadOnlyTransaction,
                    "for statement {stmt}"
                );
            }
            assert_eq!(
                rtx.scalar("PRAGMA query_only", [])?,
                Some(SqlValue::Integer(1))
            );
            assert_eq!(rtx.query_rows("PRAGMA table_info(items)", [])?.len(), 2);
            Ok(())
        })
        .expect("readtx checks");
    assert_eq!(store.revision().unwrap(), rev_before);

    // F3: Deferred FK fails at COMMIT with SQLITE_CONSTRAINT_FOREIGNKEY (787), rolls back cleanly,
    // preserves error code, and write_retryable() NEVER retries it!
    let fk_err = store
        .write(|tx| {
            tx.execute("INSERT INTO child VALUES (10, 999)", [])?;
            Ok(())
        })
        .expect_err("deferred FK must fail at COMMIT");
    assert_eq!(fk_err.kind, ErrorKind::InvalidArgument);
    assert_eq!(
        fk_err
            .details
            .get("sqlite_errorcode")
            .and_then(Value::as_i64),
        Some(i64::from(SQLITE_CONSTRAINT_FOREIGNKEY))
    );
    assert_eq!(store.revision().unwrap(), rev_before);
    assert!(
        store
            .read(|rtx| rtx.query_rows("SELECT id FROM child", []))
            .unwrap()
            .is_empty()
    );

    let calls = AtomicUsize::new(0);
    let fk_retry_err = store
        .write_retryable(5, |tx| {
            calls.fetch_add(1, Ordering::SeqCst);
            tx.execute("INSERT INTO child VALUES (11, 999)", [])?;
            Ok(())
        })
        .expect_err("write_retryable must NOT retry deferred FK");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fk_retry_err
            .details
            .get("sqlite_errorcode")
            .and_then(Value::as_i64),
        Some(i64::from(SQLITE_CONSTRAINT_FOREIGNKEY))
    );

    // Store remains completely usable immediately after deferred FK rollback!
    store
        .write(|tx| {
            tx.execute("INSERT INTO child VALUES (1, 1)", [])?;
            Ok(())
        })
        .expect("valid write after FK rollback");
    assert_eq!(
        store
            .read(|rtx| rtx.scalar("SELECT COUNT(*) FROM child", []))
            .unwrap(),
        Some(SqlValue::Integer(1))
    );

    store.close().unwrap();
}

#[test]
fn test_wal_write_a12_vs_write_retryable_cached_projection_c7_and_compact_vacuum() {
    let tmp = TempDir::new("wal-compact-c7");
    let store_dir = tmp.path().join("compact");
    let store = init_wal_store(&store_dir, WalOpenOptions::default()).expect("init");

    store
        .write(|tx| {
            tx.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT NOT NULL)", [])?;
            tx.execute("INSERT INTO kv VALUES ('a', '1')", [])?;
            Ok(())
        })
        .unwrap();

    // A12: write() invokes callback at most once (no replay on WriteConflict); write_retryable retries!
    let single_calls = AtomicUsize::new(0);
    let conflict_err = store
        .write(|_tx| {
            single_calls.fetch_add(1, Ordering::SeqCst);
            Err::<(), _>(FsqliteError::write_conflict("simulated busy"))
        })
        .expect_err("write must not retry WriteConflict");
    assert_eq!(conflict_err.kind, ErrorKind::WriteConflict);
    assert_eq!(single_calls.load(Ordering::SeqCst), 1);

    let retry_calls = AtomicUsize::new(0);
    let retried_val = store
        .write_retryable(5, |tx| {
            let n = retry_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n < 3 {
                return Err(FsqliteError::write_conflict("transient conflict"));
            }
            tx.execute("INSERT INTO kv VALUES ('b', '2')", [])?;
            Ok(n)
        })
        .expect("write_retryable should succeed on 3rd attempt");
    assert_eq!(retried_val, 3);
    assert_eq!(retry_calls.load(Ordering::SeqCst), 3);

    // A15: cached_projection computes once per (epoch, revision), hits cache, invalidates on write.
    let proj_computes = AtomicUsize::new(0);
    let p1: i64 = store
        .cached_projection("count", |rtx| {
            proj_computes.fetch_add(1, Ordering::SeqCst);
            match rtx.scalar("SELECT COUNT(*) FROM kv", [])? {
                Some(SqlValue::Integer(n)) => Ok(n),
                _ => Ok(0),
            }
        })
        .unwrap();
    let p2: i64 = store
        .cached_projection("count", |rtx| {
            proj_computes.fetch_add(1, Ordering::SeqCst);
            match rtx.scalar("SELECT COUNT(*) FROM kv", [])? {
                Some(SqlValue::Integer(n)) => Ok(n),
                _ => Ok(0),
            }
        })
        .unwrap();
    assert_eq!(p1, 2);
    assert_eq!(p2, 2);
    assert_eq!(proj_computes.load(Ordering::SeqCst), 1);

    // C7: Simulate crash right after pre-VACUUM sets vacuum_state = 1!
    let (epoch_pre_crash, _, _) = store.revision().unwrap();
    let crash_err = store
        .compact_with_before_vacuum_hook(
            CompactOptions {
                vacuum: true,
                ..CompactOptions::default()
            },
            Some(|| Err(FsqliteError::io_error("simulated mid-vacuum crash"))),
        )
        .expect_err("injected crash before VACUUM");
    assert_eq!(crash_err.kind, ErrorKind::IoError);

    let (epoch_mid, _, vac_mid) = store.revision().unwrap();
    assert_eq!(vac_mid, 1);
    assert_ne!(epoch_mid, epoch_pre_crash);

    // While vacuum_state == 1, cached_projection MUST bypass BOTH reuse AND fill!
    for _ in 0..2 {
        let count: i64 = store
            .cached_projection("count", |rtx| {
                proj_computes.fetch_add(1, Ordering::SeqCst);
                match rtx.scalar("SELECT COUNT(*) FROM kv", [])? {
                    Some(SqlValue::Integer(n)) => Ok(n),
                    _ => Ok(0),
                }
            })
            .unwrap();
        assert_eq!(count, 2);
    }
    assert_eq!(
        proj_computes.load(Ordering::SeqCst),
        3,
        "must recompute every call while vacuum_state == 1"
    );

    // Subsequent compact(vacuum=false) detects vacuum_state == 1, completes VACUUM, rotates epoch
    // again, resets vacuum_state = 0, and runs second TRUNCATE!
    let rec = store
        .compact(CompactOptions {
            vacuum: false,
            ..CompactOptions::default()
        })
        .expect("recover mid-vacuum");
    assert!(rec.vacuum);
    assert!(rec.optimize_ran);
    assert!(rec.epoch_rotated);
    assert_eq!(rec.vacuum_state, 0);
    assert!(rec.checkpoint_complete);
    assert_eq!(rec.wal_bytes, 0);

    // Verify CompactResult::to_json_value() matches exact 8-key cli-envelopes.json schema.
    let cj = rec.to_json_value();
    let cobj = cj.as_object().unwrap();
    assert_eq!(cobj.len(), 8);
    assert!(cobj.contains_key("vacuum"));
    assert!(cobj.contains_key("optimize_ran"));
    assert!(cobj.contains_key("checkpoint"));
    assert!(cobj.contains_key("checkpoint_complete"));
    assert!(cobj.contains_key("db_bytes"));
    assert!(cobj.contains_key("wal_bytes"));
    assert!(cobj.contains_key("epoch_rotated"));
    assert!(cobj.contains_key("vacuum_state"));

    let (epoch_after, _, vac_after) = store.revision().unwrap();
    assert_eq!(vac_after, 0);
    assert_ne!(epoch_after, epoch_mid);

    // Bulk insert + delete + compact(vacuum=true) shrinks data.sqlite on disk!
    store
        .write(|tx| {
            tx.execute("CREATE TABLE bulk(id INTEGER PRIMARY KEY, pad TEXT)", [])?;
            let pad = "x".repeat(2000);
            let rows: Vec<(i64, String)> = (0..500).map(|i| (i, pad.clone())).collect();
            tx.execute_many(
                "INSERT INTO bulk VALUES (?1, ?2)",
                rows.iter().map(|(i, p)| (*i, p.as_str())),
            )?;
            Ok(())
        })
        .unwrap();
    let before_del = store.compact(CompactOptions::default()).unwrap();
    assert!(before_del.db_bytes > 500_000);

    store
        .write(|tx| {
            tx.execute("DELETE FROM bulk WHERE id >= 5", [])?;
            Ok(())
        })
        .unwrap();
    let after_vac = store
        .compact(CompactOptions {
            vacuum: true,
            ..CompactOptions::default()
        })
        .unwrap();
    assert!(after_vac.db_bytes < before_del.db_bytes / 4);
    assert_eq!(after_vac.wal_bytes, 0);
    assert_eq!(after_vac.vacuum_state, 0);

    store.close().unwrap();
}

#[test]
fn test_wal_read_only_guest_concurrent_writer_0555_and_seal() {
    let tmp = TempDir::new("wal-guest-seal");
    let store_dir = tmp.path().join("live-wal");
    let store = Arc::new(
        init_wal_store(
            &store_dir,
            WalOpenOptions::default()
                .with_blobs_mode("cas")
                .with_schema_version(Some(3)),
        )
        .expect("init"),
    );

    store
        .write(|tx| {
            tx.execute(
                "CREATE TABLE a(id INTEGER PRIMARY KEY, v INTEGER NOT NULL)",
                [],
            )?;
            tx.execute(
                "CREATE TABLE b(id INTEGER PRIMARY KEY, v INTEGER NOT NULL)",
                [],
            )?;
            tx.execute("INSERT INTO a VALUES (1, 0)", [])?;
            tx.execute("INSERT INTO b VALUES (1, 0)", [])?;
            Ok(())
        })
        .unwrap();

    // Concurrent two-table atomic writer + guest readers asserting a.v == b.v on every snapshot!
    let done = Arc::new(AtomicBool::new(false));
    let reader_dir = store_dir.clone();
    let reader_done = Arc::clone(&done);
    let reader_handle = thread::spawn(move || {
        let mut observed = 0usize;
        let mut last = 0_i64;
        while !reader_done.load(Ordering::Acquire) || observed < 10 {
            let (av, bv) = read_only_guest(
                &reader_dir,
                |rtx| {
                    let av = match rtx.scalar("SELECT v FROM a WHERE id = 1", [])? {
                        Some(SqlValue::Integer(n)) => n,
                        other => panic!("unexpected a.v: {other:?}"),
                    };
                    let bv = match rtx.scalar("SELECT v FROM b WHERE id = 1", [])? {
                        Some(SqlValue::Integer(n)) => n,
                        other => panic!("unexpected b.v: {other:?}"),
                    };
                    Ok((av, bv))
                },
                false,
            )
            .expect("guest read must see atomic snapshot");
            assert_eq!(av, bv, "torn two-table snapshot detected!");
            assert!(av >= last);
            last = av;
            observed += 1;
            if observed >= 20 && reader_done.load(Ordering::Acquire) {
                break;
            }
        }
        observed
    });

    for step in 1..=30_i64 {
        store
            .write(|tx| {
                tx.execute("UPDATE a SET v = ?1 WHERE id = 1", [step])?;
                tx.execute("UPDATE b SET v = ?1 WHERE id = 1", [step])?;
                Ok(())
            })
            .expect("atomic two-table write");
        if step == 15 {
            let _ = store.compact(CompactOptions::default()).unwrap();
        }
    }
    done.store(true, Ordering::Release);
    let reads = reader_handle.join().expect("guest reader thread");
    assert!(reads >= 10);

    // Seal export: 0600, DELETE journal, has_external_blobs + warning on cas, safety rejections.
    let sealed_path = tmp.path().join("export.sqlite");
    let inside_dest = store_dir.join("illegal-inside.sqlite");
    assert_eq!(
        store.seal(&inside_dest).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );

    let seal_res = store.seal(&sealed_path).expect("seal export");
    assert_eq!(seal_res.export_scope, "database-only");
    assert!(seal_res.has_external_blobs);
    assert!(!seal_res.warnings.is_empty());
    assert_eq!(seal_res.foreign_key_violations, 0);
    assert!(seal_res.bytes > 0);
    assert_eq!(
        fs::metadata(&sealed_path).unwrap().mode() & 0o777,
        0o600,
        "sealed file must have 0600 permissions"
    );
    let sj = seal_res.to_json_value();
    assert_eq!(sj.as_object().unwrap().len(), 6);

    // Existing dest fails closed.
    assert_eq!(
        store.seal(&sealed_path).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );

    // Frozen guest read against sealed file succeeds!
    let frozen_val = read_only_guest(
        &sealed_path,
        |rtx| rtx.scalar("SELECT v FROM a WHERE id = 1", []),
        true,
    )
    .expect("frozen read on sealed file");
    assert_eq!(frozen_val, Some(SqlValue::Integer(30)));

    // Close store (removing -shm/-wal via TRUNCATE), chmod store_dir to 0555 and files to 0444:
    // live guest read (frozen=false) MUST fail closed with GuestReadRequiresExport!
    store.compact(CompactOptions::default()).unwrap();
    store.close().unwrap();
    let _ = fs::remove_file(store_dir.join("data.sqlite-shm"));
    let _ = fs::remove_file(store_dir.join("data.sqlite-wal"));
    chmod_tree_readonly(&store_dir);

    let ro_err = read_only_guest(
        &store_dir,
        |rtx| rtx.scalar("SELECT v FROM a WHERE id = 1", []),
        false,
    )
    .expect_err("0555 live WAL guest read must fail closed");
    assert_eq!(ro_err.kind, ErrorKind::GuestReadRequiresExport);

    restore_tree_writable(&store_dir);
}

#[test]
fn test_wal_registry_reuse_thread_ownership_and_multiprocess_writers() {
    let tmp = TempDir::new("wal-registry-mp");
    let store_dir = tmp.path().join("reg-store");

    let s1 = Arc::new(init_wal_store(&store_dir, WalOpenOptions::default()).expect("init s1"));
    let s2 = Arc::new(open_wal_store(&store_dir, WalOpenOptions::default()).expect("open s2"));

    let meta = fs::metadata(store_dir.join("data.sqlite")).unwrap();
    assert_eq!(
        registry_refcount_for_inode(meta.dev(), meta.ino()).unwrap(),
        Some(2)
    );
    assert!(registry_inode_count().unwrap() >= 1);

    s1.write(|tx| {
        tx.execute(
            "CREATE TABLE counter(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)",
            [],
        )?;
        tx.execute("INSERT INTO counter VALUES (1, 0)", [])?;
        Ok(())
    })
    .unwrap();

    // Whole-callback thread ownership: re-entrancy & cross-thread fail closed; borrow blocks cleanly.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let s1_w = Arc::clone(&s1);
    let entered_w = Arc::clone(&entered);
    let release_w = Arc::clone(&release);

    let writer_thread = thread::spawn(move || {
        s1_w.write(|tx| {
            // Same-thread re-entrant read() and close() MUST fail immediately with HandleOwnershipViolation!
            assert_eq!(
                s1_w.read(|rtx| rtx.scalar("SELECT 1", []))
                    .unwrap_err()
                    .kind,
                ErrorKind::HandleOwnershipViolation
            );
            assert_eq!(
                s1_w.close().unwrap_err().kind,
                ErrorKind::HandleOwnershipViolation
            );
            entered_w.wait();
            release_w.wait();
            tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
            Ok(())
        })
        .unwrap();
    });

    entered.wait();

    // Cross-thread s1.read() and s2.write() MUST fail immediately with HandleOwnershipViolation!
    assert_eq!(
        s1.read(|rtx| rtx.scalar("SELECT 1", [])).unwrap_err().kind,
        ErrorKind::HandleOwnershipViolation
    );
    assert_eq!(
        s2.write(|tx| tx.execute("SELECT 1", [])).unwrap_err().kind,
        ErrorKind::HandleOwnershipViolation
    );

    // borrow_registry_connection(dev, ino) waits cleanly for writer commit!
    let dev = meta.dev();
    let ino = meta.ino();
    let expected_sid = s1.store_id().to_owned();
    let borrower = thread::spawn(move || {
        let borrowed = borrow_registry_connection(dev, ino)
            .expect("borrow ok")
            .expect("entry present");
        let sid: String = borrowed
            .conn()
            .query_row(
                "SELECT value FROM fsqlite_meta WHERE key = 'store_id'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sid, expected_sid);
    });

    thread::sleep(Duration::from_millis(25));
    release.wait();
    writer_thread.join().unwrap();
    borrower.join().unwrap();

    // Closing s1 keeps registry alive for s2 (refcount 2 -> 1 -> None).
    s1.close().unwrap();
    assert!(s1.is_closed());
    assert_eq!(registry_refcount_for_inode(dev, ino).unwrap(), Some(1));
    assert_eq!(
        s2.read(|rtx| rtx.scalar("SELECT n FROM counter WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Integer(1))
    );
    s2.close().unwrap();
    assert_eq!(registry_refcount_for_inode(dev, ino).unwrap(), None);

    // Real multi-process concurrent WAL writers (4 processes x 20 increments = +80 -> total 81)!
    let exe = std::env::current_exe().expect("test binary path");
    let mut children = Vec::new();
    for _ in 0..4 {
        let child = Command::new(&exe)
            .arg("--ignored")
            .arg("--exact")
            .arg("helper_multiprocess_wal_writer_worker")
            .arg("--test-threads=1")
            .env("FSQLITE_MP_WAL_DIR", &store_dir)
            .env("FSQLITE_MP_WAL_ITERS", "20")
            .spawn()
            .expect("spawn child wal writer");
        children.push(child);
    }
    for mut child in children {
        let status = child.wait().expect("wait child");
        assert!(status.success(), "child writer exited with {status}");
    }

    let verify = open_wal_store(&store_dir, WalOpenOptions::default()).expect("reopen");
    assert_eq!(
        verify
            .read(|rtx| rtx.scalar("SELECT n FROM counter WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Integer(81))
    );
    let (_, rev, vac) = verify.revision().unwrap();
    assert!(rev >= 81);
    assert_eq!(vac, 0);
    verify.close().unwrap();

    // Real post-fork() rejection test inside an isolated single-threaded child process (C8/A26)!
    let fork_status = Command::new(&exe)
        .arg("--ignored")
        .arg("--exact")
        .arg("helper_post_fork_guard_worker")
        .arg("--test-threads=1")
        .env("FSQLITE_FORK_WAL_DIR", &store_dir)
        .status()
        .expect("run post-fork guard worker");
    assert!(
        fork_status.success(),
        "post-fork guard worker failed with {fork_status}"
    );
}

#[test]
#[ignore]
fn helper_multiprocess_wal_writer_worker() {
    let dir =
        PathBuf::from(std::env::var("FSQLITE_MP_WAL_DIR").expect("FSQLITE_MP_WAL_DIR required"));
    let iters: usize = std::env::var("FSQLITE_MP_WAL_ITERS")
        .unwrap_or_else(|_| "10".to_owned())
        .parse()
        .unwrap();
    let store = open_wal_store(&dir, WalOpenOptions::default()).expect("worker open wal");
    for _ in 0..iters {
        store
            .write_retryable(12, |tx| {
                tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
                Ok(())
            })
            .expect("worker write");
    }
    store.close().expect("worker close");
}

#[test]
#[ignore]
fn helper_post_fork_guard_worker() {
    let dir = PathBuf::from(
        std::env::var("FSQLITE_FORK_WAL_DIR").expect("FSQLITE_FORK_WAL_DIR required"),
    );
    let store = open_wal_store(&dir, WalOpenOptions::default()).expect("open for fork test");
    store
        .write(|_tx| {
            // SAFETY: Single-threaded isolated test process verifying C8 pre-lock fork guard.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                let ok1 = matches!(
                    check_process_not_forked(),
                    Err(e) if e.kind == ErrorKind::HandleOwnershipViolation
                );
                let ok2 = matches!(
                    open_wal_store(&dir, WalOpenOptions::default()),
                    Err(e) if e.kind == ErrorKind::HandleOwnershipViolation
                );
                let ok3 = matches!(
                    read_only_guest(&dir, |rtx| rtx.scalar("SELECT 1", []), false),
                    Err(e) if e.kind == ErrorKind::HandleOwnershipViolation
                );
                let ok4 = matches!(
                    store.read(|rtx| rtx.scalar("SELECT 1", [])),
                    Err(e) if e.kind == ErrorKind::HandleOwnershipViolation
                );
                let ok5 = matches!(
                    store.close(),
                    Err(e) if e.kind == ErrorKind::HandleOwnershipViolation
                );
                let code = if ok1 && ok2 && ok3 && ok4 && ok5 {
                    0
                } else {
                    42
                };
                // SAFETY: Immediately exit forked child without running parent destructors.
                unsafe { libc::_exit(code) };
            }

            let mut status: libc::c_int = 0;
            // SAFETY: Wait for our direct child process.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "forked child failed C8 guard: status={status}"
            );
            Ok(())
        })
        .expect("parent write completes cleanly after child exits");
    store.close().expect("parent close");
}

// ===========================================================================
// PART 2: Hybrid Blobs (CacheBlobs, CasBlobs, ProjectionManifest)
// ===========================================================================

#[test]
fn test_cache_blobs_validation_put_get_delete_and_symlink_rejection() {
    let tmp = TempDir::new("cache-blobs");
    let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ev1 = Arc::clone(&events);
    let ev2 = Arc::clone(&events);
    let cache = CacheBlobs::with_hooks(
        tmp.path(),
        BlobHooks {
            sync_fd_fn: Some(Arc::new(move |fd| {
                ev1.lock().unwrap().push("sync_fd".to_owned());
                sync_fd(fd)
            })),
            sync_dir_fn: Some(Arc::new(move |p| {
                ev2.lock()
                    .unwrap()
                    .push(format!("sync_dir:{}", p.display()));
                sync_dir(p)
            })),
            ..BlobHooks::default()
        },
    );

    // Invalid keys and shards rejected with InvalidArgument.
    for bad_key in ["", "../escape", "UPPER", "a..b", "a/b", "-dash"] {
        assert_eq!(
            validate_cache_key(bad_key).unwrap_err().kind,
            ErrorKind::InvalidArgument
        );
    }
    for bad_shard in ["", "a", "abc", "FF", "0g", "../"] {
        assert_eq!(
            validate_shard(bad_shard).unwrap_err().kind,
            ErrorKind::InvalidArgument
        );
    }

    // Cache misses return None / false.
    assert_eq!(cache.get("missing-item", None).unwrap(), None);
    assert!(!cache.exists("missing-item", None).unwrap());
    assert!(!cache.delete("missing-item", None, false).unwrap());

    // Non-durable put executes zero sync barriers; sets 0600 on file and 0700 on dirs.
    let p1 = cache.put("doc-1.bin", b"v1", None, false).unwrap();
    assert_eq!(fs::metadata(&p1).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(tmp.path().join("blobs")).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(cache.get("doc-1.bin", None).unwrap(), Some(b"v1".to_vec()));
    assert!(events.lock().unwrap().is_empty());

    // Atomic overwrite + durable mode executes sync_fd and sync_dir.
    cache
        .put("doc-durable", b"persisted", Some("ab"), true)
        .unwrap();
    assert!(events.lock().unwrap().iter().any(|e| e == "sync_fd"));
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.ends_with("blobs/cache/ab"))
    );
    assert_eq!(
        cache.get("doc-durable", Some("ab")).unwrap(),
        Some(b"persisted".to_vec())
    );

    // Delete works once then returns false.
    assert!(cache.delete("doc-1.bin", None, false).unwrap());
    assert!(!cache.delete("doc-1.bin", None, false).unwrap());

    // O_NOFOLLOW symlink rejection -> CorruptStore.
    let outside = tmp.path().join("secret.txt");
    fs::write(&outside, b"secret").unwrap();
    let sym_target = cache.path_for("sym-key", Some("ab")).unwrap();
    symlink(&outside, &sym_target).unwrap();
    assert_eq!(
        cache.get("sym-key", Some("ab")).unwrap_err().kind,
        ErrorKind::CorruptStore
    );
    assert_eq!(
        cache.delete("sym-key", Some("ab"), false).unwrap_err().kind,
        ErrorKind::CorruptStore
    );
}

#[test]
fn test_cas_blobs_e12_a5_a6_dual_path_durability_and_retained_temp() {
    let tmp = TempDir::new("cas-blobs");

    // E12: CasBlobs rejects non-cas stores.
    let none_dir = tmp.path().join("none-store");
    let none_store = init_wal_store(&none_dir, WalOpenOptions::default()).unwrap();
    assert_eq!(
        CasBlobs::new(&none_dir).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );
    none_store.close().unwrap();

    // Authoritative CAS store.
    let cas_dir = tmp.path().join("cas-store");
    let store = init_wal_store(&cas_dir, WalOpenOptions::default().with_blobs_mode("cas"))
        .expect("init cas");

    let events: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ev_fd = Arc::clone(&events);
    let ev_file = Arc::clone(&events);
    let ev_dir = Arc::clone(&events);
    let cas = CasBlobs::with_hooks(
        &cas_dir,
        BlobHooks {
            sync_fd_fn: Some(Arc::new(move |fd| {
                ev_fd.lock().unwrap().push("sync_fd".to_owned());
                sync_fd(fd)
            })),
            sync_file_fn: Some(Arc::new(move |p| {
                ev_file.lock().unwrap().push(format!(
                    "sync_file:{}",
                    p.file_name().unwrap().to_string_lossy()
                ));
                sync_file(p)
            })),
            sync_dir_fn: Some(Arc::new(move |p| {
                ev_dir
                    .lock()
                    .unwrap()
                    .push(format!("sync_dir:{}", p.display()));
                sync_dir(p)
            })),
            link_fn: None,
        },
    )
    .expect("cas blobs");

    // register_column & unregister_column validation.
    store
        .write(|tx| {
            tx.execute(
                "CREATE TABLE docs(id INTEGER PRIMARY KEY, body_sha TEXT NOT NULL, opt_sha TEXT)",
                [],
            )?;
            cas.register_column(tx, "docs", "body_sha", None)?;
            cas.register_column(tx, "docs", "opt_sha", None)?;
            assert_eq!(
                cas.register_column(tx, "fsqlite_meta", "value", None)
                    .unwrap_err()
                    .kind,
                ErrorKind::InvalidArgument
            );
            assert_eq!(
                cas.register_column(tx, "docs", "missing_col", None)
                    .unwrap_err()
                    .kind,
                ErrorKind::InvalidArgument
            );
            Ok(())
        })
        .unwrap();

    // A5/F9: put_and_commit RETAINS blobs/.tmp-<uuid> during commit_fn, unlinks AFTER SQLite commit!
    let payload = b"authoritative-cas-payload-v1";
    let blobs_root = cas_dir.join("blobs");
    let saw_tmp_during_tx = Arc::new(AtomicBool::new(false));
    let saw_clone = Arc::clone(&saw_tmp_during_tx);

    let (digest, ()) = cas
        .put_and_commit(&store, payload, true, |tx, sha| {
            let has_tmp = fs::read_dir(&blobs_root)
                .unwrap()
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-"));
            saw_clone.store(has_tmp, Ordering::SeqCst);
            tx.execute("INSERT INTO docs VALUES (1, ?1, NULL)", [sha])?;
            Ok(())
        })
        .expect("put_and_commit");

    assert!(
        saw_tmp_during_tx.load(Ordering::SeqCst),
        "blobs/.tmp-<uuid> MUST remain retained until strictly after Step 3 SQLite commit!"
    );
    assert!(
        !fs::read_dir(&blobs_root)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".tmp-")),
        "blobs/.tmp-<uuid> MUST be cleaned up after Step 3 SQLite commit!"
    );
    assert_eq!(validate_sha256_hex(&digest).unwrap(), sha256_hex(payload));
    assert!(cas.exists(&digest).unwrap());
    assert_eq!(cas.get(&digest, true).unwrap(), payload);

    // A6: EEXIST dedup path MUST execute sync_file(target) + sync_dir(shard) + sync_dir(blobs/cas)!
    events.lock().unwrap().clear();
    let mut staged_dedup = cas.put_staged(payload).expect("dedup put_staged");
    assert!(staged_dedup.deduplicated);
    assert!(staged_dedup.tmp_path.exists());
    {
        let evs = events.lock().unwrap();
        assert!(
            evs.iter().any(|e| e == &format!("sync_file:{digest}")),
            "A6 requires sync_file(target) on EEXIST dedup: {evs:?}"
        );
        assert!(
            evs.iter()
                .any(|e| e.ends_with(&format!("blobs/cas/{}", &digest[..2]))),
            "A6 requires sync_dir(shard) on EEXIST dedup: {evs:?}"
        );
        assert!(
            evs.iter().any(|e| e.ends_with("blobs/cas")),
            "A6 requires sync_dir(blobs/cas) on EEXIST dedup: {evs:?}"
        );
    }
    assert!(staged_dedup.cleanup_temp().unwrap());
    assert!(!staged_dedup.tmp_path.exists());

    // Tampered CAS blob detected by both get(verify=true) and EEXIST dedup!
    let blob_path = cas.path_for(&digest).unwrap();
    fs::write(&blob_path, b"corrupted-bytes-of-same-len!").unwrap();
    assert_eq!(
        cas.get(&digest, true).unwrap_err().kind,
        ErrorKind::CorruptStore
    );
    assert_eq!(
        cas.put_staged(payload).unwrap_err().kind,
        ErrorKind::CorruptStore
    );

    store.close().unwrap();
}

#[test]
fn test_projection_manifest_f8_lossless_u64_f7_clock_c16_racy_and_a27_retry() {
    let tmp = TempDir::new("projection-manifest");
    let store_dir = tmp.path().join("proj-store");
    let source_root = tmp.path().join("source");
    fs::create_dir_all(&source_root).unwrap();

    let store = init_wal_store(
        &store_dir,
        WalOpenOptions::default().with_blobs_mode("projection"),
    )
    .expect("init projection store");

    // F8: Lossless 8-byte unsigned big-endian dev/ino across 0, (1<<63)+1, u64::MAX
    // AND exact adjacent nanosecond timestamps 1797781183000000001 vs 1797781183000000002!
    let high_bit: u64 = (1_u64 << 63) + 1;
    assert_eq!(decode_u64_be(&encode_u64_be(0)).unwrap(), 0);
    assert_eq!(decode_u64_be(&encode_u64_be(high_bit)).unwrap(), high_bit);
    assert_eq!(decode_u64_be(&encode_u64_be(u64::MAX)).unwrap(), u64::MAX);
    assert_eq!(
        decode_u64_be(&[0_u8; 7]).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );

    let sha_a = sha256_hex(b"a");
    let sha_b = sha256_hex(b"b");
    let entry_1 = ManifestEntry {
        rel_path: "edge/high-bit.txt".to_owned(),
        dev: high_bit,
        ino: u64::MAX,
        ctime_ns: 1_797_781_183_000_000_001_i64,
        size_bytes: 123,
        mtime_ns: 1_797_781_183_000_000_001_i64,
        content_sha256: sha_a,
        indexed_at: utc_now_iso(),
        racy: 0,
    };
    let entry_2 = ManifestEntry {
        rel_path: "edge/adjacent-ns.txt".to_owned(),
        dev: u64::MAX,
        ino: high_bit,
        ctime_ns: 1_797_781_183_000_000_002_i64,
        size_bytes: 456,
        mtime_ns: 1_797_781_183_000_000_002_i64,
        content_sha256: sha_b,
        indexed_at: utc_now_iso(),
        racy: 1,
    };

    store
        .write(|tx| {
            ProjectionManifest::upsert_entry(tx, &entry_1)?;
            ProjectionManifest::upsert_entry(tx, &entry_2)?;
            Ok(())
        })
        .unwrap();

    let loaded = store
        .read(ProjectionManifest::list_entries_read)
        .expect("list entries");
    assert_eq!(loaded.len(), 2);
    let got_1 = store
        .read(|rtx| ProjectionManifest::get_entry_read(rtx, "edge/high-bit.txt"))
        .unwrap()
        .unwrap();
    let got_2 = store
        .read(|rtx| ProjectionManifest::get_entry_read(rtx, "edge/adjacent-ns.txt"))
        .unwrap()
        .unwrap();
    assert_eq!(got_1.dev, high_bit);
    assert_eq!(got_1.ino, u64::MAX);
    assert_eq!(got_1.mtime_ns, 1_797_781_183_000_000_001_i64);
    assert_eq!(got_2.dev, u64::MAX);
    assert_eq!(got_2.ino, high_bit);
    assert_eq!(got_2.mtime_ns, 1_797_781_183_000_000_002_i64);
    assert_ne!(got_1.mtime_ns, got_2.mtime_ns);

    // Clear test rows before sync_tree tests.
    store
        .write(|tx| {
            tx.execute("DELETE FROM fsqlite_source_manifest", [])?;
            tx.execute(
                "CREATE TABLE docs(rel_path TEXT PRIMARY KEY, body TEXT)",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    // normalize_rel_path rejects traversal, leading slash, backslash, and symlinks.
    assert_eq!(
        normalize_rel_path(&source_root, Path::new("sub/a.txt"), false).unwrap(),
        "sub/a.txt"
    );
    for bad in ["../x", "/etc/passwd", "a\\b", "./a", "a//b"] {
        assert_eq!(
            normalize_rel_path(&source_root, Path::new(bad), false)
                .unwrap_err()
                .kind,
            ErrorKind::InvalidArgument
        );
    }

    let doc_path = source_root.join("note.txt");
    fs::write(&doc_path, b"hello-v1").unwrap();

    // F7: Unverified clock (clock_sampler returns None) -> racy=1, NEVER skips on repeat scan!
    let indexed_runs = Arc::new(AtomicUsize::new(0));
    let runs_c = Arc::clone(&indexed_runs);
    let stats1 = ProjectionManifest::sync_tree_with_hooks(
        &store,
        &source_root,
        SyncTreeOptions {
            probe_source_clock: false,
            ..SyncTreeOptions::default()
        },
        SyncTreeHooks {
            clock_sampler: Some(Box::new(|_dev| Ok(None))),
            ..SyncTreeHooks::default()
        },
        |tx, rel, data, _sha| {
            runs_c.fetch_add(1, Ordering::SeqCst);
            tx.execute(
                "INSERT INTO docs VALUES (?1, ?2) ON CONFLICT(rel_path) DO UPDATE SET body = excluded.body",
                rusqlite::params![rel, String::from_utf8_lossy(data).into_owned()],
            )?;
            Ok(())
        },
    )
    .expect("sync unverified clock");
    assert_eq!(stats1.indexed, 1);
    assert_eq!(stats1.racy, 1);
    assert_eq!(stats1.skipped, 0);

    // C16: Delayed rescan when verified source clock advances past G STILL unconditionally
    // re-hashes the racy=1 row, then clears racy=0!
    let file_meta = fs::metadata(&doc_path).unwrap();
    let file_mtime_ns = file_meta.mtime() * 1_000_000_000 + file_meta.mtime_nsec();
    let future_clock_ns = file_mtime_ns + 10_000_000_000;

    let runs_c2 = Arc::clone(&indexed_runs);
    let stats2 = ProjectionManifest::sync_tree_with_hooks(
        &store,
        &source_root,
        SyncTreeOptions::default(),
        SyncTreeHooks {
            clock_sampler: Some(Box::new(move |_dev| Ok(Some(future_clock_ns)))),
            ..SyncTreeHooks::default()
        },
        |tx, rel, data, _sha| {
            runs_c2.fetch_add(1, Ordering::SeqCst);
            tx.execute(
                "INSERT INTO docs VALUES (?1, ?2) ON CONFLICT(rel_path) DO UPDATE SET body = excluded.body",
                rusqlite::params![rel, String::from_utf8_lossy(data).into_owned()],
            )?;
            Ok(())
        },
    )
    .expect("delayed rescan of racy row");
    assert_eq!(stats2.indexed, 1, "racy=1 row MUST be re-hashed (C16)");
    assert_eq!(stats2.skipped, 0);
    assert_eq!(stats2.racy, 0, "verified clock past G clears racy=0");
    assert_eq!(indexed_runs.load(Ordering::SeqCst), 2);

    // Third scan with verified clock past G and racy=0 -> fast skip!
    let stats3 = ProjectionManifest::sync_tree_with_hooks(
        &store,
        &source_root,
        SyncTreeOptions::default(),
        SyncTreeHooks {
            clock_sampler: Some(Box::new(move |_dev| Ok(Some(future_clock_ns)))),
            ..SyncTreeHooks::default()
        },
        |_tx, _rel, _data, _sha| panic!("must skip clean racy=0 row"),
    )
    .expect("skip clean row");
    assert_eq!(stats3.skipped, 1);
    assert_eq!(stats3.indexed, 0);

    // A27: Mid-read replacement triggers pre/post stat stability retry loop!
    fs::write(&doc_path, b"mutating-start").unwrap();
    let doc_for_hook = doc_path.clone();
    let stats_retry = ProjectionManifest::sync_tree_with_hooks(
        &store,
        &source_root,
        SyncTreeOptions {
            max_retries: 3,
            ..SyncTreeOptions::default()
        },
        SyncTreeHooks {
            clock_sampler: Some(Box::new(move |_dev| Ok(Some(future_clock_ns + 5_000_000_000)))),
            after_read_hook: Some(Box::new(move |_rel, attempt| {
                if attempt == 0 {
                    // Replace file mid-read so post-read stat differs from pre-read stat!
                    let tmp_rep = doc_for_hook.with_extension("rep");
                    fs::write(&tmp_rep, b"stabilized-final-payload").unwrap();
                    fs::rename(&tmp_rep, &doc_for_hook).unwrap();
                }
            })),
            ..SyncTreeHooks::default()
        },
        |tx, rel, data, _sha| {
            tx.execute(
                "INSERT INTO docs VALUES (?1, ?2) ON CONFLICT(rel_path) DO UPDATE SET body = excluded.body",
                rusqlite::params![rel, String::from_utf8_lossy(data).into_owned()],
            )?;
            Ok(())
        },
    )
    .expect("A27 retry should stabilize");
    assert_eq!(stats_retry.retries, 1);
    assert_eq!(stats_retry.indexed, 1);
    assert_eq!(
        store
            .read(|rtx| rtx.scalar("SELECT body FROM docs WHERE rel_path = 'note.txt'", []))
            .unwrap(),
        Some(SqlValue::Text("stabilized-final-payload".to_owned()))
    );

    store.close().unwrap();
}

// ===========================================================================
// PART 3: SnapshotStore (Lock-Free CAS Immutable Snapshots)
// ===========================================================================

#[test]
fn test_snapshot_init_adoption_0555_reads_and_e8_reclaimed_gen1() {
    let tmp = TempDir::new("snap-init-ro");

    // E12: cache + cas rejected before touching disk.
    let bad_dir = tmp.path().join("bad-cache-cas");
    assert_eq!(
        init_snapshot_store(
            &bad_dir,
            SnapshotOpenOptions::default()
                .with_durability("cache")
                .with_blobs_mode("cas"),
        )
        .unwrap_err()
        .kind,
        ErrorKind::InvalidArgument
    );
    assert!(!bad_dir.exists());

    // Mount admission: persistent-shared requires allow_qualified_shared=true.
    let shared_hooks = SnapshotHooks {
        mount_resolver: Some(Arc::new(|_| Ok(fake_nfs_mount()))),
        ..SnapshotHooks::default()
    };
    assert_eq!(
        init_snapshot_store_with_hooks(
            &tmp.path().join("nfs-refused"),
            SnapshotOpenOptions::default(),
            shared_hooks.clone(),
        )
        .unwrap_err()
        .kind,
        ErrorKind::NonLocalMount
    );

    // Canonical local init.
    let store_dir = tmp.path().join("snap-store");
    let store = init_snapshot_store(
        &store_dir,
        SnapshotOpenOptions::default()
            .with_blobs_mode("cas")
            .with_schema_version(Some(1)),
    )
    .expect("init snapshot store");

    assert_eq!(store.engine(), "snapshot");
    assert_eq!(store.revision().unwrap().1, 1);
    assert!(store_dir.join("fsqlite.json").is_file());
    assert!(store_dir.join("commits/000000000001.json").is_file());
    assert!(store_dir.join("snapshots/.trash").is_dir());
    assert!(store_dir.join("blobs/cas").is_dir());
    assert!(store_dir.join("inbox").is_dir());
    assert!(!store_dir.join("init.intent.json").exists());

    let (v2, ()) = store
        .write(|tx| {
            tx.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)", [])?;
            tx.execute("INSERT INTO notes VALUES (1, 'hello')", [])?;
            Ok(())
        })
        .expect("write v2");
    assert_eq!(v2, 2);

    // E8: Simulate legally reclaimed generation-1 snapshot payload while retaining gen-1 receipt!
    let gen1_manifest = read_commit_manifest(&store_dir, 1, store.store_id()).unwrap();
    fs::remove_file(store_dir.join("snapshots").join(&gen1_manifest.snapshot)).unwrap();
    assert_eq!(discover_snapshot_head(&store_dir).unwrap(), 2);
    let chain = load_verified_receipt_chain(&store_dir, 2, store.store_id()).unwrap();
    assert_eq!(chain.len(), 2);

    // open_or_create_snapshot_store adopts cleanly WITHOUT requiring reclaimed gen-1 payload (E8)!
    let adopted = open_or_create_snapshot_store(
        &store_dir,
        SnapshotOpenOptions::default()
            .with_blobs_mode("cas")
            .with_schema_version(Some(1)),
    )
    .expect("E8 adoption with reclaimed gen-1");
    assert_eq!(
        adopted
            .read_latest(|rtx| rtx.scalar("SELECT body FROM notes WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Text("hello".to_owned()))
    );
    adopted.close().unwrap();

    // F6: Stale cached head candidate 1 (missing payload) revalidates to HEAD 2!
    assert_eq!(
        store
            .read_with_stale_head_candidate(1, |rtx| {
                rtx.scalar("SELECT body FROM notes WHERE id = 1", [])
            })
            .unwrap(),
        Some(SqlValue::Text("hello".to_owned()))
    );

    // 100% Read-Only reads & seal() on a strict 0555/0444 tree!
    chmod_tree_readonly(&store_dir);
    let ro = open_snapshot_store(&store_dir, SnapshotOpenOptions::default())
        .expect("open_snapshot_store on 0555/0444 tree");
    assert_eq!(
        ro.read(|rtx| rtx.scalar("SELECT body FROM notes WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Text("hello".to_owned()))
    );
    assert_eq!(
        ro.read_latest(|rtx| rtx.scalar("SELECT body FROM notes WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Text("hello".to_owned()))
    );
    let sealed_dest = tmp.path().join("sealed-from-0555.sqlite");
    let seal_res = ro
        .seal(&sealed_dest)
        .expect("seal from 0555 snapshot store");
    assert!(seal_res.has_external_blobs);
    assert!(!seal_res.warnings.is_empty());
    assert_eq!(fs::metadata(&sealed_dest).unwrap().mode() & 0o777, 0o600);
    ro.close().unwrap();

    restore_tree_writable(&store_dir);
    store.close().unwrap();
}

#[test]
fn test_snapshot_a1_superseded_win_a2_f4_reconciliation_f1_barrier_and_c5_tampered_base() {
    let tmp = TempDir::new("snap-invariants");
    let store_dir = tmp.path().join("snap-inv");
    let store =
        Arc::new(init_snapshot_store(&store_dir, SnapshotOpenOptions::default()).expect("init"));

    store
        .write(|tx| {
            tx.execute(
                "CREATE TABLE counter(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)",
                [],
            )?;
            tx.execute("INSERT INTO counter VALUES (1, 0)", [])?;
            Ok(())
        })
        .expect("seed v2");

    // -----------------------------------------------------------------------
    // A1: Superseded-win counter == 2, NEVER 3!
    // Writer 1 links gen 3 (n: 0 -> 1); before Writer 1 runs sync_dir(commits/),
    // Writer 2 observes gen 3 and commits gen 4 (n: 1 -> 2).
    // Writer 1 MUST return Ok((3, ...)), NEVER unlink gen 3, NEVER replay!
    // -----------------------------------------------------------------------
    let w1_invocations = Arc::new(AtomicUsize::new(0));
    let w1_inv_c = Arc::clone(&w1_invocations);
    let store_for_w2 = Arc::clone(&store);
    let (v_w1, ()) = store
        .write_with_hooks(
            SnapshotWriteHooks {
                post_link_before_sync_hook: Some(Box::new(move |linked_ver| {
                    assert_eq!(linked_ver, 3);
                    let (v4, ()) = store_for_w2.write(|tx| {
                        tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
                        Ok(())
                    })?;
                    assert_eq!(v4, 4);
                    Ok(())
                })),
                ..SnapshotWriteHooks::default()
            },
            |tx| {
                w1_inv_c.fetch_add(1, Ordering::SeqCst);
                tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
                Ok(())
            },
        )
        .expect("A1 writer 1 must succeed as gen 3");
    assert_eq!(v_w1, 3);
    assert_eq!(w1_invocations.load(Ordering::SeqCst), 1);
    assert_eq!(
        store
            .read_latest(|rtx| rtx.scalar("SELECT n FROM counter WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Integer(2)),
        "A1: counter MUST be 2, NEVER 3!"
    );
    let m3 = read_commit_manifest(&store_dir, 3, store.store_id()).unwrap();
    assert!(store_dir.join("snapshots").join(&m3.snapshot).is_file());

    // -----------------------------------------------------------------------
    // A2: Lost-reply reconciliation (link succeeds on disk, returns ambiguous EIO)
    // -> receipt-first reconciliation proves own win, syncs snapshots/ + commits/,
    // preserves snapshot, returns Ok((5, ...))!
    // -----------------------------------------------------------------------
    let sync_log: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let sync_log_c = Arc::clone(&sync_log);
    let (v5, ()) = store
        .write_with_hooks(
            SnapshotWriteHooks {
                sync_dir_fn: Some(Arc::new(move |p: &Path| {
                    sync_log_c.lock().unwrap().push(p.to_path_buf());
                    sync_dir(p)
                })),
                commit_link_fn: Some(Arc::new(|src: &Path, dst: &Path| {
                    fs::hard_link(src, dst)?;
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                })),
                ..SnapshotWriteHooks::default()
            },
            |tx| {
                tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
                Ok(())
            },
        )
        .expect("A2 lost-reply own-win must reconcile cleanly");
    assert_eq!(v5, 5);
    assert_eq!(
        store
            .read_latest(|rtx| rtx.scalar("SELECT n FROM counter WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Integer(3))
    );

    // -----------------------------------------------------------------------
    // F1: Mandatory predecessor sync_dir(commits/) STRICTLY BEFORE commit link!
    // -----------------------------------------------------------------------
    let order_log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let o1 = Arc::clone(&order_log);
    let o2 = Arc::clone(&order_log);
    let commits_dir = store_dir.join("commits");
    let commits_cmp = commits_dir.clone();
    let (v6, ()) = store
        .write_with_hooks(
            SnapshotWriteHooks {
                sync_dir_fn: Some(Arc::new(move |p: &Path| {
                    if p == commits_cmp {
                        o1.lock().unwrap().push("sync_commits");
                    }
                    sync_dir(p)
                })),
                commit_link_fn: Some(Arc::new(move |src: &Path, dst: &Path| {
                    o2.lock().unwrap().push("commit_link");
                    fs::hard_link(src, dst)
                })),
                ..SnapshotWriteHooks::default()
            },
            |tx| {
                tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
                Ok(())
            },
        )
        .expect("F1 ordered commit");
    assert_eq!(v6, 6);
    {
        let ops = order_log.lock().unwrap();
        let first_sync = ops.iter().position(|&x| x == "sync_commits").unwrap();
        let link_pos = ops.iter().position(|&x| x == "commit_link").unwrap();
        let last_sync = ops.iter().rposition(|&x| x == "sync_commits").unwrap();
        assert!(
            first_sync < link_pos,
            "F1: predecessor sync_dir(commits/) MUST precede commit link: {ops:?}"
        );
        assert!(
            link_pos < last_sync,
            "F9: post-link sync_dir(commits/) MUST follow commit link: {ops:?}"
        );
    }

    // Failing predecessor sync_dir(commits/) aborts BEFORE commit_link!
    let link_called = Arc::new(AtomicBool::new(false));
    let link_called_c = Arc::clone(&link_called);
    let commits_cmp2 = commits_dir.clone();
    let pred_err = store
        .write_with_hooks(
            SnapshotWriteHooks {
                sync_dir_fn: Some(Arc::new(move |p: &Path| {
                    if p == commits_cmp2 {
                        return Err(FsqliteError::from_errno(
                            libc::EIO,
                            "injected pred sync EIO",
                        ));
                    }
                    sync_dir(p)
                })),
                commit_link_fn: Some(Arc::new(move |s: &Path, d: &Path| {
                    link_called_c.store(true, Ordering::SeqCst);
                    fs::hard_link(s, d)
                })),
                ..SnapshotWriteHooks::default()
            },
            |tx| {
                tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
                Ok(())
            },
        )
        .expect_err("failing predecessor sync must abort");
    assert_eq!(pred_err.kind, ErrorKind::IoError);
    assert!(!link_called.load(Ordering::SeqCst));
    assert_eq!(store.revision().unwrap().1, 6);

    // -----------------------------------------------------------------------
    // F4: Mismatched receipt at target slot -> CommitOutcomeUnknown preserving all files!
    // -----------------------------------------------------------------------
    let f4_attempt = new_uuidv4();
    let bogus_attempt = new_uuidv4();
    let f4_err = store
        .write_with_hooks(
            SnapshotWriteHooks {
                attempt_id_override: Some(f4_attempt.clone()),
                commit_link_fn: Some(Arc::new(move |_src: &Path, dst: &Path| {
                    // Plant a receipt whose snapshot does NOT match <version>-<attempt_id>.sqlite!
                    let bad_receipt = json!({
                        "version": 7,
                        "attempt_id": bogus_attempt,
                        "snapshot": format!("000000000007-{}.sqlite", new_uuidv4()),
                        "parent_snapshot": format!("000000000006-{}.sqlite", new_uuidv4()),
                        "store_id": new_uuidv4(),
                        "schema_version": 0,
                        "sha256": "0".repeat(64),
                        "bytes": 4096,
                        "created_at": utc_now_iso(),
                        "writer_id": "bad:1:00000000",
                    });
                    fs::write(dst, serde_json::to_vec(&bad_receipt).unwrap())?;
                    Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists))
                })),
                ..SnapshotWriteHooks::default()
            },
            |tx| {
                tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1", [])?;
                Ok(())
            },
        )
        .expect_err("F4 mismatched receipt must return CommitOutcomeUnknown");
    assert_eq!(f4_err.kind, ErrorKind::CommitOutcomeUnknown);
    assert_eq!(
        f4_err.details.get("attempt_id").and_then(Value::as_str),
        Some(f4_attempt.as_str())
    );
    assert_eq!(
        f4_err.details.get("version").and_then(Value::as_u64),
        Some(7)
    );
    // All files preserved!
    assert!(
        commits_dir
            .join(format!(".tmp-{f4_attempt}.json"))
            .is_file()
    );
    assert!(
        store_dir
            .join("snapshots")
            .join(format!("000000000007-{f4_attempt}.sqlite"))
            .is_file()
    );
    // Clean up planted bad slot 7 so we can test C5 cleanly.
    fs::remove_file(commits_dir.join("000000000007.json")).unwrap();
    fs::remove_file(commits_dir.join(format!(".tmp-{f4_attempt}.json"))).unwrap();
    fs::remove_file(
        store_dir
            .join("snapshots")
            .join(format!("000000000007-{f4_attempt}.sqlite")),
    )
    .unwrap();

    // Also test validate_commit_receipt F4 rejection directly.
    let raw_bad_f4 = serde_json::to_vec(&json!({
        "version": 1,
        "attempt_id": new_uuidv4(),
        "snapshot": format!("000000000001-{}.sqlite", new_uuidv4()),
        "parent_snapshot": null,
        "store_id": store.store_id(),
        "schema_version": 0,
        "sha256": "a".repeat(64),
        "bytes": 4096,
        "created_at": utc_now_iso(),
        "writer_id": "host:1:abcd1234",
    }))
    .unwrap();
    assert_eq!(
        validate_commit_receipt(&raw_bad_f4, 1, store.store_id())
            .unwrap_err()
            .kind,
        ErrorKind::CorruptStore
    );

    // -----------------------------------------------------------------------
    // C5: Tampered base snapshot rejected BEFORE callback entry (calls == 0)!
    // -----------------------------------------------------------------------
    let m6 = read_commit_manifest(&store_dir, 6, store.store_id()).unwrap();
    let base_path = store_dir.join("snapshots").join(&m6.snapshot);
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&base_path)
            .unwrap();
        let mut byte = [0_u8; 1];
        f.seek(SeekFrom::Start(120)).unwrap();
        f.read_exact(&mut byte).unwrap();
        f.seek(SeekFrom::Start(120)).unwrap();
        f.write_all(&[byte[0] ^ 0xFF]).unwrap();
    }
    let cb_calls = AtomicUsize::new(0);
    let c5_err = store
        .write(|_tx| {
            cb_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .expect_err("C5 tampered base must fail");
    assert_eq!(c5_err.kind, ErrorKind::CorruptStore);
    assert_eq!(
        cb_calls.load(Ordering::SeqCst),
        0,
        "C5: callback MUST NOT execute on tampered base snapshot"
    );

    store.close().unwrap();
}

#[test]
fn test_snapshot_e1_branch_b_preserves_foreign_files_and_concurrent_retryable_writers() {
    let tmp = TempDir::new("snap-e1-concurrent");

    // E1: Pre-existing init.intent.json + foreign snapshot/staging files preserved untouched!
    let e1_dir = tmp.path().join("e1-store");
    fs::create_dir_all(e1_dir.join("snapshots")).unwrap();
    let sid = new_uuidv4();
    let intent = InitIntent {
        format: "f2.0".to_owned(),
        store_id: sid.clone(),
        engine: "snapshot".to_owned(),
        durability: "authoritative".to_owned(),
        blobs_mode: "none".to_owned(),
        app_id: APP_ID,
        schema_version: Some(0),
        attempt_id: new_uuidv4(),
        created_at: utc_now_iso(),
    };
    fs::write(
        e1_dir.join("init.intent.json"),
        canonical_json_bytes(&intent.to_json_value()).unwrap(),
    )
    .unwrap();
    let foreign_snap = e1_dir
        .join("snapshots")
        .join(format!("000000000001-{}.sqlite", new_uuidv4()));
    fs::write(&foreign_snap, b"foreign-incomplete-payload").unwrap();

    let s = open_or_create_snapshot_store_with_hooks(
        &e1_dir,
        SnapshotOpenOptions::default().with_schema_version(Some(0)),
        SnapshotHooks::default(),
    )
    .expect("Branch B fresh-UUID rebuild");
    assert_eq!(s.store_id(), sid);
    assert!(
        foreign_snap.is_file(),
        "E1: Branch B MUST NEVER delete pre-existing foreign snapshot files!"
    );

    // Concurrent multi-thread SnapshotStore write_retryable writers!
    s.write(|tx| {
        tx.execute(
            "CREATE TABLE hits(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)",
            [],
        )?;
        tx.execute("INSERT INTO hits VALUES (1, 0)", [])?;
        Ok(())
    })
    .unwrap();
    let shared = Arc::new(s);
    let mut handles = Vec::new();
    for _ in 0..4 {
        let h_store = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..6 {
                h_store
                    .write_retryable(20, |tx| {
                        tx.execute("UPDATE hits SET n = n + 1 WHERE id = 1", [])?;
                        Ok(())
                    })
                    .expect("concurrent snapshot write_retryable");
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(
        shared
            .read_latest(|rtx| rtx.scalar("SELECT n FROM hits WHERE id = 1", []))
            .unwrap(),
        Some(SqlValue::Integer(24))
    );
    assert_eq!(shared.revision().unwrap().1, 26);

    // Verify F3 deferred FK rollback on SnapshotStore publishes ZERO snapshots!
    shared
        .write(|tx| {
            tx.execute("CREATE TABLE p(id INTEGER PRIMARY KEY)", [])?;
            tx.execute(
                "CREATE TABLE c(id INTEGER PRIMARY KEY, pid INTEGER REFERENCES p(id) DEFERRABLE INITIALLY DEFERRED)",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    let head_before_fk = shared.revision().unwrap().1;
    let fk_calls = AtomicUsize::new(0);
    let fk_err = shared
        .write_retryable(5, |tx| {
            fk_calls.fetch_add(1, Ordering::SeqCst);
            tx.execute("INSERT INTO c VALUES (1, 999)", [])?;
            Ok(())
        })
        .expect_err("deferred FK on SnapshotStore must fail");
    assert_eq!(fk_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fk_err
            .details
            .get("sqlite_errorcode")
            .and_then(Value::as_i64),
        Some(i64::from(SQLITE_CONSTRAINT_FOREIGNKEY))
    );
    assert_eq!(shared.revision().unwrap().1, head_before_fk);

    shared.close().unwrap();
}

// ===========================================================================
// PART 4: InboxCoalescer (E10, E5, C1, A5)
// ===========================================================================

#[test]
fn test_inbox_coalescer_e10_e5_c1_and_a5() {
    let tmp = TempDir::new("inbox");
    let store_dir = tmp.path().join("inbox-store");
    let store = init_snapshot_store(&store_dir, SnapshotOpenOptions::default()).expect("init");
    store
        .write(|tx| {
            tx.execute(
                "CREATE TABLE events(eid TEXT PRIMARY KEY, val TEXT NOT NULL)",
                [],
            )?;
            Ok(())
        })
        .unwrap();

    // Time-sortable envelope IDs.
    let id1 = generate_envelope_id(Some(1_700_000_000_000));
    let id2 = generate_envelope_id(Some(1_700_000_000_001));
    assert!(id1 < id2);

    // E10: Safe integers accepted, unsafe integers & binary64-rounded unsafe floats & > 1 MiB rejected!
    let coalescer = InboxCoalescer::new(&store);
    let (ok_id, _) = coalescer
        .append(
            json!({
                "safe_max": SAFE_INT_MAX,
                "safe_min": SAFE_INT_MIN,
                "neg_zero": -0.0,
                "pi": 3.25
            }),
            AppendEnvelopeOptions::default(),
        )
        .expect("valid E10 payload");
    assert!(
        store_dir
            .join("inbox")
            .join(format!("{ok_id}.json"))
            .is_file()
    );

    // Unsafe integer 2^53 rejected!
    assert_eq!(
        append_envelope(
            &store_dir,
            json!({"unsafe": SAFE_INT_MAX + 1}),
            AppendEnvelopeOptions::default(),
        )
        .unwrap_err()
        .kind,
        ErrorKind::InvalidArgument
    );
    // Binary64-rounded unsafe float 9007199254740991.5 (rounds to 2^53 in f64!) rejected!
    assert_eq!(
        append_envelope(
            &store_dir,
            json!({"rounded_unsafe": 9_007_199_254_740_991.5_f64}),
            AppendEnvelopeOptions::default(),
        )
        .unwrap_err()
        .kind,
        ErrorKind::InvalidArgument
    );
    // Oversized > 1 MiB payload rejected!
    assert_eq!(
        append_envelope(
            &store_dir,
            json!({"huge": "a".repeat(MAX_INBOX_BYTES)}),
            AppendEnvelopeOptions::default(),
        )
        .unwrap_err()
        .kind,
        ErrorKind::InvalidArgument
    );

    // Append second envelope and test malformed envelope fail-closed vs quarantine.
    let (ok_id_2, _) = coalescer
        .append(json!({"msg": "second"}), AppendEnvelopeOptions::default())
        .unwrap();

    let bad_path = store_dir.join("inbox/badenv001.json");
    fs::write(
        &bad_path,
        serde_json::to_vec(&json!({
            "id": "mismatched01",
            "created_at": utc_now_iso(),
            "producer": "p:1",
            "kind": "event",
            "payload": {}
        }))
        .unwrap(),
    )
    .unwrap();

    // Default quarantine_malformed=false fails closed!
    assert_eq!(
        drain_inbox(&store, DrainInboxOptions::default(), |_tx, _id, _p| Ok(()))
            .unwrap_err()
            .kind,
        ErrorKind::InvalidArgument
    );

    // C1: Simulate crash strictly AFTER commit and BEFORE unlinking inbox files!
    let crash_err = drain_inbox_with_hooks(
        &store,
        DrainInboxOptions {
            quarantine_malformed: true,
            now_ms: Some(10_000),
            ..DrainInboxOptions::default()
        },
        InboxHooks {
            after_commit_before_unlink_hook: Some(Box::new(|_ver, _ids| {
                Err(FsqliteError::io_error(
                    "simulated crash before inbox unlink",
                ))
            })),
            ..InboxHooks::default()
        },
        |tx, eid, payload| {
            tx.execute(
                "INSERT INTO events VALUES (?1, ?2)",
                rusqlite::params![eid, payload.to_string()],
            )?;
            Ok(())
        },
    )
    .expect_err("injected crash before unlink");
    assert_eq!(crash_err.kind, ErrorKind::IoError);

    // Malformed file was quarantined, while BOTH committed envelopes remain in inbox/!
    assert!(!bad_path.exists());
    assert!(store_dir.join("inbox/.quarantine").is_dir());
    assert!(
        store_dir
            .join("inbox")
            .join(format!("{ok_id}.json"))
            .is_file()
    );
    assert!(
        store_dir
            .join("inbox")
            .join(format!("{ok_id_2}.json"))
            .is_file()
    );
    let head_after_commit = store.revision().unwrap().1;
    assert_eq!(head_after_commit, 3);

    // E5: Tamper HEAD snapshot -> fast-path drain MUST fail closed with CorruptStore and leave inbox/ intact!
    let head_manifest =
        read_commit_manifest(&store_dir, head_after_commit, store.store_id()).unwrap();
    let head_snap_path = store_dir.join("snapshots").join(&head_manifest.snapshot);
    let orig_snap_bytes = fs::read(&head_snap_path).unwrap();
    {
        let mut tampered = orig_snap_bytes.clone();
        tampered[120] ^= 0xFF;
        fs::write(&head_snap_path, &tampered).unwrap();
    }
    let e5_err = drain_inbox(&store, DrainInboxOptions::default(), |_tx, _id, _p| {
        panic!("must not apply on tampered HEAD")
    })
    .expect_err("E5 must reject tampered HEAD");
    assert_eq!(e5_err.kind, ErrorKind::CorruptStore);
    assert!(
        store_dir
            .join("inbox")
            .join(format!("{ok_id}.json"))
            .is_file()
    );
    assert!(
        store_dir
            .join("inbox")
            .join(format!("{ok_id_2}.json"))
            .is_file()
    );

    // Restore valid HEAD snapshot bytes!
    fs::write(&head_snap_path, &orig_snap_bytes).unwrap();

    // C1: Second drain verifies HEAD SHA-256 + sync_dir(commits/), unlinks already-applied
    // envelopes via fast-path with ZERO empty snapshot generation!
    let syncs: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let syncs_c = Arc::clone(&syncs);
    let fast_res = drain_inbox_with_hooks(
        &store,
        DrainInboxOptions::default(),
        InboxHooks {
            sync_dir_fn: Some(Arc::new(move |p: &Path| {
                syncs_c.lock().unwrap().push(p.to_path_buf());
                sync_dir(p)
            })),
            ..InboxHooks::default()
        },
        |_tx, _id, _p| panic!("fast-path must not re-invoke apply_fn"),
    )
    .expect("C1 fast-path drain");
    assert!(fast_res.fast_path_unlinked);
    assert_eq!(fast_res.committed_version, None);
    assert!(fast_res.applied_ids.is_empty());
    assert_eq!(fast_res.skipped_already_applied_ids.len(), 2);
    assert_eq!(fast_res.unlinked_ids.len(), 2);
    assert_eq!(store.revision().unwrap().1, head_after_commit);
    assert!(
        syncs
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == &store_dir.join("commits")),
        "C1 requires sync_dir(commits/) before trusting fsqlite_inbox_applied"
    );
    assert!(
        !store_dir
            .join("inbox")
            .join(format!("{ok_id}.json"))
            .exists()
    );
    assert!(
        !store_dir
            .join("inbox")
            .join(format!("{ok_id_2}.json"))
            .exists()
    );

    // A5: Default prune_applied (replay_window_ms: None) retains unbounded rows, zero commits!
    let p_default = prune_applied(&store, PruneAppliedOptions::default()).unwrap();
    assert_eq!(p_default.committed_version, None);
    assert!(p_default.pruned_ids.is_empty());
    assert_eq!(p_default.retained_count, 2);

    // A5 + C1: Bounded replay_window_ms executes sync_dir(inbox/) STRICTLY BEFORE pruning commit!
    let prune_syncs: Arc<Mutex<Vec<PathBuf>>> = Arc::new(Mutex::new(Vec::new()));
    let ps_c = Arc::clone(&prune_syncs);
    let p_bounded = prune_applied_with_hooks(
        &store,
        PruneAppliedOptions {
            replay_window_ms: Some(5_000),
            now_ms: Some(20_000),
        },
        &InboxHooks {
            sync_dir_fn: Some(Arc::new(move |p: &Path| {
                ps_c.lock().unwrap().push(p.to_path_buf());
                sync_dir(p)
            })),
            ..InboxHooks::default()
        },
    )
    .expect("bounded prune");
    assert_eq!(p_bounded.committed_version, Some(4));
    assert_eq!(p_bounded.pruned_ids.len(), 2);
    assert_eq!(p_bounded.retained_count, 0);
    {
        let ops = prune_syncs.lock().unwrap();
        let inbox_pos = ops
            .iter()
            .position(|p| p == &store_dir.join("inbox"))
            .expect("C1 requires sync_dir(inbox/)");
        let commits_pos = ops
            .iter()
            .position(|p| p == &store_dir.join("commits"))
            .expect("pruning commit syncs commits/");
        assert!(
            inbox_pos < commits_pos,
            "C1: sync_dir(inbox/) MUST precede pruning commit!"
        );
    }

    store.close().unwrap();
}

#[test]
fn test_snapshot_open_with_hooks_and_commit_manifest_roundtrip() {
    let tmp = TempDir::new("snap-manifest");
    let store_dir = tmp.path().join("s");
    let store = init_snapshot_store(&store_dir, SnapshotOpenOptions::default()).unwrap();

    let m = read_commit_manifest(&store_dir, 1, store.store_id()).unwrap();
    let roundtrip = CommitManifest { ..m.clone() };
    let bytes = canonical_json_bytes(&roundtrip.to_json_value()).unwrap();
    let parsed = validate_commit_receipt(&bytes, 1, store.store_id()).unwrap();
    assert_eq!(parsed, m);

    let reopened = open_snapshot_store_with_hooks(
        &store_dir,
        SnapshotOpenOptions::default(),
        SnapshotHooks::default(),
    )
    .unwrap();
    assert_eq!(reopened.store_id(), store.store_id());
    reopened.close().unwrap();
    store.close().unwrap();
}
