"""Comprehensive tests for Phase 2A LocalStore (WAL) engine, registry, Tx/ReadTx, compact, guest reads, and seal."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from fsqlite.durability import sync_dir
from fsqlite.errors import (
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
)
from fsqlite.json_strict import (
    APP_ID,
    FORMAT_VERSION,
    canonical_json_bytes,
    is_valid_rfc3339_utc,
    is_valid_uuidv4,
    new_uuidv4,
    utc_now_iso,
)
from fsqlite.mount import MountInfo, resolve_mount
from fsqlite.wal import (
    DEFAULT_JOURNAL_SIZE_LIMIT,
    DEFAULT_WAL_AUTOCHECKPOINT,
    MIN_SQLITE_VERSION,
    InitIntent,
    ReadTx,
    Tx,
    borrow_registry_connection,
    check_process_not_forked,
    check_sqlite_version,
    get_registry_connection_for_inode,
    init_wal_store,
    open_or_create_wal_store,
    open_wal_store,
    parse_init_intent_bytes,
    parse_sqlite_header_bytes,
    read_only_guest,
    read_sqlite_header_readonly,
    registry_inode_count,
    validate_guarded_sql,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CLI_ENVELOPES_PATH = REPO_ROOT / "conformance" / "schemas" / "cli-envelopes.json"


def _permission_bits_enforced(tmp_path: Path) -> bool:
    """Probe whether OS enforces mode-000/0555 permission restrictions (false under root)."""
    probe = tmp_path / ".perm-probe"
    probe.write_text("x", encoding="utf-8")
    os.chmod(probe, 0o000)
    try:
        try:
            probe.read_text(encoding="utf-8")
        except PermissionError:
            return True
        return False
    finally:
        os.chmod(probe, 0o600)
        probe.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 1. SQLite version admission (A14) and mount / relocation enforcement
# ---------------------------------------------------------------------------


def test_sqlite_version_admission_and_rejection(tmp_path: Path) -> None:
    linked = check_sqlite_version()
    assert linked >= MIN_SQLITE_VERSION
    assert check_sqlite_version((3, 51, 3)) == (3, 51, 3)
    assert check_sqlite_version((3, 52, 0)) == (3, 52, 0)

    with pytest.raises(UnsupportedSqliteVersionError) as exc_info:
        check_sqlite_version((3, 51, 2))
    assert exc_info.value.code == "UNSUPPORTED_SQLITE_VERSION"
    assert exc_info.value.details["sqlite_version"] == "3.51.2"

    # Explicit vendor backport attestation bypasses floor check.
    assert check_sqlite_version((3, 51, 2), attested_backport=True) == (3, 51, 2)

    # init_wal_store fails closed BEFORE touching disk on SQLite < 3.51.3.
    target = tmp_path / "old-sqlite-init"
    with pytest.raises(UnsupportedSqliteVersionError):
        init_wal_store(target, sqlite_version_override=(3, 51, 2))
    assert not target.exists()

    # open_wal_store and read_only_guest also fail closed BEFORE opening SQLite.
    good = tmp_path / "good-store"
    with init_wal_store(good):
        pass
    with pytest.raises(UnsupportedSqliteVersionError):
        open_wal_store(good, sqlite_version_override=(3, 50, 4))
    with pytest.raises(UnsupportedSqliteVersionError):
        read_only_guest(
            good, lambda rtx: rtx.scalar("SELECT 1"), sqlite_version_override=(3, 51, 2)
        )


def test_mount_locality_admission_and_cache_relocation(tmp_path: Path) -> None:
    nfs_mount = MountInfo(
        fstype="nfs4",
        mount_point="/mnt/nfs",
        classification="persistent-shared",
        local_locks=False,
        persistent=True,
        resolution_method="mountinfo_tree",
    )
    tmpfs_mount = MountInfo(
        fstype="tmpfs",
        mount_point="/dev/shm",
        classification="volatile-local",
        local_locks=True,
        persistent=False,
        resolution_method="mountinfo_tree",
    )
    unknown_mount = MountInfo(
        fstype="overlay",
        mount_point="/overlay",
        classification="unknown",
        local_locks=False,
        persistent=False,
        resolution_method="unknown",
    )

    # Authoritative WAL MUST fail closed on NFS, tmpfs, and unknown mounts without touching disk.
    for idx, fake_mount in enumerate((nfs_mount, tmpfs_mount, unknown_mount)):
        p = tmp_path / f"auth-refused-{idx}"
        with pytest.raises(NonLocalMountError):
            init_wal_store(
                p,
                durability="authoritative",
                mount_resolver=lambda _path, m=fake_mount: m,
            )
        assert not p.exists()

    # Cache WAL is admitted in-place on volatile-local (tmpfs).
    tmpfs_store = tmp_path / "tmpfs-cache"
    with init_wal_store(
        tmpfs_store,
        durability="cache",
        mount_resolver=lambda _path: tmpfs_mount,
    ) as store:
        assert store.durability == "cache"
        assert store.relocated is False
        assert store.sharing_scope == "shared-local"

    # Cache WAL on NFS relocates to verified FSQLITE_LOCAL_CACHE_ROOT (0700).
    local_cache_root = tmp_path / "local-cache-root"
    nfs_req = tmp_path / "nfs-requested"

    def _nfs_or_local(p: Path) -> MountInfo:
        if os.fspath(p).startswith(os.fspath(nfs_req)):
            return nfs_mount
        return resolve_mount(p)

    with init_wal_store(
        nfs_req,
        durability="cache",
        env={"FSQLITE_LOCAL_CACHE_ROOT": str(local_cache_root)},
        mount_resolver=_nfs_or_local,
    ) as store:
        assert store.relocated is True
        assert store.sharing_scope == "shared-local"
        assert isinstance(store.effective_path, Path)
        assert store.effective_path.parent == local_cache_root
        assert (os.stat(local_cache_root).st_mode & 0o777) == 0o700
        store.write(lambda tx: tx.execute("CREATE TABLE k(id INTEGER PRIMARY KEY)"))
        store.write(lambda tx: tx.execute("INSERT INTO k VALUES (42)"))
        assert store.read(lambda rtx: rtx.scalar("SELECT id FROM k")) == 42

    # Cache WAL on NFS when ALL shared roots fail: fails closed by default; memory fallback works.
    bad_env = {"FSQLITE_LOCAL_CACHE_ROOT": str(nfs_req / "bad")}
    with pytest.raises(NonLocalMountError):
        init_wal_store(
            nfs_req / "fail-closed",
            durability="cache",
            env=bad_env,
            mount_resolver=lambda _p: nfs_mount,
        )

    with init_wal_store(
        nfs_req / "mem-fallback",
        durability="cache",
        allow_memory_fallback=True,
        env=bad_env,
        mount_resolver=lambda _p: nfs_mount,
    ) as mem_store:
        assert mem_store.relocated is True
        assert mem_store.sharing_scope == "process-memory"
        assert mem_store.effective_path == ":memory:"
        mem_store.write(lambda tx: tx.execute("CREATE TABLE m(id INTEGER PRIMARY KEY, v TEXT)"))
        mem_store.write(lambda tx: tx.execute("INSERT INTO m VALUES (1, 'hello')"))
        assert mem_store.cached_projection(
            "m", lambda rtx: rtx.fetchall("SELECT id, v FROM m")
        ) == [(1, "hello")]
        cres = mem_store.compact(vacuum=True)
        assert cres.vacuum is True
        assert cres.epoch_rotated is True
        assert cres.vacuum_state == 0


# ---------------------------------------------------------------------------
# 2. Canonical WAL init, init.intent.json, adoption, and crash recovery
# ---------------------------------------------------------------------------


def test_init_wal_store_canonical_layout_pragmas_and_blobs(tmp_path: Path) -> None:
    store_dir = tmp_path / "cas-store"
    with init_wal_store(
        store_dir,
        durability="authoritative",
        blobs_mode="cas",
        schema_version=3,
    ) as store:
        assert store.engine == "wal"
        assert store.durability == "authoritative"
        assert store.blobs_mode == "cas"
        assert store.schema_version == 3
        assert is_valid_uuidv4(store.store_id)
        assert is_valid_rfc3339_utc(store.descriptor.created_at)

        # Transient init.intent.json and staging temps must be cleaned up.
        assert not (store_dir / "init.intent.json").exists()
        assert not any(".tmp." in name for name in os.listdir(store_dir))

        # File and directory permissions.
        assert (os.stat(store_dir / "fsqlite.json").st_mode & 0o777) == 0o600
        assert (os.stat(store_dir / "data.sqlite").st_mode & 0o777) == 0o600
        assert (store_dir / "blobs").is_dir()
        assert (store_dir / "blobs" / ".trash").is_dir()
        assert (store_dir / "blobs" / "cas").is_dir()

        # Verify PRAGMAs and internal tables.
        def _check(rtx: ReadTx) -> dict[str, Any]:
            return {
                "app_id": rtx.scalar("PRAGMA application_id"),
                "user_version": rtx.scalar("PRAGMA user_version"),
                "journal_mode": str(rtx.scalar("PRAGMA journal_mode")).lower(),
                "synchronous": rtx.scalar("PRAGMA synchronous"),
                "foreign_keys": rtx.scalar("PRAGMA foreign_keys"),
                "wal_autocheckpoint": rtx.scalar("PRAGMA wal_autocheckpoint"),
                "journal_size_limit": rtx.scalar("PRAGMA journal_size_limit"),
                "meta": dict(rtx.fetchall("SELECT key, value FROM fsqlite_meta")),
                "rev": rtx.fetchone(
                    "SELECT id, epoch, revision, vacuum_state FROM fsqlite_revision"
                ),
                "blob_refs": rtx.scalar(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='fsqlite_blob_refs'"
                ),
            }

        info = store.read(_check)
        assert info["app_id"] == APP_ID
        assert info["user_version"] == 3
        assert info["journal_mode"] == "wal"
        assert info["synchronous"] == 2  # FULL
        assert info["foreign_keys"] == 1
        assert info["wal_autocheckpoint"] == DEFAULT_WAL_AUTOCHECKPOINT
        assert info["journal_size_limit"] == DEFAULT_JOURNAL_SIZE_LIMIT
        assert info["meta"] == {
            "format": FORMAT_VERSION,
            "store_id": store.store_id,
            "engine": "wal",
            "blobs_mode": "cas",
        }
        assert info["rev"] is not None
        assert info["rev"][0] == 1
        assert is_valid_uuidv4(info["rev"][1])
        assert info["rev"][2] == 0
        assert info["rev"][3] == 0
        assert info["blob_refs"] == "fsqlite_blob_refs"

    # Also verify 100-byte header parser on closed store.
    hdr = read_sqlite_header_readonly(store_dir / "data.sqlite")
    assert hdr.application_id == APP_ID
    assert hdr.user_version == 3
    assert hdr.page_size >= 512

    # Verify blobs_mode="cache" pre-creates blobs/cache/ and blobs/.trash/.
    cache_dir = tmp_path / "cache-blobs-store"
    with init_wal_store(cache_dir, durability="cache", blobs_mode="cache") as cstore:
        assert (cache_dir / "blobs" / ".trash").is_dir()
        assert (cache_dir / "blobs" / "cache").is_dir()
        assert cstore.read(lambda rtx: rtx.scalar("PRAGMA synchronous")) == 1  # NORMAL


def test_init_rejects_cache_plus_cas_before_touching_disk(tmp_path: Path) -> None:
    target = tmp_path / "forbidden-cache-cas"
    with pytest.raises(InvalidArgumentError) as exc1:
        init_wal_store(target, durability="cache", blobs_mode="cas")
    assert exc1.value.code == "INVALID_ARGUMENT"
    assert not target.exists()

    with pytest.raises(InvalidArgumentError):
        open_or_create_wal_store(target, durability="cache", blobs_mode="cas")
    assert not target.exists()


def test_init_already_exists_open_or_create_conflicts_and_schema_ceiling(tmp_path: Path) -> None:
    store_dir = tmp_path / "store"
    with init_wal_store(
        store_dir,
        durability="authoritative",
        blobs_mode="none",
        schema_version=2,
    ) as s1:
        original_id = s1.store_id

    # Strict init fails closed with StoreAlreadyExistsError.
    with pytest.raises(StoreAlreadyExistsError):
        init_wal_store(store_dir, exist_ok=False)

    # Compatible open_or_create succeeds and executes sync_dir adoption barrier (C4/D2).
    synced_dirs: list[Path] = []

    def _trace_sync_dir(d: Path) -> None:
        synced_dirs.append(d)
        sync_dir(d)

    with init_wal_store(
        store_dir,
        durability="authoritative",
        blobs_mode="none",
        schema_version=2,
        exist_ok=True,
        sync_dir_fn=_trace_sync_dir,
    ) as s2:
        assert s2.store_id == original_id
        assert store_dir in synced_dirs

    # Higher handle ceiling succeeds without upgrading user_version.
    with open_or_create_wal_store(store_dir, schema_version=5) as s3:
        assert s3.read(lambda rtx: rtx.scalar("PRAGMA user_version")) == 2

    # Lower handle ceiling fails closed with NewerSchemaError (A4).
    with pytest.raises(NewerSchemaError):
        open_or_create_wal_store(store_dir, schema_version=1)

    # Conflicting durability or blobs_mode fails closed with StoreConfigConflictError.
    with pytest.raises(StoreConfigConflictError):
        open_or_create_wal_store(store_dir, durability="cache", schema_version=2)
    with pytest.raises(StoreConfigConflictError):
        open_or_create_wal_store(store_dir, blobs_mode="cas", schema_version=2)


def test_init_intent_crash_recovery_adoption_and_f9_preservation(tmp_path: Path) -> None:
    # Crash 1: init.intent.json published, crashed BEFORE data.sqlite or fsqlite.json.
    sdir = tmp_path / "crash-after-intent"
    sdir.mkdir(mode=0o700)
    intent = InitIntent(
        format="f2.0",
        store_id=new_uuidv4(),
        engine="wal",
        durability="authoritative",
        blobs_mode="none",
        app_id=APP_ID,
        schema_version=1,
        attempt_id=new_uuidv4(),
        created_at=utc_now_iso(),
    )
    intent_bytes = canonical_json_bytes(intent.to_dict())
    (sdir / "init.intent.json").write_bytes(intent_bytes)
    assert parse_init_intent_bytes(intent_bytes) == intent

    # Strict init must fail with StoreAlreadyExistsError and keep init.intent.json intact.
    with pytest.raises(StoreAlreadyExistsError):
        init_wal_store(sdir, schema_version=1, exist_ok=False)
    assert (sdir / "init.intent.json").exists()

    # Conflicting open_or_create must fail with StoreConfigConflictError and keep intent intact.
    with pytest.raises(StoreConfigConflictError):
        open_or_create_wal_store(sdir, durability="cache", schema_version=1)
    with pytest.raises(StoreConfigConflictError):
        open_or_create_wal_store(sdir, schema_version=2)
    assert (sdir / "init.intent.json").exists()

    # Compatible recovery adopts intent.store_id and executes sync_dir(sdir) BEFORE writing data.sqlite (E3).
    events: list[str] = []

    def _recording_sync_dir(d: Path) -> None:
        if d == sdir:
            events.append(f"sync_dir:data_exists={(sdir / 'data.sqlite').exists()}")
        sync_dir(d)

    with init_wal_store(
        sdir,
        durability="authoritative",
        blobs_mode="none",
        schema_version=1,
        exist_ok=True,
        sync_dir_fn=_recording_sync_dir,
    ) as recovered:
        assert recovered.store_id == intent.store_id
        assert not (sdir / "init.intent.json").exists()
        assert (sdir / "fsqlite.json").exists()
        assert events[0] == "sync_dir:data_exists=False"

    # F9 crash cut: inject sync_dir failure right after linking data.sqlite -> temp preserved!
    f9_dir = tmp_path / "f9-preserve"
    fail_armed = False

    def _link_and_arm(src: Path, dst: Path) -> None:
        nonlocal fail_armed
        os.link(src, dst)
        if dst.name == "data.sqlite":
            fail_armed = True

    def _failing_sync_dir(d: Path) -> None:
        nonlocal fail_armed
        if fail_armed and d == f9_dir:
            fail_armed = False
            raise IoError("Injected post-link sync_dir EIO")
        sync_dir(d)

    with pytest.raises(IoError, match="Injected post-link sync_dir EIO"):
        init_wal_store(
            f9_dir,
            schema_version=1,
            sync_dir_fn=_failing_sync_dir,
            link_fn=_link_and_arm,
        )

    # F9: temp file, data.sqlite, and init.intent.json MUST ALL be preserved as crash evidence!
    assert (f9_dir / "init.intent.json").exists()
    assert (f9_dir / "data.sqlite").exists()
    assert not (f9_dir / "fsqlite.json").exists()
    assert any(name.startswith("data.sqlite.tmp.") for name in os.listdir(f9_dir))

    # Subsequent compatible recovery adopts the existing data.sqlite inode & store_id!
    saved_intent = parse_init_intent_bytes((f9_dir / "init.intent.json").read_bytes())
    data_ino_before = os.stat(f9_dir / "data.sqlite").st_ino
    with open_or_create_wal_store(f9_dir, schema_version=1) as adopted:
        assert adopted.store_id == saved_intent.store_id
        assert os.stat(f9_dir / "data.sqlite").st_ino == data_ino_before
        assert not (f9_dir / "init.intent.json").exists()
        assert (f9_dir / "fsqlite.json").exists()

    # Orphaned data.sqlite without init.intent.json or fsqlite.json fails closed.
    orphan_dir = tmp_path / "orphan-baseline"
    orphan_dir.mkdir(mode=0o700)
    (orphan_dir / "data.sqlite").write_bytes(b"orphan")
    with pytest.raises(StoreAlreadyExistsError):
        init_wal_store(orphan_dir, exist_ok=False)
    with pytest.raises(CorruptStoreError):
        open_or_create_wal_store(orphan_dir)


# ---------------------------------------------------------------------------
# 3. Per-transaction PRAGMA user_version <= handle.schema_version ceiling (A13)
# ---------------------------------------------------------------------------


def test_per_tx_schema_ceiling_across_v1_to_v2_migration(tmp_path: Path) -> None:
    store_dir = tmp_path / "migrate-store"
    with init_wal_store(store_dir, schema_version=1) as h_v1:
        h_v1.write(lambda tx: tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, v TEXT)"))
        h_v1.write(lambda tx: tx.execute("INSERT INTO items VALUES (1, 'v1')"))

        # Second handle with ceiling 2 migrates user_version to 2.
        with open_wal_store(store_dir, schema_version=2) as h_v2:

            def _migrate(tx: Tx) -> None:
                tx.execute("ALTER TABLE items ADD COLUMN tag TEXT DEFAULT ''")
                tx.execute("PRAGMA user_version = 2")

            h_v2.write(_migrate)
            assert h_v2.read(lambda rtx: rtx.scalar("PRAGMA user_version")) == 2

        # Live v1 handle MUST fail closed BEFORE invoking fn on BOTH read() and write()!
        read_calls = 0

        def _should_not_run_read(rtx: ReadTx) -> int:
            nonlocal read_calls
            read_calls += 1
            return int(rtx.scalar("SELECT COUNT(*) FROM items"))

        with pytest.raises(NewerSchemaError):
            h_v1.read(_should_not_run_read)
        assert read_calls == 0

        write_calls = 0

        def _should_not_run_write(tx: Tx) -> None:
            nonlocal write_calls
            write_calls += 1
            tx.execute("INSERT INTO items (id, v) VALUES (2, 'bad')")

        with pytest.raises(NewerSchemaError):
            h_v1.write(_should_not_run_write)
        assert write_calls == 0


# ---------------------------------------------------------------------------
# 4. Guarded Tx & ReadTx, SQL guard, rollback invalidation, deferred FK (C3/C9/E2/F3/F5/F10)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_sql",
    [
        "",
        "   -- only a comment\n /* block */ ",
        ";",
        "SELECT 1; SELECT 2",
        "SELECT 1; ATTACH DATABASE ':memory:' AS extra",
        "SELECT 1;;",
        "SELECT 1\x00SELECT 2",
        "ATTACH DATABASE ':memory:' AS extra",
        "/* stealth */ \n -- line\n aTtAcH ':memory:' AS extra",
        "DETACH DATABASE extra",
        "BEGIN",
        "BEGIN IMMEDIATE",
        "BEGIN DEFERRED",
        "COMMIT",
        "END",
        "END TRANSACTION",
        "ROLLBACK",
        "ROLLBACK TO sp1",
        "ROLLBACK TO SAVEPOINT sp1",
        "SAVEPOINT sp1",
        "RELEASE sp1",
        "RELEASE SAVEPOINT sp1",
        "CREATE TRIGGER tr BEFORE INSERT ON t BEGIN SELECT 1; END; ATTACH DATABASE ':memory:' AS x",
        "CREATE TRIGGER tr BEFORE INSERT ON t BEGIN SELECT 1; END; SELECT 2",
        "CREATE TRIGGER tr BEFORE INSERT ON t BEGIN SELECT 1; END;;",
        "CREATE TRIGGER tr; ATTACH DATABASE ':memory:' AS x",
    ],
)
def test_guarded_sql_rejects_forbidden_and_multistatement_on_tx_and_readtx(
    tmp_path: Path,
    bad_sql: str,
) -> None:
    with pytest.raises(InvalidArgumentError):
        validate_guarded_sql(bad_sql, read_only=False)
    with pytest.raises(InvalidArgumentError):
        validate_guarded_sql(bad_sql, read_only=True)

    store_dir = tmp_path / "sql-guard"
    with init_wal_store(store_dir) as store:
        dbs_before = store.read(lambda rtx: rtx.fetchall("PRAGMA database_list"))

        def _tx_check(tx: Tx) -> None:
            assert not hasattr(tx, "executescript")
            assert not hasattr(tx, "connection")
            with pytest.raises(InvalidArgumentError):
                tx.execute(bad_sql)

        store.write(_tx_check)

        def _rtx_check(rtx: ReadTx) -> None:
            assert not hasattr(rtx, "executescript")
            assert not hasattr(rtx, "connection")
            with pytest.raises(InvalidArgumentError):
                rtx.execute(bad_sql)

        store.read(_rtx_check)

        # database_list must be completely unchanged across handle reuse.
        dbs_after = store.read(lambda rtx: rtx.fetchall("PRAGMA database_list"))
        assert dbs_after == dbs_before


def test_guarded_sql_allows_semicolons_inside_literals_identifiers_and_comments(
    tmp_path: Path,
) -> None:
    store_dir = tmp_path / "sql-literals"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: tx.execute('CREATE TABLE "a;b" (id INTEGER PRIMARY KEY, [c;d] TEXT);')
        )
        res = store.write(
            lambda tx: tx.execute(
                """
                /* ATTACH; BEGIN; */
                -- ROLLBACK;
                INSERT INTO "a;b" (id, [c;d]) VALUES (1, 'hello; ''ATTACH''; world'); -- trailing
                """
            )
        )
        assert not hasattr(res, "connection")
        assert res.rowcount == 1

        val = store.read(lambda rtx: rtx.scalar('SELECT `c;d` FROM "a;b" WHERE id = 1; -- ok'))
        assert val == "hello; 'ATTACH'; world"

        # Single CREATE TRIGGER with nested CASE ... END and internal semicolons is allowed on Tx.
        store.write(
            lambda tx: tx.execute(
                """
                CREATE TRIGGER tr_case BEFORE INSERT ON "a;b"
                BEGIN
                    SELECT CASE WHEN NEW.id < 0 THEN RAISE(ABORT, 'neg') ELSE 1 END;
                END;
                """
            )
        )


def test_tx_caught_or_rollback_and_raise_rollback_trigger_invalidates_handle(
    tmp_path: Path,
) -> None:
    store_dir = tmp_path / "tx-rollback-invalidation"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT)"),
                tx.execute("INSERT INTO items VALUES (1, 'seed')"),
                tx.execute(
                    """
                    CREATE TRIGGER forbid_bad BEFORE INSERT ON items
                    WHEN NEW.val = 'forbidden'
                    BEGIN
                        SELECT RAISE(ROLLBACK, 'forbidden value');
                    END
                    """
                ),
            )
        )
        rev_before = store.revision()

        # Case 1: Caught INSERT OR ROLLBACK followed by another SQL statement -> TransactionAbortedError.
        def _caught_or_rollback_then_sql(tx: Tx) -> None:
            tx.execute("INSERT INTO items VALUES (2, 'staged')")
            with pytest.raises(sqlite3.IntegrityError):
                tx.execute("INSERT OR ROLLBACK INTO items VALUES (1, 'dup')")
            # Subsequent SQL MUST be refused BEFORE execution with TransactionAbortedError!
            with pytest.raises(TransactionAbortedError):
                tx.execute("INSERT INTO items VALUES (3, 'must-not-autocommit')")

        with pytest.raises(TransactionAbortedError):
            store.write(_caught_or_rollback_then_sql)

        # Case 2: Caught INSERT OR ROLLBACK followed by normal return -> pre-commit check raises!
        def _caught_or_rollback_then_return(tx: Tx) -> str:
            tx.execute("INSERT INTO items VALUES (4, 'staged')")
            with contextlib.suppress(sqlite3.IntegrityError):
                tx.execute("INSERT OR ROLLBACK INTO items VALUES (1, 'dup')")
            return "attempted-normal-return"

        with pytest.raises(TransactionAbortedError):
            store.write(_caught_or_rollback_then_return)

        # Case 3: Caught RAISE(ROLLBACK) trigger (subsequent SQL AND normal return).
        def _caught_trigger_rollback(tx: Tx) -> str:
            tx.execute("INSERT INTO items VALUES (5, 'staged')")
            with pytest.raises(sqlite3.IntegrityError):
                tx.execute("INSERT INTO items VALUES (6, 'forbidden')")
            with pytest.raises(TransactionAbortedError):
                tx.execute("INSERT INTO items VALUES (7, 'must-not-autocommit')")
            return "ignored"

        with pytest.raises(TransactionAbortedError):
            store.write(_caught_trigger_rollback)

        # Zero committed changes and zero revision bumps!
        assert store.read(lambda rtx: rtx.fetchall("SELECT id, val FROM items ORDER BY id")) == [
            (1, "seed")
        ]
        assert store.revision() == rev_before

        # Case 4: Escaped Tx handle used after callback exit raises TransactionAbortedError.
        escaped: list[Tx] = []
        store.write(lambda tx: escaped.append(tx))
        with pytest.raises(TransactionAbortedError):
            escaped[0].execute("SELECT 1")


def test_readtx_readonly_enforcement_and_automatic_rollback_invalidation(tmp_path: Path) -> None:
    store_dir = tmp_path / "readtx-guards"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT)"),
                tx.execute("INSERT INTO items VALUES (1, 'ok')"),
            )
        )
        rev_before = store.revision()

        mutating_statements = [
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
        ]

        def _try_mutations(rtx: ReadTx) -> None:
            for stmt in mutating_statements:
                with pytest.raises(ReadOnlyTransactionError):
                    rtx.execute(stmt)
            # Read-only queries & inspection PRAGMAs remain allowed.
            assert rtx.scalar("PRAGMA query_only") == 1
            assert rtx.scalar("PRAGMA user_version") == 0
            assert len(rtx.fetchall("PRAGMA table_info(items)")) == 2

        store.read(_try_mutations)
        assert store.read(lambda rtx: rtx.fetchall("SELECT id, val FROM items")) == [(1, "ok")]
        assert store.revision() == rev_before

        # E2: Simulate SQLite automatic rollback during ReadTx (e.g. OOM/heap-limit rollback).
        # Point 1 & 2: Transaction rolled back -> subsequent statement refused BEFORE execution.
        def _auto_rollback_next_stmt(rtx: ReadTx) -> None:
            assert rtx.scalar("SELECT val FROM items WHERE id = 1") == "ok"
            # Simulate SQLite terminating the read transaction internally.
            rtx._conn.execute("ROLLBACK;")
            with pytest.raises(TransactionAbortedError):
                rtx.execute("SELECT val FROM items WHERE id = 1")

        with pytest.raises(TransactionAbortedError):
            store.read(_auto_rollback_next_stmt)

        # Point 3: Transaction terminated and caller attempts normal return -> pre-return check raises!
        def _auto_rollback_return_normally(rtx: ReadTx) -> str:
            assert rtx.scalar("SELECT val FROM items WHERE id = 1") == "ok"
            rtx._conn.execute("ROLLBACK;")
            return "stale-mixed-snapshot"

        with pytest.raises(TransactionAbortedError):
            store.read(_auto_rollback_return_normally)

        # Escaped ReadTx handle fails closed after read() completes.
        escaped_rtx: list[ReadTx] = []
        store.read(lambda rtx: escaped_rtx.append(rtx))
        with pytest.raises(TransactionAbortedError):
            escaped_rtx[0].execute("SELECT 1")


def test_deferred_fk_commit_failure_rollback_preserves_error_and_retires_unconfirmed(
    tmp_path: Path,
) -> None:
    store_dir = tmp_path / "deferred-fk"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE parent(id INTEGER PRIMARY KEY)"),
                tx.execute(
                    "CREATE TABLE child("
                    "id INTEGER PRIMARY KEY, "
                    "pid INTEGER NOT NULL REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"
                ),
                tx.execute("INSERT INTO parent VALUES (1)"),
            )
        )
        rev_before = store.revision()

        # F3: Deferred FK fails at COMMIT while conn.in_transaction == True!
        with pytest.raises(sqlite3.IntegrityError) as exc_info:
            store.write(lambda tx: tx.execute("INSERT INTO child VALUES (10, 999)"))
        assert (
            getattr(exc_info.value, "sqlite_errorcode", None)
            == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY
        )

        # Verify rollback left rows & revision completely unchanged and store immediately reusable.
        assert store.revision() == rev_before
        assert store.read(lambda rtx: rtx.fetchall("SELECT id, pid FROM child")) == []

        # F3: write_retryable() MUST NEVER retry deferred FK constraint errors!
        retry_calls = 0

        def _fk_fail(tx: Tx) -> None:
            nonlocal retry_calls
            retry_calls += 1
            tx.execute("INSERT INTO child VALUES (11, 999)")

        with pytest.raises(sqlite3.IntegrityError):
            store.write_retryable(_fk_fail, max_retries=5)
        assert retry_calls == 1
        assert store.revision() == rev_before

        # Store remains completely usable by this handle AND another handle.
        store.write(lambda tx: tx.execute("INSERT INTO child VALUES (1, 1)"))
        with open_wal_store(store_dir) as other:
            other.write(lambda tx: tx.execute("INSERT INTO child VALUES (2, 1)"))
        assert store.read(lambda rtx: rtx.fetchall("SELECT id, pid FROM child ORDER BY id")) == [
            (1, 1),
            (2, 1),
        ]

        # Verify connection retirement if cleanup ROLLBACK cannot be confirmed!
        old_entry = store._entry
        old_conn = old_entry.conn

        class _BrokenRollbackConn:
            """Proxy that simulates a broken ROLLBACK while leaving in_transaction=True."""

            @property
            def in_transaction(self) -> bool:
                return True

            def execute(self, sql: str, *args: Any, **kwargs: Any) -> Any:
                if sql.strip().upper().startswith("ROLLBACK"):
                    raise sqlite3.OperationalError("injected rollback failure")
                return old_conn.execute(sql, *args, **kwargs)

            def close(self) -> None:
                old_conn.close()

        from fsqlite.wal import _rollback_or_retire

        old_entry.conn = _BrokenRollbackConn()  # type: ignore[assignment]
        _rollback_or_retire(old_entry)
        assert old_entry.retired is True
        st = os.stat(store_dir / "data.sqlite")
        assert get_registry_connection_for_inode(st.st_dev, st.st_ino) is None

        # Next write transparently opens a fresh clean connection and commits!
        store.write(lambda tx: tx.execute("INSERT INTO child VALUES (3, 1)"))
        assert store.read(lambda rtx: rtx.scalar("SELECT COUNT(*) FROM child")) == 3


# ---------------------------------------------------------------------------
# 5. Single-invocation write() vs opt-in write_retryable() & SQLITE_LOCKED (A12)
# ---------------------------------------------------------------------------


def test_write_single_invocation_vs_write_retryable_and_sqlite_locked(tmp_path: Path) -> None:
    store_dir = tmp_path / "retry-semantics"
    with init_wal_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE log(id INTEGER PRIMARY KEY, n INT)"))

        # Single-invocation write() runs fn strictly ONCE on post-callback WriteConflictError.
        single_calls = 0

        def _conflict_once(tx: Tx) -> None:
            nonlocal single_calls
            single_calls += 1
            tx.execute("INSERT INTO log VALUES (1, 10)")
            raise WriteConflictError("simulated post-callback conflict")

        with pytest.raises(WriteConflictError):
            store.write(_conflict_once)
        assert single_calls == 1
        assert store.read(lambda rtx: rtx.fetchall("SELECT * FROM log")) == []

        # write_retryable() retries ONLY WriteConflictError up to max_retries.
        retry_calls = 0

        def _succeed_on_third(tx: Tx) -> str:
            nonlocal retry_calls
            retry_calls += 1
            tx.execute("INSERT INTO log VALUES (?, ?)", (retry_calls, retry_calls * 10))
            if retry_calls < 3:
                raise WriteConflictError("transient conflict")
            return f"committed-on-{retry_calls}"

        ret = store.write_retryable(_succeed_on_third, max_retries=5)
        assert ret == "committed-on-3"
        assert retry_calls == 3
        assert store.read(lambda rtx: rtx.fetchall("SELECT id, n FROM log")) == [(3, 30)]

        # Exhausted write_retryable raises WriteConflictError after 1 + max_retries calls.
        exhaust_calls = 0

        def _always_conflict(tx: Tx) -> None:
            nonlocal exhaust_calls
            exhaust_calls += 1
            raise WriteConflictError("always busy")

        with pytest.raises(WriteConflictError):
            store.write_retryable(_always_conflict, max_retries=2)
        assert exhaust_calls == 3

        # SQLITE_LOCKED (code 6) MUST NEVER be retried in write() or write_retryable()!
        locked_calls = 0

        def _raise_sqlite_locked(tx: Tx) -> None:
            nonlocal locked_calls
            locked_calls += 1
            err = sqlite3.OperationalError("database table is locked")
            err.sqlite_errorcode = sqlite3.SQLITE_LOCKED  # type: ignore[attr-defined]
            raise err

        with pytest.raises(sqlite3.OperationalError):
            store.write_retryable(_raise_sqlite_locked, max_retries=5)
        assert locked_calls == 1

        # bump_revision=False commits without incrementing revision.
        rev_before = store.revision()
        store.write(lambda tx: tx.execute("INSERT INTO log VALUES (99, 999)"), bump_revision=False)
        assert store.revision() == rev_before
        assert store.read(lambda rtx: rtx.scalar("SELECT n FROM log WHERE id = 99")) == 999


# ---------------------------------------------------------------------------
# 6. cached_projection, compact(vacuum=False/True), vacuum_state, 5000-row backfill
# ---------------------------------------------------------------------------


def test_cached_projection_and_mid_vacuum_crash_bypass(tmp_path: Path) -> None:
    store_dir = tmp_path / "projection-cache"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE docs(id INTEGER PRIMARY KEY, title TEXT)"),
                tx.execute("INSERT INTO docs VALUES (1, 'alpha')"),
            )
        )

        loader_calls = 0

        def _load_docs(rtx: ReadTx) -> list[tuple[int, str]]:
            nonlocal loader_calls
            loader_calls += 1
            return [
                (int(r[0]), str(r[1]))
                for r in rtx.fetchall("SELECT id, title FROM docs ORDER BY id")
            ]

        # First call misses cache, second hits cache.
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha")]
        assert loader_calls == 1
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha")]
        assert loader_calls == 1

        # Commit bumps revision -> cache invalidated on next call.
        store.write(lambda tx: tx.execute("INSERT INTO docs VALUES (2, 'beta')"))
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha"), (2, "beta")]
        assert loader_calls == 2
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha"), (2, "beta")]
        assert loader_calls == 2

        # C7: Simulate crash mid-VACUUM leaving vacuum_state == 1!
        epoch_before, rev_before, _ = store.revision()

        def _crash_mid_vacuum() -> None:
            raise RuntimeError("simulated mid-VACUUM power loss")

        with pytest.raises(RuntimeError, match="simulated mid-VACUUM power loss"):
            store.compact(vacuum=True, _before_vacuum_hook=_crash_mid_vacuum)

        epoch_crashed, rev_crashed, vac_crashed = store.revision()
        assert vac_crashed == 1
        assert epoch_crashed != epoch_before
        assert rev_crashed == rev_before + 1

        # While vacuum_state == 1, cached_projection MUST bypass BOTH reuse AND cache fills!
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha"), (2, "beta")]
        assert loader_calls == 3
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha"), (2, "beta")]
        assert loader_calls == 4

        # Recover via compact(vacuum=True) -> resets vacuum_state=0 and rotates epoch again!
        cres = store.compact(vacuum=True)
        assert cres.vacuum is True
        assert cres.epoch_rotated is True
        assert cres.vacuum_state == 0
        epoch_post, rev_post, vac_post = store.revision()
        assert vac_post == 0
        assert epoch_post != epoch_crashed
        assert rev_post == rev_crashed + 2  # recovery pre-VACUUM + post-VACUUM bumps

        # Normal caching resumes after recovery!
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha"), (2, "beta")]
        assert loader_calls == 5
        assert store.cached_projection("docs", _load_docs) == [(1, "alpha"), (2, "beta")]
        assert loader_calls == 5


def test_compact_optimize_before_truncate_and_pinned_reader_busy(tmp_path: Path) -> None:
    envelopes = json.loads(CLI_ENVELOPES_PATH.read_text(encoding="utf-8"))
    compact_keys = set(
        envelopes["commands"]["compact"]["additional_fields"]["compact"]["required_keys"]
    )
    checkpoint_keys = set(
        envelopes["commands"]["compact"]["additional_fields"]["compact"]["fields"]["checkpoint"][
            "required_keys"
        ]
    )

    store_dir = tmp_path / "compact-order"
    with init_wal_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, pad TEXT)"))
        store.write(
            lambda tx: tx.executemany(
                "INSERT INTO t VALUES (?, ?)",
                [(i, "x" * 200) for i in range(1, 51)],
            )
        )

        # Trace SQL statement order to prove PRAGMA optimize runs BEFORE PRAGMA wal_checkpoint(TRUNCATE)!
        traced: list[str] = []
        store._entry.conn.set_trace_callback(traced.append)
        try:
            res = store.compact(vacuum=False)
        finally:
            store._entry.conn.set_trace_callback(None)

        opt_idx = next(i for i, s in enumerate(traced) if "pragma optimize" in s.lower())
        cp_idx = next(i for i, s in enumerate(traced) if "wal_checkpoint(truncate)" in s.lower())
        assert opt_idx < cp_idx

        d = res.to_dict()
        assert set(d.keys()) == compact_keys
        assert set(d["checkpoint"].keys()) == checkpoint_keys
        assert res.vacuum is False
        assert res.optimize_ran is True
        assert res.epoch_rotated is False
        assert res.vacuum_state == 0
        assert res.checkpoint.busy == 0
        assert res.checkpoint_complete is True
        assert res.wal_bytes == 0

        # Pinned reader blocks TRUNCATE checkpoint -> busy == 1 honestly reported (B7)!
        pin_conn = sqlite3.connect(
            f"file:{(store_dir / 'data.sqlite').resolve()}?mode=ro",
            uri=True,
            isolation_level=None,
        )
        try:
            pin_conn.execute("BEGIN DEFERRED;")
            assert pin_conn.execute("SELECT COUNT(*) FROM t").fetchone() == (50,)

            # Write additional frames while pinned reader holds older WAL read mark.
            store.write(
                lambda tx: tx.executemany(
                    "INSERT INTO t VALUES (?, ?)",
                    [(i, "y" * 200) for i in range(51, 101)],
                )
            )
            pinned_res = store.compact(vacuum=False)
            assert pinned_res.checkpoint.busy == 1
            assert pinned_res.checkpoint_complete is False
        finally:
            pin_conn.execute("ROLLBACK;")
            pin_conn.close()

        # After releasing pinned reader, TRUNCATE completes cleanly.
        clean_res = store.compact(vacuum=False)
        assert clean_res.checkpoint.busy == 0
        assert clean_res.checkpoint_complete is True
        assert clean_res.wal_bytes == 0


def test_5000_row_descending_backfill_and_compact_vacuum_shrinks_disk_size(tmp_path: Path) -> None:
    store_dir = tmp_path / "backfill-5000"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: tx.execute("CREATE TABLE backfill(id INTEGER PRIMARY KEY, body TEXT)")
        )

        # 5,000-row descending primary-key backfill.
        payload = "z" * 1024
        store.write(
            lambda tx: tx.executemany(
                "INSERT INTO backfill (id, body) VALUES (?, ?)",
                [(i, payload) for i in range(5000, 0, -1)],
            )
        )
        # Delete 4,500 rows to create heavy freelist bloat.
        store.write(lambda tx: tx.execute("DELETE FROM backfill WHERE id > 500"))
        pre_res = store.compact(vacuum=False)
        assert pre_res.checkpoint_complete is True
        size_before = pre_res.db_bytes

        epoch_before, rev_before, _ = store.revision()
        vac_res = store.compact(vacuum=True)
        epoch_after, rev_after, vac_after = store.revision()

        assert vac_res.vacuum is True
        assert vac_res.optimize_ran is True
        assert vac_res.epoch_rotated is True
        assert vac_res.vacuum_state == 0
        assert vac_res.checkpoint_complete is True
        assert vac_res.wal_bytes == 0
        assert vac_res.db_bytes < size_before * 0.5
        assert epoch_after != epoch_before
        assert rev_after == rev_before + 2
        assert vac_after == 0
        assert store.read(lambda rtx: rtx.scalar("SELECT COUNT(*) FROM backfill")) == 500


# ---------------------------------------------------------------------------
# 7. read_only_guest() under concurrent atomic writer + TRUNCATE & 0555 dir (A3)
# ---------------------------------------------------------------------------


def test_read_only_guest_concurrent_two_table_atomic_writer_and_truncate(tmp_path: Path) -> None:
    store_dir = tmp_path / "guest-concurrent"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE t_a(id INTEGER PRIMARY KEY, v INTEGER NOT NULL)"),
                tx.execute("CREATE TABLE t_b(id INTEGER PRIMARY KEY, v INTEGER NOT NULL)"),
                tx.execute("INSERT INTO t_a VALUES (1, 0)"),
                tx.execute("INSERT INTO t_b VALUES (1, 0)"),
            )
        )

    # Spawn a real writer subprocess toggling (0,0) -> (1,1) -> ... interleaved with TRUNCATE!
    writer_code = f"""
import sys
from pathlib import Path
from fsqlite.wal import open_wal_store

store_dir = Path({str(store_dir)!r})
with open_wal_store(store_dir) as s:
    for step in range(1, 61):
        val = step % 2
        def _toggle(tx, v=val):
            tx.execute("UPDATE t_a SET v = ? WHERE id = 1", (v,))
            tx.execute("UPDATE t_b SET v = ? WHERE id = 1", (v,))
        s.write_retryable(_toggle, max_retries=10)
        if step % 3 == 0:
            s.compact(vacuum=False)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", writer_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    observed_pairs: list[tuple[int, int]] = []
    try:
        while proc.poll() is None or len(observed_pairs) < 40:
            try:
                pair = read_only_guest(
                    store_dir,
                    lambda rtx: (
                        int(rtx.scalar("SELECT v FROM t_a WHERE id = 1")),
                        int(rtx.scalar("SELECT v FROM t_b WHERE id = 1")),
                    ),
                )
                observed_pairs.append(pair)
            except GuestReadRequiresExportError:
                pass
            if len(observed_pairs) >= 120 and proc.poll() is not None:
                break
        stdout, stderr = proc.communicate(timeout=30)
        assert proc.returncode == 0, f"Writer failed: stdout={stdout!r} stderr={stderr!r}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    assert len(observed_pairs) >= 40
    # NEVER observe a torn cross-table pair (0, 1) or (1, 0)!
    for a, b in observed_pairs:
        assert a == b, f"Torn cross-table read observed: {(a, b)!r}"
        assert a in (0, 1)

    # Verify DML inside read_only_guest raises ReadOnlyTransactionError.
    with pytest.raises(ReadOnlyTransactionError):
        read_only_guest(store_dir, lambda rtx: rtx.execute("UPDATE t_a SET v = 99 WHERE id = 1"))


def test_read_only_guest_0555_directory_fails_closed(tmp_path: Path) -> None:
    if not _permission_bits_enforced(tmp_path):
        pytest.skip("OS does not enforce POSIX permission bits (running as root).")

    store_dir = tmp_path / "ro-dir-store"
    with init_wal_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, v TEXT)"))
        store.write(lambda tx: tx.execute("INSERT INTO items VALUES (1, 'sealed-ok')"))
        sealed_path = tmp_path / "frozen-export.sqlite"
        store.seal(sealed_path)

    # Store is closed cleanly so -shm is absent; make store_dir strictly 0555 (read-only).
    os.chmod(store_dir, 0o555)
    try:
        with pytest.raises(GuestReadRequiresExportError) as exc_info:
            read_only_guest(
                store_dir,
                lambda rtx: rtx.fetchall("SELECT id, v FROM items"),
                frozen=False,
            )
        assert exc_info.value.code == "GUEST_READ_REQUIRES_EXPORT"
    finally:
        os.chmod(store_dir, 0o700)

    # Explicit frozen=True on the standalone seal() export works cleanly!
    rows = read_only_guest(
        sealed_path,
        lambda rtx: rtx.fetchall("SELECT id, v FROM items"),
        frozen=True,
    )
    assert rows == [(1, "sealed-ok")]


# ---------------------------------------------------------------------------
# 8. seal() standalone 0600 DELETE-journal export & safety checks (A5, A10)
# ---------------------------------------------------------------------------


def test_seal_export_mode_delete_journal_blobs_warning_and_safety_checks(tmp_path: Path) -> None:
    envelopes = json.loads(CLI_ENVELOPES_PATH.read_text(encoding="utf-8"))
    seal_keys = set(envelopes["commands"]["seal"]["additional_fields"]["seal"]["required_keys"])

    export_parent = tmp_path / "public-exports"
    export_parent.mkdir(mode=0o755)
    os.chmod(export_parent, 0o755)

    # 1. blobs_mode="none" store seal()
    store_none = tmp_path / "store-none"
    with init_wal_store(store_none, blobs_mode="none", schema_version=4) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)"))
        store.write(lambda tx: tx.execute("INSERT INTO notes VALUES (1, 'durable')"))

        dest = export_parent / "none-export.sqlite"
        sres = store.seal(dest)
        sdict = sres.to_dict()
        assert set(sdict.keys()) == seal_keys
        assert sres.export_scope == "database-only"
        assert sres.has_external_blobs is False
        assert sres.warnings == ()
        assert sres.foreign_key_violations == 0
        assert sres.bytes == os.stat(dest).st_size
        assert sres.bytes > 0

        # Strictly 0600 permissions even inside 0755 export parent, zero staging remnants!
        assert (os.stat(dest).st_mode & 0o777) == 0o600
        assert os.listdir(export_parent) == ["none-export.sqlite"]

        # Standalone DELETE-journal DB readable without sidecars.
        vc = sqlite3.connect(f"file:{dest}?mode=ro&immutable=1", uri=True)
        try:
            assert vc.execute("PRAGMA journal_mode").fetchone() == ("delete",)
            assert vc.execute("PRAGMA application_id").fetchone() == (APP_ID,)
            assert vc.execute("PRAGMA user_version").fetchone() == (4,)
            assert vc.execute("SELECT id, body FROM notes").fetchall() == [(1, "durable")]
        finally:
            vc.close()

        # Safety checks: existing dest, dangling symlink, inside store, nested inside store, symlink into store!
        with pytest.raises(InvalidArgumentError):
            store.seal(dest)

        dangling = export_parent / "dangling-link.sqlite"
        os.symlink(tmp_path / "does-not-exist", dangling)
        with pytest.raises(InvalidArgumentError):
            store.seal(dangling)

        with pytest.raises(InvalidArgumentError):
            store.seal(store_none / "inside.sqlite")

        nested = store_none / "sub"
        nested.mkdir(mode=0o700)
        with pytest.raises(InvalidArgumentError):
            store.seal(nested / "nested-inside.sqlite")

        link_to_store = tmp_path / "symlink-into-store"
        os.symlink(store_none, link_to_store)
        with pytest.raises(InvalidArgumentError):
            store.seal(link_to_store / "escaped.sqlite")

    # 2. blobs_mode="cas" store seal() sets has_external_blobs=True and emits warning!
    store_cas = tmp_path / "store-cas"
    with init_wal_store(store_cas, durability="authoritative", blobs_mode="cas") as cas_store:
        cas_dest = export_parent / "cas-export.sqlite"
        cas_res = cas_store.seal(cas_dest)
        assert cas_res.has_external_blobs is True
        assert cas_res.export_scope == "database-only"
        assert len(cas_res.warnings) >= 1
        assert (os.stat(cas_dest).st_mode & 0o777) == 0o600


# ---------------------------------------------------------------------------
# 9. Thread ownership, registry reuse, multi-process concurrency, & post-fork() (C8, A26)
# ---------------------------------------------------------------------------


def test_registry_reuse_and_whole_callback_thread_ownership(tmp_path: Path) -> None:
    store_dir = tmp_path / "thread-ownership"
    s1 = init_wal_store(store_dir)
    s2 = open_wal_store(store_dir)
    try:
        st = os.stat(store_dir / "data.sqlite")
        entry = get_registry_connection_for_inode(st.st_dev, st.st_ino)
        assert entry is not None
        assert entry.refcount == 2
        assert registry_inode_count() >= 1

        s1.write(lambda tx: tx.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)"))

        entered = threading.Event()
        release = threading.Event()
        cross_thread_errors: list[Exception] = []
        tx_ref: list[Tx] = []

        def _writer_thread() -> None:
            def _cb(tx: Tx) -> None:
                tx_ref.append(tx)
                # Re-entrant access on the SAME thread MUST fail immediately with HandleOwnershipError.
                with pytest.raises(HandleOwnershipError):
                    s1.read(lambda rtx: rtx.scalar("SELECT 1"))
                with pytest.raises(HandleOwnershipError):
                    s1.close()
                entered.set()
                release.wait(timeout=5.0)
                tx.execute("INSERT INTO t VALUES (1)")

            s1.write(_cb)

        wt = threading.Thread(target=_writer_thread)
        wt.start()
        assert entered.wait(timeout=5.0)

        # Cross-thread call to s1.read(), s2.write(), and tx.execute() MUST immediately fail closed!
        for op in (
            lambda: s1.read(lambda rtx: rtx.scalar("SELECT 1")),
            lambda: s2.write(lambda tx: tx.execute("INSERT INTO t VALUES (2)")),
            lambda: tx_ref[0].execute("SELECT 1"),
        ):
            try:
                op()
            except Exception as exc:
                cross_thread_errors.append(exc)

        assert len(cross_thread_errors) == 3
        assert all(isinstance(e, HandleOwnershipError) for e in cross_thread_errors)

        # Meanwhile, borrow_registry_connection(blocking=True) waits cleanly for writer commit!
        borrowed_meta: list[str] = []

        def _borrower() -> None:
            with borrow_registry_connection(st.st_dev, st.st_ino, blocking=True) as borrowed:
                assert borrowed is not None
                row = borrowed.conn.execute(
                    "SELECT value FROM fsqlite_meta WHERE key = 'store_id'"
                ).fetchone()
                assert row is not None
                borrowed_meta.append(str(row[0]))

        bt = threading.Thread(target=_borrower)
        bt.start()
        time.sleep(0.05)
        release.set()
        wt.join(timeout=5.0)
        bt.join(timeout=5.0)

        assert borrowed_meta == [s1.store_id]
        assert s2.read(lambda rtx: rtx.fetchall("SELECT id FROM t")) == [(1,)]

        # Closing s1 keeps entry alive for s2.
        s1.close()
        assert s1.closed is True
        assert get_registry_connection_for_inode(st.st_dev, st.st_ino) is entry
        assert entry.refcount == 1
        assert s2.read(lambda rtx: rtx.scalar("SELECT COUNT(*) FROM t")) == 1
    finally:
        s1.close()
        s2.close()

    st_final = os.stat(store_dir / "data.sqlite")
    assert get_registry_connection_for_inode(st_final.st_dev, st_final.st_ino) is None


def test_real_multiprocess_concurrent_writers_and_readers(tmp_path: Path) -> None:
    store_dir = tmp_path / "mp-wal"
    with init_wal_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE counter(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)"),
                tx.execute("INSERT INTO counter VALUES (1, 0)"),
            )
        )

    writer_script = f"""
from pathlib import Path
from fsqlite.wal import open_wal_store

p = Path({str(store_dir)!r})
with open_wal_store(p) as s:
    for _ in range(25):
        s.write_retryable(
            lambda tx: tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1"),
            max_retries=10,
        )
"""
    reader_script = f"""
from pathlib import Path
from fsqlite.wal import open_wal_store, read_only_guest

p = Path({str(store_dir)!r})
with open_wal_store(p) as s:
    prev = 0
    for _ in range(30):
        cur = int(s.read(lambda rtx: rtx.scalar("SELECT n FROM counter WHERE id = 1")))
        assert cur >= prev
        prev = cur
        g = int(read_only_guest(p, lambda rtx: rtx.scalar("SELECT n FROM counter WHERE id = 1")))
        assert g >= 0
"""

    procs = [
        subprocess.Popen(
            [sys.executable, "-c", writer_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(4)
    ] + [
        subprocess.Popen(
            [sys.executable, "-c", reader_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]

    for proc in procs:
        out, err = proc.communicate(timeout=60)
        assert proc.returncode == 0, f"Worker failed: out={out!r} err={err!r}"

    with open_wal_store(store_dir) as verify:
        assert verify.read(lambda rtx: rtx.scalar("SELECT n FROM counter WHERE id = 1")) == 100
        _, rev, vac = verify.revision()
        assert rev >= 101
        assert vac == 0
        assert verify.read(lambda rtx: rtx.fetchall("PRAGMA quick_check")) == [("ok",)]


def test_post_fork_rejection_during_active_parent_transaction(tmp_path: Path) -> None:
    """Fork during an active parent write transaction and verify prompt HandleOwnershipError (A26).

    Runs inside an isolated single-threaded child process so ``os.fork()`` is safe on macOS
    while exercising genuine inherited locked mutexes and active SQLite transactions.
    """
    store_dir = tmp_path / "fork-store"
    other_dir = tmp_path / "fork-new-store"
    seal_dest = tmp_path / "fork-seal.sqlite"

    fork_test_script = f"""
import os
import sys
from pathlib import Path
from fsqlite.errors import HandleOwnershipError
from fsqlite.wal import (
    check_process_not_forked,
    get_registry_connection_for_inode,
    init_wal_store,
    open_wal_store,
    read_only_guest,
)

store_dir = Path({str(store_dir)!r})
other_dir = Path({str(other_dir)!r})
seal_dest = Path({str(seal_dest)!r})

store = init_wal_store(store_dir)
store.write(lambda tx: tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, v TEXT)"))
st = os.stat(store_dir / "data.sqlite")

child_exit_status = None

def _active_tx_and_fork(tx):
    global child_exit_status
    tx.execute("INSERT INTO items VALUES (1, 'from-parent')")
    pid = os.fork()
    if pid == 0:
        # Child process forked WHILE parent holds entry.lock and an active SQLite write tx!
        # Every inherited handle method AND every path-based entry point MUST fail immediately
        # with HandleOwnershipError BEFORE acquiring any mutex or touching SQLite!
        checks = [
            lambda: check_process_not_forked(),
            lambda: get_registry_connection_for_inode(st.st_dev, st.st_ino),
            lambda: tx.execute("SELECT 1"),
            lambda: store.read(lambda rtx: rtx.scalar("SELECT 1")),
            lambda: store.write(lambda t: t.execute("INSERT INTO items VALUES (2, 'bad')")),
            lambda: store.compact(vacuum=False),
            lambda: store.seal(seal_dest),
            lambda: store.close(),
            lambda: open_wal_store(store_dir),
            lambda: init_wal_store(other_dir),
            lambda: read_only_guest(store_dir, lambda rtx: rtx.scalar("SELECT 1")),
        ]
        for idx, fn in enumerate(checks):
            try:
                fn()
            except HandleOwnershipError:
                continue
            except Exception as exc:
                sys.stderr.write(f"Check {{idx}} raised wrong error: {{type(exc).__name__}}: {{exc}}\\n")
                os._exit(20 + idx)
            sys.stderr.write(f"Check {{idx}} did NOT raise HandleOwnershipError!\\n")
            os._exit(50 + idx)
        os._exit(0)
    else:
        _, status = os.waitpid(pid, 0)
        child_exit_status = os.waitstatus_to_exitcode(status)

store.write(_active_tx_and_fork)
assert child_exit_status == 0, f"Forked child failed with exit code {{child_exit_status}}"
assert store.read(lambda rtx: rtx.fetchall("SELECT id, v FROM items")) == [(1, "from-parent")]
assert not other_dir.exists()
assert not seal_dest.exists()
store.close()
"""
    proc = subprocess.run(
        [sys.executable, "-c", fork_test_script],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"Fork test failed: stdout={proc.stdout!r} stderr={proc.stderr!r}"


def test_parse_sqlite_header_validation_errors() -> None:
    with pytest.raises(CorruptStoreError):
        parse_sqlite_header_bytes(b"too short")
    with pytest.raises(CorruptStoreError):
        parse_sqlite_header_bytes(b"NOT SQLITE MAGIC" + b"\x00" * 84)
    # Bad page size (e.g. 300)
    bad_ps = bytearray(b"SQLite format 3\x00" + b"\x00" * 84)
    bad_ps[16:18] = (300).to_bytes(2, "big")
    with pytest.raises(CorruptStoreError):
        parse_sqlite_header_bytes(bytes(bad_ps))
    # Page size code 1 -> 65536
    ps64k = bytearray(b"SQLite format 3\x00" + b"\x00" * 84)
    ps64k[16:18] = (1).to_bytes(2, "big")
    ps64k[60:64] = (7).to_bytes(4, "big", signed=True)
    ps64k[68:72] = APP_ID.to_bytes(4, "big", signed=True)
    parsed = parse_sqlite_header_bytes(bytes(ps64k))
    assert parsed.page_size == 65536
    assert parsed.user_version == 7
    assert parsed.application_id == APP_ID
    check_process_not_forked()
