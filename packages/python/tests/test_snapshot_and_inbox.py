"""Comprehensive tests for Phase 2B SnapshotStore (snapshot.py) and InboxCoalescer (inbox.py)."""

from __future__ import annotations

import contextlib
import errno
import json
import math
import os
import sqlite3
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from fsqlite.durability import sync_dir
from fsqlite.errors import (
    CommitOutcomeUnknownError,
    CorruptStoreError,
    HandleOwnershipError,
    InvalidArgumentError,
    IoError,
    NewerSchemaError,
    NonLocalMountError,
    QuiescenceRequiredError,
    ReadOnlyTransactionError,
    StoreAlreadyExistsError,
    StoreConfigConflictError,
    TransactionAbortedError,
    WriteConflictError,
)
from fsqlite.inbox import (
    InboxCoalescer,
    append_envelope,
    drain_inbox,
    prune_applied,
)
from fsqlite.json_strict import (
    APP_ID,
    MAX_INBOX_BYTES,
    canonical_json_bytes,
    new_uuidv4,
    utc_now_iso,
)
from fsqlite.mount import MountInfo
from fsqlite.recognize import (
    discover_snapshot_head,
    read_commit_manifest,
    recognize_store,
    validate_store,
)
from fsqlite.snapshot import (
    init_snapshot_store,
    open_or_create_snapshot_store,
    open_snapshot_store,
    validate_commit_receipt,
)
from fsqlite.wal import InitIntent, ReadTx, Tx, init_wal_store


def _permission_bits_enforced(tmp_path: Path) -> bool:
    """Return True when OS enforces mode-000/0555 restrictions (False under root)."""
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


def _chmod_tree_readonly(root: Path) -> list[tuple[Path, int]]:
    """Make all files 0444 and all directories 0555 (bottom-up), returning original modes."""
    saved: list[tuple[Path, int]] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        dp = Path(dirpath)
        for fname in filenames:
            fp = dp / fname
            st = os.lstat(fp)
            saved.append((fp, stat.S_IMODE(st.st_mode)))
            os.chmod(fp, 0o444)
        for dname in dirnames:
            sub = dp / dname
            st = os.lstat(sub)
            saved.append((sub, stat.S_IMODE(st.st_mode)))
            os.chmod(sub, 0o555)
    root_st = os.lstat(root)
    saved.append((root, stat.S_IMODE(root_st.st_mode)))
    os.chmod(root, 0o555)
    return saved


def _restore_modes(saved: list[tuple[Path, int]]) -> None:
    """Restore saved permissions top-down (directories first so children are writable)."""
    for path, mode in reversed(saved):
        if path.exists():
            os.chmod(path, mode)


# ---------------------------------------------------------------------------
# 1. Initialization, Mount Admission, Adoption, & Crash Recovery (E12, B2, A4, E3, E1, D1, D2, F4, F9)
# ---------------------------------------------------------------------------


def test_init_snapshot_store_layout_and_recognition(tmp_path: Path) -> None:
    store_dir = tmp_path / "snap-cas"
    with init_snapshot_store(
        store_dir,
        durability="authoritative",
        blobs_mode="cas",
        schema_version=3,
    ) as store:
        assert store.engine == "snapshot"
        assert store.durability == "authoritative"
        assert store.blobs_mode == "cas"
        assert store.schema_version == 3
        assert store.revision() == (store.store_id, 1)

        # Verify expected directory layout and cleanup of init.intent.json.
        assert (store_dir / "fsqlite.json").is_file()
        assert not (store_dir / "init.intent.json").exists()
        assert (store_dir / "commits" / "000000000001.json").is_file()
        assert (store_dir / "snapshots" / ".trash").is_dir()
        assert (store_dir / "locks").is_dir()
        assert (store_dir / "inbox").is_dir()
        assert (store_dir / "blobs" / "cas").is_dir()
        assert (store_dir / "blobs" / ".trash").is_dir()

        # Gen-1 SQLite schema includes fsqlite_meta, fsqlite_revision, fsqlite_blob_refs, fsqlite_inbox_applied.
        tables = set(
            store.read_latest(
                lambda rtx: [
                    row[0]
                    for row in rtx.fetchall("SELECT name FROM sqlite_master WHERE type='table'")
                ]
            )
        )
        assert {
            "fsqlite_meta",
            "fsqlite_revision",
            "fsqlite_blob_refs",
            "fsqlite_inbox_applied",
        }.issubset(tables)
        assert store.read_latest(lambda rtx: rtx.scalar("PRAGMA user_version")) == 3

    info = recognize_store(store_dir)
    assert info["ok"] is True
    assert info["state"] == "healthy"
    assert info["head_version"] == 1
    assert info["user_version"] == 3

    val = validate_store(store_dir, deep=True, verify_blobs=True)
    assert val["ok"] is True
    assert val["state"] == "healthy"
    assert val["checks"]["verified_checksums"] is True
    assert val["checks"]["verified_sqlite_integrity"] is True
    assert val["checks"]["verified_blobs"] is True


def test_init_snapshot_e12_and_mount_admission_matrix(tmp_path: Path) -> None:
    # E12: durability="cache" + blobs_mode="cas" rejected before touching disk.
    bad_dir = tmp_path / "e12-bad"
    with pytest.raises(InvalidArgumentError):
        init_snapshot_store(bad_dir, durability="cache", blobs_mode="cas")
    assert not bad_dir.exists()

    with pytest.raises(InvalidArgumentError):
        open_or_create_snapshot_store(bad_dir, durability="cache", blobs_mode="cas")
    assert not bad_dir.exists()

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

    # Volatile & unknown mounts fail closed for authoritative snapshot stores.
    for idx, fake_mount in enumerate((tmpfs_mount, unknown_mount, nfs_mount)):
        p = tmp_path / f"refused-{idx}"
        with pytest.raises(NonLocalMountError):
            init_snapshot_store(
                p,
                durability="authoritative",
                mount_resolver=lambda _path, m=fake_mount: m,
            )
        assert not p.exists()

    # Volatile local tmpfs admitted for durability="cache".
    cache_tmpfs = tmp_path / "cache-tmpfs"
    with init_snapshot_store(
        cache_tmpfs,
        durability="cache",
        blobs_mode="cache",
        mount_resolver=lambda _path: tmpfs_mount,
    ) as st:
        assert (cache_tmpfs / "blobs" / "cache").is_dir()
        assert st.durability == "cache"

    # Qualified persistent shared mount admitted when allow_qualified_shared=True (A9: local staging).
    nfs_dir = tmp_path / "qualified-nfs"
    with init_snapshot_store(
        nfs_dir,
        durability="authoritative",
        allow_qualified_shared=True,
        mount_resolver=lambda _path: nfs_mount,
    ) as st:
        ver, _ = st.write(lambda tx: tx.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)"))
        assert ver == 2
        assert st.revision() == (st.store_id, 2)


def test_open_or_create_adoption_conflicts_a4_and_d2_syncs(tmp_path: Path) -> None:
    store_dir = tmp_path / "adopt-store"
    with init_snapshot_store(
        store_dir, durability="authoritative", blobs_mode="none", schema_version=1
    ) as s:
        sid = s.store_id
        s.write(lambda tx: tx.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT)"))

    # Non-idempotent init fails closed with StoreAlreadyExistsError.
    with pytest.raises(StoreAlreadyExistsError):
        init_snapshot_store(
            store_dir, durability="authoritative", blobs_mode="none", schema_version=1
        )

    # Conflicting options fail closed with StoreConfigConflictError.
    with pytest.raises(StoreConfigConflictError):
        open_or_create_snapshot_store(
            store_dir, durability="cache", blobs_mode="none", schema_version=1
        )
    with pytest.raises(StoreConfigConflictError):
        open_or_create_snapshot_store(
            store_dir, durability="authoritative", blobs_mode="cas", schema_version=1
        )

    # Conflicting engine (opening a WAL store as snapshot) raises StoreConfigConflictError.
    wal_dir = tmp_path / "wal-store"
    with init_wal_store(wal_dir):
        pass
    with pytest.raises(StoreConfigConflictError):
        open_or_create_snapshot_store(
            wal_dir, durability="authoritative", blobs_mode="none", schema_version=0
        )
    with pytest.raises(StoreConfigConflictError):
        open_snapshot_store(wal_dir)

    # Compatible adoption executes D2 sync_dir barriers (snapshots/, commits/, store_dir).
    synced_dirs: list[Path] = []

    def tracking_sync_dir(d: Path) -> None:
        synced_dirs.append(d)
        sync_dir(d)

    with open_or_create_snapshot_store(
        store_dir,
        durability="authoritative",
        blobs_mode="none",
        schema_version=1,
        sync_dir_fn=tracking_sync_dir,
    ) as adopted:
        assert adopted.store_id == sid
        assert (store_dir / "snapshots") in synced_dirs
        assert (store_dir / "commits") in synced_dirs
        assert store_dir in synced_dirs

    # A4: Upgrade user_version to 2 -> adopting with schema_version=1 raises NewerSchemaError.
    with open_snapshot_store(store_dir, schema_version=2) as migrator:
        migrator.write(lambda tx: tx.execute("PRAGMA user_version = 2"))

    with pytest.raises(NewerSchemaError):
        open_or_create_snapshot_store(
            store_dir,
            durability="authoritative",
            blobs_mode="none",
            schema_version=1,
        )


def test_e3_intent_adoption_and_e1_branch_b_preserves_foreign_files(tmp_path: Path) -> None:
    store_dir = tmp_path / "branch-b-recovery"
    store_dir.mkdir(mode=0o700)
    (store_dir / "snapshots").mkdir(mode=0o700)
    (store_dir / "commits").mkdir(mode=0o700)

    sid = new_uuidv4()
    old_attempt = new_uuidv4()
    intent = InitIntent(
        format="f2.0",
        store_id=sid,
        engine="snapshot",
        durability="authoritative",
        blobs_mode="none",
        app_id=APP_ID,
        schema_version=2,
        attempt_id=old_attempt,
        created_at=utc_now_iso(),
    )
    (store_dir / "init.intent.json").write_bytes(canonical_json_bytes(intent.to_dict()))

    # Pre-existing foreign unlinked snapshot & staging files from crashed earlier attempt (E1).
    foreign_snap = store_dir / "snapshots" / f"000000000001-{old_attempt}.sqlite"
    foreign_tmp_snap = store_dir / "snapshots" / f".tmp-{old_attempt}.sqlite"
    foreign_tmp_manifest = store_dir / "commits" / f".tmp-{old_attempt}.json"
    foreign_snap.write_bytes(b"foreign-paused-attempt-payload")
    foreign_tmp_snap.write_bytes(b"foreign-tmp-snap")
    foreign_tmp_manifest.write_bytes(b"foreign-tmp-manifest")

    # Strict init() sees init.intent.json -> StoreAlreadyExistsError, leaves files untouched.
    with pytest.raises(StoreAlreadyExistsError):
        init_snapshot_store(store_dir, schema_version=2)
    assert (store_dir / "init.intent.json").exists()

    # Conflicting options against init.intent.json -> StoreConfigConflictError, leaves files untouched.
    with pytest.raises(StoreConfigConflictError):
        open_or_create_snapshot_store(store_dir, schema_version=5)
    assert (store_dir / "init.intent.json").exists()

    # Compatible recovery adopts intent, calls sync_dir(store_dir) FIRST (E3), rebuilds gen 1
    # with a fresh UUID without touching ANY foreign files (E1)!
    sync_log: list[Path] = []

    def log_sync_dir(d: Path) -> None:
        sync_log.append(d)
        sync_dir(d)

    with open_or_create_snapshot_store(
        store_dir,
        durability="authoritative",
        blobs_mode="none",
        schema_version=2,
        sync_dir_fn=log_sync_dir,
    ) as recovered:
        assert recovered.store_id == sid
        assert recovered.revision() == (sid, 1)
        assert not (store_dir / "init.intent.json").exists()

        # E3: sync_dir(store_dir) occurred immediately on intent adoption.
        assert store_dir in sync_log

        # E1: Foreign attempt's files MUST STILL EXIST UNTOUCHED!
        assert foreign_snap.read_bytes() == b"foreign-paused-attempt-payload"
        assert foreign_tmp_snap.read_bytes() == b"foreign-tmp-snap"
        assert foreign_tmp_manifest.read_bytes() == b"foreign-tmp-manifest"

        # Winning gen-1 manifest used a FRESH attempt_id != old_attempt.
        m1 = read_commit_manifest(store_dir, 1, expected_store_id=sid)
        assert m1.attempt_id != old_attempt
        assert m1.snapshot == f"000000000001-{m1.attempt_id}.sqlite"
        assert (store_dir / "snapshots" / m1.snapshot).is_file()

    assert validate_store(store_dir, deep=True)["ok"] is True


def test_d1_gen1_own_win_eexist_reconciliation_and_f4_malformed(tmp_path: Path) -> None:
    # 1. Own-win lost-reply EEXIST on generation 1: link succeeds then raises EEXIST.
    own_dir = tmp_path / "gen1-own-win"
    own_attempt = new_uuidv4()

    def lost_reply_link(src: Path, dst: Path) -> None:
        os.link(src, dst)
        raise FileExistsError(errno.EEXIST, "Simulated lost RPC reply", str(dst))

    with init_snapshot_store(
        own_dir,
        schema_version=1,
        _gen1_link_fn=lost_reply_link,
        _gen1_attempt_id_override=own_attempt,
    ) as store:
        assert store.revision() == (store.store_id, 1)
        m1 = read_commit_manifest(own_dir, 1, expected_store_id=store.store_id)
        assert m1.attempt_id == own_attempt
        assert m1.snapshot == f"000000000001-{own_attempt}.sqlite"
        # Winning snapshot MUST NOT be deleted, temp manifest cleaned up after sync_dir.
        assert (own_dir / "snapshots" / m1.snapshot).is_file()
        assert not (own_dir / "commits" / f".tmp-{own_attempt}.json").exists()
    assert validate_store(own_dir, deep=True)["ok"] is True

    # 2. Malformed receipt at gen-1 EEXIST -> preserves ALL files & raises CommitOutcomeUnknownError!
    bad_dir = tmp_path / "gen1-malformed"
    bad_attempt = new_uuidv4()

    def corrupt_eexist_link(src: Path, dst: Path) -> None:
        dst.write_text('{"attempt_id":"foreign"}', encoding="utf-8")
        raise FileExistsError(errno.EEXIST, "Injected malformed receipt", str(dst))

    with pytest.raises(CommitOutcomeUnknownError) as exc_info:
        init_snapshot_store(
            bad_dir,
            _gen1_link_fn=corrupt_eexist_link,
            _gen1_attempt_id_override=bad_attempt,
        )
    assert exc_info.value.attempt_id == bad_attempt
    assert exc_info.value.version == 1
    assert (bad_dir / "commits" / f".tmp-{bad_attempt}.json").is_file()
    assert (bad_dir / "snapshots" / f"000000000001-{bad_attempt}.sqlite").is_file()
    assert not (bad_dir / "fsqlite.json").exists()


# ---------------------------------------------------------------------------
# 2. 100% Read-Only Reads, ReadTx Guards, & Tx Guards (A7, A13, C3, C9, E2, E13, F3, F5)
# ---------------------------------------------------------------------------


def test_readonly_reads_on_0555_tree_and_a7_probes(tmp_path: Path) -> None:
    store_dir = tmp_path / "ro-store"
    with init_snapshot_store(store_dir, schema_version=1) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT)"))
        store.write(lambda tx: tx.execute("INSERT INTO items VALUES (1, 'alpha')"))

    # A7: discover_snapshot_head probes commits/000000000001.json even on empty listing + forward H+1.
    assert discover_snapshot_head(store_dir) == 3

    saved = _chmod_tree_readonly(store_dir) if _permission_bits_enforced(tmp_path) else []
    try:
        with open_snapshot_store(store_dir, schema_version=1) as ro_store:
            assert (
                ro_store.read(lambda rtx: rtx.scalar("SELECT val FROM items WHERE id = 1"))
                == "alpha"
            )
            assert (
                ro_store.read_latest(lambda rtx: rtx.scalar("SELECT val FROM items WHERE id = 1"))
                == "alpha"
            )
            assert ro_store.revision()[1] == 3
            # Zero lease files or lock files created by reads.
            assert not (store_dir / "leases").exists()
            assert list((store_dir / "locks").iterdir()) == []
    finally:
        if saved:
            _restore_modes(saved)


def test_readtx_and_tx_guards_c9_f5_c3_e2_f3_a13(tmp_path: Path) -> None:
    store_dir = tmp_path / "guarded-store"
    with init_snapshot_store(store_dir, schema_version=1) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE parents(id INTEGER PRIMARY KEY)"),
                tx.execute(
                    "CREATE TABLE children("
                    "id INTEGER PRIMARY KEY, "
                    "parent_id INTEGER NOT NULL REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED)"
                ),
                tx.execute("CREATE TABLE uniq(id INTEGER PRIMARY KEY, v TEXT)"),
                tx.execute("INSERT INTO uniq VALUES (1, 'orig')"),
            )
        )

        # C9: ReadTx rejects mutating DML, DDL, and PRAGMA query_only=OFF.
        for bad_sql in (
            "INSERT INTO uniq VALUES (2, 'bad')",
            "UPDATE uniq SET v = 'bad'",
            "DELETE FROM uniq",
            "CREATE TABLE evil(x INT)",
            "PRAGMA query_only = OFF",
        ):
            with pytest.raises(ReadOnlyTransactionError):
                store.read(lambda rtx, s=bad_sql: rtx.execute(s))

        # F5: ReadTx & Tx reject ATTACH, DETACH, BEGIN, COMMIT, END, ROLLBACK, SAVEPOINT, RELEASE, multi-stmt.
        for forbidden in (
            "ATTACH DATABASE ':memory:' AS extra",
            "DETACH DATABASE main",
            "BEGIN IMMEDIATE",
            "COMMIT",
            "END",
            "ROLLBACK",
            "SAVEPOINT sp1",
            "RELEASE sp1",
            "SELECT 1; SELECT 2",
        ):
            with pytest.raises(InvalidArgumentError):
                store.read(lambda rtx, s=forbidden: rtx.execute(s))
            with pytest.raises(InvalidArgumentError):
                store.write(lambda tx, s=forbidden: tx.execute(s))

        # Verify database_list is still strictly main.
        dbs = store.read(lambda rtx: rtx.fetchall("PRAGMA database_list"))
        assert len(dbs) == 1
        assert dbs[0][1] == "main"

        # E2: ReadTx detects automatic rollback (simulated via _conn.execute("ROLLBACK") on inner handle)
        # both on subsequent statements AND on callback return!
        def read_after_rollback_stmt(rtx: ReadTx) -> Any:
            rtx._conn.execute("ROLLBACK;")
            return rtx.scalar("SELECT 1")

        with pytest.raises(TransactionAbortedError):
            store.read(read_after_rollback_stmt)

        def read_after_rollback_return(rtx: ReadTx) -> int:
            rtx._conn.execute("ROLLBACK;")
            return 42

        with pytest.raises(TransactionAbortedError):
            store.read(read_after_rollback_return)

        head_before = store.revision()[1]

        # C3/E13: INSERT OR ROLLBACK caught by caller -> invalidates Tx -> TransactionAbortedError & 0 commits!
        def or_rollback_and_continue(tx: Tx) -> None:
            with contextlib.suppress(sqlite3.IntegrityError):
                tx.execute("INSERT OR ROLLBACK INTO uniq VALUES (1, 'dup')")
            tx.execute("INSERT INTO uniq VALUES (2, 'should-never-run')")

        with pytest.raises(TransactionAbortedError):
            store.write(or_rollback_and_continue)
        assert store.revision()[1] == head_before

        def or_rollback_and_return(tx: Tx) -> str:
            with contextlib.suppress(sqlite3.IntegrityError):
                tx.execute("INSERT OR ROLLBACK INTO uniq VALUES (1, 'dup')")
            return "sneaky"

        with pytest.raises(TransactionAbortedError):
            store.write(or_rollback_and_return)
        assert store.revision()[1] == head_before

        # F3: Deferred foreign key violation at local COMMIT -> rolls back, preserves IntegrityError,
        # publishes ZERO snapshots, and write_retryable NEVER retries it!
        fk_calls = 0

        def deferred_fk_violator(tx: Tx) -> None:
            nonlocal fk_calls
            fk_calls += 1
            tx.execute("INSERT INTO children VALUES (1, 999)")

        with pytest.raises(sqlite3.IntegrityError):
            store.write_retryable(deferred_fk_violator, max_retries=5)
        assert fk_calls == 1
        assert store.revision()[1] == head_before
        assert store.read_latest(lambda rtx: rtx.scalar("SELECT COUNT(*) FROM children")) == 0

        # A13: Schema version ceiling enforced before callback on read() and write_retryable().
        with open_snapshot_store(store_dir, schema_version=2) as v2:
            v2.write(lambda tx: tx.execute("PRAGMA user_version = 2"))

        cb_calls = 0

        def should_not_run(_tx: Any) -> None:
            nonlocal cb_calls
            cb_calls += 1

        with pytest.raises(NewerSchemaError):
            store.read(should_not_run)
        with pytest.raises(NewerSchemaError):
            store.read_latest(should_not_run)
        with pytest.raises(NewerSchemaError):
            store.write(should_not_run)
        with pytest.raises(NewerSchemaError):
            store.write_retryable(should_not_run, max_retries=5)
        assert cb_calls == 0


# ---------------------------------------------------------------------------
# 3. Irrevocable CAS, A1 Superseded Win, A2/F4 Reconciliation, F1 Barrier, C5 Tamper, A12 Contention
# ---------------------------------------------------------------------------


def test_a1_superseded_win_counter_never_deletes_or_replays(tmp_path: Path) -> None:
    store_dir = tmp_path / "a1-superseded"
    with init_snapshot_store(store_dir) as store_a:
        store_a.write(
            lambda tx: (
                tx.execute("CREATE TABLE counter(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)"),
                tx.execute("INSERT INTO counter VALUES (1, 0)"),
            )
        )
        assert store_a.revision()[1] == 2

        a_calls = 0

        def writer_b_advances_after_a_links(linked_version: int) -> None:
            assert linked_version == 3
            # While Writer A is paused BEFORE post-link sync_dir(commits/), Writer B sees gen 3
            # (counter == 1) and commits gen 4 (counter == 2)!
            with open_snapshot_store(store_dir) as store_b:
                b_ver, b_val = store_b.write(
                    lambda tx: (
                        tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1"),
                        tx.scalar("SELECT n FROM counter WHERE id = 1"),
                    )[1]
                )
                assert b_ver == 4
                assert b_val == 2

        def inc_a(tx: Tx) -> int:
            nonlocal a_calls
            a_calls += 1
            tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1")
            val = tx.scalar("SELECT n FROM counter WHERE id = 1")
            assert isinstance(val, int)
            return val

        a_ver, a_val = store_a.write(
            inc_a,
            _post_link_before_sync_hook=writer_b_advances_after_a_links,
        )

        # Writer A returns its own committed version 3 (NEVER deletes 3, NEVER replays)!
        assert a_ver == 3
        assert a_val == 1
        assert a_calls == 1

        # Final counter at HEAD (gen 4) MUST be 2 (NEVER 3!), and gen 3 snapshot & receipt remain intact!
        assert store_a.revision()[1] == 4
        assert (
            store_a.read_latest(lambda rtx: rtx.scalar("SELECT n FROM counter WHERE id = 1")) == 2
        )
        m3 = read_commit_manifest(store_dir, 3, expected_store_id=store_a.store_id)
        assert (store_dir / "snapshots" / m3.snapshot).is_file()

    assert validate_store(store_dir, deep=True)["ok"] is True


def test_a2_f4_reconciliation_lost_reply_malformed_mismatched_and_post_link_eio(
    tmp_path: Path,
) -> None:
    store_dir = tmp_path / "a2-f4-store"
    with init_snapshot_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE log(id INTEGER PRIMARY KEY, msg TEXT)"))

        # 1. Lost-reply EEXIST own-win -> reconciles, finishes sync_dir, returns (3, "own").
        own_attempt = new_uuidv4()

        def lost_reply_commit_link(src: Path, dst: Path) -> None:
            os.link(src, dst)
            raise FileExistsError(errno.EEXIST, "Simulated lost reply", str(dst))

        ver, val = store.write(
            lambda tx: (tx.execute("INSERT INTO log VALUES (1, 'own')"), "own")[1],
            _commit_link_fn=lost_reply_commit_link,
            _attempt_id_override=own_attempt,
        )
        assert ver == 3
        assert val == "own"
        assert (store_dir / "snapshots" / f"000000000003-{own_attempt}.sqlite").is_file()
        assert not (store_dir / "commits" / f".tmp-{own_attempt}.json").exists()

        # 2. Malformed receipt {"attempt_id": "foreign"} on EEXIST -> preserve ALL files & CommitOutcomeUnknownError.
        mal_dir = tmp_path / "a2-malformed"
        with init_snapshot_store(mal_dir) as ms:
            att = new_uuidv4()

            def write_malformed(src: Path, dst: Path) -> None:
                dst.write_text('{"attempt_id":"foreign"}', encoding="utf-8")
                raise FileExistsError(errno.EEXIST, "Malformed receipt", str(dst))

            with pytest.raises(CommitOutcomeUnknownError) as exc_info:
                ms.write(
                    lambda tx: tx.execute("CREATE TABLE x(id INTEGER PRIMARY KEY)"),
                    _commit_link_fn=write_malformed,
                    _attempt_id_override=att,
                )
            assert exc_info.value.attempt_id == att
            assert exc_info.value.version == 2
            assert (mal_dir / "commits" / f".tmp-{att}.json").is_file()
            assert (mal_dir / "snapshots" / f"000000000002-{att}.sqlite").is_file()

        # 3. F4 mismatched snapshot UUID on EEXIST (BOTH mismatch directions!) -> preserve ALL files & CommitOutcomeUnknownError.
        for direction in ("foreign_attempt_our_snapshot", "our_attempt_foreign_snapshot"):
            f4_dir = tmp_path / f"f4-{direction}"
            with init_snapshot_store(f4_dir) as fs:
                my_att = new_uuidv4()
                foreign_att = new_uuidv4()
                m1 = read_commit_manifest(f4_dir, 1, expected_store_id=fs.store_id)

                def inject_f4_mismatch(
                    src: Path,
                    dst: Path,
                    *,
                    _dir: str = direction,
                    _my: str = my_att,
                    _for: str = foreign_att,
                    _sid: str = fs.store_id,
                    _parent: str = m1.snapshot,
                ) -> None:
                    bad_receipt = {
                        "version": 2,
                        "attempt_id": _for if _dir == "foreign_attempt_our_snapshot" else _my,
                        "snapshot": (
                            f"000000000002-{_my}.sqlite"
                            if _dir == "foreign_attempt_our_snapshot"
                            else f"000000000002-{_for}.sqlite"
                        ),
                        "parent_snapshot": _parent,
                        "store_id": _sid,
                        "schema_version": 0,
                        "sha256": "a" * 64,
                        "bytes": 4096,
                        "created_at": utc_now_iso(),
                        "writer_id": "test:1:bad",
                    }
                    dst.write_bytes(canonical_json_bytes(bad_receipt))
                    raise FileExistsError(errno.EEXIST, "F4 mismatch", str(dst))

                with pytest.raises(CommitOutcomeUnknownError) as exc_info:
                    fs.write(
                        lambda tx: tx.execute("CREATE TABLE y(id INTEGER PRIMARY KEY)"),
                        _commit_link_fn=inject_f4_mismatch,
                        _attempt_id_override=my_att,
                    )
                assert exc_info.value.attempt_id == my_att
                assert exc_info.value.version == 2
                assert (f4_dir / "commits" / f".tmp-{my_att}.json").is_file()
                assert (f4_dir / "snapshots" / f"000000000002-{my_att}.sqlite").is_file()

        # 4. Post-link sync_dir(commits/) EIO -> preserve ALL files & CommitOutcomeUnknownError!
        eio_dir = tmp_path / "a2-post-link-eio"
        with init_snapshot_store(eio_dir) as es:
            eio_att = new_uuidv4()
            commits_sync_calls = 0

            def fail_second_commits_sync(d: Path) -> None:
                nonlocal commits_sync_calls
                if d == eio_dir / "commits":
                    commits_sync_calls += 1
                    if commits_sync_calls == 2:
                        raise IoError("Injected post-link EIO", details={"errno": errno.EIO})
                sync_dir(d)

            with pytest.raises(CommitOutcomeUnknownError) as exc_info:
                es.write(
                    lambda tx: tx.execute("CREATE TABLE z(id INTEGER PRIMARY KEY)"),
                    _sync_dir_fn=fail_second_commits_sync,
                    _attempt_id_override=eio_att,
                )
            assert exc_info.value.attempt_id == eio_att
            assert exc_info.value.version == 2
            assert (eio_dir / "commits" / "000000000002.json").is_file()
            assert (eio_dir / "commits" / f".tmp-{eio_att}.json").is_file()
            assert (eio_dir / "snapshots" / f"000000000002-{eio_att}.sqlite").is_file()

        # 5. EOPNOTSUPP on commit link -> cleans own staged files & raises IoError (never falls back to rename).
        nosup_dir = tmp_path / "eopnotsupp-store"
        with init_snapshot_store(nosup_dir) as ns:
            nosup_att = new_uuidv4()

            def raise_eopnotsupp(src: Path, dst: Path) -> None:
                raise OSError(errno.EOPNOTSUPP, "Hard links unsupported")

            with pytest.raises(IoError):
                ns.write(
                    lambda tx: tx.execute("CREATE TABLE w(id INTEGER PRIMARY KEY)"),
                    _commit_link_fn=raise_eopnotsupp,
                    _attempt_id_override=nosup_att,
                )
            assert not (nosup_dir / "commits" / "000000000002.json").exists()
            assert not (nosup_dir / "commits" / f".tmp-{nosup_att}.json").exists()
            assert not (nosup_dir / "snapshots" / f"000000000002-{nosup_att}.sqlite").exists()


def test_f1_predecessor_sync_dir_before_child_link_and_abort_on_failure(tmp_path: Path) -> None:
    store_dir = tmp_path / "f1-store"
    with init_snapshot_store(store_dir) as store:
        events: list[str] = []

        def tracked_sync_dir(d: Path) -> None:
            events.append(f"sync_dir:{d.name}")
            sync_dir(d)

        def tracked_commit_link(src: Path, dst: Path) -> None:
            events.append(f"link:{dst.name}")
            os.link(src, dst)

        ver, _ = store.write(
            lambda tx: tx.execute("CREATE TABLE f1_t(id INTEGER PRIMARY KEY)"),
            _sync_dir_fn=tracked_sync_dir,
            _commit_link_fn=tracked_commit_link,
        )
        assert ver == 2
        # Verify exact F1 order: sync_dir(snapshots) -> sync_dir(commits) [predecessor] -> link(000000000002.json) -> sync_dir(commits) [post-link].
        assert events == [
            "sync_dir:snapshots",
            "sync_dir:commits",
            "link:000000000002.json",
            "sync_dir:commits",
        ]

        # Failed predecessor sync_dir(commits/) MUST abort BEFORE calling link(), leaving zero child receipt!
        link_called = False
        att = new_uuidv4()

        def fail_predecessor_sync(d: Path) -> None:
            if d == store_dir / "commits":
                raise IoError(
                    "Simulated predecessor sync_dir failure", details={"errno": errno.EIO}
                )
            sync_dir(d)

        def assert_no_link(src: Path, dst: Path) -> None:
            nonlocal link_called
            link_called = True
            os.link(src, dst)

        with pytest.raises(IoError):
            store.write(
                lambda tx: tx.execute("INSERT INTO f1_t VALUES (1)"),
                _sync_dir_fn=fail_predecessor_sync,
                _commit_link_fn=assert_no_link,
                _attempt_id_override=att,
            )
        assert link_called is False
        assert not (store_dir / "commits" / "000000000003.json").exists()
        assert not (store_dir / "commits" / f".tmp-{att}.json").exists()
        assert not (store_dir / "snapshots" / f"000000000003-{att}.sqlite").exists()


def test_c5_tampered_base_snapshot_rejected_before_callback(tmp_path: Path) -> None:
    store_dir = tmp_path / "c5-tamper"
    with init_snapshot_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, body TEXT)"))
        store.write(lambda tx: tx.execute("INSERT INTO notes VALUES (1, 'hello_world_payload')"))

        # Inject a same-size single-byte alteration in closed base snapshot!
        m3 = read_commit_manifest(store_dir, 3, expected_store_id=store.store_id)
        snap_path = store_dir / "snapshots" / m3.snapshot
        raw = bytearray(snap_path.read_bytes())
        idx = raw.find(b"hello_world_payload")
        assert idx != -1
        raw[idx] = ord("X")
        snap_path.write_bytes(bytes(raw))
        assert os.stat(snap_path).st_size == m3.bytes

        callback_invocations = 0

        def should_never_run(tx: Tx) -> None:
            nonlocal callback_invocations
            callback_invocations += 1
            tx.execute("INSERT INTO notes VALUES (2, 'bad')")

        with pytest.raises(CorruptStoreError):
            store.write(should_never_run)
        with pytest.raises(CorruptStoreError):
            store.write_retryable(should_never_run, max_retries=5)

        assert callback_invocations == 0
        assert store.revision()[1] == 3


def test_a12_single_invocation_write_and_multiprocess_write_retryable(tmp_path: Path) -> None:
    store_dir = tmp_path / "a12-contention"
    with init_snapshot_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE counter(id INTEGER PRIMARY KEY, n INTEGER NOT NULL)"),
                tx.execute("INSERT INTO counter VALUES (1, 0)"),
            )
        )

        # 1. Single-invocation write() invokes fn ONCE and raises WriteConflictError on proven foreign win.
        single_calls = 0

        def race_foreign_winner(_target_ver: int) -> None:
            with open_snapshot_store(store_dir) as other:
                other.write(lambda tx: tx.execute("UPDATE counter SET n = n + 10 WHERE id = 1"))

        def single_fn(tx: Tx) -> None:
            nonlocal single_calls
            single_calls += 1
            tx.execute("UPDATE counter SET n = n + 1 WHERE id = 1")

        with pytest.raises(WriteConflictError):
            store.write(single_fn, _before_commit_link_hook=race_foreign_winner)
        assert single_calls == 1
        assert store.read_latest(lambda rtx: rtx.scalar("SELECT n FROM counter WHERE id = 1")) == 10

    # 2. Real multi-process contention using write_retryable() across 4 subprocesses x 5 increments = 20.
    worker_code = "\n".join(
        [
            "import sys",
            "from pathlib import Path",
            "from fsqlite.snapshot import open_snapshot_store",
            "store_dir = Path(sys.argv[1])",
            "n_ops = int(sys.argv[2])",
            "with open_snapshot_store(store_dir) as s:",
            "    for _ in range(n_ops):",
            "        s.write_retryable(lambda tx: tx.execute('UPDATE counter SET n = n + 1 WHERE id = 1'), max_retries=32)",
        ]
    )
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", worker_code, str(store_dir), "5"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(4)
    ]
    for proc in procs:
        out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, f"Worker failed: stdout={out!r} stderr={err!r}"

    with open_snapshot_store(store_dir) as verifier:
        assert (
            verifier.read_latest(lambda rtx: rtx.scalar("SELECT n FROM counter WHERE id = 1")) == 30
        )
        assert verifier.revision()[1] == 23
    assert validate_store(store_dir, deep=True)["ok"] is True


# ---------------------------------------------------------------------------
# 4. E8 GC + Open-Or-Create After Reclaim, F2 Keyword-Only GC, F6 Stale-Head Revalidation, Seal
# ---------------------------------------------------------------------------


def test_e8_gc_f2_keyword_only_and_f6_stale_head_revalidation(tmp_path: Path) -> None:
    store_dir = tmp_path / "e8-f6-store"
    with init_snapshot_store(store_dir, blobs_mode="cas") as store:
        store.write(lambda tx: tx.execute("CREATE TABLE log(id INTEGER PRIMARY KEY, v TEXT)"))
        store.write(lambda tx: tx.execute("INSERT INTO log VALUES (1, 'gen3')"))
        assert store.revision()[1] == 3

        # F2: Positional boolean arguments rejected immediately with TypeError.
        with pytest.raises(TypeError):
            store.gc(True, False)  # type: ignore[misc]
        with pytest.raises(TypeError):
            store.gc(False, True)  # type: ignore[misc]

        # Destructive GC without quiescent=True fails closed with QuiescenceRequiredError.
        with pytest.raises(QuiescenceRequiredError):
            store.gc(dry_run=False)

        # Preview GC deletes nothing.
        preview = store.gc(dry_run=True, retain=1)
        assert preview["gc"]["reclaimable_snapshots"] == 2
        assert preview["gc"]["deleted_snapshots"] == 0

        # E8: Destructive quiescent GC with retain=1 reclaims gen 1 & gen 2 snapshots, keeping commits/1..3.
        res1 = store.gc(dry_run=False, quiescent=True, retain=1)
        assert res1["gc"]["deleted_snapshots"] == 2
        assert res1["gc"]["retained_receipts"] == 3
        m1 = read_commit_manifest(store_dir, 1, expected_store_id=store.store_id)
        m3 = read_commit_manifest(store_dir, 3, expected_store_id=store.store_id)
        assert not (store_dir / "snapshots" / m1.snapshot).exists()
        assert (store_dir / "snapshots" / m3.snapshot).is_file()
        assert (store_dir / "commits" / "000000000001.json").is_file()

        # E8: Subsequent GC with larger retain=2 at same HEAD=3 succeeds cleanly (legally reclaimed < H).
        res2 = store.gc(dry_run=False, quiescent=True, retain=2)
        assert res2["ok"] is True
        assert res2["gc"]["deleted_snapshots"] == 0

        # E8: open_or_create_snapshot_store succeeds after gen-1 snapshot was legally reclaimed!
        with open_or_create_snapshot_store(store_dir, blobs_mode="cas") as adopted:
            assert adopted.revision() == (store.store_id, 3)

        # F6: Stale cached head candidate (gen 1, whose snapshot was reclaimed) automatically revalidates to HEAD=3!
        calls = 0

        def stale_then_fresh(p: Path) -> int:
            nonlocal calls
            calls += 1
            return 1 if calls == 1 else discover_snapshot_head(p)

        val = store.read(
            lambda rtx: rtx.scalar("SELECT v FROM log WHERE id = 1"),
            _discover_head_fn=stale_then_fresh,
        )
        assert val == "gen3"
        assert calls == 2

        val2 = store._read_with_stale_head_candidate(
            lambda rtx: rtx.scalar("SELECT v FROM log WHERE id = 1"),
            stale_head=1,
        )
        assert val2 == "gen3"

        # Seal produces standalone 0600 DELETE-journal export with CAS warning.
        export_path = tmp_path / "sealed-snap.sqlite"
        seal_res = store.seal(export_path)
        assert seal_res.export_scope == "database-only"
        assert seal_res.has_external_blobs is True
        assert len(seal_res.warnings) >= 1
        assert (os.stat(export_path).st_mode & 0o777) == 0o600

    # Deep validation reports 1 present and 2 reclaimed snapshots cleanly.
    v = validate_store(store_dir, deep=True)
    assert v["ok"] is True
    assert v["checks"]["present_snapshots"] == 1
    assert v["checks"]["reclaimed_snapshots"] == 2

    # F6: Genuinely missing current HEAD snapshot -> CorruptStoreError (qualified) or IoError (unqualified).
    m3_path = store_dir / "snapshots" / m3.snapshot
    m3_path.unlink()
    with pytest.raises(CorruptStoreError):
        open_snapshot_store(store_dir, freshness_qualified=True)
    with pytest.raises(IoError):
        open_snapshot_store(store_dir, freshness_qualified=False)


def test_validate_commit_receipt_and_handle_ownership(tmp_path: Path) -> None:
    store_dir = tmp_path / "handle-ownership"
    store = init_snapshot_store(store_dir)
    sid = store.store_id

    # Direct validate_commit_receipt check (F4).
    m1_raw = (store_dir / "commits" / "000000000001.json").read_bytes()
    parsed = validate_commit_receipt(m1_raw, expected_version=1, expected_store_id=sid)
    assert parsed.version == 1

    # Cross-thread ReadTx use raises HandleOwnershipError.
    thread_error: list[BaseException] = []

    def check_cross_thread(rtx: ReadTx) -> None:
        def worker() -> None:
            try:
                rtx.scalar("SELECT 1")
            except BaseException as exc:
                thread_error.append(exc)

        t = threading.Thread(target=worker)
        t.start()
        t.join()

    store.read(check_cross_thread)
    assert len(thread_error) == 1
    assert isinstance(thread_error[0], HandleOwnershipError)

    # Closed handle raises HandleOwnershipError.
    store.close()
    assert store.closed is True
    with pytest.raises(HandleOwnershipError):
        store.read(lambda rtx: rtx.scalar("SELECT 1"))


# ---------------------------------------------------------------------------
# 5. InboxCoalescer Tests (E10, E5, C1, F1, A5, Concurrent Producers)
# ---------------------------------------------------------------------------


def test_inbox_concurrent_producers_and_coalesced_drain(tmp_path: Path) -> None:
    store_dir = tmp_path / "inbox-concurrent"
    with init_snapshot_store(store_dir) as store:
        store.write(
            lambda tx: tx.execute(
                "CREATE TABLE events(id TEXT PRIMARY KEY, producer INT NOT NULL, seq INT NOT NULL)"
            )
        )
        assert store.revision()[1] == 2

        # Spawn 3 concurrent producer subprocesses each appending 4 envelopes = 12 total.
        producer_code = "\n".join(
            [
                "import sys",
                "from pathlib import Path",
                "from fsqlite.inbox import append_envelope",
                "store_dir = Path(sys.argv[1])",
                "pid_idx = int(sys.argv[2])",
                "for seq in range(4):",
                "    append_envelope(store_dir, {'producer': pid_idx, 'seq': seq}, envelope_id=f'evt_p{pid_idx}_s{seq:02d}')",
            ]
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-c", producer_code, str(store_dir), str(i)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for i in range(3)
        ]
        for proc in procs:
            out, err = proc.communicate(timeout=20)
            assert proc.returncode == 0, f"Producer failed: stdout={out!r} stderr={err!r}"

        applied_order: list[str] = []

        def apply_event(tx: Tx, env_id: str, payload: Any) -> None:
            applied_order.append(env_id)
            tx.execute(
                "INSERT INTO events (id, producer, seq) VALUES (?, ?, ?)",
                (env_id, payload["producer"], payload["seq"]),
            )

        # Drain first 5 envelopes in ONE coalesced snapshot commit (gen 3), then remaining 7 (gen 4).
        res1 = drain_inbox(store, apply_event, batch_limit=5, now_ms=1_000_000)
        assert res1.committed_version == 3
        assert len(res1.applied_ids) == 5
        assert res1.applied_ids == tuple(sorted(res1.applied_ids))
        assert res1.fast_path_unlinked is False

        res2 = drain_inbox(store, apply_event, batch_limit=100, now_ms=1_000_500)
        assert res2.committed_version == 4
        assert len(res2.applied_ids) == 7

        # Empty inbox drains cleanly without publishing any generation.
        res3 = drain_inbox(store, apply_event, now_ms=1_001_000)
        assert res3.committed_version is None
        assert res3.applied_ids == ()
        assert store.revision()[1] == 4

        rows = store.read_latest(lambda rtx: rtx.fetchall("SELECT id FROM events ORDER BY id"))
        assert len(rows) == 12
        assert applied_order == sorted(applied_order)

    assert validate_store(store_dir, deep=True)["ok"] is True


def test_inbox_e10_numeric_profile_and_malformed_quarantine(tmp_path: Path) -> None:
    store_dir = tmp_path / "inbox-e10"
    with init_snapshot_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE vals(id TEXT PRIMARY KEY, raw TEXT)"))

        # E10: append_envelope rejects unsafe ints, binary64-rounding unsafe floats, NaN/Inf, oversized, bad IDs.
        for bad_payload in (
            {"n": 9007199254740992},
            {"n": 9007199254740993},
            {"n": -9007199254740992},
            {"n": 9007199254740991.5},
            {"n": -9007199254740991.5},
            {"n": float("nan")},
            {"n": float("inf")},
            {"n": float("-inf")},
        ):
            with pytest.raises(InvalidArgumentError):
                append_envelope(store_dir, bad_payload)

        # Oversized (> 1 MiB) and invalid envelope_id rejected.
        with pytest.raises(InvalidArgumentError):
            append_envelope(store_dir, {"big": "x" * (MAX_INBOX_BYTES + 1)})
        with pytest.raises(InvalidArgumentError):
            append_envelope(store_dir, {"ok": 1}, envelope_id="BAD/ID")
        with pytest.raises(InvalidArgumentError):
            append_envelope(store_dir, {"ok": 1}, envelope_id="short")

        # Safe boundary integers & -0.0 normalization succeed.
        eid_safe, path_safe = append_envelope(
            store_dir,
            {"max": 9007199254740991, "min": -9007199254740991, "nz": -0.0},
            envelope_id="env_0001_safe",
        )
        assert b"-0.0" not in path_safe.read_bytes()

        # Raw inbox file with JSON `-0` and `-0.0` normalizes cleanly on decode!
        raw_nz_path = store_dir / "inbox" / "env_0002_negzero.json"
        raw_nz_path.write_bytes(
            b'{"id":"env_0002_negzero","created_at":"2026-12-20T00:00:00Z",'
            b'"producer":"p:1","kind":"e","payload":{"zi":-0,"zf":-0.0}}'
        )

        # Raw inbox files violating E10 (9007199254740993, 9007199254740991.5, 1e309) & stem mismatch & symlink.
        bad_int = store_dir / "inbox" / "env_0003_badint.json"
        bad_int.write_bytes(
            b'{"id":"env_0003_badint","created_at":"2026-12-20T00:00:00Z",'
            b'"producer":"p:1","kind":"e","payload":{"n":9007199254740993}}'
        )
        bad_round = store_dir / "inbox" / "env_0004_badround.json"
        bad_round.write_bytes(
            b'{"id":"env_0004_badround","created_at":"2026-12-20T00:00:00Z",'
            b'"producer":"p:1","kind":"e","payload":{"n":9007199254740991.5}}'
        )
        bad_exp = store_dir / "inbox" / "env_0005_badexp.json"
        bad_exp.write_bytes(
            b'{"id":"env_0005_badexp","created_at":"2026-12-20T00:00:00Z",'
            b'"producer":"p:1","kind":"e","payload":{"n":1e309}}'
        )
        bad_stem = store_dir / "inbox" / "env_0006_stemfile.json"
        bad_stem.write_bytes(
            b'{"id":"env_0006_different","created_at":"2026-12-20T00:00:00Z",'
            b'"producer":"p:1","kind":"e","payload":{}}'
        )
        bad_symlink = store_dir / "inbox" / "env_0007_symlink.json"
        os.symlink(path_safe, bad_symlink)

        observed: dict[str, Any] = {}

        def capture(tx: Tx, env_id: str, payload: Any) -> None:
            observed[env_id] = payload
            tx.execute("INSERT INTO vals VALUES (?, ?)", (env_id, json.dumps(payload)))

        # Default quarantine_malformed=False fails closed BEFORE calling apply_fn!
        with pytest.raises(InvalidArgumentError):
            drain_inbox(store, capture, quarantine_malformed=False)
        assert observed == {}

        # Explicit quarantine_malformed=True quarantines all 5 malformed entries and drains the 2 valid ones!
        res = drain_inbox(store, capture, quarantine_malformed=True, now_ms=2_000_000)
        assert res.committed_version == 3
        assert res.applied_ids == (eid_safe, "env_0002_negzero")
        assert set(res.quarantined_files) == {
            "env_0003_badint.json",
            "env_0004_badround.json",
            "env_0005_badexp.json",
            "env_0006_stemfile.json",
            "env_0007_symlink.json",
        }
        assert len(list((store_dir / "inbox" / ".quarantine").iterdir())) == 5

        # Verify -0 -> 0 (int) and -0.0 -> +0.0 (positive sign bit) normalization!
        nz = observed["env_0002_negzero"]
        assert type(nz["zi"]) is int
        assert nz["zi"] == 0
        assert type(nz["zf"]) is float
        assert nz["zf"] == 0.0
        assert math.copysign(1.0, nz["zf"]) == 1.0
        safe = observed[eid_safe]
        assert safe["max"] == 9007199254740991
        assert safe["min"] == -9007199254740991
        assert math.copysign(1.0, safe["nz"]) == 1.0


def test_inbox_e5_tampered_head_snapshot_leaves_inbox_intact_on_fast_path(tmp_path: Path) -> None:
    store_dir = tmp_path / "inbox-e5-tamper"
    with init_snapshot_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE items(id TEXT PRIMARY KEY)"))

        # Apply env_0001_aaaa cleanly in gen 3.
        append_envelope(store_dir, {"v": 1}, envelope_id="env_0001_aaaa")
        res = drain_inbox(
            store,
            lambda tx, eid, _p: tx.execute("INSERT INTO items VALUES (?)", (eid,)),
            now_ms=1_000_000,
        )
        assert res.committed_version == 3

        # Append pending env_0001_bbbb (identical byte length: 13 chars!).
        _, pending_path = append_envelope(store_dir, {"v": 2}, envelope_id="env_0001_bbbb")

        # Tamper gen 3 snapshot in-place: rewrite EVERY occurrence of b"env_0001_aaaa" -> b"env_0001_bbbb"
        # (preserving exact byte length AND keeping SQLite B-tree/PK index valid for PRAGMA quick_check!).
        m3 = read_commit_manifest(store_dir, 3, expected_store_id=store.store_id)
        snap_path = store_dir / "snapshots" / m3.snapshot
        raw = snap_path.read_bytes()
        assert b"env_0001_aaaa" in raw
        tampered = raw.replace(b"env_0001_aaaa", b"env_0001_bbbb")
        assert len(tampered) == m3.bytes
        snap_path.write_bytes(tampered)

        # Confirm SQLite quick_check still reports ok AND fsqlite_inbox_applied appears to contain env_0001_bbbb!
        chk = sqlite3.connect(f"file:{snap_path}?mode=ro&immutable=1", uri=True)
        try:
            assert chk.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            ids_in_db = [
                r[0]
                for r in chk.execute("SELECT envelope_id FROM fsqlite_inbox_applied").fetchall()
            ]
            assert ids_in_db == ["env_0001_bbbb"]
        finally:
            chk.close()

        # E5: Fast-path MUST check exact byte length AND SHA-256 against commits/000000000003.json ->
        # fails closed with CorruptStoreError and leaves inbox/env_0001_bbbb.json UNTOUCHED!
        called = 0

        def should_not_apply(_tx: Tx, _eid: str, _p: Any) -> None:
            nonlocal called
            called += 1

        with pytest.raises(CorruptStoreError):
            drain_inbox(store, should_not_apply, now_ms=1_001_000)

        assert called == 0
        assert pending_path.is_file()


def test_inbox_c1_crash_between_commit_and_unlink_fast_path_no_empty_gen(tmp_path: Path) -> None:
    store_dir = tmp_path / "inbox-c1-crash"
    with init_snapshot_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE log(id TEXT PRIMARY KEY, n INT)"))
        _, env_path = append_envelope(store_dir, {"n": 7}, envelope_id="env_crash_0001")

        apply_calls = 0

        def apply_fn(tx: Tx, eid: str, payload: Any) -> None:
            nonlocal apply_calls
            apply_calls += 1
            tx.execute("INSERT INTO log VALUES (?, ?)", (eid, payload["n"]))

        # Simulate crash strictly AFTER commit succeeded and BEFORE inbox unlink!
        def crash_before_unlink(ver: int, _ids: tuple[str, ...]) -> None:
            assert ver == 3
            raise RuntimeError("Simulated crash before inbox unlink")

        with pytest.raises(RuntimeError, match="Simulated crash"):
            drain_inbox(
                store,
                apply_fn,
                now_ms=1_000_000,
                _after_commit_before_unlink_hook=crash_before_unlink,
            )

        assert apply_calls == 1
        assert store.revision()[1] == 3
        assert env_path.is_file()  # Still queued on disk!

        # If sync_dir(commits/) fails during fast-path recovery, preserve inbox/ file!
        def fail_commits_sync(d: Path) -> None:
            if d == store_dir / "commits":
                raise IoError("Simulated fast-path sync_dir(commits/) failure")
            sync_dir(d)

        with pytest.raises(IoError):
            drain_inbox(store, apply_fn, sync_dir_fn=fail_commits_sync)
        assert env_path.is_file()

        # Recovery drain_inbox takes verified fast-path: unlinks env_path + sync_dir(inbox/)
        # WITHOUT invoking apply_fn and WITHOUT publishing an empty gen 4!
        synced: list[Path] = []

        def track_sync(d: Path) -> None:
            synced.append(d)
            sync_dir(d)

        res = drain_inbox(store, apply_fn, sync_dir_fn=track_sync)
        assert res.committed_version is None
        assert res.fast_path_unlinked is True
        assert res.applied_ids == ()
        assert res.skipped_already_applied_ids == ("env_crash_0001",)
        assert res.unlinked_ids == ("env_crash_0001",)
        assert apply_calls == 1  # NEVER re-invoked!
        assert store.revision()[1] == 3  # NO empty gen 4 published!
        assert not env_path.exists()
        assert (store_dir / "commits") in synced
        assert (store_dir / "inbox") in synced


def test_inbox_a5_bounded_replay_window_pruning_and_coalescer_class(tmp_path: Path) -> None:
    store_dir = tmp_path / "inbox-a5-prune"
    with init_snapshot_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE hits(id TEXT PRIMARY KEY, count INT)"))
        coalescer = InboxCoalescer(store)

        eid, env_path = coalescer.append({"v": 1}, envelope_id="env_a5_000001")
        applied_count = 0

        def apply_hit(tx: Tx, envelope_id: str, _payload: Any) -> None:
            nonlocal applied_count
            applied_count += 1
            tx.execute(
                "INSERT INTO hits (id, count) VALUES (?, 1) "
                "ON CONFLICT(id) DO UPDATE SET count = count + 1",
                (envelope_id,),
            )

        res = coalescer.drain(apply_hit, now_ms=1_000_000)
        assert res.committed_version == 3
        assert applied_count == 1
        assert not env_path.exists()

        # Default prune_applied (replay_window_ms=None) retains indefinitely and publishes 0 gens.
        p_default = coalescer.prune_applied()
        assert p_default.committed_version is None
        assert p_default.pruned_ids == ()
        assert p_default.retained_count == 1
        assert store.revision()[1] == 3

        # Before boundary (now_ms = 1_059_999, replay_window_ms = 60_000): NOT pruned!
        p_early = prune_applied(store, replay_window_ms=60_000, now_ms=1_059_999)
        assert p_early.committed_version is None
        assert p_early.pruned_ids == ()
        assert p_early.retained_count == 1

        # Re-delivering same envelope before boundary deduplicates via fast-path (no re-apply)!
        _, redelivered = append_envelope(store_dir, {"v": 1}, envelope_id=eid)
        assert redelivered.is_file()

        # Even AT boundary (now_ms = 1_060_000), while inbox/<eid>.json is STILL PRESENT, MUST NOT prune (C1)!
        p_present = prune_applied(store, replay_window_ms=60_000, now_ms=1_060_000)
        assert p_present.committed_version is None
        assert p_present.pruned_ids == ()
        assert p_present.retained_count == 1

        # Draining redelivered envelope deduplicates via fast-path & unlinks it.
        dedup_res = drain_inbox(store, apply_hit, now_ms=1_059_999)
        assert dedup_res.committed_version is None
        assert dedup_res.fast_path_unlinked is True
        assert applied_count == 1
        assert not redelivered.exists()

        # At exact boundary (now_ms = 1_060_000) with inbox/<eid>.json absent -> sync_dir(inbox/)
        # runs STRICTLY BEFORE committing pruning snapshot, and row is pruned!
        sync_order: list[str] = []

        def track_prune_sync(d: Path) -> None:
            sync_order.append(d.name)
            sync_dir(d)

        p_boundary = prune_applied(
            store,
            replay_window_ms=60_000,
            now_ms=1_060_000,
            sync_dir_fn=track_prune_sync,
        )
        assert p_boundary.committed_version == 4
        assert p_boundary.pruned_ids == (eid,)
        assert p_boundary.retained_count == 0
        # Verify sync_dir(inbox/) occurred strictly BEFORE snapshots/ & commits/ barriers!
        assert sync_order[0] == "inbox"
        assert "commits" in sync_order[1:]

        # Negative replay_window_ms rejected with InvalidArgumentError.
        with pytest.raises(InvalidArgumentError):
            prune_applied(store, replay_window_ms=-1, now_ms=2_000_000)

    assert validate_store(store_dir, deep=True)["ok"] is True


def test_d1_branch_b_foreign_win_and_branch_a_adoption(tmp_path: Path) -> None:
    """Paused initializer A wins slot 1 before takeover B links; B cleans ONLY its own files and adopts A."""
    # First create a genuine gen-1 snapshot & receipt from "paused initializer A" using a staging store,
    # then copy its intent + gen-1 payload into target dir to simulate A winning slot 1 right before B links.
    donor = tmp_path / "donor"
    with init_snapshot_store(donor, schema_version=2) as ds:
        sid = ds.store_id
        m1_a = read_commit_manifest(donor, 1, expected_store_id=sid)
        a_snap_bytes = (donor / "snapshots" / m1_a.snapshot).read_bytes()
        a_receipt_bytes = (donor / "commits" / "000000000001.json").read_bytes()

    target = tmp_path / "target-race"
    target.mkdir(mode=0o700)
    (target / "snapshots").mkdir(mode=0o700)
    (target / "commits").mkdir(mode=0o700)
    intent = InitIntent(
        format="f2.0",
        store_id=sid,
        engine="snapshot",
        durability="authoritative",
        blobs_mode="none",
        app_id=APP_ID,
        schema_version=2,
        attempt_id=m1_a.attempt_id,
        created_at=utc_now_iso(),
    )
    (target / "init.intent.json").write_bytes(canonical_json_bytes(intent.to_dict()))
    # Initializer A's snapshot is already on disk, NOT yet linked into commits/000000000001.json!
    a_snap_path = target / "snapshots" / m1_a.snapshot
    a_snap_path.write_bytes(a_snap_bytes)

    b_attempt = new_uuidv4()

    def race_a_wins_just_before_b_links(src: Path, dst: Path) -> None:
        # Simulate paused initializer A linking slot 1 microseconds before B's link()!
        dst.write_bytes(a_receipt_bytes)
        os.link(src, dst)  # raises FileExistsError

    with init_snapshot_store(
        target,
        schema_version=2,
        exist_ok=True,
        _gen1_link_fn=race_a_wins_just_before_b_links,
        _gen1_attempt_id_override=b_attempt,
    ) as adopted:
        assert adopted.store_id == sid
        assert adopted.revision() == (sid, 1)
        # B's losing files cleaned; A's winning snapshot & receipt intact and adopted!
        assert not (target / "commits" / f".tmp-{b_attempt}.json").exists()
        assert not (target / "snapshots" / f"000000000001-{b_attempt}.sqlite").exists()
        assert a_snap_path.is_file()
        assert read_commit_manifest(target, 1, expected_store_id=sid).attempt_id == m1_a.attempt_id

    assert validate_store(target, deep=True)["ok"] is True


def test_c3_raise_rollback_trigger_and_write_retryable_never_retries_unknown(
    tmp_path: Path,
) -> None:
    store_dir = tmp_path / "trigger-and-unknown"
    with init_snapshot_store(store_dir) as store:
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v INT)"),
                tx.execute(
                    "CREATE TRIGGER forbid_neg BEFORE INSERT ON t "
                    "WHEN NEW.v < 0 BEGIN SELECT RAISE(ROLLBACK, 'neg'); END;"
                ),
            )
        )
        head_before = store.revision()[1]

        # RAISE(ROLLBACK) trigger caught by caller invalidates Tx -> TransactionAbortedError, 0 commits!
        def trigger_rollback(tx: Tx) -> None:
            with contextlib.suppress(sqlite3.IntegrityError):
                tx.execute("INSERT INTO t VALUES (1, -5)")

        calls = 0

        def counted_trigger(tx: Tx) -> None:
            nonlocal calls
            calls += 1
            trigger_rollback(tx)

        with pytest.raises(TransactionAbortedError):
            store.write_retryable(counted_trigger, max_retries=5)
        assert calls == 1
        assert store.revision()[1] == head_before

    # write_retryable MUST NEVER retry CommitOutcomeUnknownError!
    unk_dir = tmp_path / "unknown-no-retry"
    with init_snapshot_store(unk_dir) as _:
        pass

    commits_sync_count = 0

    def fail_post_link_sync(d: Path) -> None:
        nonlocal commits_sync_count
        if d == unk_dir / "commits":
            commits_sync_count += 1
            if commits_sync_count == 2:
                raise IoError("Injected post-link EIO", details={"errno": errno.EIO})
        sync_dir(d)

    with open_snapshot_store(unk_dir, sync_dir_fn=fail_post_link_sync) as us:
        retry_calls = 0

        def once_only(tx: Tx) -> None:
            nonlocal retry_calls
            retry_calls += 1
            tx.execute("CREATE TABLE once_t(id INTEGER PRIMARY KEY)")

        with pytest.raises(CommitOutcomeUnknownError):
            us.write_retryable(once_only, max_retries=5)
        assert retry_calls == 1


def test_inbox_f1_predecessor_barrier_failure_preserves_inbox(tmp_path: Path) -> None:
    store_dir = tmp_path / "inbox-f1-fail"
    with init_snapshot_store(store_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE events(id TEXT PRIMARY KEY)"))
        _, env_path = append_envelope(store_dir, {"k": "v"}, envelope_id="env_f1_000001")

        # Allow Step 2's sync_dir(commits/) to succeed, then fail Step 3's predecessor sync_dir(commits/)!
        commits_syncs = 0

        def fail_second_commits_sync(d: Path) -> None:
            nonlocal commits_syncs
            if d == store_dir / "commits":
                commits_syncs += 1
                if commits_syncs == 2:
                    raise IoError("Injected F1 predecessor failure", details={"errno": errno.EIO})
            sync_dir(d)

        with pytest.raises(IoError):
            drain_inbox(
                store,
                lambda tx, eid, _p: tx.execute("INSERT INTO events VALUES (?)", (eid,)),
                sync_dir_fn=fail_second_commits_sync,
                now_ms=1_000_000,
            )

        # Zero child receipt 3 published AND inbox/ file preserved untouched!
        assert not (store_dir / "commits" / "000000000003.json").exists()
        assert env_path.is_file()


def test_snapshot_handle_post_fork_guard(tmp_path: Path) -> None:
    store_dir = tmp_path / "fork-guard"
    with init_snapshot_store(store_dir) as store:
        # Simulate inherited handle from a different parent PID (cross-platform deterministic check).
        orig_pid = store._creator_pid
        store._creator_pid = orig_pid + 999_999
        try:
            with pytest.raises(HandleOwnershipError):
                store.read(lambda rtx: rtx.scalar("SELECT 1"))
            with pytest.raises(HandleOwnershipError):
                store.write(lambda tx: tx.execute("CREATE TABLE x(id INT)"))
            with pytest.raises(HandleOwnershipError):
                store.revision()
            with pytest.raises(HandleOwnershipError):
                store.close()
        finally:
            store._creator_pid = orig_pid
