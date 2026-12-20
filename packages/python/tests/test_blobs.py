"""Comprehensive tests for Phase 2B Hybrid Blobs: CacheBlobs, CasBlobs, and ProjectionManifest.

Covers:
- ``CacheBlobs`` key/shard regex validation, atomic overwrite, durability mode, and ``O_NOFOLLOW``
  symlink rejection.
- ``CasBlobs`` ``E12`` enforcement, transactional ``fsqlite_blob_refs`` registration, ``A6``
  ``EEXIST`` deduplication durability (``sync_file`` + ``sync_dir(shard)`` + ``sync_dir(blobs/cas)``),
  ``A5``/``F9`` ``blobs/.tmp-<uuid>`` retention until post-commit, corrupt dedup rejection,
  ``seal()`` warning (``A10``), and end-to-end quiescent ``gc_store()`` integration.
- ``ProjectionManifest`` lossless ``uint64`` big-endian ``dev``/``ino`` + exact ``int64`` SQLite
  round-trips (``F8``), mid-read file replacement stability retries (``A27``), delayed-rescan
  ``racy == 1`` unconditional re-hashing (``C16``), verified pre-read source-clock lower bound
  refuting future-dated neighbor ``mtime``s and store-vs-source clock offsets (``F7``),
  timestamp-preserving ``rename()`` and in-place restore detection via ``ino``/``ctime_ns`` (``E9``),
  deletions, and symlink/traversal rejection.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest

from fsqlite.blobs import (
    INT64_MAX,
    INT64_MIN,
    UINT64_MAX,
    CacheBlobs,
    CasBlobs,
    ManifestEntry,
    ProjectionManifest,
    _encode_stat_identity,
    decode_u64_be,
    derive_cache_shard,
    encode_u64_be,
    normalize_rel_path,
)
from fsqlite.durability import sync_dir, sync_fd, sync_file
from fsqlite.errors import (
    CorruptStoreError,
    InvalidArgumentError,
    InvalidDescriptorError,
    IoError,
    QuiescenceRequiredError,
    WriteConflictError,
)
from fsqlite.gc import gc_store
from fsqlite.json_strict import APP_ID, FORMAT_VERSION, new_uuidv4, utc_now_iso
from fsqlite.recognize import validate_store
from fsqlite.wal import Tx, init_wal_store, open_wal_store

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _permission_bits_enforced(tmp_path: Path) -> bool:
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


class _SyncTracker:
    """Records exact durability barrier calls in order while delegating to real OS syncs."""

    def __init__(
        self,
        *,
        fail_on: tuple[str, Path] | None = None,
    ) -> None:
        self.events: list[tuple[str, Any]] = []
        self._fail_on = fail_on

    def track_sync_fd(self, fd: int) -> None:
        self.events.append(("sync_fd", fd))
        sync_fd(fd)

    def track_sync_file(self, path: Path) -> None:
        resolved = Path(path)
        self.events.append(("sync_file", resolved))
        if self._fail_on == ("sync_file", resolved):
            raise IoError(f"Injected sync_file failure on {resolved}")
        sync_file(resolved)

    def track_sync_dir(self, path: Path) -> None:
        resolved = Path(path)
        self.events.append(("sync_dir", resolved))
        if self._fail_on == ("sync_dir", resolved):
            raise IoError(f"Injected sync_dir failure on {resolved}")
        sync_dir(resolved)


# ===========================================================================
# 1. CacheBlobs Tests
# ===========================================================================


def test_cache_blobs_key_and_shard_validation(tmp_path: Path) -> None:
    cache = CacheBlobs(tmp_path)

    # Valid keys including length 1, punctuation, and max length 200.
    valid_keys = ["a", "0", "item_1-2.json", "a" * 200, "z9.0_a-b"]
    for key in valid_keys:
        p = cache.path_for(key)
        expected_shard = hashlib.sha256(key.encode("utf-8")).hexdigest()[:2]
        assert derive_cache_shard(key) == expected_shard
        assert p == tmp_path / "blobs" / "cache" / expected_shard / key

    # Explicit valid shards.
    for shard in ("00", "ff", "a9", "5c"):
        assert cache.path_for("valid-key", shard=shard) == (
            tmp_path / "blobs" / "cache" / shard / "valid-key"
        )

    # Invalid keys MUST be rejected with InvalidArgumentError.
    invalid_keys = [
        "",
        ".",
        "..",
        ".hidden",
        ".tmp-1234",
        "a..b",
        "foo..",
        "..foo",
        "a/b",
        "/abc",
        "a\\b",
        "ABC",
        "Foo",
        "keyA",
        "a" * 201,
        "abc\n",
        "abc\x00def",
        "hello world",
        "_leading-underscore",
        "-leading-dash",
    ]
    for bad_key in invalid_keys:
        with pytest.raises(InvalidArgumentError):
            cache.path_for(bad_key)
        with pytest.raises(InvalidArgumentError):
            cache.put(bad_key, b"data")
        with pytest.raises(InvalidArgumentError):
            cache.get(bad_key)

    # Invalid shards MUST be rejected with InvalidArgumentError.
    invalid_shards = ["", "a", "abc", "FF", "0G", "0g", "../", "00\n", "0/"]
    for bad_shard in invalid_shards:
        with pytest.raises(InvalidArgumentError):
            cache.path_for("good-key", shard=bad_shard)
        with pytest.raises(InvalidArgumentError):
            cache.put("good-key", b"data", shard=bad_shard)


def test_cache_blobs_put_get_overwrite_delete_and_modes(tmp_path: Path) -> None:
    tracker = _SyncTracker()
    cache = CacheBlobs(
        tmp_path,
        sync_fd_fn=tracker.track_sync_fd,
        sync_dir_fn=tracker.track_sync_dir,
    )

    # Cache misses return None / False.
    assert cache.get("missing-item") is None
    assert cache.exists("missing-item") is False
    assert cache.delete("missing-item") is False

    # Fast cache mode (durable=False default): zero sync barriers.
    p1 = cache.put("doc-1.bin", b"version-1")
    assert p1.exists()
    assert (os.stat(p1).st_mode & 0o777) == 0o600
    assert (os.stat(tmp_path / "blobs").st_mode & 0o777) == 0o700
    assert (os.stat(tmp_path / "blobs" / "cache").st_mode & 0o777) == 0o700
    assert cache.exists("doc-1.bin") is True
    assert cache.get("doc-1.bin") == b"version-1"
    assert tracker.events == []

    # Atomic overwrite replaces content cleanly with zero leftover .tmp-* files.
    p2 = cache.put("doc-1.bin", b"version-2-longer")
    assert p2 == p1
    assert cache.get("doc-1.bin") == b"version-2-longer"
    assert not any(name.startswith(".tmp-") for name in os.listdir(tmp_path / "blobs"))

    # Durable mode executes sync_fd and sync_dir.
    cache.put("doc-durable", b"persisted", shard="ab", durable=True)
    assert any(ev[0] == "sync_fd" for ev in tracker.events)
    assert ("sync_dir", tmp_path / "blobs" / "cache" / "ab") in tracker.events
    assert cache.get("doc-durable", shard="ab") == b"persisted"

    # Delete removes existing file and returns False on second delete.
    assert cache.delete("doc-1.bin") is True
    assert cache.exists("doc-1.bin") is False
    assert cache.get("doc-1.bin") is None
    assert cache.delete("doc-1.bin") is False


def test_cache_blobs_rejects_symlinks_with_o_nofollow(tmp_path: Path) -> None:
    cache = CacheBlobs(tmp_path)
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"top-secret")

    target = cache.path_for("evil-link", shard="aa")
    target.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(secret, target)

    # O_NOFOLLOW MUST reject symlink on get() and delete(); exists() returns False.
    with pytest.raises(CorruptStoreError):
        cache.get("evil-link", shard="aa")
    with pytest.raises(CorruptStoreError):
        cache.delete("evil-link", shard="aa")
    assert cache.exists("evil-link", shard="aa") is False
    assert secret.read_bytes() == b"top-secret"

    # Symlinked shard directory MUST also be rejected.
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / "escape").write_bytes(b"leaked")
    bad_shard = tmp_path / "blobs" / "cache" / "bb"
    os.symlink(outside_dir, bad_shard)

    with pytest.raises(CorruptStoreError):
        cache.get("escape", shard="bb")
    with pytest.raises(CorruptStoreError):
        cache.put("escape", b"overwrite", shard="bb")


# ===========================================================================
# 2. CasBlobs Tests
# ===========================================================================


def test_cas_blobs_e12_mode_and_durability_enforcement(tmp_path: Path) -> None:
    # E12: init_wal_store refuses durability="cache" + blobs_mode="cas" before touching disk.
    forbidden = tmp_path / "cache-cas"
    with pytest.raises(InvalidArgumentError):
        init_wal_store(forbidden, durability="cache", blobs_mode="cas")
    assert not forbidden.exists()

    # E12: forged fsqlite.json with durability="cache" + blobs_mode="cas" fails with InvalidDescriptorError.
    forged = tmp_path / "forged-cache-cas"
    forged.mkdir()
    forged_desc = {
        "format": FORMAT_VERSION,
        "store_id": new_uuidv4(),
        "engine": "wal",
        "durability": "cache",
        "blobs_mode": "cas",
        "app_id": APP_ID,
        "created_at": utc_now_iso(),
    }
    (forged / "fsqlite.json").write_text(json.dumps(forged_desc), encoding="utf-8")
    with pytest.raises(InvalidDescriptorError):
        CasBlobs(forged)

    # Stores with blobs_mode != "cas" MUST be rejected by CasBlobs.
    for mode, dur in (
        ("none", "authoritative"),
        ("cache", "cache"),
        ("projection", "authoritative"),
    ):
        sdir = tmp_path / f"store-{mode}-{dur}"
        with init_wal_store(sdir, durability=dur, blobs_mode=mode):
            pass
        with pytest.raises(InvalidArgumentError):
            CasBlobs(sdir)


def test_cas_blobs_register_column_and_validation(tmp_path: Path) -> None:
    store_dir = tmp_path / "cas-reg"
    with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas") as store:
        cas = CasBlobs(store_dir)

        def _setup(tx: Tx) -> None:
            tx.execute(
                "CREATE TABLE assets ("
                "id INTEGER PRIMARY KEY, "
                "required_hash TEXT NOT NULL, "
                "optional_hash TEXT"
                ");"
            )
            cas.register_column(tx, "assets", "required_hash")
            cas.register_column(tx, "assets", "optional_hash")
            # Re-registering idempotently succeeds.
            cas.register_column(tx, "assets", "optional_hash", nullable=True)

        store.write(_setup)

        rows = store.read(
            lambda rtx: rtx.fetchall(
                "SELECT registry_version, table_name, column_name, nullable "
                "FROM fsqlite_blob_refs ORDER BY column_name;"
            )
        )
        assert rows == [
            (1, "assets", "optional_hash", 1),
            (1, "assets", "required_hash", 0),
        ]

        # Reject invalid SQL identifiers, reserved internal tables, and missing tables/columns.
        for bad_tbl, bad_col in (
            ("assets; DROP TABLE assets", "required_hash"),
            ("assets", "col; --"),
            ("1bad", "required_hash"),
            ("", "required_hash"),
            ("fsqlite_blob_refs", "table_name"),
            ("sqlite_master", "name"),
            ("missing_table", "required_hash"),
            ("assets", "missing_column"),
        ):
            with pytest.raises(InvalidArgumentError):
                store.write(lambda tx, t=bad_tbl, c=bad_col: cas.register_column(tx, t, c))

        # Unregister removes the column cleanly.
        assert store.write(lambda tx: cas.unregister_column(tx, "assets", "optional_hash")) is True
        assert store.write(lambda tx: cas.unregister_column(tx, "assets", "optional_hash")) is False


def test_cas_blobs_put_and_commit_retains_tmp_until_after_sqlite_commit(tmp_path: Path) -> None:
    """A5 / F9: blobs/.tmp-<uuid> MUST remain on disk during SQLite commit and unlink strictly after."""
    store_dir = tmp_path / "cas-commit"
    tracker = _SyncTracker()

    with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas") as store:
        cas = CasBlobs(
            store_dir,
            sync_fd_fn=tracker.track_sync_fd,
            sync_file_fn=tracker.track_sync_file,
            sync_dir_fn=tracker.track_sync_dir,
        )
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE files (id INTEGER PRIMARY KEY, sha TEXT NOT NULL);"),
                cas.register_column(tx, "files", "sha"),
            )
        )

        payload = b"authoritative-cas-payload-A5"
        expected_hash = hashlib.sha256(payload).hexdigest()
        observed_during_tx: dict[str, Any] = {}

        def _commit(tx: Tx, digest: str) -> int:
            blobs_entries = os.listdir(store_dir / "blobs")
            tmp_files = [n for n in blobs_entries if n.startswith(".tmp-")]
            observed_during_tx["tmp_files"] = tmp_files
            observed_during_tx["blob_exists"] = cas.exists(digest)
            observed_during_tx["blob_bytes"] = cas.get(digest)
            tx.execute("INSERT INTO files (id, sha) VALUES (1, ?);", (digest,))
            return 42

        sha, ret = cas.put_and_commit(store, payload, _commit)
        assert sha == expected_hash
        assert ret == 42

        # During commit_fn: .tmp-<uuid> was retained AND CAS target was already durably readable.
        assert len(observed_during_tx["tmp_files"]) == 1
        assert observed_during_tx["blob_exists"] is True
        assert observed_during_tx["blob_bytes"] == payload

        # Strictly AFTER commit succeeded: .tmp-<uuid> has been unlinked.
        assert not [n for n in os.listdir(store_dir / "blobs") if n.startswith(".tmp-")]

        # Verify durability barrier sequence on new-link path: sync_fd -> sync_dir(shard) -> sync_dir(blobs/cas).
        shard_dir = store_dir / "blobs" / "cas" / expected_hash[:2]
        cas_dir = store_dir / "blobs" / "cas"
        dir_syncs = [p for kind, p in tracker.events if kind == "sync_dir"]
        assert shard_dir in dir_syncs
        assert cas_dir in dir_syncs
        # Final two directory syncs MUST be shard_dir followed by cas_dir.
        assert dir_syncs[-2:] == [shard_dir, cas_dir]
        assert any(kind == "sync_fd" for kind, _ in tracker.events)

        # Verify seal() warns about external CAS blobs (A10).
        sealed_dest = tmp_path / "sealed-cas.sqlite"
        seal_res = store.seal(sealed_dest)
        assert seal_res.export_scope == "database-only"
        assert seal_res.has_external_blobs is True
        assert len(seal_res.warnings) >= 1


def test_cas_blobs_eexist_dedup_executes_full_a6_durability_barriers(tmp_path: Path) -> None:
    """A6: On EEXIST dedup (W1 crashed before sync_dir), W2 MUST verify hash AND call
    sync_file(target) + sync_dir(shard) + sync_dir(blobs/cas) while retaining .tmp-<uuid>."""
    store_dir = tmp_path / "cas-dedup-a6"
    with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas") as store:
        payload = b"dedup-race-payload-A6"
        digest = hashlib.sha256(payload).hexdigest()
        cas_dir = store_dir / "blobs" / "cas"
        shard_dir = cas_dir / digest[:2]
        target_path = shard_dir / digest

        # Simulate W1 creating shard + linking target and crashing BEFORE any sync_dir / sync_file!
        shard_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        target_path.write_bytes(payload)
        os.chmod(target_path, 0o600)

        tracker = _SyncTracker()
        cas_w2 = CasBlobs(
            store_dir,
            sync_fd_fn=tracker.track_sync_fd,
            sync_file_fn=tracker.track_sync_file,
            sync_dir_fn=tracker.track_sync_dir,
        )

        staged = cas_w2.put_staged(payload)
        assert staged.sha256 == digest
        assert staged.deduplicated is True
        assert staged.path == target_path
        # A5/F9: blobs/.tmp-<uuid> MUST be retained until cleanup_temp() after Step 3 commit!
        assert staged.tmp_path.exists()
        assert staged.tmp_path.parent == store_dir / "blobs"
        assert staged.tmp_path.name.startswith(".tmp-")

        # Verify exact A6 barrier order on EEXIST: sync_fd (staging) -> sync_file(target) -> sync_dir(shard) -> sync_dir(blobs/cas).
        kinds_and_paths = [(k, v if isinstance(v, Path) else "fd") for k, v in tracker.events]
        assert kinds_and_paths == [
            ("sync_fd", "fd"),
            ("sync_file", target_path),
            ("sync_dir", shard_dir),
            ("sync_dir", cas_dir),
        ]

        # Cleanup after Step 3 commit removes retained temp file.
        assert staged.cleanup_temp() is True
        assert not staged.tmp_path.exists()
        assert staged.cleanup_temp() is False

        # Ensure store stays healthy.
        assert store.blobs_mode == "cas"


def test_cas_blobs_preserves_tmp_on_failed_durability_barrier_f9(tmp_path: Path) -> None:
    """F9: Failed durability barrier on link or dedup MUST preserve blobs/.tmp-<uuid> as evidence."""
    store_dir = tmp_path / "cas-f9-barrier"
    with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas"):
        payload = b"barrier-failure-evidence"
        digest = hashlib.sha256(payload).hexdigest()
        shard_dir = store_dir / "blobs" / "cas" / digest[:2]
        target_path = shard_dir / digest

        # 1. Fail sync_dir(shard) on new-link path -> .tmp-<uuid> preserved!
        tracker1 = _SyncTracker(fail_on=("sync_dir", shard_dir))
        cas1 = CasBlobs(
            store_dir,
            sync_fd_fn=tracker1.track_sync_fd,
            sync_file_fn=tracker1.track_sync_file,
            sync_dir_fn=tracker1.track_sync_dir,
        )
        with pytest.raises(IoError):
            cas1.put_staged(payload)
        tmp_after_link_fail = [n for n in os.listdir(store_dir / "blobs") if n.startswith(".tmp-")]
        assert len(tmp_after_link_fail) == 1

        # 2. Fail sync_file(target) on EEXIST dedup path -> second .tmp-<uuid> also preserved!
        tracker2 = _SyncTracker(fail_on=("sync_file", target_path))
        cas2 = CasBlobs(
            store_dir,
            sync_fd_fn=tracker2.track_sync_fd,
            sync_file_fn=tracker2.track_sync_file,
            sync_dir_fn=tracker2.track_sync_dir,
        )
        with pytest.raises(IoError):
            cas2.put_staged(payload)
        tmp_after_dedup_fail = [n for n in os.listdir(store_dir / "blobs") if n.startswith(".tmp-")]
        assert len(tmp_after_dedup_fail) == 2

        # 3. Deterministic link EOPNOTSUPP cleans up own temp; ambiguous EIO preserves own temp (F9).
        def _raise_eopnotsupp(_src: Path, _dst: Path) -> None:
            raise OSError(errno.EOPNOTSUPP, "Hard links not supported")

        def _raise_eio(_src: Path, _dst: Path) -> None:
            raise OSError(errno.EIO, "Ambiguous I/O error")

        cas_unsup = CasBlobs(store_dir, link_fn=_raise_eopnotsupp)
        with pytest.raises(IoError):
            cas_unsup.put_staged(b"link-eopnotsupp")
        assert len([n for n in os.listdir(store_dir / "blobs") if n.startswith(".tmp-")]) == 2

        cas_eio = CasBlobs(store_dir, link_fn=_raise_eio)
        with pytest.raises(IoError):
            cas_eio.put_staged(b"link-ambiguous-eio")
        assert len([n for n in os.listdir(store_dir / "blobs") if n.startswith(".tmp-")]) == 3


def test_cas_blobs_put_and_commit_failure_modes_and_dir_recreation(tmp_path: Path) -> None:
    """Verify put_and_commit cleans temp on callback error, preserves temp on IoError,
    rejects mismatched store, and recreates missing blobs/ directory chain."""
    store_dir = tmp_path / "cas-commit-failures"
    other_dir = tmp_path / "other-store"

    with (
        init_wal_store(store_dir, durability="authoritative", blobs_mode="cas") as store,
        init_wal_store(other_dir, durability="authoritative", blobs_mode="cas") as other_store,
    ):
        # Remove pre-created blobs/ subtree to verify writer recreates & syncs parent dirs.
        shutil.rmtree(store_dir / "blobs")
        tracker = _SyncTracker()
        cas = CasBlobs(
            store_dir,
            sync_fd_fn=tracker.track_sync_fd,
            sync_file_fn=tracker.track_sync_file,
            sync_dir_fn=tracker.track_sync_dir,
        )

        # Mismatched store_id rejected before staging any files.
        with pytest.raises(InvalidArgumentError):
            cas.put_and_commit(other_store, b"wrong-store", lambda _tx, _h: None)
        assert not (store_dir / "blobs").exists()

        # Callback raising non-durability error: SQLite rolls back AND own .tmp-<uuid> is cleaned up.
        store.write(lambda tx: tx.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, h TEXT);"))

        def _fail_cb(tx: Tx, h: str) -> None:
            tx.execute("INSERT INTO items (id, h) VALUES (1, ?);", (h,))
            raise RuntimeError("boom-in-callback")

        with pytest.raises(RuntimeError, match="boom-in-callback"):
            cas.put_and_commit(store, b"rolled-back-tx", _fail_cb)

        assert (store_dir / "blobs").is_dir()
        assert (store_dir / "blobs" / ".trash").is_dir()
        assert (store_dir / "blobs" / "cas").is_dir()
        assert ("sync_dir", store_dir) in tracker.events
        assert ("sync_dir", store_dir / "blobs") in tracker.events
        assert not [n for n in os.listdir(store_dir / "blobs") if n.startswith(".tmp-")]
        assert store.read(lambda rtx: rtx.fetchall("SELECT * FROM items;")) == []

        # Indeterminate IoError from commit_fn preserves .tmp-<uuid> as crash evidence (F9).
        def _fail_io(_tx: Tx, _h: str) -> None:
            raise IoError("simulated-commit-io-failure")

        with pytest.raises(IoError, match="simulated-commit-io-failure"):
            cas.put_and_commit(store, b"indeterminate-io", _fail_io)
        assert len([n for n in os.listdir(store_dir / "blobs") if n.startswith(".tmp-")]) == 1

        # bump_revision=False keeps revision unchanged while committing cleanly.
        _, rev_before, _ = store.revision()
        h_ok, _ = cas.put_and_commit(
            store,
            b"no-rev-bump",
            lambda tx, h: tx.execute("INSERT INTO items (id, h) VALUES (2, ?);", (h,)),
            bump_revision=False,
        )
        _, rev_after, _ = store.revision()
        assert rev_after == rev_before
        assert store.read(lambda rtx: rtx.scalar("SELECT h FROM items WHERE id = 2;")) == h_ok


def test_cas_blobs_rejects_corrupt_existing_target_on_dedup_and_get(tmp_path: Path) -> None:
    store_dir = tmp_path / "cas-corrupt"
    with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas"):
        cas = CasBlobs(store_dir)

        # Case 1: Same-length corrupt bytes at target path -> EEXIST dedup fails closed, never overwrites.
        payload = b"expected-bytes-1234"
        corrupt = b"TAMPERED-bytes-1234"
        assert len(payload) == len(corrupt)
        digest = hashlib.sha256(payload).hexdigest()
        target = cas.path_for(digest)
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target.write_bytes(corrupt)

        with pytest.raises(CorruptStoreError):
            cas.put_staged(payload)
        assert target.read_bytes() == corrupt  # Never silently overwritten!

        # get(verify=True) rejects corrupt bytes; verify=False returns raw bytes.
        with pytest.raises(CorruptStoreError):
            cas.get(digest, verify=True)
        assert cas.get(digest, verify=False) == corrupt

        # Case 2: Symlink at target path -> rejected on both dedup and get via O_NOFOLLOW.
        payload2 = b"symlink-target-payload"
        digest2 = hashlib.sha256(payload2).hexdigest()
        target2 = cas.path_for(digest2)
        target2.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        decoy = tmp_path / "decoy.bin"
        decoy.write_bytes(payload2)
        os.symlink(decoy, target2)

        assert cas.exists(digest2) is False
        with pytest.raises(CorruptStoreError):
            cas.put_staged(payload2)
        with pytest.raises(CorruptStoreError):
            cas.get(digest2)

        # Case 3: Missing blob raises FileNotFoundError; invalid sha256 raises InvalidArgumentError.
        missing_hash = "0" * 64
        assert cas.exists(missing_hash) is False
        with pytest.raises(FileNotFoundError):
            cas.get(missing_hash)
        with pytest.raises(InvalidArgumentError):
            cas.get("not-a-sha256")


def test_cas_blobs_end_to_end_quiescent_gc_and_corrupt_registry_guard(tmp_path: Path) -> None:
    """End-to-end gc_store(dry_run=False, quiescent=True): preserves live blob, sweeps orphan
    and abandoned .tmp-*, and fails with zero deletions on bad fsqlite_blob_refs."""
    store_dir = tmp_path / "cas-gc-e2e"
    live_payload = b"live-referenced-blob"
    orphan_payload = b"orphan-unreferenced-blob"

    with init_wal_store(store_dir, durability="authoritative", blobs_mode="cas") as store:
        cas = CasBlobs(store_dir)
        store.write(
            lambda tx: (
                tx.execute("CREATE TABLE docs (id INTEGER PRIMARY KEY, blob_sha TEXT NOT NULL);"),
                cas.register_column(tx, "docs", "blob_sha"),
            )
        )
        live_hash, _ = cas.put_and_commit(
            store,
            live_payload,
            lambda tx, h: tx.execute("INSERT INTO docs (id, blob_sha) VALUES (1, ?);", (h,)),
        )
        orphan_staged = cas.put_staged(orphan_payload)
        orphan_hash = orphan_staged.sha256
        # Leave orphan_staged.tmp_path intact to verify quiescent GC also sweeps abandoned blobs/.tmp-*.

    # Quiescent GC gate checks.
    with pytest.raises(QuiescenceRequiredError):
        gc_store(store_dir, dry_run=False, quiescent=False)
    assert cas.exists(live_hash)
    assert cas.exists(orphan_hash)

    # Dry run previews without deleting.
    preview = gc_store(store_dir, dry_run=True)
    assert preview["ok"] is True
    assert preview["gc"]["reclaimable_blobs"] == 1
    assert preview["gc"]["deleted_blobs"] == 0
    assert cas.exists(orphan_hash)

    # Destructive quiescent GC preserves live blob and sweeps orphan + abandoned .tmp-*.
    applied = gc_store(store_dir, dry_run=False, quiescent=True)
    assert applied["ok"] is True
    assert applied["gc"]["deleted_blobs"] == 1
    assert applied["gc"]["deleted_staging"] >= 1
    assert cas.exists(live_hash) is True
    assert cas.get(live_hash) == live_payload
    assert cas.exists(orphan_hash) is False
    assert not orphan_staged.tmp_path.exists()

    # Deep + blobs validation succeeds cleanly after GC.
    val = validate_store(store_dir, deep=True, verify_blobs=True)
    assert val["ok"] is True
    assert val["checks"]["verified_blobs"] is True

    # Corrupt fsqlite_blob_refs (pointing at missing table) MUST abort GC with ZERO deletions!
    with open_wal_store(store_dir) as store:
        orphan2 = cas.put_staged(b"orphan-preserved-on-bad-registry")
        orphan2.cleanup_temp()
        store.write(
            lambda tx: tx.execute(
                "INSERT INTO fsqlite_blob_refs (registry_version, table_name, column_name, nullable) "
                "VALUES (1, 'nonexistent_table', 'blob_sha', 1);"
            )
        )

    with pytest.raises(CorruptStoreError):
        gc_store(store_dir, dry_run=False, quiescent=True)
    # Zero deletions: BOTH live blob AND unreferenced orphan2 MUST remain untouched!
    assert cas.exists(live_hash) is True
    assert cas.exists(orphan2.sha256) is True


# ===========================================================================
# 3. ProjectionManifest Tests
# ===========================================================================


def test_projection_manifest_u64_be_encoding_and_sqlite_f8_round_trip(tmp_path: Path) -> None:
    """F8: Lossless uint64 big-endian BLOB dev/ino on both sides of 2^63 + adjacent 1 ns timestamps."""
    boundary_u64s = [
        0,
        1,
        2**32 - 1,
        2**63 - 1,
        2**63,
        2**63 + 1,
        UINT64_MAX - 1,
        UINT64_MAX,
    ]
    for val in boundary_u64s:
        raw = encode_u64_be(val)
        assert isinstance(raw, bytes)
        assert len(raw) == 8
        assert decode_u64_be(raw) == val
        assert ProjectionManifest.decode_u64_be(ProjectionManifest.encode_u64_be(val)) == val

    # Exact byte checks at 2^63 boundary.
    assert encode_u64_be(2**63 - 1) == b"\x7f\xff\xff\xff\xff\xff\xff\xff"
    assert encode_u64_be(2**63) == b"\x80\x00\x00\x00\x00\x00\x00\x00"
    assert encode_u64_be(2**63 + 1) == b"\x80\x00\x00\x00\x00\x00\x00\x01"
    assert encode_u64_be(UINT64_MAX) == b"\xff\xff\xff\xff\xff\xff\xff\xff"

    # Reject out-of-range / wrong-type inputs.
    for bad_int in (-1, UINT64_MAX + 1, True, False, 1.5, "123"):
        with pytest.raises(InvalidArgumentError):
            encode_u64_be(bad_int)  # type: ignore[arg-type]
    for bad_blob in (b"", b"\x00" * 7, b"\x00" * 9, "12345678"):
        with pytest.raises(InvalidArgumentError):
            decode_u64_be(bad_blob)  # type: ignore[arg-type]

    # Real SQLite round-trip across 2^63 boundaries and adjacent 1 ns timestamps!
    store_dir = tmp_path / "proj-f8"
    with init_wal_store(store_dir, durability="cache", blobs_mode="projection") as store:
        test_entries = [
            ManifestEntry(
                rel_path="a/max-signed.txt",
                dev=2**63 - 1,
                ino=2**63,
                ctime_ns=1797781183000000000,
                size_bytes=0,
                mtime_ns=1797781183000000001,
                content_sha256="a" * 64,
                indexed_at="2026-12-20T00:00:00.000000Z",
                racy=0,
            ),
            ManifestEntry(
                rel_path="b/over-signed.txt",
                dev=2**63 + 1,
                ino=UINT64_MAX,
                ctime_ns=1797781183000000001,
                size_bytes=INT64_MAX,
                mtime_ns=1797781183000000002,
                content_sha256="b" * 64,
                indexed_at="2026-12-20T00:00:00.000000Z",
                racy=1,
            ),
            ManifestEntry(
                rel_path="c/extrema.txt",
                dev=0,
                ino=1,
                ctime_ns=INT64_MIN,
                size_bytes=12345,
                mtime_ns=INT64_MAX,
                content_sha256="c" * 64,
                indexed_at="2026-12-20T00:00:00.000000Z",
                racy=0,
            ),
        ]

        def _insert_all(tx: Tx) -> None:
            for entry in test_entries:
                ProjectionManifest.upsert_entry(tx, entry)

        store.write(_insert_all)

        loaded = store.read(ProjectionManifest.list_entries)
        assert loaded == test_entries
        assert loaded[0].mtime_ns == 1797781183000000001
        assert loaded[1].mtime_ns == 1797781183000000002
        assert loaded[1].mtime_ns - loaded[0].mtime_ns == 1

        # Verify raw SQLite storage types and lengths.
        type_rows = store.read(
            lambda rtx: rtx.fetchall(
                "SELECT rel_path, typeof(dev), length(dev), typeof(ino), length(ino) "
                "FROM fsqlite_source_manifest ORDER BY rel_path;"
            )
        )
        assert type_rows == [
            ("a/max-signed.txt", "blob", 8, "blob", 8),
            ("b/over-signed.txt", "blob", 8, "blob", 8),
            ("c/extrema.txt", "blob", 8, "blob", 8),
        ]

        # Verify SQLite CHECK constraints reject invalid BLOB length or negative size.
        with pytest.raises(sqlite3.IntegrityError):
            store.write(
                lambda tx: tx.execute(
                    "INSERT INTO fsqlite_source_manifest "
                    "(rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, content_sha256, indexed_at, racy) "
                    "VALUES ('bad-dev', ?, ?, 0, 0, 0, ?, '2026-12-20T00:00:00Z', 1);",
                    (b"\x00" * 7, b"\x00" * 8, "0" * 64),
                )
            )
        with pytest.raises(sqlite3.IntegrityError):
            store.write(
                lambda tx: tx.execute(
                    "INSERT INTO fsqlite_source_manifest "
                    "(rel_path, dev, ino, ctime_ns, size_bytes, mtime_ns, content_sha256, indexed_at, racy) "
                    "VALUES ('bad-size', ?, ?, 0, -1, 0, ?, '2026-12-20T00:00:00Z', 1);",
                    (b"\x00" * 8, b"\x00" * 8, "0" * 64),
                )
            )

    # Safe no-skip fallback for unrepresentable OS stat values (never crashes with overflow).
    unrep = _encode_stat_identity(-1, UINT64_MAX + 5, 0, -10, INT64_MAX + 1)
    assert unrep.lossless is False
    assert unrep.dev_blob == b"\x00" * 8
    assert unrep.ino_blob == b"\x00" * 8


def test_projection_manifest_normalize_rel_path_and_symlink_rejection(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "nested").mkdir(parents=True)
    doc = src / "nested" / "note.md"
    doc.write_text("hello", encoding="utf-8")

    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("secret", encoding="utf-8")

    file_symlink = src / "link.txt"
    os.symlink(doc, file_symlink)
    escape_symlink = src / "escape.txt"
    os.symlink(secret, escape_symlink)
    dir_symlink = src / "sublink"
    os.symlink(outside, dir_symlink)

    # Valid relative & absolute paths inside source_root.
    assert normalize_rel_path(src, doc) == "nested/note.md"
    assert normalize_rel_path(src, "nested/note.md") == "nested/note.md"

    # Reject leading '/', '..', '.', NUL, backslashes, outside paths, and symlinks.
    for bad in (
        "/nested/note.md",
        "../outside/secret.txt",
        "nested/../nested/note.md",
        "./nested/note.md",
        "nested/./note.md",
        "nested\\note.md",
        "nested/bad\x00name.txt",
        "",
        src,
        secret,
        src / "nested" / ".." / "nested" / "note.md",
        file_symlink,
        escape_symlink,
        dir_symlink / "secret.txt",
    ):
        with pytest.raises(InvalidArgumentError):
            normalize_rel_path(src, bad)

    # Even with follow_symlinks=True, symlinks escaping source_root MUST be rejected.
    assert normalize_rel_path(src, file_symlink, follow_symlinks=True) == "link.txt"
    with pytest.raises(InvalidArgumentError):
        normalize_rel_path(src, escape_symlink, follow_symlinks=True)
    with pytest.raises(InvalidArgumentError):
        normalize_rel_path(src, dir_symlink / "secret.txt", follow_symlinks=True)

    # sync_tree MUST skip symlinks by default and NEVER index files through symlinked dirs/files.
    store_dir = tmp_path / "proj-symlinks"
    with init_wal_store(store_dir, durability="cache", blobs_mode="projection") as store:
        indexed_paths: list[str] = []
        stats = ProjectionManifest.sync_tree(
            store,
            src,
            lambda _tx, rel, _data, _sha: indexed_paths.append(rel),
        )
        assert indexed_paths == ["nested/note.md"]
        assert stats.scanned == 1
        assert stats.indexed == 1
        assert stats.skipped_symlinks == 3


def test_projection_manifest_mid_read_replacement_stability_retry_a27(tmp_path: Path) -> None:
    """A27: Mid-read file replacement triggers stability retry and never commits mismatched bytes."""
    src = tmp_path / "src-a27"
    src.mkdir()
    doc = src / "doc.txt"
    doc.write_bytes(b"v1-original")

    store_dir = tmp_path / "proj-a27"
    with init_wal_store(store_dir, durability="cache", blobs_mode="projection") as store:
        store.write(
            lambda tx: tx.execute(
                "CREATE TABLE docs (rel_path TEXT PRIMARY KEY, body BLOB NOT NULL, sha TEXT NOT NULL);"
            )
        )

        # Case 1: Replaced atomically during attempt 0 -> retry on attempt 1 succeeds with v2!
        def _replace_once(rel_path: str, attempt: int) -> None:
            if rel_path == "doc.txt" and attempt == 0:
                tmp = src / ".replacement-tmp"
                tmp.write_bytes(b"v2-replaced-mid-read")
                os.replace(tmp, doc)

        def _index_doc(tx: Tx, rel: str, data: bytes, sha: str) -> None:
            tx.execute(
                "INSERT INTO docs (rel_path, body, sha) VALUES (?, ?, ?) "
                "ON CONFLICT(rel_path) DO UPDATE SET body = excluded.body, sha = excluded.sha;",
                (rel, data, sha),
            )

        stats = ProjectionManifest.sync_tree(
            store,
            src,
            _index_doc,
            _after_read_hook=_replace_once,
        )
        assert stats.indexed == 1
        assert stats.retries == 1

        row = store.read(
            lambda rtx: rtx.fetchone("SELECT body, sha FROM docs WHERE rel_path = 'doc.txt';")
        )
        assert row is not None
        expected_v2 = b"v2-replaced-mid-read"
        expected_v2_sha = hashlib.sha256(expected_v2).hexdigest()
        assert row == (expected_v2, expected_v2_sha)
        entry = store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "doc.txt"))
        assert entry is not None
        assert entry.content_sha256 == expected_v2_sha

        # Case 2: Perpetually unstable file fails closed with WriteConflictError & zero partial commit!
        unstable = src / "unstable.txt"
        unstable.write_bytes(b"initial-unstable")
        counter = [0]

        def _replace_always(rel_path: str, _attempt: int) -> None:
            if rel_path == "unstable.txt":
                counter[0] += 1
                tmp = src / f".unstable-{counter[0]}"
                tmp.write_bytes(f"mutated-{counter[0]}".encode())
                os.replace(tmp, unstable)

        with pytest.raises(WriteConflictError):
            ProjectionManifest.sync_tree(
                store,
                src,
                _index_doc,
                max_retries=2,
                _after_read_hook=_replace_always,
            )

        assert counter[0] == 3  # initial attempt 0 + 2 retries
        assert store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "unstable.txt")) is None
        assert (
            store.read(
                lambda rtx: rtx.fetchone("SELECT 1 FROM docs WHERE rel_path = 'unstable.txt';")
            )
            is None
        )


def test_projection_manifest_delayed_rescan_racy_rehash_c16(tmp_path: Path) -> None:
    """C16: Rows with racy == 1 MUST ALWAYS be re-read and re-hashed on subsequent scans even
    after time advances and all 5 stat fields match, clearing racy = 0 ONLY after re-hashing."""
    src = tmp_path / "src-c16"
    src.mkdir()
    doc = src / "note.txt"
    doc.write_bytes(b"aaaa")
    st_initial = os.lstat(doc)
    t0_ns = max(st_initial.st_mtime_ns, st_initial.st_ctime_ns)

    store_dir = tmp_path / "proj-c16"
    with init_wal_store(store_dir, durability="cache", blobs_mode="projection") as store:
        store.write(
            lambda tx: tx.execute(
                "CREATE TABLE docs (rel_path TEXT PRIMARY KEY, body TEXT NOT NULL);"
            )
        )
        index_calls: list[tuple[str, bytes]] = []

        def _index(tx: Tx, rel: str, data: bytes, _sha: str) -> None:
            index_calls.append((rel, data))
            tx.execute(
                "INSERT INTO docs (rel_path, body) VALUES (?, ?) "
                "ON CONFLICT(rel_path) DO UPDATE SET body = excluded.body;",
                (rel, data.decode("utf-8")),
            )

        # Scan 1 at T0 (same tick as file): source_now_ns - max(mtime, ctime) == 0 <= G -> racy = 1.
        stats1 = ProjectionManifest.sync_tree(
            store,
            src,
            _index,
            clock_sampler=lambda _dev: t0_ns,
        )
        assert stats1.indexed == 1
        assert stats1.racy == 1
        e1 = store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "note.txt"))
        assert e1 is not None
        assert e1.racy == 1
        assert (
            store.read(lambda rtx: rtx.scalar("SELECT body FROM docs WHERE rel_path = 'note.txt';"))
            == "aaaa"
        )

        # Simulate a same-tick equal-length edit ("aaaa" -> "bbbb") whose 5-tuple matches the
        # manifest row exactly (e.g. coarse filesystem tick where mtime/ctime did not advance).
        doc.write_bytes(b"bbbb")
        st_edited = os.lstat(doc)
        store.write(
            lambda tx: tx.execute(
                "UPDATE fsqlite_source_manifest "
                "SET dev = ?, ino = ?, ctime_ns = ?, size_bytes = ?, mtime_ns = ? "
                "WHERE rel_path = 'note.txt';",
                (
                    encode_u64_be(st_edited.st_dev),
                    encode_u64_be(st_edited.st_ino),
                    st_edited.st_ctime_ns,
                    st_edited.st_size,
                    st_edited.st_mtime_ns,
                ),
            )
        )

        # Scan 2 at T1 = T_edited + 10s (> 1s granularity): 5-tuple matches AND time elapsed,
        # YET racy == 1 MUST force re-read & re-hash, updating digest + derived row AND clearing racy = 0!
        t1_ns = max(st_edited.st_mtime_ns, st_edited.st_ctime_ns) + 10_000_000_000
        index_calls.clear()
        stats2 = ProjectionManifest.sync_tree(
            store,
            src,
            _index,
            clock_sampler=lambda _dev: t1_ns,
        )
        assert stats2.indexed == 1
        assert stats2.skipped == 0
        assert stats2.racy == 0
        assert index_calls == [("note.txt", b"bbbb")]
        e2 = store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "note.txt"))
        assert e2 is not None
        assert e2.racy == 0
        assert e2.content_sha256 == hashlib.sha256(b"bbbb").hexdigest()
        assert (
            store.read(lambda rtx: rtx.scalar("SELECT body FROM docs WHERE rel_path = 'note.txt';"))
            == "bbbb"
        )

        # Scan 3 at T2 = T1 + 1s: now racy == 0 AND 5-tuple matches -> cleanly skipped!
        index_calls.clear()
        stats3 = ProjectionManifest.sync_tree(
            store,
            src,
            _index,
            clock_sampler=lambda _dev: t1_ns + 1_000_000_000,
        )
        assert stats3.skipped == 1
        assert stats3.indexed == 0
        assert index_calls == []


def test_projection_manifest_future_neighbor_mtime_and_unverified_clock_f7(tmp_path: Path) -> None:
    """F7: Future-dated neighbor file mtime MUST NOT spoof source_now_ns or clear racy = 0;
    missing verified source clock (read-only source / probe_source_clock=False) MUST keep racy = 1."""
    src = tmp_path / "src-f7"
    src.mkdir()

    # Neighbor file with mtime 1 hour in the future via utime(2).
    neighbor = src / "future_neighbor.txt"
    neighbor.write_bytes(b"from-the-future")
    future_ns = time.time_ns() + 3_600 * 1_000_000_000
    os.utime(neighbor, ns=(future_ns, future_ns))

    # Target file written right now (within 1s granularity of real source clock).
    target = src / "fresh_target.txt"
    target.write_bytes(b"same-tick-1")

    store_dir = tmp_path / "proj-f7"
    with init_wal_store(store_dir, durability="cache", blobs_mode="projection") as store:
        store.write(
            lambda tx: tx.execute(
                "CREATE TABLE docs (rel_path TEXT PRIMARY KEY, body TEXT NOT NULL);"
            )
        )

        def _index(tx: Tx, rel: str, data: bytes, _sha: str) -> None:
            tx.execute(
                "INSERT INTO docs (rel_path, body) VALUES (?, ?) "
                "ON CONFLICT(rel_path) DO UPDATE SET body = excluded.body;",
                (rel, data.decode("utf-8")),
            )

        # Real source-filesystem probe (NO mock!): future neighbor's mtime MUST NOT clear racy!
        stats = ProjectionManifest.sync_tree(store, src, _index)
        assert stats.indexed == 2
        assert stats.racy == 2
        e_target = store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "fresh_target.txt"))
        e_neighbor = store.read(
            lambda rtx: ProjectionManifest.get_entry(rtx, "future_neighbor.txt")
        )
        assert e_target is not None
        assert e_target.racy == 1
        assert e_neighbor is not None
        assert e_neighbor.racy == 1

        # Store-vs-source 2-second clock offset: even if wall/store clock is ahead, source clock
        # returning file's tick keeps racy = 1.
        st_target = os.lstat(target)
        stats_offset = ProjectionManifest.sync_tree(
            store,
            src,
            _index,
            clock_sampler=lambda _dev: (
                max(st_target.st_mtime_ns, st_target.st_ctime_ns) + 500_000_000
            ),  # 0.5s <= 1s granularity
        )
        assert stats_offset.racy == 2

        # With probe_source_clock=False and no probe_dir -> no verified source clock -> racy stays 1
        # even for an aged file!
        aged = src / "aged.txt"
        aged.write_bytes(b"aged-content")
        old_ns = time.time_ns() - 60 * 1_000_000_000
        os.utime(aged, ns=(old_ns, old_ns))
        ProjectionManifest.sync_tree(store, src, _index, probe_source_clock=False)
        e_aged = store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "aged.txt"))
        assert e_aged is not None
        assert e_aged.racy == 1

        # Read-only source_root without writable probe_dir MUST keep racy = 1; supplying a
        # writable same-mount probe_dir obtains a verified source-clock lower bound!
        if _permission_bits_enforced(tmp_path):
            probe_dir = tmp_path / "writable-probe"
            probe_dir.mkdir()
            os.chmod(src, 0o555)
            try:
                ProjectionManifest.sync_tree(store, src, _index, probe_source_clock=True)
                e_ro = store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "aged.txt"))
                assert e_ro is not None
                assert e_ro.racy == 1

                # Real ephemeral probe inside writable same-mount probe_dir (NO clock_sampler!):
                # sleep briefly so probe file mtime_ns is strictly greater than aged.txt's ctime_ns.
                time.sleep(0.01)
                ProjectionManifest.sync_tree(
                    store,
                    src,
                    _index,
                    probe_dir=probe_dir,
                    clock_granularity_ns=0,
                )
                assert os.listdir(probe_dir) == []  # ephemeral probe cleaned up
                e_probed = store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "aged.txt"))
                assert e_probed is not None
                assert e_probed.racy == 0
                # Future-dated neighbor STILL has racy = 1 even with clock_granularity_ns=0!
                e_future = store.read(
                    lambda rtx: ProjectionManifest.get_entry(rtx, "future_neighbor.txt")
                )
                assert e_future is not None
                assert e_future.racy == 1
            finally:
                os.chmod(src, 0o755)
        assert not [n for n in os.listdir(src) if n.startswith(".fsqlite-clock-")]


def test_projection_manifest_timestamp_preserving_rename_inplace_restore_and_delete_e9(
    tmp_path: Path,
) -> None:
    """E9: Timestamp-preserving rename() (ino/ctime_ns change) and same-size in-place restore
    with restored mtime (ctime_ns change) MUST trigger re-hash; deleted files MUST be purged."""
    src = tmp_path / "src-e9"
    src.mkdir()
    doc = src / "target.txt"
    doc.write_bytes(b"aaaa")
    extra = src / "removable.txt"
    extra.write_bytes(b"delete-me")

    st0 = os.lstat(doc)
    orig_mtime_ns = st0.st_mtime_ns
    orig_atime_ns = st0.st_atime_ns
    orig_ino = st0.st_ino

    store_dir = tmp_path / "proj-e9"
    with init_wal_store(store_dir, durability="cache", blobs_mode="projection") as store:
        store.write(
            lambda tx: tx.execute(
                "CREATE TABLE docs (rel_path TEXT PRIMARY KEY, body TEXT NOT NULL);"
            )
        )
        deleted_callbacks: list[str] = []

        def _index(tx: Tx, rel: str, data: bytes, _sha: str) -> None:
            tx.execute(
                "INSERT INTO docs (rel_path, body) VALUES (?, ?) "
                "ON CONFLICT(rel_path) DO UPDATE SET body = excluded.body;",
                (rel, data.decode("utf-8")),
            )

        def _on_delete(tx: Tx, rel: str) -> None:
            deleted_callbacks.append(rel)
            tx.execute("DELETE FROM docs WHERE rel_path = ?;", (rel,))

        # Scan 1 with source clock safely past granularity -> clean racy = 0 baseline!
        t_clean = (
            max(st0.st_mtime_ns, st0.st_ctime_ns, os.lstat(extra).st_ctime_ns) + 10_000_000_000
        )
        s1 = ProjectionManifest.sync_tree(
            store, src, _index, on_delete=_on_delete, clock_sampler=lambda _dev: t_clean
        )
        assert s1.indexed == 2
        assert s1.racy == 0

        # 1. Timestamp-preserving rename() replacement: same 4-byte size, exact same mtime_ns, NEW ino/ctime_ns!
        replacement = tmp_path / "replacement.txt"
        replacement.write_bytes(b"bbbb")
        os.utime(replacement, ns=(orig_atime_ns, orig_mtime_ns))
        os.replace(replacement, doc)

        st_renamed = os.lstat(doc)
        assert st_renamed.st_size == 4
        assert st_renamed.st_mtime_ns == orig_mtime_ns
        assert st_renamed.st_ino != orig_ino

        t_clean2 = max(st_renamed.st_mtime_ns, st_renamed.st_ctime_ns) + 10_000_000_000
        s2 = ProjectionManifest.sync_tree(
            store, src, _index, on_delete=_on_delete, clock_sampler=lambda _dev: t_clean2
        )
        assert s2.indexed == 1  # target.txt re-hashed!
        assert s2.skipped == 1  # removable.txt skipped!
        assert (
            store.read(
                lambda rtx: rtx.scalar("SELECT body FROM docs WHERE rel_path = 'target.txt';")
            )
            == "bbbb"
        )

        # 2. Same-size in-place restore with restored mtime (dev, ino, size, mtime identical; ctime advances!).
        time.sleep(0.002)  # guarantee distinct POSIX ctime_ns tick
        with open(doc, "r+b") as fh:
            fh.seek(0)
            fh.write(b"cccc")
        os.utime(doc, ns=(orig_atime_ns, orig_mtime_ns))

        st_inplace = os.lstat(doc)
        assert st_inplace.st_ino == st_renamed.st_ino
        assert st_inplace.st_size == 4
        assert st_inplace.st_mtime_ns == orig_mtime_ns
        assert st_inplace.st_ctime_ns != st_renamed.st_ctime_ns

        t_clean3 = max(st_inplace.st_mtime_ns, st_inplace.st_ctime_ns) + 10_000_000_000
        s3 = ProjectionManifest.sync_tree(
            store, src, _index, on_delete=_on_delete, clock_sampler=lambda _dev: t_clean3
        )
        assert s3.indexed == 1
        assert s3.skipped == 1
        assert (
            store.read(
                lambda rtx: rtx.scalar("SELECT body FROM docs WHERE rel_path = 'target.txt';")
            )
            == "cccc"
        )

        # 3. File deletion removes row from fsqlite_source_manifest and triggers on_delete atomically!
        extra.unlink()
        s4 = ProjectionManifest.sync_tree(
            store,
            src,
            _index,
            on_delete=_on_delete,
            clock_sampler=lambda _dev: t_clean3 + 1_000_000_000,
        )
        assert s4.deleted == 1
        assert s4.skipped == 1
        assert deleted_callbacks == ["removable.txt"]
        assert store.read(lambda rtx: ProjectionManifest.get_entry(rtx, "removable.txt")) is None
        assert (
            store.read(
                lambda rtx: rtx.fetchone("SELECT 1 FROM docs WHERE rel_path = 'removable.txt';")
            )
            is None
        )
