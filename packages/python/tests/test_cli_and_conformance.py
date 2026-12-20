"""Phase 2A CLI, recognition, GC, post-fork, wheel packaging, and black-box conformance tests."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

import fsqlite
from fsqlite.durability import sync_dir
from fsqlite.errors import (
    CorruptStoreError,
    InvalidArgumentError,
    IoError,
    NonLocalMountError,
    QuiescenceRequiredError,
    UnsupportedSqliteVersionError,
)
from fsqlite.gc import gc_store
from fsqlite.json_strict import APP_ID, FORMAT_VERSION, new_uuidv4
from fsqlite.mount import MountInfo
from fsqlite.recognize import (
    CommitManifest,
    compact_store,
    doctor_store,
    inspect_filesystem,
    parse_commit_manifest_bytes,
    recognize_store,
    seal_store,
    stats_store,
    validate_store,
)
from fsqlite.wal import init_wal_store

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGE_DIR = Path(__file__).resolve().parents[1]
CONFORMANCE_RUNNER_PATH = REPO_ROOT / "conformance" / "runner.py"


def _load_conformance_runner() -> Any:
    spec = importlib.util.spec_from_file_location(
        "fsqlite_conformance_runner", CONFORMANCE_RUNNER_PATH
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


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


def _write_cas_blob(store_dir: Path, payload: bytes) -> tuple[str, Path]:
    digest = hashlib.sha256(payload).hexdigest()
    shard_dir = store_dir / "blobs" / "cas" / digest[:2]
    shard_dir.mkdir(parents=True, exist_ok=True)
    blob_path = shard_dir / digest
    blob_path.write_bytes(payload)
    os.chmod(blob_path, 0o600)
    return digest, blob_path


def _create_snapshot_cas_store_two_gens(
    store_dir: Path,
    *,
    gen1_blob: bytes,
    gen2_blob: bytes,
    orphan_blob: bytes | None = None,
) -> dict[str, Any]:
    """Create a genuine 2-generation snapshot CAS store with distinct blobs per generation."""
    runner = _load_conformance_runner()
    sid = new_uuidv4()
    store_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(store_dir, 0o700)
    commits_dir = store_dir / "commits"
    snapshots_dir = store_dir / "snapshots"
    locks_dir = store_dir / "locks"
    commits_dir.mkdir(mode=0o700, exist_ok=True)
    snapshots_dir.mkdir(mode=0o700, exist_ok=True)
    locks_dir.mkdir(mode=0o700, exist_ok=True)
    (store_dir / "blobs" / "cas").mkdir(parents=True, exist_ok=True)
    (store_dir / "blobs" / ".trash").mkdir(parents=True, exist_ok=True)

    b1_hash, b1_path = _write_cas_blob(store_dir, gen1_blob)
    b2_hash, b2_path = _write_cas_blob(store_dir, gen2_blob)
    b3_hash: str | None = None
    b3_path: Path | None = None
    if orphan_blob is not None:
        b3_hash, b3_path = _write_cas_blob(store_dir, orphan_blob)

    prev_snap: str | None = None
    snap_paths: dict[int, Path] = {}
    receipt_paths: dict[int, Path] = {}
    for gen, bhash in ((1, b1_hash), (2, b2_hash)):
        attempt_id = new_uuidv4()
        snap_name = f"{gen:012d}-{attempt_id}.sqlite"
        snap_path = snapshots_dir / snap_name
        runner._create_sqlite_db(
            snap_path,
            store_id=sid,
            engine="snapshot",
            blobs_mode="cas",
            app_id=APP_ID,
            user_version=0,
            journal_mode="DELETE",
            include_revision=False,
            include_blob_refs=True,
            cas_blob_hashes=[bhash],
        )
        raw = snap_path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        manifest = {
            "version": gen,
            "attempt_id": attempt_id,
            "snapshot": snap_name,
            "parent_snapshot": prev_snap,
            "store_id": sid,
            "schema_version": 0,
            "sha256": digest,
            "bytes": len(raw),
            "created_at": "2026-12-15T23:00:00.000Z",
            "writer_id": f"test:1:{attempt_id[:8]}",
        }
        rpath = commits_dir / f"{gen:012d}.json"
        rpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        os.chmod(rpath, 0o600)
        snap_paths[gen] = snap_path
        receipt_paths[gen] = rpath
        prev_snap = snap_name

    descriptor = {
        "format": FORMAT_VERSION,
        "store_id": sid,
        "engine": "snapshot",
        "durability": "authoritative",
        "blobs_mode": "cas",
        "app_id": APP_ID,
        "created_at": "2026-12-15T23:00:00.000Z",
    }
    desc_path = store_dir / "fsqlite.json"
    desc_path.write_text(json.dumps(descriptor, indent=2) + "\n", encoding="utf-8")
    os.chmod(desc_path, 0o600)

    return {
        "descriptor": descriptor,
        "snap_paths": snap_paths,
        "receipt_paths": receipt_paths,
        "b1": (b1_hash, b1_path),
        "b2": (b2_hash, b2_path),
        "b3": (b3_hash, b3_path),
    }


# ---------------------------------------------------------------------------
# 1. Live Black-Box Conformance Suite (conformance/runner.py --suite all)
# ---------------------------------------------------------------------------


def test_conformance_runner_suite_all_live_cli(tmp_path: Path) -> None:
    """Invoke conformance/runner.py directly against the live Python CLI for --suite all."""
    runner = _load_conformance_runner()
    skip_perms = not _permission_bits_enforced(tmp_path)

    run_result = runner.run_cli_conformance(
        [sys.executable, "-m", "fsqlite.cli"],
        suite="all",
        conformance_dir=REPO_ROOT / "conformance",
        skip_permission_bits=skip_perms,
    )
    report = run_result.to_dict()
    failing = [r for r in report["results"] if not r["passed"]]
    assert report["ok"] is True, f"Conformance failures: {failing}"
    assert report["failed"] == 0
    assert report["passed"] > 0
    if not skip_perms:
        assert report["skipped"] == 0
    assert report["uncovered_commands"] == []
    assert set(report["covered_commands"]) == {
        "info",
        "validate",
        "stats",
        "doctor",
        "fsinspect",
        "compact",
        "gc",
        "seal",
    }


# ---------------------------------------------------------------------------
# 2. Keyword-only gc_store signature & argument validation (F2, E7)
# ---------------------------------------------------------------------------


def test_gc_store_rejects_positional_booleans_before_io(tmp_path: Path) -> None:
    missing = tmp_path / "never-touched"
    gc_any: Any = gc_store

    with pytest.raises(TypeError):
        gc_any(missing, True, False)
    with pytest.raises(TypeError):
        gc_any(missing, False, True)
    with pytest.raises(TypeError):
        gc_any(missing, False)
    assert not missing.exists()


def test_gc_store_argument_validation_and_quiescence_guard(tmp_path: Path) -> None:
    runner = _load_conformance_runner()
    wal_dir = tmp_path / "wal-store"
    snap_dir = tmp_path / "snap-store"
    runner.materialize_wal_store(wal_dir, blobs_mode="cas", cas_payloads=[b"live"])
    runner.materialize_snapshot_store(snap_dir, generations=2)

    for bad_retain in (0, -1, True, False):
        with pytest.raises(InvalidArgumentError):
            gc_store(snap_dir, retain=bad_retain)  # type: ignore[arg-type]

    for store_dir in (wal_dir, snap_dir):
        before = runner._snapshot_tree(store_dir)
        with pytest.raises(QuiescenceRequiredError) as exc_info:
            gc_store(store_dir, dry_run=False, quiescent=False, retain=1)
        assert exc_info.value.code == "QUIESCENCE_REQUIRED"
        assert exc_info.value.exit_code == 1
        assert runner._diff_tree_snapshots(before, runner._snapshot_tree(store_dir)) == []


# ---------------------------------------------------------------------------
# 3. Unified 4-Phase Quiescent GC (E4, E6, E8, D5)
# ---------------------------------------------------------------------------


def test_gc_unified_four_phase_snapshot_cas_ordering_and_d5_lock_cleanup(tmp_path: Path) -> None:
    store_dir = tmp_path / "snap-cas"
    info = _create_snapshot_cas_store_two_gens(
        store_dir,
        gen1_blob=b"gen1-only-blob",
        gen2_blob=b"gen2-head-blob",
        orphan_blob=b"unreferenced-orphan-blob",
    )
    gen1_snap: Path = info["snap_paths"][1]
    gen2_snap: Path = info["snap_paths"][2]
    m1_path: Path = info["receipt_paths"][1]
    m2_path: Path = info["receipt_paths"][2]
    m1_bytes = m1_path.read_bytes()
    m2_bytes = m2_path.read_bytes()
    _, b1_path = info["b1"]
    _, b2_path = info["b2"]
    _, b3_path = info["b3"]
    assert b3_path is not None

    # Plant final-name orphan snapshot, abandoned staging files, leftover init.intent.json,
    # and a non-empty abandoned locks/.tmp-<token>/ directory (D5).
    orphan_snap = store_dir / "snapshots" / f"000000000002-{new_uuidv4()}.sqlite"
    orphan_snap.write_bytes(b"orphan-snapshot-bytes")
    tmp_commit = store_dir / "commits" / f".tmp-{new_uuidv4()}.json"
    tmp_commit.write_text("{}", encoding="utf-8")
    tmp_snap = store_dir / "snapshots" / f".tmp-{new_uuidv4()}.sqlite"
    tmp_snap.write_bytes(b"partial")
    tmp_blob = store_dir / "blobs" / f".tmp-{new_uuidv4()}"
    tmp_blob.write_bytes(b"partial-blob")
    leftover_intent = store_dir / "init.intent.json"
    leftover_intent.write_text("{}", encoding="utf-8")
    abandoned_tok = new_uuidv4()
    abandoned_lock_dir = store_dir / "locks" / f".tmp-{abandoned_tok}"
    abandoned_lock_dir.mkdir(mode=0o700)
    (abandoned_lock_dir / f"owner-{abandoned_tok}.json").write_text("{}", encoding="utf-8")

    # Preview (dry_run=True): zero deletions and accurate reclaimable counts!
    preview = gc_store(store_dir, dry_run=True, quiescent=False, retain=1)
    assert preview["ok"] is True
    assert preview["gc"]["dry_run"] is True
    assert preview["gc"]["reclaimable_snapshots"] == 1
    assert preview["gc"]["reclaimable_orphans"] == 1
    assert preview["gc"]["reclaimable_blobs"] == 2  # b1 (only in gen 1) + b3 (unreferenced)
    assert preview["gc"]["reclaimable_staging"] == 5
    assert preview["gc"]["deleted_snapshots"] == 0
    assert preview["gc"]["deleted_orphans"] == 0
    assert preview["gc"]["deleted_blobs"] == 0
    assert preview["gc"]["deleted_staging"] == 0
    assert preview["gc"]["retained_receipts"] == 2
    assert gen1_snap.exists()
    assert orphan_snap.exists()
    assert b1_path.exists()
    assert b3_path.exists()
    assert abandoned_lock_dir.exists()

    # Destructive apply: record sync_dir call order to verify Phase 3 completes BEFORE Phase 4!
    synced_rel_paths: list[str] = []

    def _traced_sync_dir(dir_path: Path) -> None:
        try:
            rel = dir_path.resolve().relative_to(store_dir.resolve()).as_posix()
        except ValueError:
            rel = str(dir_path)
        synced_rel_paths.append(rel)
        sync_dir(dir_path)

    applied = gc_store(
        store_dir,
        dry_run=False,
        quiescent=True,
        retain=1,
        sync_dir_fn=_traced_sync_dir,
    )
    assert applied["ok"] is True
    assert applied["gc"]["dry_run"] is False
    assert applied["gc"]["quiescent"] is True
    assert applied["gc"]["deleted_snapshots"] == 1
    assert applied["gc"]["deleted_orphans"] == 1
    assert applied["gc"]["deleted_blobs"] == 2
    assert applied["gc"]["deleted_staging"] == 5
    assert applied["gc"]["retained_receipts"] == 2

    # Verify strict Phase 3 (snapshots/.trash) completion BEFORE Phase 4 (blobs/.trash)!
    last_snap_trash = max(i for i, p in enumerate(synced_rel_paths) if p == "snapshots/.trash")
    first_blob_trash = min(i for i, p in enumerate(synced_rel_paths) if p == "blobs/.trash")
    assert last_snap_trash < first_blob_trash

    # Verify on-disk invariants.
    assert not gen1_snap.exists()
    assert not orphan_snap.exists()
    assert not b1_path.exists()
    assert not b3_path.exists()
    assert not tmp_commit.exists()
    assert not tmp_snap.exists()
    assert not tmp_blob.exists()
    assert not leftover_intent.exists()
    assert not abandoned_lock_dir.exists()
    assert gen2_snap.is_file()
    assert b2_path.is_file()
    assert m1_path.read_bytes() == m1_bytes
    assert m2_path.read_bytes() == m2_bytes

    # Post-GC deep validation with --blobs passes cleanly!
    val = validate_store(store_dir, deep=True, verify_blobs=True)
    assert val["ok"] is True
    assert val["state"] == "healthy"
    assert val["checks"]["verified_checksums"] is True
    assert val["checks"]["verified_sqlite_integrity"] is True
    assert val["checks"]["verified_blobs"] is True
    assert val["checks"]["present_snapshots"] == 1
    assert val["checks"]["reclaimed_snapshots"] == 1

    # E8: Growing retain (1 -> 2 -> 1) without new commits succeeds cleanly!
    grow = gc_store(store_dir, dry_run=False, quiescent=True, retain=2)
    assert grow["ok"] is True
    assert grow["gc"]["deleted_snapshots"] == 0
    assert grow["gc"]["retained_receipts"] == 2


def test_gc_phase1_preflight_failure_performs_zero_deletions(tmp_path: Path) -> None:
    runner = _load_conformance_runner()

    # Case A: Bad fsqlite_blob_refs target in HEAD snapshot -> CorruptStoreError, zero deletions!
    store_a = tmp_path / "bad-refs"
    info_a = _create_snapshot_cas_store_two_gens(
        store_a,
        gen1_blob=b"g1",
        gen2_blob=b"g2",
        orphan_blob=b"orphan",
    )
    gen2_snap: Path = info_a["snap_paths"][2]
    conn = sqlite3.connect(str(gen2_snap))
    try:
        conn.execute(
            "INSERT INTO fsqlite_blob_refs(registry_version, table_name, column_name, nullable) "
            "VALUES (1, 'no_such_table', 'no_such_col', 1);"
        )
        conn.commit()
    finally:
        conn.close()
    # Update gen 2 receipt sha256/bytes so SHA-256 passes and fsqlite_blob_refs triggers the failure.
    m2_path: Path = info_a["receipt_paths"][2]
    m2 = json.loads(m2_path.read_text(encoding="utf-8"))
    raw = gen2_snap.read_bytes()
    m2["sha256"] = hashlib.sha256(raw).hexdigest()
    m2["bytes"] = len(raw)
    m2_path.write_text(json.dumps(m2, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(CorruptStoreError):
        gc_store(store_a, dry_run=False, quiescent=True, retain=1)
    assert info_a["snap_paths"][1].exists()
    assert info_a["b1"][1].exists()
    assert info_a["b3"][1].exists()

    # Case B: F4 receipt filename binding mismatch (attempt_id != snapshot UUID).
    store_b = tmp_path / "bad-f4"
    runner.materialize_snapshot_store(store_b, generations=2)
    r2_path = store_b / "commits" / "000000000002.json"
    r2 = json.loads(r2_path.read_text(encoding="utf-8"))
    r2["attempt_id"] = new_uuidv4()
    r2_path.write_text(json.dumps(r2, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(CorruptStoreError):
        gc_store(store_b, dry_run=False, quiescent=True, retain=1)
    assert len(list((store_b / "snapshots").glob("*.sqlite"))) == 2

    # Case C: Unqualified shared mount fails closed with NonLocalMountError and zero deletions.
    store_c = tmp_path / "unqualified-nfs"
    runner.materialize_snapshot_store(store_c, generations=2)
    nfs_mount = MountInfo(
        fstype="nfs4",
        mount_point="/mnt/nfs",
        classification="persistent-shared",
        local_locks=False,
        persistent=True,
        resolution_method="mountinfo_tree",
    )
    with pytest.raises(NonLocalMountError):
        gc_store(
            store_c,
            dry_run=False,
            quiescent=True,
            retain=1,
            allow_qualified_shared=False,
            mount_resolver=lambda _p: nfs_mount,
        )
    assert len(list((store_c / "snapshots").glob("*.sqlite"))) == 2


def test_gc_wal_cas_sweeps_unreferenced_blobs_and_staging(tmp_path: Path) -> None:
    runner = _load_conformance_runner()
    wal_dir = tmp_path / "wal-cas"
    runner.materialize_wal_store(wal_dir, blobs_mode="cas", cas_payloads=[b"keep-me"])
    live_hash = hashlib.sha256(b"keep-me").hexdigest()
    live_path = wal_dir / "blobs" / "cas" / live_hash[:2] / live_hash
    _, dead_path = _write_cas_blob(wal_dir, b"sweep-me")

    tok = new_uuidv4()
    abandoned = wal_dir / "locks" / f".tmp-{tok}"
    abandoned.mkdir(mode=0o700)
    (abandoned / f"owner-{tok}.json").write_text("{}", encoding="utf-8")

    res = gc_store(wal_dir, dry_run=False, quiescent=True)
    assert res["ok"] is True
    assert res["gc"]["deleted_blobs"] == 1
    assert res["gc"]["deleted_staging"] == 1
    assert res["gc"]["retained_receipts"] is None
    assert live_path.is_file()
    assert not dead_path.exists()
    assert not abandoned.exists()
    assert validate_store(wal_dir, deep=True, verify_blobs=True)["ok"] is True


# ---------------------------------------------------------------------------
# 4. Header-only fallback (B6), registry reuse, F4 binding, and F6 revalidation
# ---------------------------------------------------------------------------


def test_header_only_fallback_on_disallowed_wal_mount_and_old_sqlite(tmp_path: Path) -> None:
    runner = _load_conformance_runner()
    wal_dir = tmp_path / "wal-b6"
    runner.materialize_wal_store(wal_dir)
    # Remove any sidecars so we can verify ZERO -wal/-shm creation during fallback/refusal!
    for sc in ("data.sqlite-wal", "data.sqlite-shm"):
        (wal_dir / sc).unlink(missing_ok=True)

    nfs_mount = MountInfo(
        fstype="nfs4",
        mount_point="/mnt/nfs",
        classification="persistent-shared",
        local_locks=False,
        persistent=True,
        resolution_method="mountinfo_tree",
    )

    # info and doctor fall back to 100-byte header inspection without opening SQLite.
    info_nfs = recognize_store(wal_dir, mount_resolver=lambda _p: nfs_mount)
    assert info_nfs["ok"] is True
    assert info_nfs["revision"] is None
    assert len(info_nfs["diagnostics"]) >= 1
    assert not (wal_dir / "data.sqlite-shm").exists()

    doc_old = doctor_store(wal_dir, sqlite_version_override=(3, 51, 2))
    assert doc_old["ok"] is True
    assert doc_old["sqlite_version"] == "3.51.2"
    assert doc_old["sqlite_version_supported"] is False
    assert any(f["code"] == "UNSUPPORTED_SQLITE_VERSION" for f in doc_old["findings"])
    assert not (wal_dir / "data.sqlite-shm").exists()

    # validate fails closed BEFORE opening SQLite!
    with pytest.raises(NonLocalMountError):
        validate_store(wal_dir, mount_resolver=lambda _p: nfs_mount)
    with pytest.raises(UnsupportedSqliteVersionError):
        validate_store(wal_dir, sqlite_version_override=(3, 51, 2))
    assert not (wal_dir / "data.sqlite-shm").exists()


def test_in_process_registry_reuse_during_inspection(tmp_path: Path) -> None:
    wal_dir = tmp_path / "open-wal"
    with init_wal_store(wal_dir) as store:
        store.write(lambda tx: tx.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)"))
        store.write(lambda tx: tx.execute("INSERT INTO t VALUES (1, 'ok')"))

        assert recognize_store(wal_dir)["state"] == "healthy"
        assert validate_store(wal_dir, deep=True)["state"] == "healthy"
        assert stats_store(wal_dir)["state"] == "healthy"
        assert doctor_store(wal_dir)["state"] == "healthy"
        assert gc_store(wal_dir, dry_run=True)["state"] == "healthy"

        # Original handle remains fully usable after all inspections.
        assert store.read(lambda rtx: rtx.scalar("SELECT v FROM t WHERE id = 1")) == "ok"


def test_snapshot_f4_manifest_binding_and_f6_freshness_io_error(tmp_path: Path) -> None:
    runner = _load_conformance_runner()

    # Direct parse_commit_manifest_bytes F4 binding check.
    bad_manifest = json.dumps(
        {
            "version": 1,
            "attempt_id": new_uuidv4(),
            "snapshot": f"000000000001-{new_uuidv4()}.sqlite",
            "parent_snapshot": None,
            "store_id": new_uuidv4(),
            "schema_version": 0,
            "sha256": "0" * 64,
            "bytes": 4096,
            "created_at": "2026-12-15T23:00:00.000Z",
            "writer_id": "test:1",
        }
    ).encode("utf-8")
    with pytest.raises(CorruptStoreError):
        parse_commit_manifest_bytes(bad_manifest, expected_version=1)

    # F6: Missing HEAD snapshot distinguishes unqualified mount IoError from corrupt.
    snap_dir = tmp_path / "snap-f6"
    runner.materialize_snapshot_store(snap_dir, generations=1, drop_head_snapshot=True)
    assert recognize_store(snap_dir, freshness_qualified=True)["state"] == "corrupt"
    with pytest.raises(IoError):
        recognize_store(snap_dir, freshness_qualified=False)
    with pytest.raises(IoError):
        validate_store(snap_dir, deep=True, freshness_qualified=False)

    # Verify CommitManifest export is accessible from top-level package.
    assert fsqlite.CommitManifest is CommitManifest


# ---------------------------------------------------------------------------
# 5. Post-fork() Guard Across ALL 8 Path-Based Entry Points (C8)
# ---------------------------------------------------------------------------


def test_post_fork_guard_all_phase2a_entry_points(tmp_path: Path) -> None:
    store_dir = tmp_path / "fork-store"
    seal_dest = tmp_path / "fork-seal.sqlite"
    script = f"""
import os
import sys
from pathlib import Path
from fsqlite import (
    HandleOwnershipError,
    compact_store,
    doctor_store,
    gc_store,
    init_wal_store,
    inspect_filesystem,
    recognize_store,
    seal_store,
    stats_store,
    validate_store,
)

store_dir = Path({str(store_dir)!r})
seal_dest = Path({str(seal_dest)!r})

store = init_wal_store(store_dir)
store.write(lambda tx: tx.execute("CREATE TABLE items(id INTEGER PRIMARY KEY)"))

child_code = None

def _fork_inside_tx(tx):
    global child_code
    tx.execute("INSERT INTO items VALUES (1)")
    pid = os.fork()
    if pid == 0:
        calls = [
            lambda: inspect_filesystem(store_dir),
            lambda: recognize_store(store_dir),
            lambda: validate_store(store_dir),
            lambda: validate_store(store_dir, deep=True),
            lambda: stats_store(store_dir),
            lambda: doctor_store(store_dir),
            lambda: compact_store(store_dir),
            lambda: seal_store(store_dir, seal_dest),
            lambda: gc_store(store_dir, dry_run=True),
        ]
        for idx, fn in enumerate(calls):
            try:
                fn()
            except HandleOwnershipError:
                continue
            except Exception as exc:
                sys.stderr.write(f"call {{idx}} raised {{type(exc).__name__}}: {{exc}}\\n")
                os._exit(20 + idx)
            sys.stderr.write(f"call {{idx}} succeeded unexpectedly!\\n")
            os._exit(50 + idx)
        os._exit(0)
    else:
        _, status = os.waitpid(pid, 0)
        child_code = os.waitstatus_to_exitcode(status)

store.write(_fork_inside_tx)
assert child_code == 0, f"forked child exited {{child_code}}"
assert not seal_dest.exists()
store.close()
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r} stdout={proc.stdout!r}"


# ---------------------------------------------------------------------------
# 6. CLI --json Error Envelopes, Human Output, and Snapshot Seal Edge Cases
# ---------------------------------------------------------------------------


def test_cli_json_invalid_arguments_never_emit_raw_tracebacks(tmp_path: Path) -> None:
    target = tmp_path / "any-store"
    cases = [
        ["--json"],
        ["info", str(target), "--unknown-flag", "--json"],
        ["seal", str(target), "--json"],
        ["gc", str(target), "--retain", "not-an-int", "--json"],
        ["gc", str(target), "--retain", "-3", "--json"],
    ]
    for argv in cases:
        proc = subprocess.run(
            [sys.executable, "-m", "fsqlite.cli", *argv],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 1, f"argv={argv} rc={proc.returncode} out={proc.stdout!r}"
        payload = json.loads(proc.stdout)
        assert payload["ok"] is False
        assert payload["state"] == "error"
        assert payload["error"]["code"] == "INVALID_ARGUMENT"
        assert payload["error"]["name"] == "InvalidArgumentError"
        assert "Traceback" not in proc.stderr


def test_cli_human_mode_and_seal_destination_containment(tmp_path: Path) -> None:
    runner = _load_conformance_runner()
    wal_dir = tmp_path / "wal"
    snap_dir = tmp_path / "snap"
    runner.materialize_wal_store(wal_dir)
    runner.materialize_snapshot_store(snap_dir, generations=2)

    # Human-readable smoke checks across all 8 subcommands.
    human_cmds = [
        ["fsinspect", str(wal_dir)],
        ["info", str(wal_dir)],
        ["validate", str(wal_dir), "--deep"],
        ["stats", str(wal_dir)],
        ["doctor", str(wal_dir)],
        ["compact", str(wal_dir)],
        ["gc", str(snap_dir), "--retain", "1"],
        ["seal", str(snap_dir), str(tmp_path / "sealed-human.sqlite")],
    ]
    for argv in human_cmds:
        proc = subprocess.run(
            [sys.executable, "-m", "fsqlite.cli", *argv],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert proc.returncode == 0, f"argv={argv} rc={proc.returncode} err={proc.stderr!r}"
        assert proc.stdout.strip() != ""

    # Snapshot seal destination inside store or already existing must fail closed.
    with pytest.raises(InvalidArgumentError):
        seal_store(snap_dir, snap_dir / "nested.sqlite")
    with pytest.raises(InvalidArgumentError):
        seal_store(snap_dir, tmp_path / "sealed-human.sqlite")

    # Compact on a snapshot store fails cleanly with InvalidArgumentError.
    with pytest.raises(InvalidArgumentError):
        compact_store(snap_dir)

    # Direct inspect_filesystem API check (zero writes, store always None).
    fsi = inspect_filesystem(tmp_path / "missing-child" / "leaf")
    assert fsi["ok"] is True
    assert fsi["path_exists"] is False
    assert fsi["store"] is None
    assert fsi["error"] is None


# ---------------------------------------------------------------------------
# 7. Pure-Python py3-none-any Wheel Packaging & Isolated CLI Smoke Check
# ---------------------------------------------------------------------------


def test_pure_python_wheel_build_and_isolated_cli_help(tmp_path: Path) -> None:
    uv_bin = shutil.which("uv")
    if uv_bin is None:
        pytest.skip("uv executable not found on PATH")

    out_dir = tmp_path / "dist"
    out_dir.mkdir(mode=0o700)
    build = subprocess.run(
        [uv_bin, "build", "--wheel", "--out-dir", str(out_dir)],
        cwd=str(PACKAGE_DIR),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert build.returncode == 0, f"uv build failed: {build.stderr}"

    wheels = sorted(out_dir.glob("*.whl"))
    assert len(wheels) == 1
    wheel = wheels[0]
    assert wheel.name.endswith("-py3-none-any.whl"), f"Unexpected wheel tag: {wheel.name}"

    with zipfile.ZipFile(wheel) as zf:
        names = zf.namelist()
        assert any(n.endswith("fsqlite/cli.py") for n in names)
        assert any(n.endswith("fsqlite/recognize.py") for n in names)
        assert any(n.endswith("fsqlite/gc.py") for n in names)
        assert not any(n.endswith((".so", ".dylib", ".pyd")) for n in names)

    # Execute CLI directly from the wheel in isolation (no workspace src on PYTHONPATH).
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONPATH"] = str(wheel)
    help_proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            f"import sys; sys.path.insert(0, {str(wheel)!r}); from fsqlite.cli import main; raise SystemExit(main(['--help']))",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert help_proc.returncode == 0, f"wheel --help failed: {help_proc.stderr}"
    assert "fsqlite" in help_proc.stdout

    # Run fsinspect --json directly from the wheel and verify mode bits on wheel file are sane.
    fs_proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            f"import sys; sys.path.insert(0, {str(wheel)!r}); from fsqlite.cli import main; raise SystemExit(main(['fsinspect', {str(tmp_path)!r}, '--json']))",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert fs_proc.returncode == 0, f"wheel fsinspect failed: {fs_proc.stderr}"
    fs_data = json.loads(fs_proc.stdout)
    assert fs_data["ok"] is True
    assert fs_data["store"] is None
    assert stat.S_ISREG(wheel.stat().st_mode)
