"""Unified 4-phase quiescent garbage collection for fsqlite f2.0 (WAL and snapshot stores).

Implements:
- ``docs/format-spec.md#mandatory-explicit-quiescence-and-unified-cli-gc-flag-matrix`` (E7, F2)
- ``docs/format-spec.md#unified-quiescent-gc-protocol-dry_runfalse-quiescenttrue`` (E4, E6, E8, D5)
- ``docs/format-spec.md#safe-casblobs-mark-and-sweep-gc-contract-quiescent-only-in-f20``
"""

from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fsqlite.dirlock import DirLock
from fsqlite.durability import ensure_dir_0700, sync_dir
from fsqlite.errors import (
    CorruptStoreError,
    InvalidArgumentError,
    IoError,
    NonLocalMountError,
    QuiescenceRequiredError,
)
from fsqlite.json_strict import (
    APP_ID,
    StoreDescriptor,
    is_exact_int,
    is_valid_sha256,
    new_uuidv4,
)
from fsqlite.mount import MountInfo, admit_mount, resolve_mount
from fsqlite.recognize import (
    HEX_SHARD_RE,
    SNAPSHOT_FILENAME_RE,
    build_store_base_envelope,
    collect_referenced_cas_hashes,
    discover_snapshot_head,
    empty_checks,
    load_verified_receipt_chain,
    open_frozen_snapshot_readonly,
    open_wal_readonly_for_inspection,
    read_pragma_int,
    read_store_descriptor,
    read_wal_revision_dict,
    run_pragma_quick_check,
    sha256_regular_file,
    validate_blob_refs_table,
    verify_fsqlite_meta_indexed,
)
from fsqlite.wal import (
    DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
    check_process_not_forked,
    check_sqlite_version,
    read_sqlite_header_readonly,
)

# ---------------------------------------------------------------------------
# Internal helpers for two-phase trash deletion & abandoned staging discovery
# ---------------------------------------------------------------------------


def _two_phase_delete_file(
    src_path: Path,
    *,
    src_dir: Path,
    trash_dir: Path,
    sync_dir_fn: Callable[[Path], None],
) -> bool:
    """Move *src_path* to *trash_dir*, sync *src_dir*, unlink trashed file, sync *trash_dir*."""
    ensure_dir_0700(trash_dir, sync_parent=True, sync_dir_fn=sync_dir_fn)
    trashed = trash_dir / f"{src_path.name}-{new_uuidv4()}"
    try:
        os.rename(src_path, trashed)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed moving {src_path} to trash {trashed}: {exc}"
        ) from exc

    sync_dir_fn(src_dir)

    try:
        os.unlink(trashed)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed unlinking trashed file {trashed}: {exc}") from exc

    sync_dir_fn(trash_dir)
    return True


def _discover_unreferenced_cas_blobs(
    store_dir: Path,
    live_hashes: set[str],
) -> list[tuple[Path, Path]]:
    """Return ``[(shard_dir, blob_path), ...]`` for all ``blobs/cas/<xx>/<sha256>`` not in *live_hashes*."""
    cas_root = store_dir / "blobs" / "cas"
    try:
        st = os.lstat(cas_root)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stat {cas_root}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return []

    reclaimable: list[tuple[Path, Path]] = []
    try:
        shards = sorted(os.listdir(cas_root))
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to list {cas_root}: {exc}") from exc

    for shard in shards:
        if HEX_SHARD_RE.match(shard) is None:
            continue
        shard_dir = cas_root / shard
        try:
            sst = os.lstat(shard_dir)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to stat {shard_dir}: {exc}") from exc
        if stat.S_ISLNK(sst.st_mode) or not stat.S_ISDIR(sst.st_mode):
            continue

        try:
            names = sorted(os.listdir(shard_dir))
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to list {shard_dir}: {exc}") from exc

        for name in names:
            if not is_valid_sha256(name) or name[:2] != shard:
                continue
            if name in live_hashes:
                continue
            blob_path = shard_dir / name
            try:
                bst = os.lstat(blob_path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {blob_path}: {exc}") from exc
            if stat.S_ISREG(bst.st_mode) and not stat.S_ISLNK(bst.st_mode):
                reclaimable.append((shard_dir, blob_path))

    return reclaimable


def _discover_abandoned_staging(
    store_dir: Path,
) -> tuple[list[tuple[Path, Path]], list[Path]]:
    """Discover abandoned regular staging files and ``locks/.tmp-*`` directories.

    Returns ``(staging_files_as_(parent_dir, file_path), staging_lock_dirs)``.
    """
    staging_files: list[tuple[Path, Path]] = []
    staging_lock_dirs: list[Path] = []

    # 1. Top-level staging files + leftover init.intent.json (safe because fsqlite.json is valid).
    try:
        top_entries = sorted(os.listdir(store_dir))
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to list {store_dir}: {exc}") from exc

    for name in top_entries:
        if name == "init.intent.json" or name.startswith(
            ("fsqlite.json.tmp.", "data.sqlite.tmp.", "init.intent.json.tmp.")
        ):
            p = store_dir / name
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {p}: {exc}") from exc
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                staging_files.append((store_dir, p))

    # 2. Subdirectory .tmp-* regular files in commits/, snapshots/, inbox/, blobs/.
    for subdir_name in ("commits", "snapshots", "inbox", "blobs"):
        subdir = store_dir / subdir_name
        try:
            dst = os.lstat(subdir)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {subdir}: {exc}") from exc
        if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
            continue
        try:
            names = sorted(os.listdir(subdir))
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to list {subdir}: {exc}") from exc
        for name in names:
            if not name.startswith(".tmp-"):
                continue
            p = subdir / name
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {p}: {exc}") from exc
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                staging_files.append((subdir, p))

    # 2b. Leftover regular files from interrupted prior GC inside snapshots/.trash/ and blobs/.trash/.
    for trash_rel in (("snapshots", ".trash"), ("blobs", ".trash")):
        trash_dir = store_dir.joinpath(*trash_rel)
        try:
            tst = os.lstat(trash_dir)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {trash_dir}: {exc}") from exc
        if stat.S_ISLNK(tst.st_mode) or not stat.S_ISDIR(tst.st_mode):
            continue
        try:
            names = sorted(os.listdir(trash_dir))
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to list {trash_dir}: {exc}") from exc
        for name in names:
            p = trash_dir / name
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {p}: {exc}") from exc
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                staging_files.append((trash_dir, p))

    # 3. Abandoned DirLock staging directories: locks/.tmp-<token>/ (NEVER locks/<name>.lock/).
    locks_dir = store_dir / "locks"
    try:
        lst = os.lstat(locks_dir)
    except FileNotFoundError:
        lst = None
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to lstat {locks_dir}: {exc}") from exc

    if lst is not None and stat.S_ISDIR(lst.st_mode) and not stat.S_ISLNK(lst.st_mode):
        try:
            lock_entries = sorted(os.listdir(locks_dir))
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to list {locks_dir}: {exc}") from exc
        for name in lock_entries:
            if not name.startswith(".tmp-"):
                continue
            p = locks_dir / name
            try:
                st = os.lstat(p)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {p}: {exc}") from exc
            if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                staging_lock_dirs.append(p)
            elif stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                staging_files.append((locks_dir, p))

    return staging_files, staging_lock_dirs


def _remove_abandoned_lock_tmp_dir(
    tmp_lock_dir: Path,
    *,
    locks_dir: Path,
    sync_dir_fn: Callable[[Path], None],
) -> bool:
    """Safely remove ``locks/.tmp-<token>/`` via ``unlink(owner)`` + ``rmdir`` (NEVER direct dir unlink, D5)."""
    try:
        children = sorted(os.listdir(tmp_lock_dir))
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed listing abandoned lock staging directory {tmp_lock_dir}: {exc}"
        ) from exc

    for child in children:
        child_path = tmp_lock_dir / child
        try:
            cst = os.lstat(child_path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to lstat {child_path}: {exc}") from exc
        if stat.S_ISDIR(cst.st_mode) and not stat.S_ISLNK(cst.st_mode):
            raise IoError(
                f"Unexpected nested subdirectory inside abandoned lock staging dir: {child_path}"
            )
        try:
            os.unlink(child_path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed unlinking {child_path} inside {tmp_lock_dir}: {exc}"
            ) from exc

    try:
        os.rmdir(tmp_lock_dir)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno == errno.ENOTEMPTY:
            raise IoError.from_os_error(
                exc, f"Abandoned lock staging directory {tmp_lock_dir} was not empty on rmdir."
            ) from exc
        raise IoError.from_os_error(
            exc, f"Failed removing abandoned lock staging directory {tmp_lock_dir}: {exc}"
        ) from exc

    sync_dir_fn(locks_dir)
    return True


def _run_gc_four_phases(
    store_dir: Path,
    *,
    descriptor: StoreDescriptor,
    mount_info: MountInfo,
    dry_run: bool,
    quiescent: bool,
    retain: int,
    sqlite_version_override: tuple[int, int, int] | None,
    attested_backport: bool,
    sync_dir_fn: Callable[[Path], None],
) -> dict[str, Any]:
    """Execute unified Phases 1..4 (read-only preview when ``dry_run=True``)."""
    live_blob_hashes: set[str] = set()
    retained_receipts: int | None = None
    excluded_snapshot_paths: list[Path] = []
    orphan_snapshot_paths: list[Path] = []

    # ------------------------------------------------------------------
    # Phase 1 (Preflight) & Phase 2 (Mark live CAS blob hashes)
    # ZERO deletions permitted until Phases 1 & 2 succeed completely!
    # ------------------------------------------------------------------
    if descriptor.engine == "snapshot":
        commits_dir = store_dir / "commits"
        snapshots_dir = store_dir / "snapshots"

        head = discover_snapshot_head(store_dir)
        manifests = load_verified_receipt_chain(
            store_dir,
            head,
            expected_store_id=descriptor.store_id,
        )
        retained_receipts = head
        referenced_snapshots = {m.snapshot for m in manifests.values()}

        # Mandatory durable-receipt directory barrier BEFORE any deletion (E4/E6).
        if not dry_run:
            sync_dir_fn(commits_dir)
            sync_dir_fn(snapshots_dir)

        window_start = max(1, head - retain + 1)

        # Verify HEAD H (mandatory present) and every still-present snapshot in [window_start .. H-1].
        for gen in range(head, window_start - 1, -1):
            manifest = manifests[gen]
            snap_path = snapshots_dir / manifest.snapshot
            try:
                digest, byte_len = sha256_regular_file(snap_path)
            except FileNotFoundError as exc:
                if gen == head:
                    raise CorruptStoreError(
                        f"Missing HEAD snapshot file for generation {head}: {manifest.snapshot}"
                    ) from exc
                # E8: Absent historical snapshot (< H) with intact receipt is legally reclaimed!
                continue

            if byte_len != manifest.bytes or digest != manifest.sha256:
                raise CorruptStoreError(
                    f"Protected snapshot {manifest.snapshot} checksum/size mismatch: "
                    f"expected ({manifest.bytes}, {manifest.sha256}), got ({byte_len}, {digest})."
                )

            header = read_sqlite_header_readonly(snap_path)
            if header.application_id != APP_ID:
                raise CorruptStoreError(
                    f"Protected snapshot {manifest.snapshot} application_id mismatch: "
                    f"expected {APP_ID}, got {header.application_id}."
                )
            if header.user_version != manifest.schema_version:
                raise CorruptStoreError(
                    f"Protected snapshot {manifest.snapshot} header user_version "
                    f"{header.user_version} disagrees with manifest {manifest.schema_version}."
                )

            with open_frozen_snapshot_readonly(snap_path) as sconn:
                verify_fsqlite_meta_indexed(sconn, descriptor)
                uv = read_pragma_int(sconn, "user_version")
                if uv != manifest.schema_version:
                    raise CorruptStoreError(
                        f"Protected snapshot {manifest.snapshot} PRAGMA user_version {uv} "
                        f"disagrees with manifest {manifest.schema_version}."
                    )
                run_pragma_quick_check(sconn)
                if descriptor.blobs_mode == "cas":
                    refs = validate_blob_refs_table(sconn)
                    live_blob_hashes.update(collect_referenced_cas_hashes(sconn, refs))

        # Identify Phase 3 candidates: excluded historical snapshots (< window_start).
        for gen in range(1, window_start):
            snap_path = snapshots_dir / manifests[gen].snapshot
            try:
                st = os.lstat(snap_path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {snap_path}: {exc}") from exc
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                excluded_snapshot_paths.append(snap_path)

        # Identify Phase 3 candidates: final-name orphans unreferenced by commits/1..H.
        try:
            snap_entries = sorted(os.listdir(snapshots_dir))
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to list {snapshots_dir}: {exc}") from exc
        for name in snap_entries:
            if SNAPSHOT_FILENAME_RE.match(name) is None:
                continue
            if name in referenced_snapshots:
                continue
            orphan_path = snapshots_dir / name
            try:
                ost = os.lstat(orphan_path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to lstat {orphan_path}: {exc}") from exc
            if stat.S_ISREG(ost.st_mode) and not stat.S_ISLNK(ost.st_mode):
                orphan_snapshot_paths.append(orphan_path)
    else:
        # engine == "wal": verify data.sqlite + quick_check + fsqlite_blob_refs (if cas).
        with open_wal_readonly_for_inspection(
            store_dir,
            descriptor=descriptor,
            mount_info=mount_info,
            allow_header_only_fallback=False,
            sqlite_version_override=sqlite_version_override,
            attested_backport=attested_backport,
        ) as (conn, _uv, _diags):
            assert conn is not None
            verify_fsqlite_meta_indexed(conn, descriptor)
            read_wal_revision_dict(conn)
            run_pragma_quick_check(conn)
            if descriptor.blobs_mode == "cas":
                refs = validate_blob_refs_table(conn)
                live_blob_hashes.update(collect_referenced_cas_hashes(conn, refs))

    # Identify Phase 4 candidates (CAS blobs + abandoned staging).
    reclaimable_blob_entries = (
        _discover_unreferenced_cas_blobs(store_dir, live_blob_hashes)
        if descriptor.blobs_mode == "cas"
        else []
    )
    staging_files, staging_lock_dirs = _discover_abandoned_staging(store_dir)

    reclaimable_snapshots = len(excluded_snapshot_paths)
    reclaimable_orphans = len(orphan_snapshot_paths)
    reclaimable_blobs = len(reclaimable_blob_entries)
    reclaimable_staging = len(staging_files) + len(staging_lock_dirs)

    deleted_snapshots = 0
    deleted_orphans = 0
    deleted_blobs = 0
    deleted_staging = 0

    if not dry_run:
        # ------------------------------------------------------------------
        # Phase 3: Durably retire excluded snapshots & final-name orphans
        # STRICTLY BEFORE Phase 4 sweeps blobs/cas/ (E4)!
        # Permanent commits/1..H receipts are NEVER deleted.
        # ------------------------------------------------------------------
        if descriptor.engine == "snapshot":
            snapshots_dir = store_dir / "snapshots"
            snap_trash_dir = snapshots_dir / ".trash"
            for snap_path in excluded_snapshot_paths:
                if _two_phase_delete_file(
                    snap_path,
                    src_dir=snapshots_dir,
                    trash_dir=snap_trash_dir,
                    sync_dir_fn=sync_dir_fn,
                ):
                    deleted_snapshots += 1
            for orphan_path in orphan_snapshot_paths:
                if _two_phase_delete_file(
                    orphan_path,
                    src_dir=snapshots_dir,
                    trash_dir=snap_trash_dir,
                    sync_dir_fn=sync_dir_fn,
                ):
                    deleted_orphans += 1

        # ------------------------------------------------------------------
        # Phase 4: Sweep unreferenced blobs/cas/ & clean abandoned staging
        # ------------------------------------------------------------------
        if descriptor.blobs_mode == "cas" and reclaimable_blob_entries:
            blobs_trash_dir = store_dir / "blobs" / ".trash"
            for shard_dir, blob_path in reclaimable_blob_entries:
                if _two_phase_delete_file(
                    blob_path,
                    src_dir=shard_dir,
                    trash_dir=blobs_trash_dir,
                    sync_dir_fn=sync_dir_fn,
                ):
                    deleted_blobs += 1

        # Sync <store_dir> first if removing leftover init.intent.json alongside valid fsqlite.json.
        if any(
            fpath.name == "init.intent.json" and pdir == store_dir for pdir, fpath in staging_files
        ):
            sync_dir_fn(store_dir)

        touched_dirs: set[Path] = set()
        for parent_dir, fpath in staging_files:
            try:
                os.unlink(fpath)
                deleted_staging += 1
                touched_dirs.add(parent_dir)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed unlinking abandoned staging file {fpath}: {exc}"
                ) from exc

        for touched in sorted(touched_dirs):
            sync_dir_fn(touched)

        locks_dir = store_dir / "locks"
        for tmp_lock_dir in staging_lock_dirs:
            if _remove_abandoned_lock_tmp_dir(
                tmp_lock_dir,
                locks_dir=locks_dir,
                sync_dir_fn=sync_dir_fn,
            ):
                deleted_staging += 1

    return {
        "dry_run": dry_run,
        "quiescent": quiescent,
        "retain": retain,
        "reclaimable_snapshots": reclaimable_snapshots,
        "reclaimable_orphans": reclaimable_orphans,
        "reclaimable_blobs": reclaimable_blobs,
        "reclaimable_staging": reclaimable_staging,
        "deleted_snapshots": deleted_snapshots,
        "deleted_orphans": deleted_orphans,
        "deleted_blobs": deleted_blobs,
        "deleted_staging": deleted_staging,
        "retained_receipts": retained_receipts,
    }


# ---------------------------------------------------------------------------
# Public Entry Point: keyword-only gc_store (F2, E4, E6, E7, E8)
# ---------------------------------------------------------------------------


def gc_store(
    path: Path | str,
    *,
    dry_run: bool = True,
    quiescent: bool = False,
    retain: int = 2,
    lock_timeout_ms: int = DEFAULT_MAINTENANCE_LOCK_TIMEOUT_MS,
    allow_qualified_shared: bool = False,
    mount_resolver: Callable[[Path], MountInfo] | None = None,
    sqlite_version_override: tuple[int, int, int] | None = None,
    attested_backport: bool = False,
    sync_dir_fn: Callable[[Path], None] = sync_dir,
) -> dict[str, Any]:
    """Run unified 4-phase preview or quiescent destructive GC returning the exact ``gc`` envelope.

    Keyword-only options after *path* enforce ``F2`` (rejecting positional booleans with
    ``TypeError`` strictly before any filesystem I/O).
    """
    check_process_not_forked()

    if type(dry_run) is not bool:
        raise InvalidArgumentError(f"dry_run must be a bool, got {type(dry_run).__name__}.")
    if type(quiescent) is not bool:
        raise InvalidArgumentError(f"quiescent must be a bool, got {type(quiescent).__name__}.")
    if not is_exact_int(retain) or retain < 1:
        raise InvalidArgumentError(f"retain must be an exact integer >= 1, got {retain!r}.")
    if not is_exact_int(lock_timeout_ms) or lock_timeout_ms < 0:
        raise InvalidArgumentError(
            f"lock_timeout_ms must be a non-negative integer, got {lock_timeout_ms!r}."
        )
    if not dry_run and not quiescent:
        raise QuiescenceRequiredError(
            "Destructive garbage collection (dry_run=False / --apply) requires explicit "
            "quiescent=True (--quiescent)."
        )

    req_path = Path(path)
    descriptor = read_store_descriptor(req_path)
    resolve_fn = resolve_mount if mount_resolver is None else mount_resolver
    mount_info = resolve_fn(req_path)

    if descriptor.engine == "wal":
        if not admit_mount(mount_info, engine="wal", durability=descriptor.durability):
            raise NonLocalMountError(
                f"Mount {mount_info.mount_point!r} (fstype={mount_info.fstype!r}) "
                f"cannot admit wal GC for durability={descriptor.durability!r}."
            )
        check_sqlite_version(sqlite_version_override, attested_backport=attested_backport)
    elif not dry_run and not admit_mount(
        mount_info,
        engine="snapshot",
        durability=descriptor.durability,
        allow_qualified_shared=allow_qualified_shared,
    ):
        # Shared-mount prerequisite for destructive snapshot GC (E6): require local or qualified shared mount.
        raise NonLocalMountError(
            f"Mount {mount_info.mount_point!r} (fstype={mount_info.fstype!r}, "
            f"local_locks={mount_info.local_locks}, persistent={mount_info.persistent}) "
            "cannot admit destructive snapshot GC without a qualified coherent mount profile."
        )

    if dry_run:
        # Strictly zero writes on preview modes (never creates locks/gc.lock/).
        gc_payload = _run_gc_four_phases(
            req_path,
            descriptor=descriptor,
            mount_info=mount_info,
            dry_run=True,
            quiescent=quiescent,
            retain=retain,
            sqlite_version_override=sqlite_version_override,
            attested_backport=attested_backport,
            sync_dir_fn=sync_dir_fn,
        )
    else:
        gc_lock = DirLock(
            req_path / "locks",
            "gc",
            local_locks=mount_info.local_locks,
            timeout_ms=lock_timeout_ms,
            purpose="gc",
            sync_dir_fn=sync_dir_fn,
        )
        with gc_lock:
            gc_payload = _run_gc_four_phases(
                req_path,
                descriptor=descriptor,
                mount_info=mount_info,
                dry_run=False,
                quiescent=True,
                retain=retain,
                sqlite_version_override=sqlite_version_override,
                attested_backport=attested_backport,
                sync_dir_fn=sync_dir_fn,
            )

    envelope = build_store_base_envelope(
        ok=True,
        state="healthy",
        depth=None,
        path=req_path,
        effective_path=req_path,
        relocated=False,
        sharing_scope="shared-local",
        descriptor=descriptor,
        checks=empty_checks(),
        error=None,
    )
    envelope["gc"] = gc_payload
    return envelope


__all__ = [
    "gc_store",
]
