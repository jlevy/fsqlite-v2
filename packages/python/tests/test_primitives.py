"""Comprehensive conformance and live tests for fsqlite f2.0 foundational Python primitives."""

from __future__ import annotations

import errno
import json
import math
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from fsqlite.dirlock import (
    OWNER_REQUIRED_KEYS,
    DirLock,
    LocalIdentity,
    OwnerMetadata,
    PidProbeResult,
    encode_darwin_pid_start,
    evaluate_owner_stale,
    evaluate_owner_stale_detailed,
    get_local_identity,
    inspect_locks_readonly,
    normalize_boot_id,
    parse_linux_pid_namespace,
    parse_linux_proc_stat,
    parse_owner_metadata,
    validate_owner_dict,
)
from fsqlite.durability import (
    DARWIN_F_BARRIERFSYNC,
    DARWIN_F_FULLFSYNC,
    DARWIN_FALLBACK_ERRNOS,
    canonical_publish_create_only,
    fs_now_ms,
    sync_dir,
    sync_fd,
    sync_file,
)
from fsqlite.errors import (
    ERROR_REGISTRY,
    CommitOutcomeUnknownError,
    FsqliteError,
    InvalidArgumentError,
    InvalidDescriptorError,
    IoError,
    LockTimeoutError,
    NonLocalMountError,
    UnsupportedFormatError,
)
from fsqlite.json_strict import (
    APP_ID,
    FORMAT_VERSION,
    MAX_DESCRIPTOR_BYTES,
    SAFE_INT_MAX,
    SAFE_INT_MIN,
    NonRegularFileError,
    StrictJsonError,
    canonical_json_bytes,
    is_valid_rfc3339_utc,
    is_valid_uuidv4,
    new_uuidv4,
    parse_descriptor_bytes,
    parse_json_strict_bytes,
    read_bounded_regular_file,
    utc_now_iso,
)
from fsqlite.mount import (
    MountInfo,
    admit_mount,
    canonical_relocation_hash,
    classify_fstype,
    mount_admission_action,
    parse_mountinfo,
    resolve_mount,
    resolve_mountinfo_topology,
    resolve_relocation,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFORMANCE_DIR = REPO_ROOT / "conformance"
SCHEMAS_DIR = CONFORMANCE_DIR / "schemas"
FIXTURES_DIR = CONFORMANCE_DIR / "fixtures"


# ---------------------------------------------------------------------------
# 1. Error taxonomy conformance tests
# ---------------------------------------------------------------------------


def test_error_taxonomy_matches_conformance_schema() -> None:
    taxonomy = json.loads((SCHEMAS_DIR / "error-taxonomy.json").read_text(encoding="utf-8"))
    envelopes = json.loads((SCHEMAS_DIR / "cli-envelopes.json").read_text(encoding="utf-8"))
    expected_error_keys = tuple(envelopes["shared_objects"]["error"]["required_keys"])
    assert expected_error_keys == ("code", "name", "message", "details")

    schema_errors = taxonomy["errors"]
    assert len(schema_errors) == 20
    assert len(ERROR_REGISTRY) == len(schema_errors)

    for entry in schema_errors:
        code = entry["json_code"]
        assert code in ERROR_REGISTRY, f"Missing error class for code {code}"
        cls = ERROR_REGISTRY[code]
        assert cls.__name__ == entry["library_error"]
        assert cls.code == code
        assert cls.exit_code == entry["exit_code"]
        assert cls.envelope_state == entry["envelope_state"]
        assert cls.retryable_in_write_retryable == entry["retryable_in_write_retryable"]

        # Instantiate and verify exact 4-key to_dict() shape.
        if cls is CommitOutcomeUnknownError:
            err: FsqliteError = CommitOutcomeUnknownError(
                "indeterminate",
                attempt_id=new_uuidv4(),
                version=43,
            )
        elif cls is UnsupportedFormatError:
            err = UnsupportedFormatError("future format", format_version="f3.0")
        else:
            err = cls("diagnostic message")

        payload = err.to_dict()
        assert tuple(payload.keys()) == expected_error_keys
        assert payload["code"] == code
        assert payload["name"] == entry["library_error"]
        assert isinstance(payload["message"], str)
        assert len(payload["message"]) >= 1
        assert isinstance(payload["details"], dict)
        for req_key in entry["required_details"]:
            assert req_key in payload["details"]


def test_commit_outcome_unknown_and_unsupported_format_details() -> None:
    aid = new_uuidv4()
    err1 = CommitOutcomeUnknownError("lost reply", attempt_id=aid, target_version=7)
    assert err1.attempt_id == aid
    assert err1.version == 7
    assert err1.target_version == 7
    assert err1.details == {"attempt_id": aid, "version": 7}
    assert err1.exit_code == 1

    err2 = UnsupportedFormatError(format="f9.9")
    assert err2.format_version == "f9.9"
    assert err2.details == {"format": "f9.9"}
    assert err2.exit_code == 4

    io_err = IoError.from_os_error(OSError(errno.EIO, "disk failure"))
    assert io_err.code == "IO_ERROR"
    assert io_err.details["errno"] == errno.EIO


# ---------------------------------------------------------------------------
# 2. Strict JSON & descriptor conformance vectors (all 27 files)
# ---------------------------------------------------------------------------


def _load_strict_json_cases() -> list[dict[str, Any]]:
    data = json.loads((FIXTURES_DIR / "strict-json" / "cases.json").read_text(encoding="utf-8"))
    cases = data["cases"]
    assert len(cases) == 27
    return cases


@pytest.mark.parametrize(
    "case",
    _load_strict_json_cases(),
    ids=lambda c: c["id"],
)
def test_strict_json_descriptor_conformance_vector(case: dict[str, Any]) -> None:
    raw = (FIXTURES_DIR / "strict-json" / case["file"]).read_bytes()
    if case["descriptor_valid"]:
        desc = parse_descriptor_bytes(raw)
        assert desc.format == FORMAT_VERSION
        assert desc.app_id == APP_ID
        assert is_valid_uuidv4(desc.store_id)
        assert is_valid_rfc3339_utc(desc.created_at)
        assert desc.to_dict()["format"] == "f2.0"
        return

    with pytest.raises(FsqliteError) as exc_info:
        parse_descriptor_bytes(raw)
    err = exc_info.value
    assert err.code == case["expected_error_code"]
    assert err.name == case["expected_error_name"]
    assert err.exit_code == case["expected_exit_code"]
    assert err.details == case["expected_error_details"]
    if case["expected_error_code"] == "INVALID_DESCRIPTOR":
        assert isinstance(err, InvalidDescriptorError)
    elif case["expected_error_code"] == "UNSUPPORTED_FORMAT":
        assert isinstance(err, UnsupportedFormatError)


def test_cross_language_numeric_profile_from_schedules() -> None:
    schedules = json.loads(
        (FIXTURES_DIR / "schedules" / "schedules.json").read_text(encoding="utf-8")
    )
    profile = schedules["cross_language_numeric_profile"]
    assert profile["min_safe_integer"] == SAFE_INT_MIN
    assert profile["max_safe_integer"] == SAFE_INT_MAX

    for token in profile["accepted_boundary_tokens"]:
        parsed = parse_json_strict_bytes(f'{{"n": {token}}}'.encode("ascii"))
        assert parsed["n"] == int(token)
        assert type(parsed["n"]) is int

    for token in profile["rejected_tokens"]:
        with pytest.raises(StrictJsonError):
            parse_json_strict_bytes(f'{{"n": {token}}}'.encode("ascii"))

    # Negative zero normalization in non-schema payloads.
    neg_zero = parse_json_strict_bytes(b'{"i": -0, "f": -0.0, "arr": [-0, -0.0]}')
    assert neg_zero["i"] == 0
    assert type(neg_zero["i"]) is int
    assert neg_zero["f"] == 0.0
    assert math.copysign(1.0, neg_zero["f"]) > 0
    assert neg_zero["arr"][0] == 0
    assert type(neg_zero["arr"][0]) is int
    assert math.copysign(1.0, neg_zero["arr"][1]) > 0

    # Exact schema integer tokens reject -0, .0, exponent, string, bool.
    for bad in (b"-0", b"1.0", b"1e0", b'"1"', b"true", b"false", b"null"):
        with pytest.raises(StrictJsonError):
            parse_json_strict_bytes(
                b'{"version": ' + bad + b"}",
                schema_int_keys=frozenset({"version"}),
            )
    good = parse_json_strict_bytes(
        b'{"version": 0, "pid_start": null}',
        schema_int_keys=frozenset({"version"}),
        nullable_schema_int_keys=frozenset({"pid_start"}),
    )
    assert good == {"version": 0, "pid_start": None}


def test_strict_json_string_and_bounded_file_guards(tmp_path: Path) -> None:
    # Reject NUL byte and lone surrogate in JSON strings and keys.
    with pytest.raises(StrictJsonError):
        parse_json_strict_bytes(b'{"a": "hello\\u0000world"}')
    with pytest.raises(StrictJsonError):
        parse_json_strict_bytes(b'{"a\\u0000b": 1}')
    with pytest.raises(StrictJsonError):
        parse_json_strict_bytes(b'{"a": "\\uD800"}')
    with pytest.raises(StrictJsonError):
        parse_json_strict_bytes(b'{"a": 1, "a": 2}')
    with pytest.raises(StrictJsonError):
        parse_json_strict_bytes(b"\xff\xfe")

    # Calendar validation on timestamps.
    assert is_valid_rfc3339_utc(utc_now_iso())
    assert is_valid_rfc3339_utc("2026-12-15T23:00:00.123456789Z")
    assert not is_valid_rfc3339_utc("2026-02-30T00:00:00Z")
    assert not is_valid_rfc3339_utc("2026-12-15T23:00:00+00:00")

    # Canonical JSON bytes normalization.
    canon = canonical_json_bytes({"b": -0.0, "a": 1})
    assert canon == b'{"a":1,"b":0.0}'

    # Bounded O_NOFOLLOW regular file reads.
    reg = tmp_path / "desc.json"
    reg.write_bytes(b'{"ok":true}')
    raw, st = read_bounded_regular_file(reg, max_bytes=MAX_DESCRIPTOR_BYTES)
    assert raw == b'{"ok":true}'
    assert stat.S_ISREG(st.st_mode)

    link = tmp_path / "link.json"
    link.symlink_to(reg)
    with pytest.raises(NonRegularFileError):
        read_bounded_regular_file(link, max_bytes=MAX_DESCRIPTOR_BYTES)

    sub = tmp_path / "adir"
    sub.mkdir()
    with pytest.raises(NonRegularFileError):
        read_bounded_regular_file(sub, max_bytes=MAX_DESCRIPTOR_BYTES)

    big = tmp_path / "big.json"
    big.write_bytes(b" " * 101)
    with pytest.raises(StrictJsonError):
        read_bounded_regular_file(big, max_bytes=100)

    with pytest.raises(FileNotFoundError):
        read_bounded_regular_file(tmp_path / "missing.json", max_bytes=100)

    # Non-root EACCES must propagate as IoError (never downgraded to StrictJsonError).
    if os.geteuid() != 0:
        unreadable = tmp_path / "unreadable.json"
        unreadable.write_bytes(b"{}")
        os.chmod(unreadable, 0o000)
        try:
            with pytest.raises(IoError):
                read_bounded_regular_file(unreadable, max_bytes=100)
        finally:
            os.chmod(unreadable, 0o600)


def test_linux_sync_fd_calls_fsync_and_wraps_errors() -> None:
    seen: list[int] = []
    sync_fd(19, platform="linux", fsync_fn=seen.append)
    assert seen == [19]

    def fail_fsync(fd: int) -> None:
        raise OSError(errno.EIO, "i/o error")

    with pytest.raises(IoError) as exc_info:
        sync_fd(19, platform="linux", fsync_fn=fail_fsync)
    assert exc_info.value.details["errno"] == errno.EIO


# ---------------------------------------------------------------------------
# 3. Durability barrier & F9 create-only publish tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fatal_errno",
    [errno.EIO, errno.ENOSPC, errno.EBADF, errno.EACCES, errno.EROFS],
)
def test_darwin_sync_fd_propagates_fatal_errnos_immediately(fatal_errno: int) -> None:
    calls: list[tuple[str, int]] = []

    def fake_fcntl(fd: int, cmd: int) -> int:
        calls.append(("fcntl", cmd))
        raise OSError(fatal_errno, os.strerror(fatal_errno))

    def fake_fsync(fd: int) -> None:
        calls.append(("fsync", fd))

    with pytest.raises(IoError) as exc_info:
        sync_fd(42, platform="darwin", fcntl_fn=fake_fcntl, fsync_fn=fake_fsync)
    assert exc_info.value.details["errno"] == fatal_errno
    # Must NOT fall back to F_BARRIERFSYNC or fsync on fatal errno!
    assert calls == [("fcntl", DARWIN_F_FULLFSYNC)]


@pytest.mark.parametrize("fallback_errno", sorted(DARWIN_FALLBACK_ERRNOS))
def test_darwin_sync_fd_fallback_ladder_for_files_and_dirs(
    tmp_path: Path, fallback_errno: int
) -> None:
    # 1. F_FULLFSYNC fallback -> F_BARRIERFSYNC succeeds.
    calls_step2: list[tuple[str, int]] = []

    def fcntl_step2(fd: int, cmd: int) -> int:
        calls_step2.append(("fcntl", cmd))
        if cmd == DARWIN_F_FULLFSYNC:
            raise OSError(fallback_errno, "unsupported")
        return 0

    sync_fd(7, platform="darwin", fcntl_fn=fcntl_step2, fsync_fn=lambda _: None)
    assert calls_step2 == [("fcntl", DARWIN_F_FULLFSYNC), ("fcntl", DARWIN_F_BARRIERFSYNC)]

    # 2. Both F_FULLFSYNC and F_BARRIERFSYNC fail with fallback errno -> fsync succeeds.
    calls_step3: list[tuple[str, int]] = []

    def fcntl_step3(fd: int, cmd: int) -> int:
        calls_step3.append(("fcntl", cmd))
        raise OSError(fallback_errno, "unsupported")

    def fsync_step3(fd: int) -> None:
        calls_step3.append(("fsync", fd))

    target_file = tmp_path / "f.bin"
    target_file.write_bytes(b"abc")
    sync_file(target_file, platform="darwin", fcntl_fn=fcntl_step3, fsync_fn=fsync_step3)
    assert [c[0] for c in calls_step3] == ["fcntl", "fcntl", "fsync"]
    assert calls_step3[0][1] == DARWIN_F_FULLFSYNC
    assert calls_step3[1][1] == DARWIN_F_BARRIERFSYNC

    # 3. Same fallback ladder applies identically to sync_dir!
    dir_calls: list[tuple[str, int]] = []

    def fcntl_dir(fd: int, cmd: int) -> int:
        dir_calls.append(("fcntl", cmd))
        raise OSError(fallback_errno, "unsupported")

    def fsync_dir(fd: int) -> None:
        dir_calls.append(("fsync", fd))

    sync_dir(tmp_path, platform="darwin", fcntl_fn=fcntl_dir, fsync_fn=fsync_dir)
    assert [c[0] for c in dir_calls] == ["fcntl", "fcntl", "fsync"]

    # 4. F_BARRIERFSYNC fatal EIO must NOT fall back to fsync!
    barrier_calls: list[tuple[str, int]] = []

    def fcntl_barrier_eio(fd: int, cmd: int) -> int:
        barrier_calls.append(("fcntl", cmd))
        if cmd == DARWIN_F_FULLFSYNC:
            raise OSError(fallback_errno, "unsupported")
        raise OSError(errno.EIO, "hardware I/O failure")

    with pytest.raises(IoError) as exc_info:
        sync_fd(
            7,
            platform="darwin",
            fcntl_fn=fcntl_barrier_eio,
            fsync_fn=lambda fd: barrier_calls.append(("fsync", fd)),
        )
    assert exc_info.value.details["errno"] == errno.EIO
    assert barrier_calls == [("fcntl", DARWIN_F_FULLFSYNC), ("fcntl", DARWIN_F_BARRIERFSYNC)]


def test_live_sync_and_fs_now_ms_and_f9_create_only_publish(tmp_path: Path) -> None:
    # Live fs_now_ms leaves zero leftover .clock-* probe files.
    now_ms = fs_now_ms(tmp_path)
    assert now_ms > 1_600_000_000_000
    assert list(tmp_path.iterdir()) == []

    # F9 canonical publish: verify exact syscall order and permissions.
    events: list[str] = []

    def track_sync_fd(fd: int) -> None:
        events.append("sync_fd")
        sync_fd(fd)

    def track_link(src: Path, dst: Path) -> None:
        events.append("link")
        os.link(src, dst)

    def track_sync_dir(d: Path) -> None:
        events.append("sync_dir")
        # Before sync_dir finishes, staged temp file MUST still exist!
        tmps = [p for p in d.iterdir() if p.name.startswith("fsqlite.json.tmp.")]
        assert len(tmps) == 1
        sync_dir(d)

    published, tmp_used = canonical_publish_create_only(
        tmp_path,
        "fsqlite.json",
        b'{"hello":"world"}',
        temp_prefix="fsqlite.json.tmp",
        sync_fd_fn=track_sync_fd,
        link_fn=track_link,
        sync_dir_fn=track_sync_dir,
    )
    assert published is True
    assert events == ["sync_fd", "link", "sync_dir"]
    assert not tmp_used.exists()
    target = tmp_path / "fsqlite.json"
    assert target.read_bytes() == b'{"hello":"world"}'
    assert (target.stat().st_mode & 0o777) == 0o600

    # EEXIST preserves existing target and preserves tmp_path by default for reconciliation.
    published2, tmp2 = canonical_publish_create_only(
        tmp_path,
        "fsqlite.json",
        b'{"hello":"second"}',
        temp_prefix="fsqlite.json.tmp",
    )
    assert published2 is False
    assert tmp2.exists()
    assert target.read_bytes() == b'{"hello":"world"}'
    tmp2.unlink()

    # Failed post-link sync_dir MUST preserve tmp_path as crash evidence!
    def failing_sync_dir(d: Path) -> None:
        raise IoError("injected sync_dir EIO", details={"errno": errno.EIO})

    with pytest.raises(IoError):
        canonical_publish_create_only(
            tmp_path,
            "second.json",
            b"{}",
            temp_prefix="second.json.tmp",
            sync_dir_fn=failing_sync_dir,
        )
    assert (tmp_path / "second.json").exists()
    preserved_tmps = [p for p in tmp_path.iterdir() if p.name.startswith("second.json.tmp.")]
    assert len(preserved_tmps) == 1

    # Ambiguous link() error preserves tmp_path; deterministic EOPNOTSUPP cleans it up.
    def ambiguous_link(src: Path, dst: Path) -> None:
        raise OSError(errno.EIO, "lost RPC reply")

    with pytest.raises(IoError):
        canonical_publish_create_only(
            tmp_path,
            "ambig.json",
            b"{}",
            temp_prefix="ambig.json.tmp",
            link_fn=ambiguous_link,
        )
    assert len([p for p in tmp_path.iterdir() if p.name.startswith("ambig.json.tmp.")]) == 1

    def unsupported_link(src: Path, dst: Path) -> None:
        raise OSError(errno.EOPNOTSUPP, "no hard links")

    with pytest.raises(IoError):
        canonical_publish_create_only(
            tmp_path,
            "nolink.json",
            b"{}",
            temp_prefix="nolink.json.tmp",
            link_fn=unsupported_link,
        )
    assert [p for p in tmp_path.iterdir() if p.name.startswith("nolink.json.tmp.")] == []


# ---------------------------------------------------------------------------
# 4. Mount topology, admission matrix, and cache relocation tests (all 14 cases)
# ---------------------------------------------------------------------------


def _load_mountinfo_cases() -> list[dict[str, Any]]:
    data = json.loads((FIXTURES_DIR / "mountinfo" / "cases.json").read_text(encoding="utf-8"))
    cases = data["cases"]
    assert len(cases) == 14
    return cases


@pytest.mark.parametrize(
    "case",
    _load_mountinfo_cases(),
    ids=lambda c: c["id"],
)
def test_mountinfo_conformance_vector(case: dict[str, Any]) -> None:
    text = (FIXTURES_DIR / "mountinfo" / case["file"]).read_text(encoding="utf-8")
    entries = parse_mountinfo(text)
    expected = case["expected"]

    # Option 1: STATX_MNT_ID direct field-1 lookup.
    via_statx = resolve_mountinfo_topology(
        case["target_path"], entries, mnt_id=case["statx_mnt_id"]
    )
    assert via_statx.resolution_method == "statx_mountinfo"
    assert via_statx.mount_id == expected["mount_id"]
    assert via_statx.mount_point == expected["mount_point"]
    assert via_statx.fstype == expected["fstype"]
    assert via_statx.classification == expected["classification"]
    assert via_statx.local_locks is expected["local_locks"]
    assert via_statx.persistent is expected["persistent"]

    # Option 2: Visible parent-ID mount tree traversal (handles hidden children & B8 over-mounts).
    via_tree = resolve_mountinfo_topology(case["target_path"], entries, mnt_id=None)
    assert via_tree.resolution_method == "mountinfo_tree"
    assert via_tree.mount_id == expected["mount_id"]
    assert via_tree.mount_point == expected["mount_point"]
    assert via_tree.fstype == expected["fstype"]
    assert via_tree.classification == expected["classification"]
    assert via_tree.local_locks is expected["local_locks"]
    assert via_tree.persistent is expected["persistent"]

    # C12 negative check: 64-bit STATX_MNT_ID_UNIQUE must NEVER match field 1.
    if "statx_mnt_id_unique_negative" in case:
        neg = resolve_mountinfo_topology(
            case["target_path"], entries, mnt_id=case["statx_mnt_id_unique_negative"]
        )
        assert neg.classification == "unknown"
        assert neg.local_locks is False
        assert neg.persistent is False
        assert neg.resolution_method == "unknown"

    # Full 4-cell admission matrix verification.
    for mode_key, expected_adm in expected["admission"].items():
        engine, durability = mode_key.split("+")
        action = mount_admission_action(via_tree, engine=engine, durability=durability)
        assert action == expected_adm["action"]
        if action == "allow":
            assert admit_mount(via_tree, engine=engine, durability=durability) is True
        elif action == "allow_qualified":
            assert admit_mount(via_tree, engine=engine, durability=durability) is False
            assert (
                admit_mount(
                    via_tree,
                    engine=engine,
                    durability=durability,
                    allow_qualified_shared=True,
                )
                is True
            )
        else:
            assert admit_mount(via_tree, engine=engine, durability=durability) is False


def test_darwin_fstype_classification_and_live_resolve_mount(tmp_path: Path) -> None:
    assert classify_fstype("apfs", is_local_flag=True, platform="darwin") == (
        "local-disk",
        True,
        True,
    )
    assert classify_fstype("hfs", is_local_flag=True, platform="darwin") == (
        "local-disk",
        True,
        True,
    )
    # Missing MNT_LOCAL on Darwin MUST fail closed.
    assert classify_fstype("apfs", is_local_flag=False, platform="darwin") == (
        "unknown",
        False,
        False,
    )
    assert classify_fstype("apfs", is_local_flag=None, platform="darwin") == (
        "unknown",
        False,
        False,
    )
    for denied in ("macfuse", "osxfuse", "fusefs", "fuse.sshfs", "autofs", "devfs", "overlay"):
        assert classify_fstype(denied, is_local_flag=True, platform="darwin") == (
            "unknown",
            False,
            False,
        )
    for shared in ("nfs", "nfs4", "smbfs", "cifs", "afpfs", "9p", "virtiofs"):
        assert classify_fstype(shared, is_local_flag=True, platform="darwin") == (
            "persistent-shared",
            False,
            True,
        )

    # Live resolve_mount on existing & non-existent child performs zero writes.
    missing_child = tmp_path / "does" / "not" / "exist"
    info = resolve_mount(missing_child)
    assert not (tmp_path / "does").exists()
    assert set(info.to_dict().keys()) == {
        "fstype",
        "local_locks",
        "persistent",
        "mount_point",
        "resolution_method",
    }
    if sys.platform == "darwin":
        assert info.resolution_method == "statfs"
        assert info.local_locks is True
    elif sys.platform.startswith("linux"):
        assert info.resolution_method in ("statx_mountinfo", "mountinfo_tree")
        assert info.local_locks is True
    assert info.device_id is not None


def test_canonical_relocation_hash_and_cache_relocation(tmp_path: Path) -> None:
    real_parent = tmp_path / "real_parent"
    real_parent.mkdir()
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(real_parent)

    canon_before, hash_before = canonical_relocation_hash(sym_parent / "future" / "store")
    canon_direct, hash_direct = canonical_relocation_hash(real_parent / "future" / "store")
    assert canon_before == canon_direct
    assert hash_before == hash_direct
    assert len(hash_before) == 32

    (real_parent / "future" / "store").mkdir(parents=True)
    canon_after, hash_after = canonical_relocation_hash(sym_parent / "future" / "store")
    assert canon_after == canon_before
    assert hash_after == hash_before

    nfs_mount = MountInfo(
        fstype="nfs4",
        mount_point="/mnt/nfs",
        classification="persistent-shared",
        local_locks=False,
        persistent=True,
        resolution_method="mountinfo_tree",
    )
    local_mount = MountInfo(
        fstype="ext4",
        mount_point="/",
        classification="local-disk",
        local_locks=True,
        persistent=True,
        resolution_method="mountinfo_tree",
    )

    # Shared relocation via FSQLITE_LOCAL_CACHE_ROOT across distinct user envs.
    shared_root = tmp_path / "shared_cache_root"
    reloc_a = resolve_relocation(
        real_parent / "future" / "store",
        nfs_mount,
        engine="wal",
        durability="cache",
        env={"FSQLITE_LOCAL_CACHE_ROOT": str(shared_root), "TMPDIR": str(tmp_path / "t1")},
        mount_resolver=lambda _: local_mount,
    )
    reloc_b = resolve_relocation(
        sym_parent / "future" / "store",
        nfs_mount,
        engine="wal",
        durability="cache",
        env={"FSQLITE_LOCAL_CACHE_ROOT": str(shared_root), "TMPDIR": str(tmp_path / "t2")},
        mount_resolver=lambda _: local_mount,
    )
    assert reloc_a.relocated is True
    assert reloc_a.sharing_scope == "shared-local"
    assert reloc_a.effective_path == reloc_b.effective_path
    assert (Path(reloc_a.effective_path).stat().st_mode & 0o777) == 0o700
    assert (shared_root.stat().st_mode & 0o777) == 0o700

    # Pre-squatted 0755 root MUST be rejected and fall through to next candidate (C15).
    bad_root = tmp_path / "squatted_0755"
    bad_root.mkdir(mode=0o755)
    os.chmod(bad_root, 0o755)
    good_xdg = tmp_path / "good_xdg"
    reloc_fallback = resolve_relocation(
        real_parent / "future" / "store",
        nfs_mount,
        engine="wal",
        durability="cache",
        env={
            "FSQLITE_LOCAL_CACHE_ROOT": str(bad_root),
            "XDG_RUNTIME_DIR": str(good_xdg),
        },
        mount_resolver=lambda _: local_mount,
    )
    assert reloc_fallback.sharing_scope == "shared-local"
    assert reloc_fallback.effective_path.startswith(str(good_xdg / "fsqlite-cache"))

    # Symlink candidate root MUST also be rejected.
    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(shared_root)
    reloc_sym = resolve_relocation(
        real_parent / "future" / "store",
        nfs_mount,
        engine="wal",
        durability="cache",
        env={
            "FSQLITE_LOCAL_CACHE_ROOT": str(sym_root),
            "XDG_RUNTIME_DIR": str(good_xdg),
        },
        mount_resolver=lambda _: local_mount,
    )
    assert reloc_sym.effective_path.startswith(str(good_xdg / "fsqlite-cache"))

    # When ALL shared candidates fail verification: fail closed with NonLocalMountError by default!
    def reject_all_mounts(_: Path) -> MountInfo:
        return nfs_mount

    with pytest.raises(NonLocalMountError):
        resolve_relocation(
            real_parent / "future" / "store",
            nfs_mount,
            engine="wal",
            durability="cache",
            env={"FSQLITE_LOCAL_CACHE_ROOT": str(bad_root)},
            mount_resolver=reject_all_mounts,
        )

    # Opt-in allow_private_fallback=True -> process-private-disk (NEVER shared-local).
    private_base = tmp_path / "priv_base"
    private_base.mkdir()
    squatted_tmp = private_base / f"fsqlite-cache-{os.geteuid()}"
    squatted_tmp.mkdir()
    os.chmod(squatted_tmp, 0o755)

    def only_private_base_local(p: Path) -> MountInfo:
        p_str = str(p)
        if p_str.startswith(str(private_base)):
            return local_mount
        return nfs_mount

    reloc_priv = resolve_relocation(
        real_parent / "future" / "store",
        nfs_mount,
        engine="wal",
        durability="cache",
        allow_private_fallback=True,
        env={"TMPDIR": str(private_base)},
        mount_resolver=only_private_base_local,
    )
    assert reloc_priv.relocated is True
    assert reloc_priv.sharing_scope == "process-private-disk"
    assert (Path(reloc_priv.effective_path).stat().st_mode & 0o777) == 0o700
    assert len(reloc_priv.diagnostics) >= 1

    # Opt-in allow_memory_fallback=True -> :memory: / process-memory.
    reloc_mem = resolve_relocation(
        real_parent / "future" / "store",
        nfs_mount,
        engine="wal",
        durability="cache",
        allow_memory_fallback=True,
        env={},
        mount_resolver=reject_all_mounts,
    )
    assert reloc_mem.relocated is True
    assert reloc_mem.effective_path == ":memory:"
    assert reloc_mem.sharing_scope == "process-memory"

    # Dry-run create_dirs=False performs zero filesystem writes (fsinspect contract).
    dry_root = tmp_path / "dry_run_cache_root"
    reloc_dry = resolve_relocation(
        real_parent / "future" / "store",
        nfs_mount,
        engine="wal",
        durability="cache",
        env={"FSQLITE_LOCAL_CACHE_ROOT": str(dry_root)},
        mount_resolver=lambda _: local_mount,
        create_dirs=False,
    )
    assert reloc_dry.relocated is True
    assert reloc_dry.sharing_scope == "shared-local"
    assert not dry_root.exists()
    assert set(reloc_dry.to_fsinspect_dict().keys()) == {
        "would_relocate_wal_cache",
        "effective_path",
        "reloc_hash",
        "sharing_scope",
    }

    # Malformed mountinfo input raises ValueError.
    with pytest.raises(ValueError, match="separator"):
        parse_mountinfo("29 1 259:2 / / rw ext4 /dev/sda1 rw\n")
    with pytest.raises(ValueError, match="escape"):
        parse_mountinfo("29 1 259:2 / /bad\\999path rw - ext4 /dev/sda1 rw\n")


# ---------------------------------------------------------------------------
# 5. DirLock conformance vectors (all 35 cases) and live contention tests
# ---------------------------------------------------------------------------


def _load_dirlock_fixtures() -> dict[str, Any]:
    data = json.loads((FIXTURES_DIR / "dirlock" / "cases.json").read_text(encoding="utf-8"))
    total = (
        len(data["wire_vectors"])
        + len(data["linux_proc_stat_vectors"])
        + len(data["decision_cases"])
    )
    assert total == 35
    return data


_DIRLOCK_DATA = _load_dirlock_fixtures()


@pytest.mark.parametrize(
    "vector",
    _DIRLOCK_DATA["wire_vectors"],
    ids=lambda v: v["id"],
)
def test_dirlock_wire_vector(vector: dict[str, Any]) -> None:
    raw = json.dumps(vector["owner"]).encode("utf-8")
    filename = vector["filename"]
    if vector["valid"]:
        parsed = parse_owner_metadata(raw, expected_filename=filename)
        assert isinstance(parsed, OwnerMetadata)
        assert set(parsed.to_dict().keys()) == OWNER_REQUIRED_KEYS

        src = vector.get("source_inputs") or {}
        if "sysctl_kern_bootsessionuuid" in src:
            assert normalize_boot_id(src["sysctl_kern_bootsessionuuid"]) == parsed.boot_id
        if "kp_proc_p_starttime_tv_sec" in src:
            us = encode_darwin_pid_start(
                src["kp_proc_p_starttime_tv_sec"], src["kp_proc_p_starttime_tv_usec"]
            )
            assert us == parsed.pid_start
            assert parsed.pid_start_unit == "darwin_epoch_us"
        if "proc_boot_id" in src:
            assert normalize_boot_id(src["proc_boot_id"]) == parsed.boot_id
        if "proc_ns_pid_readlink" in src:
            assert parse_linux_pid_namespace(src["proc_ns_pid_readlink"]) == parsed.pid_namespace
    else:
        with pytest.raises(StrictJsonError):
            parse_owner_metadata(raw, expected_filename=filename)
        with pytest.raises(StrictJsonError):
            validate_owner_dict(vector["owner"], expected_filename=filename)


@pytest.mark.parametrize(
    "vector",
    _DIRLOCK_DATA["linux_proc_stat_vectors"],
    ids=lambda v: v["id"],
)
def test_dirlock_linux_proc_stat_vector(vector: dict[str, Any]) -> None:
    if "raw_stat" in vector:
        pid, comm, state, starttime = parse_linux_proc_stat(vector["raw_stat"])
        assert pid == vector["expected_pid"]
        assert comm == vector["expected_comm"]
        assert state == vector["expected_state"]
        assert starttime == vector["expected_pid_start"]
    else:
        ns = parse_linux_pid_namespace(vector["raw_pid_ns_readlink"])
        assert ns == vector["expected_pid_namespace"]


@pytest.mark.parametrize(
    "case",
    _DIRLOCK_DATA["decision_cases"],
    ids=lambda c: c["id"],
)
def test_dirlock_stale_decision_vector(case: dict[str, Any]) -> None:
    probe_spec = case["os_probe"]
    probe_result = PidProbeResult(
        kill_0_result=probe_spec["kill_0_result"],
        observed_pid_start=probe_spec["observed_pid_start"],
        observed_pid_start_unit=probe_spec.get("observed_pid_start_unit"),
    )

    verdict = evaluate_owner_stale_detailed(
        case["owner"],
        local_identity=case["local_identity"],
        local_locks=case["local_locks"],
        fs_now_ms=case["clock"]["fs_now_ms"],
        owner_mtime_ms=case["clock"]["owner_mtime_ms"],
        pid_probe_fn=lambda _: probe_result,
        platform=case["platform"],
    )
    assert verdict.stale is case["expected"]["stale"]
    assert verdict.allow_instant_reclaim is case["expected"]["allow_instant_reclaim"]
    assert (
        evaluate_owner_stale(
            case["owner"],
            local_identity=case["local_identity"],
            local_locks=case["local_locks"],
            fs_now_ms=case["clock"]["fs_now_ms"],
            owner_mtime_ms=case["clock"]["owner_mtime_ms"],
            pid_probe_fn=lambda _: probe_result,
            platform=case["platform"],
        )
        is case["expected"]["stale"]
    )


def test_live_local_identity_and_dirlock_lifecycle(tmp_path: Path) -> None:
    ident = get_local_identity()
    assert ident.host
    assert ident.pid == os.getpid()
    if sys.platform == "darwin":
        assert ident.platform == "darwin"
        assert ident.boot_id is not None
        assert ident.pid_namespace is None
        assert ident.pid_start is not None
        assert ident.pid_start > 1_000_000_000_000_000
        assert ident.pid_start_unit == "darwin_epoch_us"
    elif sys.platform.startswith("linux"):
        assert ident.platform == "linux"
        assert ident.pid_start is not None
        assert ident.pid_start_unit == "linux_jiffies"

    locks_dir = tmp_path / "locks"

    # Invalid lock name / ttl rejected with InvalidArgumentError.
    with pytest.raises(InvalidArgumentError):
        DirLock(locks_dir, "../escape", local_locks=True)
    with pytest.raises(InvalidArgumentError):
        DirLock(locks_dir, "gc", local_locks=True, ttl_ms=500)

    # Acquire, inspect, heartbeat, contention timeout, and release.
    with DirLock(locks_dir, "gc", local_locks=True, ttl_ms=5000, timeout_ms=500) as lock1:
        assert lock1.held is True
        assert lock1.token is not None
        owner_file = locks_dir / "gc.lock" / f"owner-{lock1.token}.json"
        assert owner_file.is_file()
        assert (owner_file.stat().st_mode & 0o777) == 0o600
        assert ((locks_dir / "gc.lock").stat().st_mode & 0o777) == 0o700

        # Strictly parses with exact 10 keys (no unknown keys!).
        parsed_owner = parse_owner_metadata(
            owner_file.read_bytes(), expected_filename=owner_file.name
        )
        assert parsed_owner.token == lock1.token

        # Read-only doctor inspection works without creating clock probe files.
        inspected = inspect_locks_readonly(locks_dir, local_locks=True)
        assert len(inspected) == 1
        assert inspected[0]["name"] == "gc"
        assert inspected[0]["stale"] is False
        assert inspected[0]["token"] == lock1.token

        # Heartbeat succeeds and refreshes mtime.
        before_ns = owner_file.stat().st_mtime_ns
        time.sleep(0.01)
        assert lock1.heartbeat() is True
        assert owner_file.stat().st_mtime_ns >= before_ns

        # Contending holder fails with LockTimeoutError and cleans up its own .tmp-* dir.
        lock2 = DirLock(
            locks_dir,
            "gc",
            local_locks=True,
            ttl_ms=5000,
            timeout_ms=60,
            poll_min_ms=10,
            poll_max_ms=20,
        )
        with pytest.raises(LockTimeoutError):
            lock2.acquire()
        assert [p for p in locks_dir.iterdir() if p.name.startswith(".tmp-")] == []

    # After release, lock directory is gone.
    assert not (locks_dir / "gc.lock").exists()


def test_dirlock_token_scoped_release_and_stale_reclaim(tmp_path: Path) -> None:
    locks_dir = tmp_path / "locks"

    # Spawn a short-lived child process so we have a guaranteed dead PID on this host.
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_pid = child.pid
    child.wait()

    ident = get_local_identity()
    dead_owner_token = new_uuidv4()
    lock_dir = locks_dir / "init.lock"
    lock_dir.mkdir(parents=True, mode=0o700)
    dead_owner = OwnerMetadata(
        host=ident.host,
        boot_id=ident.boot_id,
        pid_namespace=ident.pid_namespace,
        pid=dead_pid,
        pid_start=1,
        pid_start_unit=ident.pid_start_unit,
        token=dead_owner_token,
        created_at=utc_now_iso(),
        heartbeat_at=utc_now_iso(),
        ttl_ms=60_000,
    )
    (lock_dir / f"owner-{dead_owner_token}.json").write_bytes(
        canonical_json_bytes(dead_owner.to_dict())
    )

    # Contender instantly reclaims dead-PID owner and acquires!
    lock_new = DirLock(locks_dir, "init", local_locks=True, ttl_ms=60_000, timeout_ms=2000)
    acquired = lock_new.acquire()
    assert lock_new.held is True
    assert acquired.token != dead_owner_token
    assert not (lock_dir / f"owner-{dead_owner_token}.json").exists()
    assert (lock_dir / f"owner-{acquired.token}.json").is_file()

    # Simulate a suspended old holder trying heartbeat() and release() after reclaim:
    # MUST NOT touch the new owner's lock!
    stale_handle = DirLock(locks_dir, "init", local_locks=True)
    stale_handle._token = dead_owner_token
    stale_handle._held = True
    assert stale_handle.heartbeat() is False
    stale_handle.release()

    # New holder's lock MUST remain completely intact!
    assert (lock_dir / f"owner-{acquired.token}.json").is_file()
    lock_new.release()
    assert not lock_dir.exists()


def test_dirlock_ttl_expiry_reclaim_on_cross_host_lock(tmp_path: Path) -> None:
    locks_dir = tmp_path / "locks"
    lock_dir = locks_dir / "maintenance.lock"
    lock_dir.mkdir(parents=True, mode=0o700)
    remote_token = new_uuidv4()
    remote_owner = OwnerMetadata(
        host="remote-host.invalid",
        boot_id=new_uuidv4(),
        pid_namespace=None,
        pid=4242,
        pid_start=None,
        pid_start_unit=None,
        token=remote_token,
        created_at=utc_now_iso(),
        heartbeat_at=utc_now_iso(),
        ttl_ms=1000,
    )
    remote_file = lock_dir / f"owner-{remote_token}.json"
    remote_file.write_bytes(canonical_json_bytes(remote_owner.to_dict()))
    mtime_ms = remote_file.stat().st_mtime_ns // 1_000_000

    # At exact boundary (mtime_ms + 1000): NOT stale -> LockTimeoutError!
    lock_boundary = DirLock(
        locks_dir,
        "maintenance",
        local_locks=False,
        timeout_ms=0,
        max_attempts=1,
        fs_now_ms_fn=lambda _: mtime_ms + 1000,
    )
    with pytest.raises(LockTimeoutError):
        lock_boundary.acquire()
    assert remote_file.exists()

    # At 1ms past TTL (mtime_ms + 1001): STALE -> reclaimed and acquired!
    lock_expired = DirLock(
        locks_dir,
        "maintenance",
        local_locks=False,
        timeout_ms=1000,
        fs_now_ms_fn=lambda _: mtime_ms + 1001,
    )
    with lock_expired:
        assert lock_expired.held is True
        assert not remote_file.exists()


def test_dirlock_post_rename_sync_dir_failure_reconciles_c10(tmp_path: Path) -> None:
    """C10/A8: One-shot post-rename sync_dir(locks/) failure MUST unlink own owner + rmdir."""
    locks_dir = tmp_path / "locks"
    locks_dir.mkdir(mode=0o700)
    sync_calls: list[Path] = []
    failed_once = False

    def faulty_sync_dir(path: Path) -> None:
        nonlocal failed_once
        sync_calls.append(path)
        # Fail ONLY the first sync_dir(locks/) right after rename() publishes lock dir!
        if path == locks_dir and not failed_once and (locks_dir / "gc.lock").is_dir():
            failed_once = True
            raise IoError("injected post-rename sync_dir failure", details={"errno": errno.EIO})
        sync_dir(path)

    lock1 = DirLock(
        locks_dir,
        "gc",
        local_locks=True,
        sync_dir_fn=faulty_sync_dir,
    )
    with pytest.raises(IoError):
        lock1.acquire()

    assert failed_once is True
    assert lock1.held is False
    # Token-scoped reconciliation MUST have cleaned up gc.lock and .tmp-* so no stranded lock remains!
    assert not (locks_dir / "gc.lock").exists()
    assert list(locks_dir.iterdir()) == []

    # Second contender immediately acquires while first process is still alive!
    with DirLock(locks_dir, "gc", local_locks=True, timeout_ms=500) as lock2:
        assert lock2.held is True
        assert (locks_dir / "gc.lock").is_dir()


def test_dirlock_non_owner_entries_not_deleted_online(tmp_path: Path) -> None:
    locks_dir = tmp_path / "locks"
    lock_dir = locks_dir / "gc.lock"
    lock_dir.mkdir(parents=True, mode=0o700)
    stray = lock_dir / "unrecognized.txt"
    stray.write_text("keep me for quiescent gc", encoding="utf-8")

    # Pass identity explicitly so we never rely on external state.
    fake_id = LocalIdentity(
        platform="linux",
        host="h",
        boot_id=new_uuidv4(),
        pid_namespace="1234",
        pid=99,
        pid_start=100,
        pid_start_unit="linux_jiffies",
    )
    lock = DirLock(
        locks_dir,
        "gc",
        local_locks=True,
        timeout_ms=20,
        max_attempts=2,
        poll_min_ms=1,
        poll_max_ms=2,
        identity=fake_id,
    )
    with pytest.raises(LockTimeoutError):
        lock.acquire()
    # Unrecognized entry MUST NOT be deleted online!
    assert stray.exists()


def test_dirlock_b3_boot_id_gating_live(tmp_path: Path) -> None:
    """B3 live test: same host + different boot_id reclaims ONLY on local_locks=True."""
    locks_dir = tmp_path / "locks"
    lock_dir = locks_dir / "gc.lock"
    lock_dir.mkdir(parents=True, mode=0o700)

    local_id = LocalIdentity(
        platform="linux",
        host="shared-hostname",
        boot_id="22222222-2222-4222-8222-222222222222",
        pid_namespace="4026531836",
        pid=os.getpid(),
        pid_start=5000,
        pid_start_unit="linux_jiffies",
    )
    prior_token = new_uuidv4()
    prior_owner = OwnerMetadata(
        host="shared-hostname",
        boot_id="11111111-1111-4111-8111-111111111111",
        pid_namespace="4026531836",
        pid=os.getpid(),
        pid_start=5000,
        pid_start_unit="linux_jiffies",
        token=prior_token,
        created_at=utc_now_iso(),
        heartbeat_at=utc_now_iso(),
        ttl_ms=60_000,
    )
    owner_file = lock_dir / f"owner-{prior_token}.json"
    owner_file.write_bytes(canonical_json_bytes(prior_owner.to_dict()))
    mtime_ms = owner_file.stat().st_mtime_ns // 1_000_000

    # On shared mount (local_locks=False) within TTL: MUST NOT reclaim!
    shared_lock = DirLock(
        locks_dir,
        "gc",
        local_locks=False,
        timeout_ms=0,
        max_attempts=1,
        identity=local_id,
        fs_now_ms_fn=lambda _: mtime_ms + 5000,
    )
    with pytest.raises(LockTimeoutError):
        shared_lock.acquire()
    assert owner_file.exists()

    # On local mount (local_locks=True) within TTL: instant reboot reclaim succeeds!
    local_lock = DirLock(
        locks_dir,
        "gc",
        local_locks=True,
        timeout_ms=1000,
        identity=local_id,
        fs_now_ms_fn=lambda _: mtime_ms + 5000,
    )
    with local_lock:
        assert local_lock.held is True
        assert not owner_file.exists()
