"""POSIX and Apple/Darwin durability barriers, F9 create-only publication, and filesystem clock.

Implements ``docs/format-spec.md#durability-barriers-contract`` and
``docs/format-spec.md#filesystem-clock-fs_now--fs_now_ms``.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fsqlite.errors import IoError
from fsqlite.json_strict import is_safe_single_segment, new_uuidv4

DARWIN_F_FULLFSYNC: int = 51
DARWIN_F_BARRIERFSYNC: int = 85

DARWIN_FALLBACK_ERRNOS: frozenset[int] = frozenset(
    {
        errno.ENOTSUP,
        errno.EOPNOTSUPP,
        errno.EINVAL,
        errno.ENOTTY,
    }
)

LINK_UNSUPPORTED_ERRNOS: frozenset[int] = frozenset(
    {
        errno.EOPNOTSUPP,
        errno.ENOTSUP,
        errno.ENOSYS,
        errno.EXDEV,
    }
)


def sync_fd(
    fd: int,
    *,
    platform: str | None = None,
    fcntl_fn: Callable[[int, int], Any] | None = None,
    fsync_fn: Callable[[int], None] | None = None,
) -> None:
    """Execute the normative durability barrier on open file or directory descriptor *fd*.

    On Apple/Darwin:
    1. Attempt ``fcntl(fd, F_FULLFSYNC)`` (51).
    2. Fall back ONLY on ``{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`` to
       ``fcntl(fd, F_BARRIERFSYNC)`` (85).
    3. Fall back ONLY on ``{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`` to ``os.fsync(fd)``.
    4. Immediately propagate ``EIO``, ``ENOSPC``, ``EBADF``, ``EACCES``, ``EROFS``,
       or any other error as ``IoError`` without retrying a weaker barrier.

    On Linux and other POSIX platforms, executes ``os.fsync(fd)``.
    """
    plat = sys.platform if platform is None else platform
    do_fcntl: Callable[[int, int], Any] = fcntl.fcntl if fcntl_fn is None else fcntl_fn
    do_fsync: Callable[[int], None] = os.fsync if fsync_fn is None else fsync_fn

    if plat == "darwin":
        try:
            do_fcntl(fd, DARWIN_F_FULLFSYNC)
            return
        except OSError as exc:
            if exc.errno not in DARWIN_FALLBACK_ERRNOS:
                raise IoError.from_os_error(
                    exc, f"Darwin F_FULLFSYNC failed on fd {fd}: {exc}"
                ) from exc

        try:
            do_fcntl(fd, DARWIN_F_BARRIERFSYNC)
            return
        except OSError as exc:
            if exc.errno not in DARWIN_FALLBACK_ERRNOS:
                raise IoError.from_os_error(
                    exc, f"Darwin F_BARRIERFSYNC failed on fd {fd}: {exc}"
                ) from exc

        try:
            do_fsync(fd)
            return
        except OSError as exc:
            raise IoError.from_os_error(exc, f"fsync fallback failed on fd {fd}: {exc}") from exc

    try:
        do_fsync(fd)
    except OSError as exc:
        raise IoError.from_os_error(exc, f"fsync failed on fd {fd}: {exc}") from exc


def sync_file(
    path: Path | str,
    *,
    platform: str | None = None,
    fcntl_fn: Callable[[int, int], Any] | None = None,
    fsync_fn: Callable[[int], None] | None = None,
) -> None:
    """Open *path* with ``O_RDONLY | O_NOFOLLOW``, execute ``sync_fd``, and verify close."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to open file for sync {path}: {exc}") from exc

    closed = False
    try:
        sync_fd(fd, platform=platform, fcntl_fn=fcntl_fn, fsync_fn=fsync_fn)
        closed = True
        os.close(fd)
    except IoError:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise IoError.from_os_error(exc, f"Failed to close synced file {path}: {exc}") from exc


def sync_dir(
    dir_path: Path | str,
    *,
    platform: str | None = None,
    fcntl_fn: Callable[[int, int], Any] | None = None,
    fsync_fn: Callable[[int], None] | None = None,
) -> None:
    """Open *dir_path* with ``O_RDONLY | O_DIRECTORY``, execute ``sync_fd``, and verify close."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(os.fspath(dir_path), flags)
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to open directory for sync {dir_path}: {exc}"
        ) from exc

    closed = False
    try:
        sync_fd(fd, platform=platform, fcntl_fn=fcntl_fn, fsync_fn=fsync_fn)
        closed = True
        os.close(fd)
    except IoError:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise IoError.from_os_error(
            exc, f"Failed to close synced directory {dir_path}: {exc}"
        ) from exc


def ensure_dir_0700(
    dir_path: Path | str,
    *,
    sync_parent: bool = True,
    sync_dir_fn: Callable[[Path], None] | None = None,
) -> bool:
    """Ensure *dir_path* exists with mode ``0o700``, syncing its parent if newly created.

    Returns ``True`` if the directory was newly created, ``False`` if it already existed.
    """
    target = Path(dir_path)
    do_sync_dir = sync_dir if sync_dir_fn is None else sync_dir_fn
    try:
        os.mkdir(target, 0o700)
    except FileExistsError:
        return False
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to create directory {target}: {exc}") from exc

    if sync_parent:
        do_sync_dir(target.parent)
    return True


def write_file_exclusive_and_sync(
    path: Path | str,
    data: bytes,
    *,
    mode: int = 0o600,
    sync_fd_fn: Callable[[int], None] | None = None,
) -> None:
    """Create *path* exclusively (``O_CREAT | O_EXCL | O_WRONLY``), write all bytes, sync, and close."""
    do_sync_fd = sync_fd if sync_fd_fn is None else sync_fd_fn
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags, mode)
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stage exclusive file {path}: {exc}") from exc

    closed = False
    try:
        view = memoryview(data)
        written = 0
        total = len(view)
        while written < total:
            n = os.write(fd, view[written:])
            if n <= 0:
                raise IoError(f"Short write (0 bytes) while writing {path}.")
            written += n
        do_sync_fd(fd)
        closed = True
        os.close(fd)
    except IoError:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise IoError.from_os_error(exc, f"Failed while writing or syncing {path}: {exc}") from exc


def canonical_publish_create_only(
    parent_dir: Path | str,
    target_name: str,
    data: bytes,
    *,
    temp_prefix: str,
    tmp_name: str | None = None,
    mode: int = 0o600,
    unlink_tmp_on_eexist: bool = False,
    sync_fd_fn: Callable[[int], None] | None = None,
    sync_dir_fn: Callable[[Path], None] | None = None,
    link_fn: Callable[[Path, Path], None] | None = None,
) -> tuple[bool, Path]:
    """Execute the normative F9 Canonical Create-Only Publication Sequence.

    Sequence:
    1. Stage ``<parent_dir>/<tmp_name>`` via ``O_CREAT | O_EXCL | O_WRONLY`` (``0600``).
    2. Write complete bytes, ``sync_fd(fd)``, and verify ``close(fd)``.
    3. Execute create-only ``os.link(tmp_path, target_path)`` (NEVER ``rename()``).
    4. On ``link()`` success: execute ``sync_dir(parent_dir)`` STRICTLY FIRST; unlink
       ``tmp_path`` ONLY AFTER ``sync_dir(parent_dir)`` succeeds (preserving ``tmp_path``
       and ``target_path`` as crash evidence if ``sync_dir`` fails). Returns ``(True, tmp_path)``.
    5. On ``EEXIST``: if ``unlink_tmp_on_eexist=True``, unlink own ``tmp_path``; otherwise
       preserve ``tmp_path`` so caller can perform receipt-first reconciliation first.
       Returns ``(False, tmp_path)``.
    6. On deterministic pre-publication rejection (``EOPNOTSUPP``, ``ENOTSUP``, ``ENOSYS``,
       ``EXDEV``): clean up own ``tmp_path`` and raise ``IoError``.
    7. On any ambiguous ``link()`` error (``EIO``, ``ETIMEDOUT``, ``ESTALE``, etc.):
       preserve ``tmp_path`` as evidence and raise ``IoError``.
    """
    if not is_safe_single_segment(target_name):
        raise ValueError(f"target_name must be a safe single path segment: {target_name!r}")
    staged_name = tmp_name if tmp_name is not None else f"{temp_prefix}.{new_uuidv4()}"
    if not is_safe_single_segment(staged_name):
        raise ValueError(
            f"staged temp filename must be a safe single path segment: {staged_name!r}"
        )

    parent = Path(parent_dir)
    tmp_path = parent / staged_name
    target_path = parent / target_name
    do_sync_dir = sync_dir if sync_dir_fn is None else sync_dir_fn
    do_link: Callable[[Path, Path], None] = os.link if link_fn is None else link_fn

    write_file_exclusive_and_sync(tmp_path, data, mode=mode, sync_fd_fn=sync_fd_fn)

    try:
        do_link(tmp_path, target_path)
    except FileExistsError:
        if unlink_tmp_on_eexist:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed to unlink staging file {tmp_path} after EEXIST: {exc}"
                ) from exc
        return (False, tmp_path)
    except OSError as exc:
        if exc.errno in LINK_UNSUPPORTED_ERRNOS:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise IoError.from_os_error(
            exc, f"Create-only link({tmp_path}, {target_path}) failed: {exc}"
        ) from exc

    # Step 5: sync_dir(parent_dir) STRICTLY BEFORE unlinking tmp_path!
    # If sync_dir fails, tmp_path is intentionally preserved as crash/recovery evidence.
    do_sync_dir(parent)

    try:
        os.unlink(tmp_path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to unlink staging file {tmp_path} after durable publish: {exc}"
        ) from exc

    return (True, tmp_path)


def fs_now_ns(dir_path: Path | str) -> int:
    """Measure the store filesystem's clock in nanoseconds via an ephemeral 0-byte probe file."""
    probe_path = Path(dir_path) / f".clock-{new_uuidv4()}"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(probe_path), flags, 0o600)
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to create filesystem clock probe in {dir_path}: {exc}"
        ) from exc

    closed = False
    try:
        st = os.fstat(fd)
        mtime_ns = st.st_mtime_ns
        closed = True
        os.close(fd)
        return mtime_ns
    except OSError as exc:
        if not closed:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise IoError.from_os_error(
            exc, f"Failed to stat filesystem clock probe {probe_path}: {exc}"
        ) from exc
    finally:
        with contextlib.suppress(OSError):
            os.unlink(probe_path)


def fs_now_ms(dir_path: Path | str) -> int:
    """Measure the store filesystem's clock in integer milliseconds (``st_mtime_ns // 1_000_000``)."""
    return fs_now_ns(dir_path) // 1_000_000


__all__ = [
    "DARWIN_FALLBACK_ERRNOS",
    "DARWIN_F_BARRIERFSYNC",
    "DARWIN_F_FULLFSYNC",
    "LINK_UNSUPPORTED_ERRNOS",
    "canonical_publish_create_only",
    "ensure_dir_0700",
    "fs_now_ms",
    "fs_now_ns",
    "sync_dir",
    "sync_fd",
    "sync_file",
    "write_file_exclusive_and_sync",
]
