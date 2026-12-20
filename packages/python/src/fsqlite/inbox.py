"""Phase 2B append-only ``inbox/`` coalescer for ``SnapshotStore`` (f2.0).

Implements ``docs/format-spec.md#optional-inbox-coalescing-envelope-contract`` and
normative invariants A5, C1, E5, E10, F1, F9.
"""

from __future__ import annotations

import contextlib
import errno
import os
import re
import secrets
import socket
import sqlite3
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fsqlite.durability import (
    canonical_publish_create_only,
    ensure_dir_0700,
    fs_now_ms,
    sync_dir,
)
from fsqlite.errors import (
    CorruptStoreError,
    InvalidArgumentError,
    IoError,
    NewerSchemaError,
    NotAStoreError,
)
from fsqlite.json_strict import (
    APP_ID,
    MAX_INBOX_BYTES,
    NonRegularFileError,
    StrictJsonError,
    canonical_json_bytes,
    is_exact_int,
    is_safe_single_segment,
    is_valid_rfc3339_utc,
    new_uuidv4,
    parse_json_strict_bytes,
    read_bounded_regular_file,
    utc_now_iso,
)
from fsqlite.recognize import (
    MAX_HEAD_REVALIDATIONS,
    CommitManifest,
    open_frozen_snapshot_readonly,
    read_commit_manifest,
    read_pragma_int,
    verify_fsqlite_meta_indexed,
)
from fsqlite.snapshot import (
    FSQLITE_INBOX_APPLIED_DDL,
    SnapshotStore,
    _copy_fd_to_exclusive_file_and_hash,
    _private_local_staging_dir,
)
from fsqlite.wal import ReadTx, Tx, check_process_not_forked

DEFAULT_BATCH_LIMIT: int = 100

ENVELOPE_ID_RE: re.Pattern[str] = re.compile(r"^[a-z0-9_-]{8,64}$")
INBOX_ENVELOPE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {"id", "created_at", "producer", "kind", "payload"}
)

# Lowercase Crockford Base32 alphabet (sortable, unambiguous, matches ^[a-z0-9_-]{8,64}$).
_CROCKFORD_B32_LOWER: str = "0123456789abcdefghjkmnpqrstvwxyz"


class _AllAlreadyAppliedError(Exception):
    """Internal control-flow signal avoiding empty snapshot commits when concurrent drainers applied all IDs."""


class _NothingToPruneError(Exception):
    """Internal control-flow signal avoiding empty snapshot commits when zero rows qualify for pruning."""


@dataclass(frozen=True, slots=True)
class InboxEnvelope:
    """Validated pending ``inbox/<envelope_id>.json`` envelope."""

    id: str
    created_at: str
    producer: str
    kind: str
    payload: Any
    path: Path


@dataclass(frozen=True, slots=True)
class DrainResult:
    """Structured outcome of one ``drain_inbox()`` pass."""

    committed_version: int | None
    applied_ids: tuple[str, ...]
    skipped_already_applied_ids: tuple[str, ...]
    unlinked_ids: tuple[str, ...]
    quarantined_files: tuple[str, ...]
    fast_path_unlinked: bool


@dataclass(frozen=True, slots=True)
class PruneResult:
    """Structured outcome of one ``prune_applied()`` pass."""

    committed_version: int | None
    pruned_ids: tuple[str, ...]
    retained_count: int


# ---------------------------------------------------------------------------
# Envelope ID & timestamp helpers
# ---------------------------------------------------------------------------


def _encode_crockford_base32(value: int, width: int) -> str:
    chars = ["0"] * width
    v = value
    for idx in range(width - 1, -1, -1):
        chars[idx] = _CROCKFORD_B32_LOWER[v & 0x1F]
        v >>= 5
    return "".join(chars)


def generate_envelope_id(*, timestamp_ms: int | None = None) -> str:
    """Generate a lexicographically time-sortable lowercase ``<ulid>-<8hex>`` envelope ID."""
    ts_ms = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
    if ts_ms < 0:
        ts_ms = 0
    ts_part = _encode_crockford_base32(ts_ms & ((1 << 48) - 1), 10)
    rand_80 = secrets.randbits(80)
    rand_part = _encode_crockford_base32(rand_80, 16)
    suffix = secrets.token_hex(4)
    return f"{ts_part}{rand_part}-{suffix}"


def _ms_to_rfc3339_utc(ms: int) -> str:
    dt = datetime.fromtimestamp(ms / 1000.0, tz=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _rfc3339_utc_to_ms(ts: str) -> int | None:
    if not is_valid_rfc3339_utc(ts):
        return None
    try:
        parsed = datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError:
        return None
    return int(parsed.timestamp() * 1000)


def _current_store_time_ms(store: SnapshotStore, now_ms: int | None) -> int:
    if now_ms is not None:
        if not is_exact_int(now_ms) or now_ms < 0:
            raise InvalidArgumentError(
                f"now_ms must be a non-negative exact integer, got {now_ms!r}."
            )
        return now_ms
    locks_dir = store.path / "locks"
    if locks_dir.is_dir():
        return fs_now_ms(locks_dir)
    return int(time.time() * 1000)


def _validate_envelope_id(envelope_id: str) -> str:
    if (
        not isinstance(envelope_id, str)
        or not is_safe_single_segment(envelope_id)
        or ENVELOPE_ID_RE.match(envelope_id) is None
    ):
        raise InvalidArgumentError(
            "Invalid envelope_id: expected lowercase alphanumeric/ULID/UUID token matching "
            f"{ENVELOPE_ID_RE.pattern!r}, got {envelope_id!r}."
        )
    return envelope_id


# ---------------------------------------------------------------------------
# Public API #1: append_envelope (E10, F9)
# ---------------------------------------------------------------------------


def append_envelope(
    store_dir: Path | str,
    payload: Any,
    *,
    envelope_id: str | None = None,
    created_at: str | None = None,
    producer: str | None = None,
    kind: str = "event",
    sync_dir_fn: Callable[[Path], None] = sync_dir,
    link_fn: Callable[[Path, Path], None] | None = None,
) -> tuple[str, Path]:
    """Validate and atomically publish an immutable envelope into ``<store_dir>/inbox/<id>.json``.

    - Enforces the Cross-Language JSON Numeric Profile (``E10``): safe integers
      ``+-(2^53 - 1)``, post-binary64-rounding check (rejecting e.g. ``9007199254740991.5``),
      finite IEEE-754 binary64, and ``-0`` / ``-0.0`` normalization.
    - Enforces ``envelope_id`` token format ``^[a-z0-9_-]{8,64}$`` and serialized size
      ``<= 1_048_576`` bytes (1 MiB).
    - Publishes via F9 canonical create-only ``temp -> sync_file -> close -> link ->
      sync_dir(inbox/) -> unlink temp``.
    """
    check_process_not_forked()

    resolved_id = (
        generate_envelope_id() if envelope_id is None else _validate_envelope_id(envelope_id)
    )
    resolved_created_at = utc_now_iso() if created_at is None else created_at
    if not isinstance(resolved_created_at, str) or not is_valid_rfc3339_utc(resolved_created_at):
        raise InvalidArgumentError(
            f"created_at must be a valid RFC 3339 UTC timestamp ending in Z, got {resolved_created_at!r}."
        )

    resolved_producer = (
        f"{socket.gethostname() or 'unknown-host'}:{os.getpid()}" if producer is None else producer
    )
    if not isinstance(resolved_producer, str) or not resolved_producer.strip():
        raise InvalidArgumentError(
            f"producer must be a non-empty string, got {resolved_producer!r}."
        )

    if not isinstance(kind, str) or not kind.strip():
        raise InvalidArgumentError(f"kind must be a non-empty string, got {kind!r}.")

    envelope_obj: dict[str, Any] = {
        "id": resolved_id,
        "created_at": resolved_created_at,
        "producer": resolved_producer,
        "kind": kind,
        "payload": payload,
    }

    try:
        raw_bytes = canonical_json_bytes(envelope_obj)
    except StrictJsonError as exc:
        raise InvalidArgumentError(
            f"Inbox envelope payload violates Cross-Language JSON Numeric Profile / strict JSON: {exc}"
        ) from exc

    if len(raw_bytes) > MAX_INBOX_BYTES:
        raise InvalidArgumentError(
            f"Serialized inbox envelope exceeds maximum size of {MAX_INBOX_BYTES} bytes "
            f"(got {len(raw_bytes)} bytes)."
        )

    # Round-trip strict decode check guarantees cross-language E10 acceptance parity.
    try:
        parse_json_strict_bytes(
            raw_bytes,
            max_bytes=MAX_INBOX_BYTES,
            validate_payload_numbers=True,
        )
    except StrictJsonError as exc:
        raise InvalidArgumentError(
            f"Inbox envelope failed strict E10 JSON validation: {exc}"
        ) from exc

    target_store = Path(store_dir)
    try:
        st = os.stat(target_store)
    except FileNotFoundError as exc:
        raise NotAStoreError(f"Store directory does not exist: {target_store}") from exc
    except OSError as exc:
        raise IoError.from_os_error(exc, f"Failed to stat {target_store}: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise NotAStoreError(f"Store path is not a directory: {target_store}")

    inbox_dir = target_store / "inbox"
    ensure_dir_0700(inbox_dir, sync_parent=True, sync_dir_fn=sync_dir_fn)
    try:
        ist = os.lstat(inbox_dir)
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to inspect inbox directory {inbox_dir}: {exc}"
        ) from exc
    if stat.S_ISLNK(ist.st_mode) or not stat.S_ISDIR(ist.st_mode):
        raise CorruptStoreError(f"inbox path is not a regular directory: {inbox_dir}")

    target_name = f"{resolved_id}.json"
    linked, _ = canonical_publish_create_only(
        inbox_dir,
        target_name,
        raw_bytes,
        temp_prefix=".tmp-inbox",
        tmp_name=f".tmp-{new_uuidv4()}.json",
        mode=0o600,
        unlink_tmp_on_eexist=True,
        sync_dir_fn=sync_dir_fn,
        link_fn=link_fn,
    )
    if not linked:
        raise InvalidArgumentError(
            f"Inbox envelope {target_name!r} already exists in {inbox_dir}.",
            details={"envelope_id": resolved_id},
        )

    return (resolved_id, inbox_dir / target_name)


# ---------------------------------------------------------------------------
# Internal helpers for strict envelope parsing, quarantine, & verified HEAD inspection
# ---------------------------------------------------------------------------


def _read_and_validate_inbox_envelope(file_path: Path, filename: str) -> InboxEnvelope:
    """Strictly read and validate ``inbox/<filename>`` (O_NOFOLLOW, <= 1 MiB, E10, id == stem)."""
    try:
        raw, _ = read_bounded_regular_file(file_path, max_bytes=MAX_INBOX_BYTES)
    except FileNotFoundError:
        raise
    except (NonRegularFileError, StrictJsonError) as exc:
        raise InvalidArgumentError(f"Malformed inbox envelope {filename!r}: {exc}") from exc

    try:
        parsed = parse_json_strict_bytes(
            raw,
            max_bytes=MAX_INBOX_BYTES,
            validate_payload_numbers=True,
        )
    except StrictJsonError as exc:
        raise InvalidArgumentError(
            f"Malformed inbox envelope {filename!r} (strict JSON / E10 violation): {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise InvalidArgumentError(
            f"Malformed inbox envelope {filename!r}: root value must be a JSON object."
        )

    keys = set(parsed.keys())
    unknown = sorted(keys - INBOX_ENVELOPE_REQUIRED_KEYS)
    if unknown:
        raise InvalidArgumentError(
            f"Malformed inbox envelope {filename!r}: unknown top-level keys {unknown}."
        )
    missing = sorted(INBOX_ENVELOPE_REQUIRED_KEYS - keys)
    if missing:
        raise InvalidArgumentError(
            f"Malformed inbox envelope {filename!r}: missing required keys {missing}."
        )

    env_id = parsed["id"]
    _validate_envelope_id(env_id)
    stem = filename[:-5]
    if env_id != stem:
        raise InvalidArgumentError(
            f"Malformed inbox envelope {filename!r}: envelope id {env_id!r} disagrees with filename stem {stem!r}."
        )

    created_at = parsed["created_at"]
    if not isinstance(created_at, str) or not is_valid_rfc3339_utc(created_at):
        raise InvalidArgumentError(
            f"Malformed inbox envelope {filename!r}: invalid created_at {created_at!r}."
        )

    producer = parsed["producer"]
    if not isinstance(producer, str) or not producer.strip():
        raise InvalidArgumentError(
            f"Malformed inbox envelope {filename!r}: invalid producer {producer!r}."
        )

    kind = parsed["kind"]
    if not isinstance(kind, str) or not kind.strip():
        raise InvalidArgumentError(f"Malformed inbox envelope {filename!r}: invalid kind {kind!r}.")

    return InboxEnvelope(
        id=env_id,
        created_at=created_at,
        producer=producer,
        kind=kind,
        payload=parsed["payload"],
        path=file_path,
    )


def _quarantine_malformed_envelope(
    inbox_dir: Path,
    filename: str,
    *,
    sync_dir_fn: Callable[[Path], None],
) -> bool:
    """Atomically move malformed ``inbox/<filename>`` into ``inbox/.quarantine/<filename>-<uuid>.json``."""
    src_path = inbox_dir / filename
    quarantine_dir = inbox_dir / ".quarantine"
    ensure_dir_0700(quarantine_dir, sync_parent=True, sync_dir_fn=sync_dir_fn)
    dst_path = quarantine_dir / f"{filename}-{new_uuidv4()}.json"
    try:
        os.rename(src_path, dst_path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed quarantining malformed envelope {src_path} -> {dst_path}: {exc}"
        ) from exc
    sync_dir_fn(quarantine_dir)
    sync_dir_fn(inbox_dir)
    return True


def _read_applied_map_from_conn(conn: sqlite3.Connection) -> dict[str, int]:
    """Read ``fsqlite_inbox_applied`` into ``{envelope_id: applied_at_ms}`` (supports 2-col or 3-col DDL)."""
    tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_inbox_applied';"
    ).fetchone()
    if tbl is None:
        return {}

    col_rows = conn.execute("PRAGMA table_info('fsqlite_inbox_applied');").fetchall()
    col_names = {str(r[1]) for r in col_rows if len(r) > 1 and isinstance(r[1], str)}
    if "envelope_id" not in col_names:
        raise CorruptStoreError("fsqlite_inbox_applied table is missing envelope_id column.")

    has_ms = "applied_at_ms" in col_names
    has_iso = "applied_at" in col_names

    applied: dict[str, int] = {}
    if has_ms and has_iso:
        rows = conn.execute(
            "SELECT envelope_id, applied_at, applied_at_ms FROM fsqlite_inbox_applied;"
        ).fetchall()
        for eid, iso_val, ms_val in rows:
            if not isinstance(eid, str):
                raise CorruptStoreError(f"Invalid fsqlite_inbox_applied.envelope_id: {eid!r}.")
            if is_exact_int(ms_val) and (ms_val != 0 or not (isinstance(iso_val, str) and iso_val)):
                applied[eid] = ms_val
            elif isinstance(iso_val, str) and iso_val:
                parsed_ms = _rfc3339_utc_to_ms(iso_val)
                applied[eid] = parsed_ms if parsed_ms is not None else 0
            else:
                applied[eid] = 0
    elif has_ms:
        rows = conn.execute(
            "SELECT envelope_id, applied_at_ms FROM fsqlite_inbox_applied;"
        ).fetchall()
        for eid, ms_val in rows:
            if not isinstance(eid, str) or not is_exact_int(ms_val):
                raise CorruptStoreError(
                    f"Invalid fsqlite_inbox_applied row: ({eid!r}, {ms_val!r})."
                )
            applied[eid] = ms_val
    elif has_iso:
        rows = conn.execute("SELECT envelope_id, applied_at FROM fsqlite_inbox_applied;").fetchall()
        for eid, iso_val in rows:
            if not isinstance(eid, str) or not isinstance(iso_val, str):
                raise CorruptStoreError(
                    f"Invalid fsqlite_inbox_applied row: ({eid!r}, {iso_val!r})."
                )
            parsed_ms = _rfc3339_utc_to_ms(iso_val)
            applied[eid] = parsed_ms if parsed_ms is not None else 0
    else:
        rows = conn.execute("SELECT envelope_id FROM fsqlite_inbox_applied;").fetchall()
        for (eid,) in rows:
            if not isinstance(eid, str):
                raise CorruptStoreError(f"Invalid fsqlite_inbox_applied.envelope_id: {eid!r}.")
            applied[eid] = 0

    return applied


def _read_applied_map_from_tx(tx: Tx | ReadTx) -> dict[str, int]:
    """Read ``fsqlite_inbox_applied`` via guarded ``Tx`` or ``ReadTx``."""
    tbl = tx.fetchone(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fsqlite_inbox_applied';"
    )
    if tbl is None:
        return {}

    col_rows = tx.fetchall("PRAGMA table_info('fsqlite_inbox_applied');")
    col_names = {str(r[1]) for r in col_rows if len(r) > 1 and isinstance(r[1], str)}
    if "envelope_id" not in col_names:
        raise CorruptStoreError("fsqlite_inbox_applied table is missing envelope_id column.")

    has_ms = "applied_at_ms" in col_names
    has_iso = "applied_at" in col_names

    applied: dict[str, int] = {}
    if has_ms and has_iso:
        for eid, iso_val, ms_val in tx.fetchall(
            "SELECT envelope_id, applied_at, applied_at_ms FROM fsqlite_inbox_applied;"
        ):
            if not isinstance(eid, str):
                raise CorruptStoreError(f"Invalid fsqlite_inbox_applied.envelope_id: {eid!r}.")
            if is_exact_int(ms_val) and (ms_val != 0 or not (isinstance(iso_val, str) and iso_val)):
                applied[eid] = ms_val
            elif isinstance(iso_val, str) and iso_val:
                parsed_ms = _rfc3339_utc_to_ms(iso_val)
                applied[eid] = parsed_ms if parsed_ms is not None else 0
            else:
                applied[eid] = 0
    elif has_ms:
        for eid, ms_val in tx.fetchall(
            "SELECT envelope_id, applied_at_ms FROM fsqlite_inbox_applied;"
        ):
            if not isinstance(eid, str) or not is_exact_int(ms_val):
                raise CorruptStoreError(
                    f"Invalid fsqlite_inbox_applied row: ({eid!r}, {ms_val!r})."
                )
            applied[eid] = ms_val
    elif has_iso:
        for eid, iso_val in tx.fetchall(
            "SELECT envelope_id, applied_at FROM fsqlite_inbox_applied;"
        ):
            if not isinstance(eid, str) or not isinstance(iso_val, str):
                raise CorruptStoreError(
                    f"Invalid fsqlite_inbox_applied row: ({eid!r}, {iso_val!r})."
                )
            parsed_ms = _rfc3339_utc_to_ms(iso_val)
            applied[eid] = parsed_ms if parsed_ms is not None else 0
    else:
        for (eid,) in tx.fetchall("SELECT envelope_id FROM fsqlite_inbox_applied;"):
            if not isinstance(eid, str):
                raise CorruptStoreError(f"Invalid fsqlite_inbox_applied.envelope_id: {eid!r}.")
            applied[eid] = 0
    return applied


def _insert_applied_row_in_tx(
    tx: Tx,
    *,
    envelope_id: str,
    applied_at_iso: str,
    applied_at_ms: int,
    col_names: set[str],
) -> None:
    if "applied_at_ms" in col_names and "applied_at" in col_names:
        tx.execute(
            "INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at, applied_at_ms) "
            "VALUES (?, ?, ?);",
            (envelope_id, applied_at_iso, applied_at_ms),
        )
    elif "applied_at_ms" in col_names:
        tx.execute(
            "INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at_ms) VALUES (?, ?);",
            (envelope_id, applied_at_ms),
        )
    else:
        tx.execute(
            "INSERT INTO fsqlite_inbox_applied (envelope_id, applied_at) VALUES (?, ?);",
            (envelope_id, applied_at_iso),
        )


def _load_verified_head_applied_ids(
    store: SnapshotStore,
    *,
    sync_dir_fn: Callable[[Path], None],
) -> tuple[CommitManifest, dict[str, int]]:
    """Verify HEAD snapshot byte length + SHA-256 against ``commits/<H>.json`` (E5) and sync ``commits/`` (C1) BEFORE reading ``fsqlite_inbox_applied``."""
    commits_dir = store.path / "commits"
    head = store._discover_head_fn(store.path)

    with _private_local_staging_dir() as local_tmp_dir:
        local_copy = local_tmp_dir / "head-verify.sqlite"
        manifest: CommitManifest | None = None

        for reval in range(MAX_HEAD_REVALIDATIONS + 1):
            candidate = read_commit_manifest(
                store.path, head, expected_store_id=store.descriptor.store_id
            )
            snap_path = store.path / "snapshots" / candidate.snapshot
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                src_fd = os.open(os.fspath(snap_path), flags)
            except FileNotFoundError as exc:
                if reval < MAX_HEAD_REVALIDATIONS:
                    fresh_head = store._discover_head_fn(store.path)
                    if fresh_head > head:
                        head = fresh_head
                        continue
                if not store._freshness_qualified:
                    raise IoError(
                        f"Cannot establish snapshot freshness for missing HEAD candidate {head}: {snap_path}"
                    ) from exc
                raise CorruptStoreError(
                    f"Missing HEAD snapshot file for generation {head}: {candidate.snapshot}"
                ) from exc
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EISDIR):
                    raise CorruptStoreError(
                        f"HEAD snapshot is not a regular non-symlink file: {snap_path}"
                    ) from exc
                raise IoError.from_os_error(
                    exc, f"Failed opening HEAD snapshot {snap_path}: {exc}"
                ) from exc

            try:
                st = os.fstat(src_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise CorruptStoreError(
                        f"HEAD snapshot is not a regular non-symlink file: {snap_path}"
                    )
                copied_sha256, copied_bytes = _copy_fd_to_exclusive_file_and_hash(
                    src_fd, local_copy, mode=0o600
                )
            finally:
                with contextlib.suppress(OSError):
                    os.close(src_fd)

            # E5: Exact observed snapshot byte length AND full SHA-256 against the SAME receipt!
            if copied_bytes != candidate.bytes or copied_sha256 != candidate.sha256:
                raise CorruptStoreError(
                    f"HEAD snapshot {candidate.snapshot} checksum/size mismatch against "
                    f"commits/{candidate.version:012d}.json: expected ({candidate.bytes}, "
                    f"{candidate.sha256}), got ({copied_bytes}, {copied_sha256})."
                )

            manifest = candidate
            break

        if manifest is None:  # pragma: no cover - defensive loop bound
            raise CorruptStoreError(f"Exhausted HEAD revalidations for {store.path}.")

        # C1: Mandatory durable receipt barrier BEFORE trusting fsqlite_inbox_applied!
        sync_dir_fn(commits_dir)

        with open_frozen_snapshot_readonly(local_copy) as conn:
            verify_fsqlite_meta_indexed(conn, store.descriptor)
            app_id = read_pragma_int(conn, "application_id")
            if app_id != APP_ID:
                raise CorruptStoreError(
                    f"HEAD snapshot {manifest.snapshot} application_id mismatch: "
                    f"expected {APP_ID}, got {app_id}."
                )
            uv = read_pragma_int(conn, "user_version")
            if uv != manifest.schema_version:
                raise CorruptStoreError(
                    f"HEAD snapshot {manifest.snapshot} PRAGMA user_version {uv} disagrees with "
                    f"manifest schema_version {manifest.schema_version}."
                )
            if store.schema_version is not None and uv > store.schema_version:
                raise NewerSchemaError(
                    f"Store PRAGMA user_version ({uv}) exceeds handle schema_version "
                    f"ceiling ({store.schema_version}).",
                    details={"user_version": uv, "schema_version": store.schema_version},
                )
            applied_map = _read_applied_map_from_conn(conn)

        return manifest, applied_map


# ---------------------------------------------------------------------------
# Public API #2: drain_inbox (C1, E5, E10, F1)
# ---------------------------------------------------------------------------


def drain_inbox(
    store: SnapshotStore,
    apply_fn: Callable[[Tx, str, Any], Any],
    *,
    batch_limit: int = DEFAULT_BATCH_LIMIT,
    max_batch_bytes: int | None = None,
    quarantine_malformed: bool = False,
    now_ms: int | None = None,
    sync_dir_fn: Callable[[Path], None] | None = None,
    _after_commit_before_unlink_hook: Callable[[int, tuple[str, ...]], None] | None = None,
) -> DrainResult:
    """Drain pending ``inbox/*.json`` envelopes into ``SnapshotStore`` idempotently.

    - Scans ``inbox/*.json`` in deterministic sorted filename order (``O_NOFOLLOW``,
      ``<= 1 MiB``, strict JSON + Cross-Language JSON Numeric Profile ``E10``,
      ``id == filename stem``). Fails closed by default on malformed envelopes, or moves
      them to ``inbox/.quarantine/`` only when ``quarantine_malformed=True``.
    - **Step 2 Fast-Path Idempotent Unlink (``C1``, ``E5``):** Verifies exact HEAD
      snapshot byte length AND SHA-256 against ``commits/<H>.json`` AND executes
      ``sync_dir(commits/)`` BEFORE reading ``fsqlite_inbox_applied``. Any pending
      envelope already present in ``fsqlite_inbox_applied`` is unlinked directly +
      ``sync_dir(inbox/)`` WITHOUT publishing an empty snapshot generation!
    - **Step 3 Coalescing Commit (``C1``, ``F1``):** Applies remaining envelopes in ONE
      ``SnapshotStore.write()`` (which enforces base SHA-256, predecessor ``sync_dir(commits/)``
      barrier, and post-link ``sync_dir(commits/)``), recording ``(envelope_id, applied_at,
      applied_at_ms)`` in ``fsqlite_inbox_applied``, then unlinks applied files and calls
      ``sync_dir(inbox/)``. Preserves ``inbox/`` files untouched on ANY error!
    """
    check_process_not_forked()
    store._check_handle_usable()

    if not is_exact_int(batch_limit) or batch_limit < 1:
        raise InvalidArgumentError(
            f"batch_limit must be an exact integer >= 1, got {batch_limit!r}."
        )
    if max_batch_bytes is not None and (not is_exact_int(max_batch_bytes) or max_batch_bytes < 1):
        raise InvalidArgumentError(
            f"max_batch_bytes must be an exact integer >= 1 or None, got {max_batch_bytes!r}."
        )
    if type(quarantine_malformed) is not bool:
        raise InvalidArgumentError(
            f"quarantine_malformed must be a bool, got {type(quarantine_malformed).__name__}."
        )
    if now_ms is not None and (not is_exact_int(now_ms) or now_ms < 0):
        raise InvalidArgumentError(
            f"now_ms must be a non-negative exact integer or None, got {now_ms!r}."
        )

    effective_sync_dir = store._sync_dir_fn if sync_dir_fn is None else sync_dir_fn
    inbox_dir = store.path / "inbox"

    try:
        inbox_st = os.lstat(inbox_dir)
    except FileNotFoundError:
        return DrainResult(
            committed_version=None,
            applied_ids=(),
            skipped_already_applied_ids=(),
            unlinked_ids=(),
            quarantined_files=(),
            fast_path_unlinked=False,
        )
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to inspect inbox directory {inbox_dir}: {exc}"
        ) from exc

    if stat.S_ISLNK(inbox_st.st_mode) or not stat.S_ISDIR(inbox_st.st_mode):
        raise CorruptStoreError(f"inbox path is not a regular directory: {inbox_dir}")

    try:
        entries = sorted(os.listdir(inbox_dir))
    except OSError as exc:
        raise IoError.from_os_error(
            exc, f"Failed to list inbox directory {inbox_dir}: {exc}"
        ) from exc

    batch: list[InboxEnvelope] = []
    quarantined: list[str] = []
    batch_bytes = 0

    for name in entries:
        if len(batch) >= batch_limit:
            break
        if name.startswith(".") or not name.endswith(".json"):
            continue
        fpath = inbox_dir / name
        try:
            env = _read_and_validate_inbox_envelope(fpath, name)
        except FileNotFoundError:
            continue
        except InvalidArgumentError:
            if not quarantine_malformed:
                raise
            if _quarantine_malformed_envelope(inbox_dir, name, sync_dir_fn=effective_sync_dir):
                quarantined.append(name)
            continue

        if max_batch_bytes is not None:
            try:
                fsize = int(os.lstat(fpath).st_size)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to stat {fpath}: {exc}") from exc
            if batch and (batch_bytes + fsize) > max_batch_bytes:
                break
            batch_bytes += fsize

        batch.append(env)

    if not batch:
        return DrainResult(
            committed_version=None,
            applied_ids=(),
            skipped_already_applied_ids=(),
            unlinked_ids=(),
            quarantined_files=tuple(quarantined),
            fast_path_unlinked=False,
        )

    # Step 2: Fast-path idempotent unlink (E5 verified SHA-256 & bytes + C1 sync_dir(commits/)).
    _head_manifest, applied_map = _load_verified_head_applied_ids(
        store, sync_dir_fn=effective_sync_dir
    )

    already_applied = [env for env in batch if env.id in applied_map]
    new_envelopes = [env for env in batch if env.id not in applied_map]

    fast_unlinked_ids: list[str] = []
    if already_applied:
        for env in already_applied:
            try:
                os.unlink(env.path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise IoError.from_os_error(
                    exc, f"Failed unlinking already-applied inbox envelope {env.path}: {exc}"
                ) from exc
            fast_unlinked_ids.append(env.id)
        effective_sync_dir(inbox_dir)

    if not new_envelopes:
        return DrainResult(
            committed_version=None,
            applied_ids=(),
            skipped_already_applied_ids=tuple(fast_unlinked_ids),
            unlinked_ids=tuple(fast_unlinked_ids),
            quarantined_files=tuple(quarantined),
            fast_path_unlinked=True,
        )

    # Step 3: Coalescing commit of remaining envelopes via ONE SnapshotStore.write (C1, F1).
    applied_at_ms = _current_store_time_ms(store, now_ms)
    applied_at_iso = _ms_to_rfc3339_utc(applied_at_ms)

    def _apply_batch(tx: Tx) -> tuple[list[str], list[str]]:
        tx.execute(FSQLITE_INBOX_APPLIED_DDL)
        col_rows = tx.fetchall("PRAGMA table_info('fsqlite_inbox_applied');")
        col_names = {str(r[1]) for r in col_rows if len(r) > 1 and isinstance(r[1], str)}
        existing_in_tx = _read_applied_map_from_tx(tx)

        to_apply: list[InboxEnvelope] = []
        skipped_in_tx: list[str] = []
        for env in new_envelopes:
            if env.id in existing_in_tx:
                skipped_in_tx.append(env.id)
            else:
                to_apply.append(env)

        if not to_apply:
            raise _AllAlreadyAppliedError()

        newly_applied: list[str] = []
        for env in to_apply:
            apply_fn(tx, env.id, env.payload)
            _insert_applied_row_in_tx(
                tx,
                envelope_id=env.id,
                applied_at_iso=applied_at_iso,
                applied_at_ms=applied_at_ms,
                col_names=col_names,
            )
            newly_applied.append(env.id)
        return newly_applied, skipped_in_tx

    try:
        committed_version, (newly_applied_ids, skipped_in_tx_ids) = store.write(
            _apply_batch,
            _sync_dir_fn=effective_sync_dir,
        )
    except _AllAlreadyAppliedError:
        # Concurrent drainer committed all remaining IDs; verify HEAD receipt + sync_dir(commits/)
        # and unlink via verified fast-path without publishing an empty generation!
        _head_manifest_2, applied_map_2 = _load_verified_head_applied_ids(
            store, sync_dir_fn=effective_sync_dir
        )
        extra_unlinked: list[str] = []
        for env in new_envelopes:
            if env.id in applied_map_2:
                try:
                    os.unlink(env.path)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    raise IoError.from_os_error(
                        exc, f"Failed unlinking concurrently applied envelope {env.path}: {exc}"
                    ) from exc
                extra_unlinked.append(env.id)
        if extra_unlinked:
            effective_sync_dir(inbox_dir)
        all_skipped = tuple(fast_unlinked_ids + extra_unlinked)
        return DrainResult(
            committed_version=None,
            applied_ids=(),
            skipped_already_applied_ids=all_skipped,
            unlinked_ids=all_skipped,
            quarantined_files=tuple(quarantined),
            fast_path_unlinked=True,
        )

    if _after_commit_before_unlink_hook is not None:
        _after_commit_before_unlink_hook(committed_version, tuple(newly_applied_ids))

    # Post-commit cleanup ONLY AFTER durable sync_dir(commits/) succeeded inside store.write()!
    post_unlinked_ids: list[str] = []
    for env in new_envelopes:
        try:
            os.unlink(env.path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise IoError.from_os_error(
                exc, f"Failed unlinking committed inbox envelope {env.path}: {exc}"
            ) from exc
        post_unlinked_ids.append(env.id)
    effective_sync_dir(inbox_dir)

    return DrainResult(
        committed_version=committed_version,
        applied_ids=tuple(newly_applied_ids),
        skipped_already_applied_ids=tuple(fast_unlinked_ids + skipped_in_tx_ids),
        unlinked_ids=tuple(fast_unlinked_ids + post_unlinked_ids),
        quarantined_files=tuple(quarantined),
        fast_path_unlinked=bool(fast_unlinked_ids),
    )


# ---------------------------------------------------------------------------
# Public API #3: prune_applied (A5, C1)
# ---------------------------------------------------------------------------


def prune_applied(
    store: SnapshotStore,
    *,
    replay_window_ms: int | None = None,
    now_ms: int | None = None,
    sync_dir_fn: Callable[[Path], None] | None = None,
) -> PruneResult:
    """Prune expired rows from ``fsqlite_inbox_applied`` safely (A5, C1).

    - Defaults to unbounded retention (``replay_window_ms is None`` -> prunes 0 rows,
      publishes zero generations).
    - When ``replay_window_ms >= 0`` is specified:
      1. Confirms each candidate's ``inbox/<id>.json`` is absent AND
         ``now_ms - applied_at_ms >= replay_window_ms``.
      2. Executes ``sync_dir(inbox/)`` STRICTLY AFTER observing absence and STRICTLY
         BEFORE committing the pruning snapshot generation via ``SnapshotStore.write()``.
    """
    check_process_not_forked()
    store._check_handle_usable()

    if replay_window_ms is None:
        retained_count = store.read_latest(lambda rtx: len(_read_applied_map_from_tx(rtx)))
        return PruneResult(
            committed_version=None,
            pruned_ids=(),
            retained_count=retained_count,
        )

    if not is_exact_int(replay_window_ms) or replay_window_ms < 0:
        raise InvalidArgumentError(
            f"replay_window_ms must be a non-negative exact integer or None, got {replay_window_ms!r}."
        )

    effective_now_ms = _current_store_time_ms(store, now_ms)
    effective_sync_dir = store._sync_dir_fn if sync_dir_fn is None else sync_dir_fn
    inbox_dir = store.path / "inbox"

    applied_map = store.read_latest(_read_applied_map_from_tx)
    candidates = sorted(
        eid
        for eid, applied_at_ms in applied_map.items()
        if (effective_now_ms - applied_at_ms) >= replay_window_ms
        and not os.path.lexists(inbox_dir / f"{eid}.json")
    )

    if not candidates:
        return PruneResult(
            committed_version=None,
            pruned_ids=(),
            retained_count=len(applied_map),
        )

    # C1: Mandatory sync_dir(inbox/) STRICTLY AFTER observing absence and BEFORE pruning commit!
    if inbox_dir.is_dir():
        effective_sync_dir(inbox_dir)

    still_absent = [eid for eid in candidates if not os.path.lexists(inbox_dir / f"{eid}.json")]
    if not still_absent:
        return PruneResult(
            committed_version=None,
            pruned_ids=(),
            retained_count=len(applied_map),
        )

    def _prune_tx(tx: Tx) -> tuple[list[str], int]:
        current_map = _read_applied_map_from_tx(tx)
        to_delete = [
            eid
            for eid in still_absent
            if eid in current_map
            and (effective_now_ms - current_map[eid]) >= replay_window_ms
            and not os.path.lexists(inbox_dir / f"{eid}.json")
        ]
        if not to_delete:
            raise _NothingToPruneError()
        for eid in to_delete:
            tx.execute(
                "DELETE FROM fsqlite_inbox_applied WHERE envelope_id = ?;",
                (eid,),
            )
        remaining_raw = tx.scalar("SELECT COUNT(*) FROM fsqlite_inbox_applied;")
        remaining = int(remaining_raw) if remaining_raw is not None else 0
        return to_delete, remaining

    try:
        committed_version, (pruned_ids, retained_count) = store.write(
            _prune_tx,
            _sync_dir_fn=effective_sync_dir,
        )
    except _NothingToPruneError:
        retained_count = store.read_latest(lambda rtx: len(_read_applied_map_from_tx(rtx)))
        return PruneResult(
            committed_version=None,
            pruned_ids=(),
            retained_count=retained_count,
        )

    return PruneResult(
        committed_version=committed_version,
        pruned_ids=tuple(pruned_ids),
        retained_count=retained_count,
    )


# ---------------------------------------------------------------------------
# Convenience Wrapper: InboxCoalescer
# ---------------------------------------------------------------------------


class InboxCoalescer:
    """High-level wrapper composing ``append_envelope``, ``drain_inbox``, and ``prune_applied``."""

    def __init__(self, store: SnapshotStore) -> None:
        self._store: SnapshotStore = store

    @property
    def store(self) -> SnapshotStore:
        return self._store

    def append(
        self,
        payload: Any,
        *,
        envelope_id: str | None = None,
        created_at: str | None = None,
        producer: str | None = None,
        kind: str = "event",
    ) -> tuple[str, Path]:
        return append_envelope(
            self._store.path,
            payload,
            envelope_id=envelope_id,
            created_at=created_at,
            producer=producer,
            kind=kind,
            sync_dir_fn=self._store._sync_dir_fn,
            link_fn=self._store._link_fn,
        )

    def drain(
        self,
        apply_fn: Callable[[Tx, str, Any], Any],
        *,
        batch_limit: int = DEFAULT_BATCH_LIMIT,
        max_batch_bytes: int | None = None,
        quarantine_malformed: bool = False,
        now_ms: int | None = None,
    ) -> DrainResult:
        return drain_inbox(
            self._store,
            apply_fn,
            batch_limit=batch_limit,
            max_batch_bytes=max_batch_bytes,
            quarantine_malformed=quarantine_malformed,
            now_ms=now_ms,
        )

    def prune_applied(
        self,
        *,
        replay_window_ms: int | None = None,
        now_ms: int | None = None,
    ) -> PruneResult:
        return prune_applied(
            self._store,
            replay_window_ms=replay_window_ms,
            now_ms=now_ms,
        )


__all__ = [
    "DEFAULT_BATCH_LIMIT",
    "ENVELOPE_ID_RE",
    "INBOX_ENVELOPE_REQUIRED_KEYS",
    "DrainResult",
    "InboxCoalescer",
    "InboxEnvelope",
    "PruneResult",
    "append_envelope",
    "drain_inbox",
    "generate_envelope_id",
    "prune_applied",
]
