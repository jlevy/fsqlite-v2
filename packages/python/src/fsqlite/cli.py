"""Pure-stdlib thin CLI for fsqlite f2.0 exposing all 8 normative subcommands.

Subcommands:
- ``fsqlite info <path> [--json]``
- ``fsqlite validate <path> [--deep] [--blobs] [--json]``
- ``fsqlite fsinspect <path> [--json]``
- ``fsqlite stats <path> [--json]``
- ``fsqlite doctor <path> [--json]``
- ``fsqlite compact <path> [--vacuum] [--json]``
- ``fsqlite gc <path> [--dry-run] [--apply] [--quiescent] [--retain N] [--json]``
- ``fsqlite seal <path> <dest> [--json]``
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sqlite3
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, NoReturn

from fsqlite.errors import (
    FsqliteError,
    InvalidArgumentError,
)
from fsqlite.gc import gc_store
from fsqlite.json_strict import StoreDescriptor
from fsqlite.recognize import (
    build_error_envelope_for_store_command,
    compact_store,
    doctor_store,
    inspect_filesystem,
    read_store_descriptor,
    recognize_store,
    seal_store,
    stats_store,
    validate_store,
)
from fsqlite.wal import MIN_SQLITE_VERSION

PUBLISHED_SUBCOMMANDS: tuple[str, ...] = (
    "info",
    "validate",
    "fsinspect",
    "stats",
    "doctor",
    "compact",
    "gc",
    "seal",
)

_STATE_EXIT_CODES: dict[str, int] = {
    "healthy": 0,
    "error": 1,
    "in-flight": 2,
    "corrupt": 3,
    "not-a-store": 4,
    "invalid": 4,
    "unsupported": 4,
}


class _CliUsageError(Exception):
    """Internal exception converting argparse usage failures into typed CLI errors."""


class _FsqliteArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass that never prints raw tracebacks or calls sys.exit directly."""

    def error(self, message: str) -> NoReturn:
        raise _CliUsageError(message)


def _build_parser() -> _FsqliteArgumentParser:
    parser = _FsqliteArgumentParser(
        prog="fsqlite",
        description="Server-free, flock-free SQLite and hybrid blob store toolkit (f2.0).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit strict single-object UTF-8 JSON output to stdout.",
    )
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    # 1. info
    p_info = sub.add_parser("info", help="Fast structural recognition and store summary.")
    p_info.add_argument("path", help="Target store directory path.")
    p_info.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    # 2. validate
    p_val = sub.add_parser(
        "validate",
        help="Validate store structurally (default), --deep, or --deep --blobs.",
    )
    p_val.add_argument("path", help="Target store directory path.")
    p_val.add_argument("--deep", action="store_true", default=False, help="Run deep verification.")
    p_val.add_argument(
        "--blobs",
        action="store_true",
        default=False,
        help="Verify all referenced CAS blob files and SHA-256 digests (requires --deep).",
    )
    p_val.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    # 3. fsinspect
    p_fs = sub.add_parser(
        "fsinspect",
        help="Strictly read-only mount locality and WAL cache relocation inspection.",
    )
    p_fs.add_argument("path", help="Target filesystem path (existing or non-existent).")
    p_fs.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    # 4. stats
    p_stats = sub.add_parser("stats", help="Read-only storage size and counts summary.")
    p_stats.add_argument("path", help="Target store directory path.")
    p_stats.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    # 5. doctor
    p_doc = sub.add_parser("doctor", help="Read-only mount, SQLite, lock, and store diagnostics.")
    p_doc.add_argument("path", help="Target store directory path.")
    p_doc.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    # 6. compact
    p_cmp = sub.add_parser("compact", help="Online WAL optimize, checkpoint, and optional VACUUM.")
    p_cmp.add_argument("path", help="Target WAL store directory path.")
    p_cmp.add_argument(
        "--vacuum",
        action="store_true",
        default=False,
        help="Run crash-safe epoch-rotated VACUUM after checkpoint.",
    )
    p_cmp.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    # 7. gc
    p_gc = sub.add_parser(
        "gc",
        help="Unified 4-phase preview or quiescent destructive garbage collection.",
    )
    p_gc.add_argument("path", help="Target store directory path.")
    p_gc.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Preview reclaimable items without deleting (default).",
    )
    p_gc.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Apply deletions (requires --quiescent).",
    )
    p_gc.add_argument(
        "--quiescent",
        action="store_true",
        default=False,
        help="Assert zero active writers or readers on the store.",
    )
    p_gc.add_argument(
        "--retain",
        default="2",
        help="Number of latest snapshot generations to protect (integer >= 1, default 2).",
    )
    p_gc.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    # 8. seal
    p_seal = sub.add_parser(
        "seal",
        help="Export an immutable standalone 0600 DELETE-journal SQLite database file.",
    )
    p_seal.add_argument("path", help="Source store directory path.")
    p_seal.add_argument("dest", help="Destination file path (must not exist, outside store).")
    p_seal.add_argument("--json", action="store_true", default=argparse.SUPPRESS)

    return parser


def _exit_code_for_envelope(command: str, envelope: Mapping[str, Any]) -> int:
    if command == "fsinspect":
        return 0 if envelope.get("ok") is True else 1
    state = envelope.get("state")
    if isinstance(state, str) and state in _STATE_EXIT_CODES:
        return _STATE_EXIT_CODES[state]
    return 0 if envelope.get("ok") is True else 1


def _build_fsinspect_error_envelope(path: Path | str, error: FsqliteError) -> dict[str, Any]:
    return {
        "ok": False,
        "path": str(path),
        "resolved_ancestor": None,
        "path_exists": None,
        "mount": None,
        "relocation": None,
        "store": None,
        "error": error.to_dict(),
    }


def _try_recover_descriptor(path: Path) -> StoreDescriptor | None:
    with contextlib.suppress(FsqliteError, OSError):
        return read_store_descriptor(path)
    return None


def _parse_retain_arg(raw_retain: str) -> int:
    stripped = raw_retain.strip()
    if not stripped:
        raise InvalidArgumentError(
            f"Invalid --retain value: {raw_retain!r}; expected integer >= 1."
        )
    try:
        value = int(stripped, 10)
    except ValueError as exc:
        raise InvalidArgumentError(
            f"Invalid --retain value: {raw_retain!r}; expected integer >= 1."
        ) from exc
    if value < 1:
        raise InvalidArgumentError(f"Invalid --retain value {value}; must be >= 1.")
    return value


def _format_human_output(command: str, envelope: Mapping[str, Any]) -> str:
    """Format concise human-readable text output when ``--json`` is omitted."""
    lines: list[str] = []
    if command == "fsinspect":
        if envelope.get("ok"):
            mount = envelope["mount"]
            reloc = envelope["relocation"]
            lines.append(f"path: {envelope['path']}")
            lines.append(f"resolved_ancestor: {envelope['resolved_ancestor']}")
            lines.append(f"path_exists: {envelope['path_exists']}")
            lines.append(
                f"mount: {mount['fstype']} at {mount['mount_point']} "
                f"(local_locks={mount['local_locks']}, persistent={mount['persistent']}, "
                f"method={mount['resolution_method']})"
            )
            lines.append(
                f"relocation: would_relocate={reloc['would_relocate_wal_cache']}, "
                f"scope={reloc['sharing_scope']}, effective={reloc['effective_path']}"
            )
            return "\n".join(lines)
        err = envelope.get("error") or {}
        return f"error [{err.get('code', 'ERROR')}]: {err.get('message', 'fsinspect failed')}"

    state = envelope.get("state", "error")
    lines.append(f"state: {state}")
    lines.append(f"path: {envelope.get('path')}")
    desc = envelope.get("descriptor")
    if isinstance(desc, Mapping):
        lines.append(
            f"store: format={desc.get('format')} engine={desc.get('engine')} "
            f"durability={desc.get('durability')} blobs={desc.get('blobs_mode')} "
            f"id={desc.get('store_id')}"
        )

    if command == "info" and state == "healthy":
        if envelope.get("head_version") is not None:
            lines.append(f"head_version: {envelope['head_version']}")
        if envelope.get("wal_bytes") is not None:
            lines.append(f"wal_bytes: {envelope['wal_bytes']}")
        if envelope.get("user_version") is not None:
            lines.append(f"user_version: {envelope['user_version']}")
        for diag in envelope.get("diagnostics") or ():
            lines.append(f"diagnostic: {diag}")
    elif command == "validate" and state == "healthy":
        checks = envelope.get("checks") or {}
        lines.append(
            f"depth: {envelope.get('depth')} integrity={checks.get('verified_sqlite_integrity')} "
            f"checksums={checks.get('verified_checksums')} blobs={checks.get('verified_blobs')} "
            f"fk_violations={checks.get('foreign_key_violations')}"
        )
    elif command == "stats" and isinstance(envelope.get("stats"), Mapping):
        st = envelope["stats"]
        lines.append(
            f"db_bytes={st['db_bytes']} pages={st['page_count']}x{st['page_size']} "
            f"freelist={st['freelist_count']}"
        )
        if st["wal_bytes"] is not None:
            lines.append(f"wal_bytes={st['wal_bytes']} (soft_limit={st['wal_soft_limit_bytes']})")
        if st["snapshot_count"] is not None:
            lines.append(f"snapshots={st['snapshot_count']} receipts={st['receipt_count']}")
        lines.append(
            f"blobs_cas={st['blobs_cas_count']} ({st['blobs_cas_bytes']} B) "
            f"blobs_cache={st['blobs_cache_count']} ({st['blobs_cache_bytes']} B)"
        )
    elif command == "doctor":
        lines.append(
            f"sqlite: {envelope.get('sqlite_version')} "
            f"(supported={envelope.get('sqlite_version_supported')})"
        )
        lines.append(f"locks: {len(envelope.get('locks') or ())}")
        for finding in envelope.get("findings") or ():
            lines.append(f"[{finding['severity']}] {finding['code']}: {finding['message']}")
    elif command == "compact" and isinstance(envelope.get("compact"), Mapping):
        c = envelope["compact"]
        chk = c["checkpoint"]
        lines.append(
            f"compact: vacuum={c['vacuum']} optimize={c['optimize_ran']} "
            f"checkpoint=({chk['busy']},{chk['log']},{chk['checkpointed']}) "
            f"complete={c['checkpoint_complete']} db_bytes={c['db_bytes']} wal_bytes={c['wal_bytes']}"
        )
    elif command == "gc" and isinstance(envelope.get("gc"), Mapping):
        g = envelope["gc"]
        mode = "dry-run" if g["dry_run"] else "applied"
        lines.append(
            f"gc ({mode}, retain={g['retain']}): "
            f"snapshots={g['deleted_snapshots']}/{g['reclaimable_snapshots']} "
            f"orphans={g['deleted_orphans']}/{g['reclaimable_orphans']} "
            f"blobs={g['deleted_blobs']}/{g['reclaimable_blobs']} "
            f"staging={g['deleted_staging']}/{g['reclaimable_staging']}"
        )
    elif command == "seal" and isinstance(envelope.get("seal"), Mapping):
        s = envelope["seal"]
        lines.append(
            f"sealed: {s['dest']} ({s['bytes']} B, scope={s['export_scope']}, "
            f"external_blobs={s['has_external_blobs']}, fk_violations={s['foreign_key_violations']})"
        )
        for warn in s.get("warnings") or ():
            lines.append(f"warning: {warn}")

    err = envelope.get("error")
    if isinstance(err, Mapping):
        lines.append(f"error [{err.get('code')}]: {err.get('message')}")
    return "\n".join(lines)


def _emit_output(command: str, envelope: Mapping[str, Any], *, as_json: bool) -> int:
    exit_code = _exit_code_for_envelope(command, envelope)
    if as_json:
        text = json.dumps(envelope, ensure_ascii=False, allow_nan=False, indent=2)
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    else:
        rendered = _format_human_output(command, envelope)
        stream = sys.stdout if exit_code == 0 else sys.stderr
        stream.write(rendered + "\n")
        stream.flush()
    return exit_code


def _extract_fallback_cmd_and_path(raw_argv: Sequence[str]) -> tuple[str, str]:
    cmd = "validate"
    cmd_idx = -1
    for idx, token in enumerate(raw_argv):
        if token in PUBLISHED_SUBCOMMANDS:
            cmd = token
            cmd_idx = idx
            break
    target_path = "<unspecified>"
    if cmd_idx >= 0:
        for token in raw_argv[cmd_idx + 1 :]:
            if not token.startswith("-"):
                target_path = token
                break
    return cmd, target_path


def _dispatch(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    command = str(args.command)
    sqlite_ver_str = sqlite3.sqlite_version
    sqlite_supported = sqlite3.sqlite_version_info[:3] >= MIN_SQLITE_VERSION

    if command == "fsinspect":
        target = Path(args.path)
        try:
            return command, inspect_filesystem(target)
        except FsqliteError as exc:
            return command, _build_fsinspect_error_envelope(target, exc)

    target = Path(args.path)

    if command == "info":
        try:
            return command, recognize_store(target)
        except FsqliteError as exc:
            desc = _try_recover_descriptor(target) if exc.envelope_state == "corrupt" else None
            return command, build_error_envelope_for_store_command(
                command="info",
                error=exc,
                path=target,
                depth="structural",
                descriptor=desc,
                sqlite_version_str=sqlite_ver_str,
            )

    if command == "validate":
        deep = bool(args.deep)
        verify_blobs = bool(args.blobs)
        # D6: --blobs without --deep requires depth=None, descriptor=None on error envelope.
        if not deep and verify_blobs:
            err = InvalidArgumentError("--blobs requires --deep.")
            return command, build_error_envelope_for_store_command(
                command="validate",
                error=err,
                path=target,
                depth=None,
                descriptor=None,
            )
        req_depth: Literal["structural", "deep"] = "deep" if deep else "structural"
        try:
            return command, validate_store(target, deep=deep, verify_blobs=verify_blobs)
        except FsqliteError as exc:
            desc: StoreDescriptor | None = None
            if exc.envelope_state == "corrupt" or (
                isinstance(exc, InvalidArgumentError) and deep and verify_blobs
            ):
                desc = _try_recover_descriptor(target)
            return command, build_error_envelope_for_store_command(
                command="validate",
                error=exc,
                path=target,
                depth=req_depth,
                effective_path=target if desc is not None else None,
                relocated=False if desc is not None else None,
                sharing_scope="shared-local" if desc is not None else None,
                descriptor=desc,
            )

    if command == "stats":
        try:
            return command, stats_store(target)
        except FsqliteError as exc:
            desc = _try_recover_descriptor(target) if exc.envelope_state == "corrupt" else None
            return command, build_error_envelope_for_store_command(
                command="stats",
                error=exc,
                path=target,
                depth="structural",
                descriptor=desc,
            )

    if command == "doctor":
        try:
            return command, doctor_store(target)
        except FsqliteError as exc:
            desc = _try_recover_descriptor(target) if exc.envelope_state == "corrupt" else None
            return command, build_error_envelope_for_store_command(
                command="doctor",
                error=exc,
                path=target,
                depth="structural",
                descriptor=desc,
                sqlite_version_str=sqlite_ver_str,
                sqlite_version_supported=sqlite_supported,
            )

    if command == "compact":
        try:
            return command, compact_store(target, vacuum=bool(args.vacuum))
        except FsqliteError as exc:
            desc = _try_recover_descriptor(target) if exc.envelope_state == "corrupt" else None
            err_depth: Literal["structural", "deep"] | None = (
                "structural" if exc.envelope_state != "error" else None
            )
            return command, build_error_envelope_for_store_command(
                command="compact",
                error=exc,
                path=target,
                depth=err_depth,
                descriptor=desc,
            )

    if command == "gc":
        try:
            if args.dry_run and args.apply:
                raise InvalidArgumentError("Cannot combine --dry-run and --apply.")
            retain_val = _parse_retain_arg(str(args.retain))
            effective_dry_run = not bool(args.apply)
            effective_quiescent = bool(args.quiescent)
            return command, gc_store(
                target,
                dry_run=effective_dry_run,
                quiescent=effective_quiescent,
                retain=retain_val,
            )
        except FsqliteError as exc:
            desc = _try_recover_descriptor(target) if exc.envelope_state == "corrupt" else None
            err_depth = (
                "deep"
                if exc.envelope_state == "corrupt"
                else ("structural" if exc.envelope_state != "error" else None)
            )
            return command, build_error_envelope_for_store_command(
                command="gc",
                error=exc,
                path=target,
                depth=err_depth,
                descriptor=desc,
            )

    if command == "seal":
        try:
            return command, seal_store(target, Path(args.dest))
        except FsqliteError as exc:
            desc = _try_recover_descriptor(target) if exc.envelope_state == "corrupt" else None
            err_depth = "structural" if exc.envelope_state != "error" else None
            return command, build_error_envelope_for_store_command(
                command="seal",
                error=exc,
                path=target,
                depth=err_depth,
                descriptor=desc,
            )

    raise InvalidArgumentError(f"Unknown command: {command!r}")


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning POSIX exit code (0, 1, 2, 3, or 4)."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_argv
    parser = _build_parser()

    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        # --help exits cleanly with 0.
        code = exc.code
        return int(code) if isinstance(code, int) else 0
    except _CliUsageError as exc:
        err = InvalidArgumentError(str(exc))
        if wants_json:
            fallback_cmd, fallback_path = _extract_fallback_cmd_and_path(raw_argv)
            if fallback_cmd == "fsinspect":
                env = _build_fsinspect_error_envelope(fallback_path, err)
            else:
                env = build_error_envelope_for_store_command(
                    command=fallback_cmd,
                    error=err,
                    path=fallback_path,
                    depth=None,
                )
            return _emit_output(fallback_cmd, env, as_json=True)
        sys.stderr.write(f"fsqlite: error: {exc}\n")
        sys.stderr.flush()
        return 1

    if not args.command:
        err = InvalidArgumentError("Missing required subcommand.")
        if wants_json:
            env = build_error_envelope_for_store_command(
                command="validate",
                error=err,
                path="<unspecified>",
                depth=None,
            )
            return _emit_output("validate", env, as_json=True)
        parser.print_help(sys.stderr)
        return 1

    as_json = bool(getattr(args, "json", False))
    command, envelope = _dispatch(args)
    return _emit_output(command, envelope, as_json=as_json)


if __name__ == "__main__":
    raise SystemExit(main())
