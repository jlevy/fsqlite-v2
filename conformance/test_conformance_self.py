#!/usr/bin/env python3
"""Pure-stdlib unit tests for ``conformance/runner.py`` and the f2.0 corpus.

Validates:
1. ``self_check()`` corpus validation (0 errors, 0 warnings) and CLI ``--self-check --json``.
2. ``normalize_value()`` against UUIDv4, RFC 3339 UTC timestamps, paths, SQLite versions,
   host/process tokens, relocation hashes, metrics, error messages, non-finite float rejection
   (A16), and EVERY field in ``never_normalize_fields``.
3. ``parse_mountinfo()`` + ``resolve_mount_topology()`` + ``classify_linux_fstype()`` +
   reference admission matrix against ALL 14 cases in ``conformance/fixtures/mountinfo/cases.json``.
4. ``load_json_strict()`` and raw-byte properties against ALL 27 files in
   ``conformance/fixtures/strict-json/cases.json`` (including E12 ``cache-with-cas.json``
   and A16 ``nan-constant.json`` / ``unknown-format-malformed-json.json``).
5. Materialization & direct SQLite verification of ALL 37 recognition recipes in
   ``conformance/fixtures/recognition/cases.json`` (A13 isolated snapshot checksum failure,
   A14 WAL B-tree page corruption + CAS registry/blob negative cases + caller FK violation).
6. A9 DirLock platform-explicit decision vectors (Linux vs. Darwin namespace rules, EPERM,
   missing/incomparable ``pid_start`` routing to ``fs_now_ms - mtime_ms > ttl_ms``).
7. A11 schema-driven typed envelope validation & negative field mutations (one mutation per field).
8. A12 all 8 published CLI commands (``info``, ``validate``, ``fsinspect``, ``stats``, ``doctor``,
   ``compact``, ``gc``, ``seal``), read-only recursive tree guards, ``0555`` read-only snapshot
   tree, and observable disk effects.
9. A15 negative ``self_check()`` corpus mutation tests & empty CLI selection fail-closed tests.
10. A19 multi-arg ``--cli`` invocation smoke tests including paths with spaces.
11. E1-E14 and F1-F10 schedule coverage & binary64 rounding numeric profile.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any

CONFORMANCE_DIR = Path(__file__).resolve().parent
if str(CONFORMANCE_DIR) not in sys.path:
    sys.path.insert(0, str(CONFORMANCE_DIR))

import runner  # noqa: E402


MOCK_CLI_SOURCE = textwrap.dedent(
    '''\
    #!/usr/bin/env python3
    """Reference stdlib mock fsqlite CLI adapter for conformance runner self-tests."""
    from __future__ import annotations

    import hashlib
    import json
    import os
    import re
    import shutil
    import sqlite3
    import stat
    import sys
    import tempfile
    import uuid
    from pathlib import Path
    from typing import Any

    APP_ID = 1179865420
    FORMAT_VERSION = "f2.0"
    DESCRIPTOR_MAX_BYTES = 65536
    UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    TS_RE = re.compile(r"^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,9})?Z$")
    COMMIT_RE = re.compile(r"^(\\d{12})\\.json$")
    VALID_ENGINES = {"wal", "snapshot"}
    VALID_DURABILITIES = {"authoritative", "cache"}
    VALID_BLOBS_MODES = {"none", "cache", "cas", "projection"}
    DESC_KEYS = {"format", "store_id", "engine", "durability", "blobs_mode", "app_id", "created_at"}
    INT_TOKEN_RE = re.compile(r'"app_id"\\s*:\\s*(?:0|-?[1-9][0-9]*)(?:\\s*[,}])')

    FAULT = os.environ.get("MOCK_CLI_FAULT", "")

    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key {k!r}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"non-JSON constant {tok!r}")

    def _strict_loads(raw: bytes) -> Any:
        if raw.startswith(b"\\xef\\xbb\\xbf"):
            raise ValueError("UTF-8 BOM")
        text = raw.decode("utf-8")
        return json.loads(text, object_pairs_hook=_reject_dups, parse_constant=_reject_const)

    def _null_checks() -> dict[str, Any]:
        return {
            "verified_checksums": None,
            "verified_sqlite_integrity": None,
            "verified_blobs": None,
            "foreign_key_violations": None,
            "present_snapshots": None,
            "reclaimed_snapshots": None,
        }

    def _err(code: str, name: str, msg: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        return {"code": code, "name": name, "message": msg, "details": dict(details or {})}

    def _base(
        *,
        ok: bool,
        state: str,
        depth: str | None,
        path: str,
        effective_path: str | None,
        relocated: bool | None,
        sharing_scope: str | None,
        descriptor: dict[str, Any] | None,
        checks: dict[str, Any],
        error: dict[str, Any] | None,
    ) -> dict[str, Any]:
        return {
            "ok": ok,
            "state": state,
            "depth": depth,
            "path": path,
            "effective_path": effective_path,
            "relocated": relocated,
            "sharing_scope": sharing_scope,
            "descriptor": descriptor,
            "checks": checks,
            "error": error,
        }

    def _mount_obj() -> dict[str, Any]:
        return {
            "fstype": "apfs" if sys.platform == "darwin" else "ext4",
            "local_locks": True,
            "persistent": True,
            "mount_point": "/",
            "resolution_method": "statfs" if sys.platform == "darwin" else "statx_mountinfo",
        }

    def _emit(payload: dict[str, Any], exit_code: int, cmd: str) -> int:
        if FAULT == "wrong_path" and cmd == "validate":
            payload["path"] = "/wrong"
        elif FAULT == "numeric_effective_path" and cmd == "validate":
            payload["effective_path"] = 12345
        elif FAULT == "string_relocated" and cmd == "validate":
            payload["relocated"] = "no"
        elif FAULT == "unknown_engine" and cmd == "validate" and isinstance(payload.get("descriptor"), dict):
            payload["descriptor"]["engine"] = "invented"
        elif FAULT == "null_store_id" and cmd == "validate" and isinstance(payload.get("descriptor"), dict):
            payload["descriptor"]["store_id"] = None
        elif FAULT == "null_timestamp" and cmd == "validate" and isinstance(payload.get("descriptor"), dict):
            payload["descriptor"]["created_at"] = None
        elif FAULT == "int_for_bool" and cmd == "validate" and payload.get("checks", {}).get("verified_sqlite_integrity") is True:
            payload["checks"]["verified_sqlite_integrity"] = 1
        elif FAULT == "bool_for_int" and cmd == "validate" and payload.get("checks", {}).get("foreign_key_violations") == 0:
            payload["checks"]["foreign_key_violations"] = False
        elif FAULT == "code_only_error" and payload.get("error") is not None:
            payload["error"] = {"code": payload["error"]["code"]}
        elif FAULT == "omitted_key" and cmd == "validate":
            payload.pop("sharing_scope", None)
        elif FAULT == "extra_key" and cmd == "validate":
            payload["rogue_key"] = 1
        elif FAULT == "non_null_depth_on_blobs_error" and cmd == "validate" and exit_code == 1 and payload.get("depth") is None:
            payload["depth"] = "structural"
        sys.stdout.write(json.dumps(payload) + "\\n")
        return exit_code

    def _open_ro_sqlite(db_path: Path, *, immutable: bool = False) -> sqlite3.Connection:
        uri = f"file:{db_path}?mode=ro" + ("&immutable=1" if immutable else "")
        return sqlite3.connect(uri, uri=True)

    def _check_meta_and_header(db_path: Path, desc: dict[str, Any], *, immutable: bool) -> tuple[bool, str]:
        if not db_path.is_file() or db_path.is_symlink():
            return False, "missing database file"
        raw_hdr = db_path.read_bytes()[:100]
        if len(raw_hdr) < 100 or raw_hdr[:16] != b"SQLite format 3\\x00":
            return False, "invalid sqlite header"
        try:
            conn = _open_ro_sqlite(db_path, immutable=immutable)
        except sqlite3.Error as exc:
            return False, f"sqlite open failed: {exc}"
        try:
            app_id = conn.execute("PRAGMA application_id;").fetchone()[0]
            if app_id != APP_ID:
                return False, f"wrong application_id {app_id}"
            for key, expected in (
                ("format", FORMAT_VERSION),
                ("store_id", desc["store_id"]),
                ("engine", desc["engine"]),
                ("blobs_mode", desc["blobs_mode"]),
            ):
                row = conn.execute("SELECT value FROM fsqlite_meta WHERE key = ?;", (key,)).fetchone()
                if not row or row[0] != expected:
                    return False, f"fsqlite_meta.{key} mismatch"
            if desc["engine"] == "wal":
                rev = conn.execute("SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;").fetchone()
                if not rev:
                    return False, "missing fsqlite_revision"
        except sqlite3.Error as exc:
            return False, f"structural query failed: {exc}"
        finally:
            conn.close()
        return True, ""

    def _check_deep_db(db_path: Path, desc: dict[str, Any], store_dir: Path, *, check_blobs: bool, immutable: bool) -> tuple[bool, int, str]:
        try:
            conn = _open_ro_sqlite(db_path, immutable=immutable)
        except sqlite3.Error as exc:
            return False, 0, f"open failed: {exc}"
        try:
            if FAULT != "skip_quick_check":
                qc = conn.execute("PRAGMA quick_check;").fetchall()
                if qc != [("ok",)]:
                    return False, 0, f"quick_check failed: {qc}"
            fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
            fk_count = len(fk_rows)
            if FAULT == "fk_as_corrupt" and fk_count > 0:
                return False, fk_count, "caller fk treated as corrupt"
            if desc["blobs_mode"] == "cas" and FAULT != "skip_blob_refs_check":
                tbl = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='fsqlite_blob_refs';"
                ).fetchone()
                if not tbl:
                    return False, fk_count, "missing fsqlite_blob_refs table"
                reg_rows = conn.execute(
                    "SELECT registry_version, table_name, column_name, nullable FROM fsqlite_blob_refs;"
                ).fetchall()
                for reg_ver, tname, cname, _nullable in reg_rows:
                    if reg_ver != 1:
                        return False, fk_count, f"unsupported registry_version {reg_ver}"
                    cols = conn.execute(f'PRAGMA table_info("{tname}");').fetchall()
                    col_names = {c[1] for c in cols}
                    if cname not in col_names:
                        return False, fk_count, f"missing target {tname}.{cname}"
                    if check_blobs and FAULT != "skip_blob_hash_check":
                        vals = conn.execute(f'SELECT "{cname}" FROM "{tname}" WHERE "{cname}" IS NOT NULL;').fetchall()
                        for (digest,) in vals:
                            if not isinstance(digest, str) or len(digest) != 64:
                                return False, fk_count, f"invalid blob hash {digest!r}"
                            bpath = store_dir / "blobs" / "cas" / digest[:2] / digest
                            if not bpath.is_file() or bpath.is_symlink():
                                return False, fk_count, f"missing CAS blob {digest}"
                            if hashlib.sha256(bpath.read_bytes()).hexdigest() != digest:
                                return False, fk_count, f"tampered CAS blob {digest}"
        except sqlite3.Error as exc:
            return False, 0, f"deep db check failed: {exc}"
        finally:
            conn.close()
        return True, fk_count, ""

    def _recognize(target_str: str, *, deep: bool = False, blobs: bool = False) -> tuple[dict[str, Any], int]:
        depth = "deep" if deep else "structural"
        target = Path(target_str)
        try:
            st = os.stat(target)
        except FileNotFoundError:
            return _base(ok=False, state="not-a-store", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("NOT_A_STORE", "NotAStoreError", "path does not exist")), 4
        except PermissionError as exc:
            return _base(ok=False, state="error", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("IO_ERROR", "IoError", str(exc))), 1

        if not stat.S_ISDIR(st.st_mode):
            return _base(ok=False, state="not-a-store", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("NOT_A_STORE", "NotAStoreError", "path is not a directory")), 4

        try:
            entries = set(os.listdir(target))
        except PermissionError as exc:
            return _base(ok=False, state="error", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("IO_ERROR", "IoError", str(exc))), 1

        desc_path = target / "fsqlite.json"
        if "fsqlite.json" not in entries:
            in_flight_markers = {"init.intent.json", "data.sqlite"}
            has_marker = bool(entries & in_flight_markers) or any(
                e.startswith(("init.intent.json.tmp.", "fsqlite.json.tmp.", ".tmp-")) for e in entries
            )
            if not has_marker and (target / "locks" / "init.lock").is_dir():
                has_marker = True
            if not has_marker and (target / "commits" / "000000000001.json").is_file():
                has_marker = True
            if has_marker:
                return _base(ok=False, state="in-flight", depth=depth, path=target_str, effective_path=target_str, relocated=False, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("STORE_IN_FLIGHT", "StoreInFlightError", "store initialization in flight")), 2
            return _base(ok=False, state="not-a-store", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("NOT_A_STORE", "NotAStoreError", "directory is not an fsqlite store")), 4

        try:
            lst = os.lstat(desc_path)
        except PermissionError as exc:
            return _base(ok=False, state="error", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("IO_ERROR", "IoError", str(exc))), 1

        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
            return _base(ok=False, state="invalid", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_DESCRIPTOR", "InvalidDescriptorError", "fsqlite.json must be a regular non-symlink file")), 4

        try:
            raw = desc_path.read_bytes()
        except PermissionError as exc:
            return _base(ok=False, state="error", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("IO_ERROR", "IoError", str(exc))), 1

        if len(raw) > DESCRIPTOR_MAX_BYTES:
            return _base(ok=False, state="invalid", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_DESCRIPTOR", "InvalidDescriptorError", "descriptor exceeds 64 KiB")), 4

        try:
            desc = _strict_loads(raw)
        except (UnicodeDecodeError, ValueError) as exc:
            return _base(ok=False, state="invalid", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_DESCRIPTOR", "InvalidDescriptorError", f"invalid descriptor JSON: {exc}")), 4

        if not isinstance(desc, dict):
            return _base(ok=False, state="invalid", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_DESCRIPTOR", "InvalidDescriptorError", "descriptor root must be an object")), 4

        fmt = desc.get("format")
        if not isinstance(fmt, str):
            return _base(ok=False, state="invalid", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_DESCRIPTOR", "InvalidDescriptorError", "missing or non-string format")), 4
        if fmt != FORMAT_VERSION:
            return _base(ok=False, state="unsupported", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("UNSUPPORTED_FORMAT", "UnsupportedFormatError", f"unsupported format {fmt}", {"format": fmt})), 4

        raw_text = raw.decode("utf-8")
        if (
            set(desc.keys()) != DESC_KEYS
            or not isinstance(desc.get("store_id"), str)
            or not UUID4_RE.match(desc["store_id"])
            or desc.get("engine") not in VALID_ENGINES
            or desc.get("durability") not in VALID_DURABILITIES
            or desc.get("blobs_mode") not in VALID_BLOBS_MODES
            or isinstance(desc.get("app_id"), bool)
            or desc.get("app_id") != APP_ID
            or not INT_TOKEN_RE.search(raw_text)
            or not isinstance(desc.get("created_at"), str)
            or not TS_RE.match(desc["created_at"])
            or (desc["durability"] == "cache" and desc["blobs_mode"] == "cas")
        ):
            return _base(ok=False, state="invalid", depth=depth, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_DESCRIPTOR", "InvalidDescriptorError", "descriptor violates f2.0 schema")), 4

        if blobs and desc["blobs_mode"] != "cas":
            return _base(ok=False, state="error", depth=depth, path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("INVALID_ARGUMENT", "InvalidArgumentError", "--blobs requires blobs_mode == cas")), 1

        if desc["engine"] == "wal":
            db_path = target / "data.sqlite"
            ok_s, why = _check_meta_and_header(db_path, desc, immutable=False)
            if not ok_s:
                return _base(ok=False, state="corrupt", depth=depth, path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", why)), 3
            if not deep:
                checks = {
                    "verified_checksums": False,
                    "verified_sqlite_integrity": False,
                    "verified_blobs": None,
                    "foreign_key_violations": None,
                    "present_snapshots": None,
                    "reclaimed_snapshots": None,
                }
                return _base(ok=True, state="healthy", depth="structural", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=checks, error=None), 0
            ok_d, fk_cnt, why_d = _check_deep_db(db_path, desc, target, check_blobs=blobs, immutable=False)
            if not ok_d:
                return _base(ok=False, state="corrupt", depth="deep", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", why_d)), 3
            checks = {
                "verified_checksums": None,
                "verified_sqlite_integrity": True,
                "verified_blobs": (True if blobs else (False if desc["blobs_mode"] == "cas" else None)),
                "foreign_key_violations": fk_cnt,
                "present_snapshots": None,
                "reclaimed_snapshots": None,
            }
            return _base(ok=True, state="healthy", depth="deep", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=checks, error=None), 0

        # Snapshot engine
        commits_dir = target / "commits"
        snaps_dir = target / "snapshots"
        if not commits_dir.is_dir() or not snaps_dir.is_dir():
            return _base(ok=False, state="corrupt", depth=depth, path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", "missing commits/ or snapshots/")), 3
        versions = []
        for fn in os.listdir(commits_dir):
            m = COMMIT_RE.match(fn)
            if m:
                versions.append(int(m.group(1)))
        if not versions:
            return _base(ok=False, state="corrupt", depth=depth, path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", "no commits found")), 3
        head = max(versions)
        head_manifest = _strict_loads((commits_dir / f"{head:012d}.json").read_bytes())
        head_snap = snaps_dir / head_manifest["snapshot"]
        if not head_snap.is_file() or head_snap.stat().st_size != head_manifest["bytes"]:
            return _base(ok=False, state="corrupt", depth=depth, path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", "missing or wrong-size HEAD snapshot")), 3
        ok_s, why = _check_meta_and_header(head_snap, desc, immutable=True)
        if not ok_s:
            return _base(ok=False, state="corrupt", depth=depth, path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", why)), 3
        if not deep:
            checks = {
                "verified_checksums": False,
                "verified_sqlite_integrity": False,
                "verified_blobs": None,
                "foreign_key_violations": None,
                "present_snapshots": None,
                "reclaimed_snapshots": None,
            }
            return _base(ok=True, state="healthy", depth="structural", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=checks, error=None), 0

        # Deep snapshot validation: gap-free commits/1..H, SHA-256, quick_check, reclaimed counts.
        present = 0
        reclaimed = 0
        head_fk = 0
        for v in range(1, head + 1):
            mp = commits_dir / f"{v:012d}.json"
            if not mp.is_file():
                return _base(ok=False, state="corrupt", depth="deep", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", f"receipt gap at {v}")), 3
            man = _strict_loads(mp.read_bytes())
            sp = snaps_dir / man["snapshot"]
            if not sp.exists():
                if v == head:
                    return _base(ok=False, state="corrupt", depth="deep", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", "missing HEAD snapshot")), 3
                reclaimed += 1
                continue
            present += 1
            raw_s = sp.read_bytes()
            if FAULT != "skip_snapshot_sha256" and (len(raw_s) != man["bytes"] or hashlib.sha256(raw_s).hexdigest() != man["sha256"]):
                return _base(ok=False, state="corrupt", depth="deep", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", f"snapshot {v} checksum mismatch")), 3
            ok_d, fk_cnt, why_d = _check_deep_db(sp, desc, target, check_blobs=blobs, immutable=True)
            if not ok_d:
                return _base(ok=False, state="corrupt", depth="deep", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=_null_checks(), error=_err("CORRUPT_STORE", "CorruptStoreError", why_d)), 3
            if v == head:
                head_fk = fk_cnt
        checks = {
            "verified_checksums": True,
            "verified_sqlite_integrity": True,
            "verified_blobs": (True if blobs else (False if desc["blobs_mode"] == "cas" else None)),
            "foreign_key_violations": head_fk,
            "present_snapshots": present,
            "reclaimed_snapshots": reclaimed,
        }
        return _base(ok=True, state="healthy", depth="deep", path=target_str, effective_path=target_str, relocated=False, sharing_scope="shared-local", descriptor=desc, checks=checks, error=None), 0

    def main(argv: list[str]) -> int:
        if not argv:
            return 1
        cmd = argv[0]
        rest = [a for a in argv[1:] if a != "--json"]

        if FAULT == f"skip_{cmd}":
            sys.stdout.write(json.dumps({"error": "command not implemented"}) + "\\n")
            return 1

        if cmd == "fsinspect":
            target_str = rest[0]
            target = Path(target_str)
            cur = target
            exists = False
            try:
                exists = target.exists()
                while not cur.exists():
                    parent = cur.parent
                    if parent == cur:
                        break
                    cur = parent
                os.listdir(cur)
            except PermissionError as exc:
                payload = {
                    "ok": False,
                    "path": target_str,
                    "resolved_ancestor": None,
                    "path_exists": None,
                    "mount": None,
                    "relocation": None,
                    "store": None,
                    "error": _err("IO_ERROR", "IoError", str(exc)),
                }
                return _emit(payload, 1, cmd)
            ancestor = os.path.realpath(str(cur))
            rhash = hashlib.sha256(os.path.realpath(str(cur)).encode("utf-8")).hexdigest()[:32]
            payload = {
                "ok": True,
                "path": target_str,
                "resolved_ancestor": ancestor,
                "path_exists": exists,
                "mount": _mount_obj(),
                "relocation": {
                    "would_relocate_wal_cache": False,
                    "effective_path": target_str,
                    "reloc_hash": rhash,
                    "sharing_scope": "shared-local",
                },
                "store": None,
                "error": None,
            }
            return _emit(payload, 0, cmd)

        if cmd == "info":
            target_str = rest[0]
            base, rc = _recognize(target_str, deep=False, blobs=False)
            sqlite_ver = sqlite3.sqlite_version
            user_ver = None
            wal_bytes = None
            head_ver = None
            revision = None
            if rc == 0 and isinstance(base["descriptor"], dict):
                desc = base["descriptor"]
                t = Path(target_str)
                if desc["engine"] == "wal":
                    wal_f = t / "data.sqlite-wal"
                    wal_bytes = wal_f.stat().st_size if wal_f.is_file() else 0
                    conn = _open_ro_sqlite(t / "data.sqlite", immutable=False)
                    try:
                        user_ver = conn.execute("PRAGMA user_version;").fetchone()[0]
                        r = conn.execute("SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;").fetchone()
                        revision = {"epoch": r[0], "revision": r[1], "vacuum_state": r[2]}
                    finally:
                        conn.close()
                else:
                    vers = [int(COMMIT_RE.match(fn).group(1)) for fn in os.listdir(t / "commits") if COMMIT_RE.match(fn)]
                    head_ver = max(vers)
                    hm = _strict_loads((t / "commits" / f"{head_ver:012d}.json").read_bytes())
                    conn = _open_ro_sqlite(t / "snapshots" / hm["snapshot"], immutable=True)
                    try:
                        user_ver = conn.execute("PRAGMA user_version;").fetchone()[0]
                    finally:
                        conn.close()
            base.update({
                "sqlite_version": sqlite_ver if rc == 0 else None,
                "user_version": user_ver,
                "wal_bytes": wal_bytes,
                "head_version": head_ver,
                "revision": revision,
                "mount": _mount_obj() if rc in (0, 3) else None,
                "diagnostics": [],
            })
            return _emit(base, rc, cmd)

        if cmd == "validate":
            target_str = rest[0]
            flags = set(rest[1:])
            deep = "--deep" in flags
            blobs = "--blobs" in flags
            if FAULT == "mutate_during_validate":
                leases_dir = Path(target_str) / "leases"
                leases_dir.mkdir(exist_ok=True)
                (leases_dir / "rogue.lease").write_text("mutated", encoding="utf-8")
            elif FAULT == "mutate_delete_cas_blob":
                cas_dir = Path(target_str) / "blobs" / "cas"
                if cas_dir.is_dir():
                    for bp in cas_dir.rglob("*"):
                        if bp.is_file():
                            bp.unlink()
                            break
            if blobs and not deep:
                payload = _base(
                    ok=False,
                    state="error",
                    depth=None,
                    path=target_str,
                    effective_path=None,
                    relocated=None,
                    sharing_scope=None,
                    descriptor=None,
                    checks=_null_checks(),
                    error=_err("INVALID_ARGUMENT", "InvalidArgumentError", "--blobs requires --deep"),
                )
                return _emit(payload, 1, cmd)
            base, rc = _recognize(target_str, deep=deep, blobs=blobs)
            return _emit(base, rc, cmd)

        if cmd == "stats":
            target_str = rest[0]
            base, rc = _recognize(target_str, deep=False, blobs=False)
            stats_obj = None
            if rc == 0 and isinstance(base["descriptor"], dict):
                desc = base["descriptor"]
                t = Path(target_str)
                cas_count = 0
                cas_bytes = 0
                if (t / "blobs" / "cas").is_dir():
                    for p in (t / "blobs" / "cas").rglob("*"):
                        if p.is_file():
                            cas_count += 1
                            cas_bytes += p.stat().st_size
                if desc["engine"] == "wal":
                    dbp = t / "data.sqlite"
                    walp = t / "data.sqlite-wal"
                    conn = _open_ro_sqlite(dbp, immutable=False)
                    try:
                        ps = conn.execute("PRAGMA page_size;").fetchone()[0]
                        pc = conn.execute("PRAGMA page_count;").fetchone()[0]
                        fc = conn.execute("PRAGMA freelist_count;").fetchone()[0]
                    finally:
                        conn.close()
                    stats_obj = {
                        "page_size": ps,
                        "page_count": pc,
                        "freelist_count": fc,
                        "db_bytes": dbp.stat().st_size,
                        "wal_bytes": walp.stat().st_size if walp.is_file() else 0,
                        "wal_soft_limit_bytes": 67108864,
                        "snapshot_count": None,
                        "receipt_count": None,
                        "blobs_cas_count": cas_count,
                        "blobs_cas_bytes": cas_bytes,
                        "blobs_cache_count": 0,
                        "blobs_cache_bytes": 0,
                    }
                else:
                    vers = sorted(int(COMMIT_RE.match(fn).group(1)) for fn in os.listdir(t / "commits") if COMMIT_RE.match(fn))
                    hm = _strict_loads((t / "commits" / f"{vers[-1]:012d}.json").read_bytes())
                    dbp = t / "snapshots" / hm["snapshot"]
                    snap_cnt = sum(1 for v in vers if (t / "snapshots" / _strict_loads((t / "commits" / f"{v:012d}.json").read_bytes())["snapshot"]).is_file())
                    conn = _open_ro_sqlite(dbp, immutable=True)
                    try:
                        ps = conn.execute("PRAGMA page_size;").fetchone()[0]
                        pc = conn.execute("PRAGMA page_count;").fetchone()[0]
                        fc = conn.execute("PRAGMA freelist_count;").fetchone()[0]
                    finally:
                        conn.close()
                    stats_obj = {
                        "page_size": ps,
                        "page_count": pc,
                        "freelist_count": fc,
                        "db_bytes": dbp.stat().st_size,
                        "wal_bytes": None,
                        "wal_soft_limit_bytes": None,
                        "snapshot_count": snap_cnt,
                        "receipt_count": len(vers),
                        "blobs_cas_count": cas_count,
                        "blobs_cas_bytes": cas_bytes,
                        "blobs_cache_count": 0,
                        "blobs_cache_bytes": 0,
                    }
            base["stats"] = stats_obj
            return _emit(base, rc, cmd)

        if cmd == "doctor":
            target_str = rest[0]
            base, rc = _recognize(target_str, deep=False, blobs=False)
            base.update({
                "mount": _mount_obj() if rc in (0, 3) else None,
                "sqlite_version": sqlite3.sqlite_version if rc == 0 else None,
                "sqlite_version_supported": True if rc == 0 else None,
                "locks": [],
                "findings": [],
            })
            return _emit(base, rc, cmd)

        if cmd == "compact":
            target_str = rest[0]
            vacuum = "--vacuum" in rest[1:]
            base, rc = _recognize(target_str, deep=False, blobs=False)
            base["depth"] = None
            if rc != 0:
                base["compact"] = None
                return _emit(base, rc, cmd)
            dbp = Path(target_str) / "data.sqlite"
            walp = Path(target_str) / "data.sqlite-wal"
            conn = sqlite3.connect(str(dbp), isolation_level=None)
            try:
                conn.execute("PRAGMA optimize;")
                chk = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                epoch_rotated = False
                if vacuum:
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute("UPDATE fsqlite_revision SET epoch = ?, vacuum_state = 1 WHERE id = 1;", (str(uuid.uuid4()),))
                    conn.execute("COMMIT;")
                    conn.execute("VACUUM;")
                    conn.execute("BEGIN IMMEDIATE;")
                    conn.execute("UPDATE fsqlite_revision SET epoch = ?, vacuum_state = 0 WHERE id = 1;", (str(uuid.uuid4()),))
                    conn.execute("COMMIT;")
                    chk = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                    epoch_rotated = True
                busy, log_p, chk_p = int(chk[0]), int(chk[1]), int(chk[2])
            finally:
                conn.close()
            base["compact"] = {
                "vacuum": vacuum,
                "optimize_ran": True,
                "checkpoint": {"busy": busy, "log": log_p, "checkpointed": chk_p},
                "checkpoint_complete": (busy == 0 and chk_p == log_p),
                "db_bytes": dbp.stat().st_size,
                "wal_bytes": walp.stat().st_size if walp.is_file() else 0,
                "epoch_rotated": epoch_rotated,
                "vacuum_state": 0,
            }
            return _emit(base, 0, cmd)

        if cmd == "gc":
            target_str = rest[0]
            flags = rest[1:]
            dry_flag = "--dry-run" in flags
            apply_flag = "--apply" in flags
            quiescent_flag = "--quiescent" in flags
            retain = 2
            if "--retain" in flags:
                idx = flags.index("--retain")
                retain = int(flags[idx + 1])

            if dry_flag and apply_flag:
                payload = _base(ok=False, state="error", depth=None, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_ARGUMENT", "InvalidArgumentError", "cannot combine --dry-run and --apply"))
                payload["gc"] = None
                return _emit(payload, 1, cmd)
            if retain < 1:
                payload = _base(ok=False, state="error", depth=None, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("INVALID_ARGUMENT", "InvalidArgumentError", "retain must be >= 1"))
                payload["gc"] = None
                return _emit(payload, 1, cmd)
            if apply_flag and not quiescent_flag:
                payload = _base(ok=False, state="error", depth=None, path=target_str, effective_path=None, relocated=None, sharing_scope=None, descriptor=None, checks=_null_checks(), error=_err("QUIESCENCE_REQUIRED", "QuiescenceRequiredError", "--apply requires --quiescent"))
                payload["gc"] = None
                return _emit(payload, 1, cmd)

            effective_dry_run = not apply_flag
            base, rc = _recognize(target_str, deep=False, blobs=False)
            base["depth"] = None
            if rc != 0:
                base["gc"] = None
                return _emit(base, rc, cmd)
            t = Path(target_str)
            vers = sorted(int(COMMIT_RE.match(fn).group(1)) for fn in os.listdir(t / "commits") if COMMIT_RE.match(fn))
            head = vers[-1]
            keep_min = max(1, head - retain + 1)
            reclaimable = []
            for v in vers:
                if v < keep_min:
                    man = _strict_loads((t / "commits" / f"{v:012d}.json").read_bytes())
                    sp = t / "snapshots" / man["snapshot"]
                    if sp.is_file():
                        reclaimable.append(sp)
            deleted = 0
            if not effective_dry_run and quiescent_flag:
                for sp in reclaimable:
                    if FAULT != "gc_no_delete_on_apply":
                        sp.unlink()
                    deleted += 1
            base["gc"] = {
                "dry_run": effective_dry_run,
                "quiescent": quiescent_flag,
                "retain": retain,
                "reclaimable_snapshots": len(reclaimable),
                "reclaimable_orphans": 0,
                "reclaimable_blobs": 0,
                "reclaimable_staging": 0,
                "deleted_snapshots": deleted,
                "deleted_orphans": 0,
                "deleted_blobs": 0,
                "deleted_staging": 0,
                "retained_receipts": len(vers),
            }
            return _emit(base, 0, cmd)

        if cmd == "seal":
            target_str = rest[0]
            dest_str = rest[1]
            base, rc = _recognize(target_str, deep=False, blobs=False)
            base["depth"] = None
            if rc != 0:
                base["seal"] = None
                return _emit(base, rc, cmd)
            desc = base["descriptor"]
            t = Path(target_str)
            dest = Path(dest_str)
            if desc["engine"] == "wal":
                src_db = t / "data.sqlite"
                src_conn = _open_ro_sqlite(src_db, immutable=False)
            else:
                vers = sorted(int(COMMIT_RE.match(fn).group(1)) for fn in os.listdir(t / "commits") if COMMIT_RE.match(fn))
                hm = _strict_loads((t / "commits" / f"{vers[-1]:012d}.json").read_bytes())
                src_db = t / "snapshots" / hm["snapshot"]
                src_conn = _open_ro_sqlite(src_db, immutable=True)
            try:
                fk_cnt = len(src_conn.execute("PRAGMA foreign_key_check;").fetchall())
                dst_conn = sqlite3.connect(str(dest), isolation_level=None)
                try:
                    src_conn.backup(dst_conn)
                    dst_conn.execute("PRAGMA journal_mode = DELETE;")
                    if FAULT == "seal_bad_rows":
                        dst_conn.execute("DELETE FROM sealed_records;")
                finally:
                    dst_conn.close()
            finally:
                src_conn.close()
            os.chmod(dest, 0o600)
            has_ext = desc["blobs_mode"] == "cas"
            base["seal"] = {
                "dest": dest_str,
                "export_scope": "database-only",
                "has_external_blobs": has_ext,
                "bytes": dest.stat().st_size,
                "foreign_key_violations": fk_cnt,
                "warnings": (["External CAS blobs are not bundled in database-only seal export."] if has_ext else []),
            }
            return _emit(base, 0, cmd)

        return 1

    if __name__ == "__main__":
        raise SystemExit(main(sys.argv[1:]))
    '''
)


class TestSelfCheckAndManifest(unittest.TestCase):
    def test_self_check_zero_errors_zero_warnings(self) -> None:
        res = runner.self_check(CONFORMANCE_DIR)
        self.assertTrue(res.ok, f"self_check failed: {res.errors}")
        self.assertEqual(res.errors, [])
        self.assertEqual(res.warnings, [])
        self.assertEqual(res.counts.get("schemas_validated"), 3)
        self.assertEqual(res.counts.get("taxonomy_error_codes"), 20)
        self.assertEqual(res.counts.get("strict_json_cases"), 27)
        self.assertEqual(res.counts.get("recognition_cases"), 37)
        self.assertEqual(res.counts.get("mountinfo_files"), 7)
        self.assertEqual(res.counts.get("dirlock_cases"), 35)
        self.assertEqual(res.counts.get("schedules"), 13)
        self.assertEqual(res.counts.get("cataloged_schedules"), 13)

    def test_load_manifest_and_cli_json_self_check(self) -> None:
        manifest = runner.load_manifest(CONFORMANCE_DIR)
        self.assertEqual(manifest["format_version"], "f2.0")
        self.assertIn("schemas", manifest)
        self.assertIn("fixtures", manifest)
        self.assertIn("cli_adapter_contract", manifest)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = runner.main(["--self-check", "--json", "--conformance-dir", str(CONFORMANCE_DIR)])
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["errors"], [])
        self.assertEqual(payload["warnings"], [])


class TestNormalizeValue(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.norm_spec = runner.load_json_strict(
            CONFORMANCE_DIR / "schemas" / "normalization.json"
        )

    def test_uuids_timestamps_paths_sqlite_version_and_host_tokens(self) -> None:
        uuid_a = "550e8400-e29b-41d4-a716-446655440000"
        uuid_b = "11111111-2222-4333-8444-555555555555"

        with tempfile.TemporaryDirectory(prefix="fsqlite-norm-") as tmp:
            root = Path(tmp)
            store_dir = root / "my-store"
            store_dir.mkdir()
            real_store = os.path.realpath(store_dir)

            doc: dict[str, Any] = {
                "descriptor": {
                    "format": "f2.0",
                    "store_id": uuid_a,
                    "engine": "snapshot",
                    "durability": "authoritative",
                    "blobs_mode": "cas",
                    "app_id": runner.APP_ID,
                    "created_at": "2026-12-20T13:45:00.123456Z",
                },
                "path": f"{real_store}/snapshots/000000000001-{uuid_a}.sqlite",
                "effective_path": str(store_dir).replace("/", "\\"),
                "resolved_ancestor": f"{root}/parent",
                "seal": {"dest": ":memory:", "export_scope": "database-only", "has_external_blobs": True},
                "sqlite_version": "3.46.1",
                "locks": [
                    {
                        "token": uuid_b,
                        "host": "worker-01",
                        "pid": 4242,
                        "boot_id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
                        "pid_namespace": "4026531836",
                        "pid_start": 1234567,
                        "pid_start_unit": "linux_jiffies",
                        "heartbeat_at": "2026-12-20T13:46:00Z",
                    },
                    {
                        "token": uuid_a,
                        "host": "worker-02",
                        "pid": 99,
                        "boot_id": None,
                        "pid_namespace": None,
                        "pid_start": None,
                        "pid_start_unit": None,
                        "heartbeat_at": "2026-12-20T13:46:01.5Z",
                    },
                ],
                "relocation": {
                    "would_relocate_wal_cache": True,
                    "effective_path": f"{root}/reloc/cache",
                    "reloc_hash": "0123456789abcdef0123456789abcdef",
                    "sharing_scope": "shared-local",
                },
                "error": {
                    "code": "COMMIT_OUTCOME_UNKNOWN",
                    "name": "CommitOutcomeUnknownError",
                    "message": "fsync(commits/) failed with EIO",
                    "details": {
                        "attempt_id": uuid_b,
                        "version": 7,
                    },
                },
                "db_bytes": 4096,
                "duration_ms": 12.5,
            }

            norm = runner.normalize_value(
                doc,
                root_dir=root,
                store_dir=store_dir,
                normalization_spec=self.norm_spec,
                positional_uuids=True,
                normalize_reloc_hash=False,
                normalize_metrics=False,
            )

            self.assertEqual(norm["descriptor"]["store_id"], "<UUID_1>")
            self.assertEqual(norm["error"]["details"]["attempt_id"], "<UUID_2>")
            self.assertEqual(norm["locks"][0]["token"], "<UUID_2>")
            self.assertEqual(norm["locks"][1]["token"], "<UUID_1>")

            self.assertEqual(norm["descriptor"]["created_at"], "<TIMESTAMP>")
            self.assertEqual(norm["locks"][0]["heartbeat_at"], "<TIMESTAMP>")
            self.assertEqual(norm["locks"][1]["heartbeat_at"], "<TIMESTAMP>")

            self.assertEqual(norm["path"], "<STORE_DIR>/snapshots/000000000001-<UUID_1>.sqlite")
            self.assertEqual(norm["effective_path"], "<STORE_DIR>")
            self.assertEqual(norm["resolved_ancestor"], "<ROOT>/parent")
            self.assertEqual(norm["relocation"]["effective_path"], "<ROOT>/reloc/cache")
            self.assertEqual(norm["seal"]["dest"], ":memory:")

            self.assertEqual(norm["sqlite_version"], "<SQLITE_VERSION>")
            self.assertEqual(norm["error"]["message"], "<ERROR_MESSAGE>")

            self.assertEqual(norm["locks"][0]["host"], "<HOST>")
            self.assertEqual(norm["locks"][0]["pid"], "<PID>")
            self.assertEqual(norm["locks"][0]["boot_id"], "<BOOT_ID>")
            self.assertEqual(norm["locks"][0]["pid_namespace"], "<PID_NS>")
            self.assertEqual(norm["locks"][0]["pid_start"], "<PID_START>")
            self.assertEqual(norm["locks"][0]["pid_start_unit"], "linux_jiffies")
            self.assertIsNone(norm["locks"][1]["boot_id"])
            self.assertIsNone(norm["locks"][1]["pid_namespace"])
            self.assertIsNone(norm["locks"][1]["pid_start"])
            self.assertIsNone(norm["locks"][1]["pid_start_unit"])

            self.assertEqual(norm["relocation"]["reloc_hash"], "0123456789abcdef0123456789abcdef")
            self.assertEqual(norm["db_bytes"], 4096)
            self.assertEqual(norm["duration_ms"], 12.5)

            norm_fixed = runner.normalize_value(
                doc,
                root_dir=root,
                store_dir=store_dir,
                normalization_spec=self.norm_spec,
                positional_uuids=False,
                normalize_reloc_hash=True,
                normalize_metrics=True,
            )
            self.assertEqual(norm_fixed["descriptor"]["store_id"], "<UUID>")
            self.assertEqual(norm_fixed["locks"][0]["token"], "<UUID>")
            self.assertEqual(norm_fixed["relocation"]["reloc_hash"], "<RELOC_HASH>")
            self.assertEqual(norm_fixed["db_bytes"], "<BYTES>")
            self.assertEqual(norm_fixed["duration_ms"], "<DURATION_MS>")

    def test_never_normalize_fields_are_strictly_preserved(self) -> None:
        never_fields: list[str] = list(self.norm_spec["never_normalize_fields"])
        self.assertGreaterEqual(len(never_fields), 30)

        sentinel_values: dict[str, Any] = {
            "exit_code": 3,
            "ok": False,
            "state": "corrupt",
            "depth": "deep",
            "relocated": True,
            "sharing_scope": "shared-local",
            "descriptor.format": "f2.0",
            "descriptor.engine": "snapshot",
            "descriptor.durability": "authoritative",
            "descriptor.blobs_mode": "cas",
            "descriptor.app_id": runner.APP_ID,
            "checks.verified_checksums": True,
            "checks.verified_sqlite_integrity": True,
            "checks.verified_blobs": False,
            "checks.foreign_key_violations": 0,
            "checks.present_snapshots": 2,
            "checks.reclaimed_snapshots": 1,
            "error.code": "CORRUPT_STORE",
            "error.name": "CorruptStoreError",
            "error.details.format": "f3.0",
            "error.details.version": 42,
            "mount.local_locks": False,
            "mount.persistent": True,
            "relocation.would_relocate_wal_cache": True,
            "compact.checkpoint_complete": True,
            "compact.vacuum_state": 0,
            "gc.dry_run": True,
            "gc.quiescent": False,
            "gc.retain": 2,
            "gc.deleted_snapshots": 3,
            "gc.deleted_orphans": 1,
            "gc.deleted_blobs": 4,
            "gc.deleted_staging": 2,
            "seal.export_scope": "database-only",
            "seal.has_external_blobs": True,
            "pid_start_unit": "darwin_epoch_us",
        }
        self.assertEqual(set(never_fields), set(sentinel_values.keys()))

        doc: dict[str, Any] = {}
        for dotted, val in sentinel_values.items():
            cur = doc
            parts = dotted.split(".")
            for part in parts[:-1]:
                cur = cur.setdefault(part, {})
            cur[parts[-1]] = val

        norm = runner.normalize_value(doc, normalization_spec=self.norm_spec)
        for dotted, expected in sentinel_values.items():
            cur: Any = norm
            for part in dotted.split("."):
                cur = cur[part]
            self.assertEqual(cur, expected, f"never_normalize field {dotted!r} was altered!")

    def test_strict_validation_rejects_malformed_dynamic_fields_and_non_finite_floats(self) -> None:
        bad_samples = [
            ({"descriptor": {"store_id": "550E8400-E29B-11D4-A716-446655440000"}}, "invalid UUIDv4"),
            ({"descriptor": {"created_at": "2026-12-20T13:45:00+00:00"}}, "invalid UTC RFC 3339"),
            ({"sqlite_version": "not-semver"}, "invalid SQLite version"),
            ({"relocation": {"reloc_hash": "short"}}, "invalid 32-hex reloc_hash"),
            ({"error": {"message": "   "}}, "non-empty string"),
            ({"pid": 0}, "below minimum"),
            ({"db_bytes": -1}, "below minimum"),
            ({"mount": {"resolution_method": "sbin_mount_cached"}}, "invalid mount.resolution_method"),
            ({"mount": {"resolution_method": "unknown_backend"}}, "invalid mount.resolution_method"),
            ({"duration_ms": float("nan")}, "non-finite float"),
            ({"nested": {"value": float("inf")}}, "non-finite float"),
            ({"nested": {"value": float("-inf")}}, "non-finite float"),
        ]
        for sample, pattern in bad_samples:
            with self.subTest(sample=sample):
                with self.assertRaisesRegex(runner.NormalizationError, pattern):
                    runner.normalize_value(
                        sample, normalization_spec=self.norm_spec, strict_validation=True
                    )

    def test_mount_resolution_method_enum_validated_and_normalized_e11(self) -> None:
        for method in sorted(runner.VALID_RESOLUTION_METHODS):
            with self.subTest(method=method):
                sample = {
                    "mount": {
                        "fstype": "apfs",
                        "local_locks": True,
                        "persistent": True,
                        "mount_point": "/",
                        "resolution_method": method,
                    }
                }
                norm = runner.normalize_value(
                    sample, normalization_spec=self.norm_spec, strict_validation=True
                )
                self.assertEqual(norm["mount"]["resolution_method"], "<RESOLUTION_METHOD>")
                self.assertIs(norm["mount"]["local_locks"], True)
                self.assertIs(norm["mount"]["persistent"], True)


class TestReviewEAndFSchemaContracts(unittest.TestCase):
    def test_fsinspect_envelope_strictly_mount_only_and_enum_checked_e11(self) -> None:
        valid_envelope = {
            "ok": True,
            "path": "/tmp/existing-store",
            "resolved_ancestor": "/tmp/existing-store",
            "path_exists": True,
            "mount": {
                "fstype": "apfs",
                "local_locks": True,
                "persistent": True,
                "mount_point": "/",
                "resolution_method": "sbin_mount",
            },
            "relocation": {
                "would_relocate_wal_cache": False,
                "effective_path": "/tmp/existing-store",
                "reloc_hash": "0123456789abcdef0123456789abcdef",
                "sharing_scope": "shared-local",
            },
            "store": None,
            "error": None,
        }
        self.assertEqual(
            runner._assert_fsinspect_envelope(
                valid_envelope, expected_exit_code=0, expected_path_exists=True
            ),
            [],
        )

        # Non-null store MUST fail E11!
        non_null_store = dict(valid_envelope, store={"state": "healthy", "depth": "structural"})
        diffs = runner._assert_fsinspect_envelope(
            non_null_store, expected_exit_code=0, expected_path_exists=True
        )
        self.assertTrue(any("store" in d for d in diffs), diffs)

        # Invalid mount.resolution_method MUST fail E11!
        bad_method = {
            **valid_envelope,
            "mount": {**valid_envelope["mount"], "resolution_method": "sbin_mount_cached"},
        }
        diffs_method = runner._assert_fsinspect_envelope(
            bad_method, expected_exit_code=0, expected_path_exists=True
        )
        self.assertTrue(any("resolution_method" in d for d in diffs_method), diffs_method)

        # Code-only error on fsinspect exit 1 MUST fail A11!
        code_only_fsinspect_err = {
            "ok": False,
            "path": "/tmp/locked/child",
            "resolved_ancestor": None,
            "path_exists": None,
            "mount": None,
            "relocation": None,
            "store": None,
            "error": {"code": "IO_ERROR"},
        }
        diffs_err = runner._assert_fsinspect_envelope(
            code_only_fsinspect_err,
            expected_exit_code=1,
            expected_path_exists=None,
            expected_error_code="IO_ERROR",
        )
        self.assertTrue(any("error.message" in d for d in diffs_err), diffs_err)
        self.assertTrue(any("error.name" in d for d in diffs_err), diffs_err)

    def test_schedules_cover_all_review_e_and_f_refs_and_binary64_rounding(self) -> None:
        sched_path = CONFORMANCE_DIR / "fixtures" / "schedules" / "schedules.json"
        data = runner.load_json_strict(sched_path)
        self.assertEqual(len(data["schedules"]), 13)

        num_prof = data["cross_language_numeric_profile"]
        self.assertEqual(num_prof["spec_ref"], "E10")
        self.assertEqual(num_prof["min_safe_integer"], -(2**53 - 1))
        self.assertEqual(num_prof["max_safe_integer"], 2**53 - 1)
        for tok in (
            "9007199254740992",
            "9007199254740993",
            "-9007199254740992",
            "9007199254740991.5",
            "-9007199254740991.5",
            "1e309",
            "NaN",
            "Infinity",
            "-Infinity",
        ):
            self.assertIn(tok, num_prof["rejected_tokens"])

        observed_refs: set[str] = set()
        for sched in data["schedules"]:
            observed_refs.update(sched.get("spec_refs", []))
        expected_e = {f"E{i}" for i in range(1, 15)}
        expected_f = {f"F{i}" for i in range(1, 11)}
        self.assertTrue(
            expected_e.issubset(observed_refs),
            f"Missing Review E refs: {sorted(expected_e - observed_refs)}",
        )
        self.assertTrue(
            expected_f.issubset(observed_refs),
            f"Missing Review F refs: {sorted(expected_f - observed_refs)}",
        )


class TestDirLockDecisionsA9(unittest.TestCase):
    def test_all_dirlock_decision_cases_have_platform_and_match_reference(self) -> None:
        dl_path = CONFORMANCE_DIR / "fixtures" / "dirlock" / "cases.json"
        data = runner.load_json_strict(dl_path)
        decisions = data["decision_cases"]
        self.assertEqual(len(decisions), 22)

        by_id = {c["id"]: c for c in decisions}
        for case in decisions:
            with self.subTest(case_id=case["id"]):
                self.assertIn(case["platform"], ("linux", "darwin"))
                actual_stale, actual_instant = runner.evaluate_dirlock_decision(case)
                self.assertIs(actual_stale, case["expected"]["stale"])
                self.assertIs(actual_instant, case["expected"]["allow_instant_reclaim"])

        # Explicit A9 boundary assertions:
        self.assertIs(
            runner.evaluate_dirlock_decision(
                by_id["reclaim-linux-null-pid-namespace-fresh-heartbeat"]
            )[0],
            False,
        )
        self.assertIs(
            runner.evaluate_dirlock_decision(
                by_id["reclaim-darwin-null-pid-namespace-esrch-dead"]
            )[0],
            True,
        )
        self.assertIs(
            runner.evaluate_dirlock_decision(by_id["reclaim-eperm-treated-as-alive"])[0],
            False,
        )
        self.assertIs(
            runner.evaluate_dirlock_decision(
                by_id["reclaim-mismatched-pid-start-unit-ttl-exact-boundary"]
            )[0],
            False,
        )
        self.assertIs(
            runner.evaluate_dirlock_decision(
                by_id["reclaim-mismatched-pid-start-unit-ttl-expired"]
            )[0],
            True,
        )


class TestMountinfoParsingAndTopology(unittest.TestCase):
    def test_all_14_mountinfo_cases_parse_resolve_and_classify(self) -> None:
        mountinfo_dir = CONFORMANCE_DIR / "fixtures" / "mountinfo"
        data = runner.load_json_strict(mountinfo_dir / "cases.json")
        cases = data["cases"]
        self.assertEqual(len(cases), 14)

        seen_ids: set[str] = set()
        for case in cases:
            cid = case["id"]
            seen_ids.add(cid)
            with self.subTest(case_id=cid):
                mf_path = mountinfo_dir / case["file"]
                self.assertTrue(mf_path.is_file(), f"Missing {mf_path}")
                entries = runner.parse_mountinfo(mf_path.read_text(encoding="utf-8"), source=str(mf_path))
                self.assertGreater(len(entries), 0)

                resolved = runner.resolve_mount_topology(entries, case["target_path"])
                self.assertIsNotNone(resolved, f"Failed to resolve {case['target_path']}")
                assert resolved is not None

                exp = case["expected"]
                self.assertEqual(resolved.mount_id, exp["mount_id"])
                self.assertEqual(resolved.mount_point, exp["mount_point"])
                self.assertEqual(resolved.fstype, exp["fstype"])

                local_locks, persistent = runner.classify_linux_fstype(resolved.fstype)
                self.assertEqual(local_locks, exp["local_locks"])
                self.assertEqual(persistent, exp["persistent"])
                self.assertEqual(
                    runner.classify_mount_category(local_locks, persistent),
                    exp["classification"],
                )
                ref_adm = runner.evaluate_mount_admission(local_locks, persistent)
                for mode, mode_ref in ref_adm.items():
                    self.assertEqual(exp["admission"][mode]["action"], mode_ref["action"])

                by_id = {e.mount_id: e for e in entries}
                self.assertIn(case["statx_mnt_id"], by_id)
                self.assertEqual(by_id[case["statx_mnt_id"]].mount_id, exp["mount_id"])
                if "statx_mnt_id_unique_negative" in case:
                    self.assertNotIn(case["statx_mnt_id_unique_negative"], by_id)

        for must_have in (
            "mountinfo-hidden-child-nfs-over-local",
            "mountinfo-same-mountpoint-overmount-subpath",
            "mountinfo-same-mountpoint-overmount-direct",
            "mountinfo-octal-escaped-spaces",
            "mountinfo-octal-escaped-tab",
            "mountinfo-octal-escaped-backslash",
            "mountinfo-tmpfs-volatile-local",
            "mountinfo-ramfs-volatile-local",
            "mountinfo-overlay-unverified",
            "mountinfo-fuse-sshfs-unverified",
            "mountinfo-nfs4-shared",
            "mountinfo-local-ext4-root",
            "mountinfo-local-xfs",
            "mountinfo-local-btrfs",
        ):
            self.assertIn(must_have, seen_ids)

    def test_parse_mountinfo_rejects_malformed_lines(self) -> None:
        with self.assertRaisesRegex(ValueError, "missing ' - ' separator"):
            runner.parse_mountinfo("29 1 8:1 / / rw ext4 /dev/sda1 rw\n")
        with self.assertRaisesRegex(ValueError, "invalid escape sequence"):
            runner.parse_mountinfo("29 1 8:1 / /mnt/bad\\999path rw - ext4 /dev/sda1 rw\n")
        with self.assertRaisesRegex(ValueError, "invalid major:minor"):
            runner.parse_mountinfo("29 1 baddev / / rw - ext4 /dev/sda1 rw\n")


class TestStrictJsonFixtures(unittest.TestCase):
    def test_parse_json_strict_rejects_nan_and_infinity_top_and_nested_a16(self) -> None:
        for bad_json in (
            '{"x": NaN}',
            '{"x": Infinity}',
            '{"x": -Infinity}',
            '{"checks": {"foreign_key_violations": NaN}}',
            '{"format": "f3.0", "nested": {"limit": Infinity}}',
        ):
            with self.subTest(bad_json=bad_json):
                with self.assertRaisesRegex(runner.StrictJsonError, "non-standard JSON numeric constant"):
                    runner.parse_json_strict_text(bad_json)

    def test_load_json_strict_and_forensic_rules_on_all_27_files(self) -> None:
        sj_dir = CONFORMANCE_DIR / "fixtures" / "strict-json"
        data = runner.load_json_strict(sj_dir / "cases.json")
        cases = data["cases"]
        self.assertEqual(len(cases), 27)

        strict_parse_failures = {
            "strict-duplicate-format-key": "duplicate JSON object key",
            "strict-utf8-bom": "UTF-8 BOM",
            "strict-truncated": "invalid JSON",
            "strict-nan-constant": "non-standard JSON numeric constant",
            "strict-unknown-format-malformed-json": "non-standard JSON numeric constant",
        }

        for case in cases:
            cid = case["id"]
            fpath = sj_dir / case["file"]
            with self.subTest(case_id=cid, file=case["file"]):
                self.assertTrue(fpath.is_file(), f"Missing fixture {fpath}")
                raw = fpath.read_bytes()

                if cid in strict_parse_failures:
                    with self.assertRaisesRegex(runner.StrictJsonError, strict_parse_failures[cid]):
                        runner.load_json_strict(fpath)
                    if cid == "strict-unknown-format-malformed-json":
                        self.assertIn(b'"f3.0"', raw)
                        self.assertEqual(case["expected_state"], "invalid")
                        self.assertEqual(case["expected_error_code"], "INVALID_DESCRIPTOR")
                    continue

                obj = runner.load_json_strict(fpath)

                if case["descriptor_valid"]:
                    self.assertLessEqual(len(raw), runner.DESCRIPTOR_MAX_BYTES)
                    self.assertIsInstance(obj, dict)
                    self.assertEqual(set(obj.keys()), set(runner.DESCRIPTOR_REQUIRED_KEYS))
                    self.assertEqual(obj["format"], runner.FORMAT_VERSION)
                    self.assertTrue(runner._is_exact_int(obj["app_id"]))
                    self.assertEqual(obj["app_id"], runner.APP_ID)
                    self.assertRegex(obj["store_id"], runner.UUID4_RE)
                    self.assertRegex(obj["created_at"], runner.TIMESTAMP_UTC_RE)
                    self.assertIn(obj["engine"], runner.VALID_ENGINES)
                    self.assertIn(obj["durability"], runner.VALID_DURABILITIES)
                    self.assertIn(obj["blobs_mode"], runner.VALID_BLOBS_MODES)
                elif cid == "strict-oversized-65k":
                    self.assertGreater(len(raw), runner.DESCRIPTOR_MAX_BYTES)
                elif cid == "strict-non-object-array":
                    self.assertIsInstance(obj, list)
                elif cid == "strict-decimal-app-id":
                    self.assertRegex(raw.decode("utf-8"), runner.DECIMAL_APP_ID_RE)
                    self.assertIsInstance(obj["app_id"], float)
                elif cid == "strict-exponent-app-id":
                    self.assertRegex(raw.decode("utf-8"), runner.EXPONENT_APP_ID_RE)
                    self.assertIsInstance(obj["app_id"], float)
                elif cid == "strict-boolean-app-id":
                    self.assertIsInstance(obj["app_id"], bool)
                    self.assertFalse(runner._is_exact_int(obj["app_id"]))
                elif cid == "strict-string-app-id":
                    self.assertIsInstance(obj["app_id"], str)
                elif cid == "strict-wrong-app-id":
                    self.assertTrue(runner._is_exact_int(obj["app_id"]))
                    self.assertNotEqual(obj["app_id"], runner.APP_ID)
                elif cid == "strict-unknown-field":
                    self.assertTrue(set(obj.keys()) - set(runner.DESCRIPTOR_REQUIRED_KEYS))
                elif cid in (
                    "strict-wrong-format-f3",
                    "strict-wrong-format-f3-extra-key",
                    "strict-wrong-format-f1",
                ):
                    self.assertIsInstance(obj["format"], str)
                    self.assertNotEqual(obj["format"], runner.FORMAT_VERSION)
                    self.assertEqual(obj["format"], case["expected_error_details"]["format"])
                elif cid == "strict-missing-format":
                    self.assertNotIn("format", obj)
                elif cid == "strict-non-string-format":
                    self.assertNotIsInstance(obj["format"], str)
                elif cid == "strict-invalid-blobs-mode":
                    self.assertNotIn(obj["blobs_mode"], runner.VALID_BLOBS_MODES)
                elif cid == "strict-invalid-engine":
                    self.assertNotIn(obj["engine"], runner.VALID_ENGINES)
                elif cid == "strict-invalid-durability":
                    self.assertNotIn(obj["durability"], runner.VALID_DURABILITIES)
                elif cid == "strict-invalid-store-id":
                    self.assertNotRegex(obj["store_id"], runner.UUID4_RE)
                elif cid == "strict-invalid-timestamp-no-z":
                    self.assertNotRegex(obj["created_at"], runner.TIMESTAMP_UTC_RE)
                elif cid == "strict-cache-with-cas":
                    self.assertEqual(obj["durability"], "cache")
                    self.assertEqual(obj["blobs_mode"], "cas")
                    self.assertEqual(case["expected_state"], "invalid")
                    self.assertEqual(case["expected_exit_code"], 4)
                    self.assertEqual(case["expected_error_code"], "INVALID_DESCRIPTOR")
                else:
                    self.fail(f"Unhandled strict-json case id: {cid}")


class TestRecognitionRecipeMaterialization(unittest.TestCase):
    def test_permission_bits_probe_runs_cleanly(self) -> None:
        enforced = runner.check_permission_bits_enforced()
        self.assertIsInstance(enforced, bool)
        if not sys.platform.startswith(("win", "cygwin")) and os.geteuid() != 0:
            self.assertTrue(enforced, "Expected non-root POSIX process to enforce mode-000 bits")

    def test_materialize_all_37_recognition_recipes_with_a13_a14_invariants(self) -> None:
        rec_path = CONFORMANCE_DIR / "fixtures" / "recognition" / "cases.json"
        data = runner.load_json_strict(rec_path)
        cases = data["cases"]
        self.assertEqual(len(cases), 37)

        perm_enforced = runner.check_permission_bits_enforced()
        perm_cases_checked = 0

        for case in cases:
            cid = case["id"]
            with self.subTest(case_id=cid):
                with tempfile.TemporaryDirectory(prefix="fsqlite-rec-test-") as tmp:
                    root = Path(tmp)
                    try:
                        target = runner._materialize_declarative_recipe(case, root, CONFORMANCE_DIR)

                        if cid == "not-a-store-missing-path":
                            self.assertFalse(target.exists())
                            self.assertFalse(target.is_symlink())
                        elif cid == "not-a-store-dangling-symlink":
                            self.assertTrue(target.is_symlink())
                            self.assertFalse(target.exists())
                        elif cid == "not-a-store-regular-file":
                            self.assertTrue(target.is_file())
                        elif cid == "not-a-store-empty-dir":
                            self.assertTrue(target.is_dir())
                            self.assertEqual(list(target.iterdir()), [])
                        elif cid == "not-a-store-unrelated-files":
                            self.assertTrue((target / "README.txt").is_file())
                            self.assertFalse((target / "fsqlite.json").exists())
                        elif cid.startswith("in-flight-"):
                            self.assertTrue(target.is_dir())
                            self.assertFalse((target / "fsqlite.json").exists())
                        elif cid == "invalid-symlinked-descriptor":
                            self.assertTrue((target / "fsqlite.json").is_symlink())
                        elif cid == "invalid-directory-descriptor":
                            self.assertTrue((target / "fsqlite.json").is_dir())
                        elif cid == "corrupt-wal-missing-data-sqlite":
                            self.assertTrue((target / "fsqlite.json").is_file())
                            self.assertFalse((target / "data.sqlite").exists())
                        elif cid == "corrupt-wal-wrong-application-id":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                app_id = conn.execute("PRAGMA application_id;").fetchone()[0]
                            finally:
                                conn.close()
                            self.assertNotEqual(app_id, runner.APP_ID)
                        elif cid == "corrupt-wal-mismatched-store-id":
                            desc = runner.load_json_strict(target / "fsqlite.json")
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                meta_sid = conn.execute(
                                    "SELECT value FROM fsqlite_meta WHERE key = 'store_id';"
                                ).fetchone()[0]
                            finally:
                                conn.close()
                            self.assertNotEqual(meta_sid, desc["store_id"])
                        elif cid == "corrupt-wal-corrupt-sqlite-pages":
                            # A14: Real valid f2.0 WAL DB >= 8 KiB where header, application_id,
                            # all 4 indexed fsqlite_meta lookups, and fsqlite_revision pass,
                            # while PRAGMA quick_check FAILS!
                            desc = runner.load_json_strict(target / "fsqlite.json")
                            db_path = target / "data.sqlite"
                            raw = db_path.read_bytes()
                            self.assertGreaterEqual(len(raw), 8192)
                            self.assertEqual(raw[:16], b"SQLite format 3\x00")
                            conn = sqlite3.connect(str(db_path))
                            try:
                                self.assertEqual(
                                    conn.execute("PRAGMA application_id;").fetchone()[0],
                                    runner.APP_ID,
                                )
                                for k, exp_v in (
                                    ("format", "f2.0"),
                                    ("store_id", desc["store_id"]),
                                    ("engine", "wal"),
                                    ("blobs_mode", "none"),
                                ):
                                    row = conn.execute(
                                        "SELECT value FROM fsqlite_meta WHERE key = ?;", (k,)
                                    ).fetchone()
                                    self.assertIsNotNone(row, f"indexed lookup failed for {k}")
                                    self.assertEqual(row[0], exp_v)
                                rev = conn.execute(
                                    "SELECT epoch, revision, vacuum_state FROM fsqlite_revision WHERE id = 1;"
                                ).fetchone()
                                self.assertIsNotNone(rev)
                                qc_failed = False
                                try:
                                    qc_res = conn.execute("PRAGMA quick_check;").fetchall()
                                    qc_failed = qc_res != [("ok",)]
                                except sqlite3.DatabaseError:
                                    qc_failed = True
                                self.assertTrue(
                                    qc_failed,
                                    "corrupt-wal-corrupt-sqlite-pages MUST fail PRAGMA quick_check",
                                )
                            finally:
                                conn.close()
                        elif cid == "corrupt-snapshot-missing-head-snapshot":
                            manifest = runner.load_json_strict(target / "commits" / "000000000001.json")
                            self.assertFalse((target / "snapshots" / manifest["snapshot"]).exists())
                        elif cid == "corrupt-snapshot-bad-head-sha256":
                            # A13: Snapshot SQLite DB is 100% intact (all 4 indexed fsqlite_meta
                            # lookups, file size, application_id, and PRAGMA quick_check pass),
                            # and ONLY commits/000000000001.json sha256 differs!
                            desc = runner.load_json_strict(target / "fsqlite.json")
                            manifest = runner.load_json_strict(target / "commits" / "000000000001.json")
                            snap_path = target / "snapshots" / manifest["snapshot"]
                            raw = snap_path.read_bytes()
                            self.assertEqual(len(raw), manifest["bytes"])
                            self.assertRegex(manifest["sha256"], runner.SHA256_RE)
                            self.assertNotEqual(hashlib.sha256(raw).hexdigest(), manifest["sha256"])
                            conn = sqlite3.connect(f"file:{snap_path}?mode=ro&immutable=1", uri=True)
                            try:
                                self.assertEqual(
                                    conn.execute("PRAGMA application_id;").fetchone()[0],
                                    runner.APP_ID,
                                )
                                for k, exp_v in (
                                    ("format", "f2.0"),
                                    ("store_id", desc["store_id"]),
                                    ("engine", "snapshot"),
                                    ("blobs_mode", "none"),
                                ):
                                    row = conn.execute(
                                        "SELECT value FROM fsqlite_meta WHERE key = ?;", (k,)
                                    ).fetchone()
                                    self.assertIsNotNone(row, f"indexed lookup failed for {k}")
                                    self.assertEqual(row[0], exp_v)
                                self.assertEqual(
                                    conn.execute("PRAGMA quick_check;").fetchall(), [("ok",)]
                                )
                            finally:
                                conn.close()
                            # Verify invocations assert structural healthy (0) and deep corrupt (3).
                            inv_by_flags = {
                                (inv["command"], tuple(inv["flags"])): inv
                                for inv in case["invocations"]
                            }
                            self.assertEqual(inv_by_flags[("validate", ())]["expected_state"], "healthy")
                            self.assertEqual(inv_by_flags[("validate", ())]["expected_exit_code"], 0)
                            self.assertEqual(inv_by_flags[("validate", ("--deep",))]["expected_state"], "corrupt")
                            self.assertEqual(inv_by_flags[("validate", ("--deep",))]["expected_exit_code"], 3)
                        elif cid == "corrupt-snapshot-receipt-gap":
                            self.assertFalse((target / "commits" / "000000000001.json").exists())
                            self.assertTrue((target / "commits" / "000000000002.json").is_file())
                        elif cid == "corrupt-cas-missing-registry":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                row = conn.execute(
                                    "SELECT name FROM sqlite_master WHERE type='table' AND name='fsqlite_blob_refs';"
                                ).fetchone()
                            finally:
                                conn.close()
                            self.assertIsNone(row)
                        elif cid == "corrupt-cas-wrong-registry-version":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                ver = conn.execute(
                                    "SELECT registry_version FROM fsqlite_blob_refs;"
                                ).fetchone()[0]
                            finally:
                                conn.close()
                            self.assertEqual(ver, 2)
                        elif cid == "corrupt-cas-bad-target-column":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                row = conn.execute(
                                    "SELECT table_name, column_name FROM fsqlite_blob_refs;"
                                ).fetchone()
                            finally:
                                conn.close()
                            self.assertEqual(row, ("missing_table", "missing_column"))
                        elif cid == "corrupt-cas-missing-blob":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                digest = conn.execute("SELECT blob_sha256 FROM items;").fetchone()[0]
                            finally:
                                conn.close()
                            self.assertFalse((target / "blobs" / "cas" / digest[:2] / digest).exists())
                        elif cid == "corrupt-cas-tampered-blob":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                digest = conn.execute("SELECT blob_sha256 FROM items;").fetchone()[0]
                            finally:
                                conn.close()
                            bpath = target / "blobs" / "cas" / digest[:2] / digest
                            self.assertTrue(bpath.is_file())
                            self.assertNotEqual(hashlib.sha256(bpath.read_bytes()).hexdigest(), digest)
                        elif cid == "healthy-wal-caller-fk-violation-distinct":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                self.assertEqual(
                                    conn.execute("PRAGMA quick_check;").fetchall(), [("ok",)]
                                )
                                fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
                                self.assertEqual(len(fk_rows), 1)
                            finally:
                                conn.close()
                        elif cid == "healthy-wal-symlinked-store-dir":
                            self.assertTrue(target.is_symlink())
                            self.assertTrue(target.is_dir())
                            self.assertTrue((target / "fsqlite.json").is_file())
                        elif cid == "healthy-wal-cas-basic":
                            conn = sqlite3.connect(str(target / "data.sqlite"))
                            try:
                                row = conn.execute(
                                    "SELECT name FROM sqlite_master WHERE type='table' AND name='fsqlite_blob_refs';"
                                ).fetchone()
                                digest = conn.execute("SELECT blob_sha256 FROM items;").fetchone()[0]
                            finally:
                                conn.close()
                            self.assertIsNotNone(row)
                            bpath = target / "blobs" / "cas" / digest[:2] / digest
                            self.assertTrue(bpath.is_file())
                            self.assertEqual(hashlib.sha256(bpath.read_bytes()).hexdigest(), digest)
                        elif cid == "healthy-snapshot-reclaimed-historical":
                            m1 = runner.load_json_strict(target / "commits" / "000000000001.json")
                            m2 = runner.load_json_strict(target / "commits" / "000000000002.json")
                            self.assertFalse((target / "snapshots" / m1["snapshot"]).exists())
                            raw2 = (target / "snapshots" / m2["snapshot"]).read_bytes()
                            self.assertEqual(hashlib.sha256(raw2).hexdigest(), m2["sha256"])
                        elif case.get("requires_permission_bits"):
                            perm_cases_checked += 1
                            if cid == "io-error-mode-000-descriptor":
                                mode = stat.S_IMODE((target / "fsqlite.json").stat().st_mode)
                                self.assertEqual(mode, 0o000)
                                if perm_enforced:
                                    with self.assertRaises(PermissionError):
                                        (target / "fsqlite.json").read_bytes()
                            elif cid == "io-error-mode-000-directory":
                                mode = stat.S_IMODE(target.stat().st_mode)
                                self.assertEqual(mode, 0o000)
                                if perm_enforced:
                                    with self.assertRaises(PermissionError):
                                        list(target.iterdir())
                        else:
                            self.assertTrue(target.is_dir())
                            self.assertTrue((target / "fsqlite.json").exists())
                    finally:
                        runner._restore_tree_permissions(root)

        self.assertEqual(perm_cases_checked, 2)


class TestNegativeSelfCheckAndEmptySelectionsA15(unittest.TestCase):
    def _copy_corpus(self, dest: Path) -> Path:
        corpus_copy = dest / "conformance"
        shutil.copytree(
            CONFORMANCE_DIR,
            corpus_copy,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "model", "probes"),
        )
        return corpus_copy

    def test_redirected_manifest_strict_json_to_dirlock_fails_self_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fsqlite-mut-manifest-") as tmp:
            corpus = self._copy_corpus(Path(tmp))
            mpath = corpus / "manifest.json"
            manifest = runner.load_json_strict(mpath)
            manifest["fixtures"]["strict_json"]["path"] = "fixtures/dirlock/cases.json"
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            res = runner.self_check(corpus)
            self.assertFalse(res.ok, "Redirecting manifest strict_json to dirlock MUST fail self_check")
            self.assertTrue(any("strict-json" in e for e in res.errors), res.errors)

    def test_inverted_dirlock_reboot_decision_fails_self_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fsqlite-mut-dirlock-") as tmp:
            corpus = self._copy_corpus(Path(tmp))
            dl_path = corpus / "fixtures" / "dirlock" / "cases.json"
            data = runner.load_json_strict(dl_path)
            for c in data["decision_cases"]:
                if c["id"] == "reclaim-b3-same-host-boot-id-differs-local-locks-true":
                    c["expected"]["stale"] = False
            dl_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            res = runner.self_check(corpus)
            self.assertFalse(res.ok, "Inverting DirLock reboot decision MUST fail self_check")
            self.assertTrue(
                any("reclaim-b3-same-host-boot-id-differs-local-locks-true" in e for e in res.errors),
                res.errors,
            )

    def test_allowing_nfs_wal_admission_fails_self_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fsqlite-mut-nfs-") as tmp:
            corpus = self._copy_corpus(Path(tmp))
            mi_path = corpus / "fixtures" / "mountinfo" / "cases.json"
            data = runner.load_json_strict(mi_path)
            for c in data["cases"]:
                if c["id"] == "mountinfo-nfs4-shared":
                    c["expected"]["admission"]["wal+authoritative"] = {"action": "allow"}
            mi_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            res = runner.self_check(corpus)
            self.assertFalse(res.ok, "Allowing NFS wal+authoritative MUST fail self_check")
            self.assertTrue(
                any("mountinfo-nfs4-shared" in e and "wal+authoritative" in e for e in res.errors),
                res.errors,
            )

    def test_clearing_schedule_assertions_fails_self_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fsqlite-mut-sched-") as tmp:
            corpus = self._copy_corpus(Path(tmp))
            sp_path = corpus / "fixtures" / "schedules" / "schedules.json"
            data = runner.load_json_strict(sp_path)
            data["schedules"][0].pop("assertions", None)
            sp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            res = runner.self_check(corpus)
            self.assertFalse(res.ok, "Removing schedule assertions MUST fail self_check")
            self.assertTrue(any("assertions" in e for e in res.errors), res.errors)

    def test_not_a_store_exit_0_fails_self_check(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fsqlite-mut-rec-") as tmp:
            corpus = self._copy_corpus(Path(tmp))
            rp_path = corpus / "fixtures" / "recognition" / "cases.json"
            data = runner.load_json_strict(rp_path)
            for c in data["cases"]:
                if c["id"] == "not-a-store-missing-path":
                    c["invocations"][0]["expected_exit_code"] = 0
            rp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            res = runner.self_check(corpus)
            self.assertFalse(res.ok, "not-a-store with exit_code=0 MUST fail self_check")
            self.assertTrue(
                any("not-a-store-missing-path" in e and "exit_code" in e for e in res.errors),
                res.errors,
            )

    def test_empty_strict_json_selection_fails_cli_before_invoking_executable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="fsqlite-mut-empty-") as tmp:
            corpus = self._copy_corpus(Path(tmp))
            sj_path = corpus / "fixtures" / "strict-json" / "cases.json"
            data = runner.load_json_strict(sj_path)
            data["cases"] = []
            sj_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            sc_res = runner.self_check(corpus)
            self.assertFalse(sc_res.ok)

            cli_res = runner.run_cli_conformance(
                ["/definitely-nonexistent-fsqlite-binary"],
                suite="strict-json",
                conformance_dir=corpus,
            )
            self.assertFalse(cli_res.ok, "Empty CLI selection MUST fail loudly (never ok=True)")
            self.assertGreaterEqual(cli_res.failed, 1)
            self.assertTrue(
                any("empty strict-json case selection" in d for r in cli_res.results for d in r.diffs),
                cli_res.results,
            )


class TestCliConformanceMockAdapterAndMutations(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="fsqlite-mock-cli-")
        cls._root = Path(cls._tmpdir.name)
        cls.stub_path = cls._root / "mock_fsqlite.py"
        cls.stub_path.write_text(MOCK_CLI_SOURCE, encoding="utf-8")
        os.chmod(cls.stub_path, 0o700)
        # Also place a copy inside a directory with spaces for A19 smoke testing!
        spaced_dir = cls._root / "dir with spaces"
        spaced_dir.mkdir(parents=True, exist_ok=True)
        cls.spaced_stub_path = spaced_dir / "mock cli.py"
        cls.spaced_stub_path.write_text(MOCK_CLI_SOURCE, encoding="utf-8")
        os.chmod(cls.spaced_stub_path, 0o700)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def _run_with_fault(self, fault: str, *, suite: str = "cli") -> runner.ConformanceRunResult:
        old = os.environ.get("MOCK_CLI_FAULT")
        os.environ["MOCK_CLI_FAULT"] = fault
        try:
            return runner.run_cli_conformance(
                [sys.executable, str(self.stub_path)],
                suite=suite,
                conformance_dir=CONFORMANCE_DIR,
            )
        finally:
            if old is None:
                os.environ.pop("MOCK_CLI_FAULT", None)
            else:
                os.environ["MOCK_CLI_FAULT"] = old

    def test_passing_mock_cli_passes_full_all_suite_and_covers_all_8_commands(self) -> None:
        res = self._run_with_fault("", suite="all")
        failed_details = [(r.case_id, r.diffs, r.stderr) for r in res.results if not r.passed]
        self.assertTrue(res.ok, f"Passing mock CLI failed suite='all': {failed_details}")
        self.assertEqual(res.failed, 0)
        self.assertEqual(set(res.covered_commands), set(runner.PUBLISHED_CLI_SUBCOMMANDS))
        self.assertEqual(res.uncovered_commands, [])
        self.assertGreaterEqual(res.passed, 120)

    def test_a11_negative_field_mutations_each_fail_naming_offending_field(self) -> None:
        mutations: list[tuple[str, str]] = [
            ("wrong_path", "path"),
            ("numeric_effective_path", "effective_path"),
            ("string_relocated", "relocated"),
            ("unknown_engine", "descriptor.engine"),
            ("null_store_id", "descriptor.store_id"),
            ("null_timestamp", "descriptor.created_at"),
            ("int_for_bool", "verified_sqlite_integrity"),
            ("bool_for_int", "foreign_key_violations"),
            ("code_only_error", "error.message"),
            ("omitted_key", "sharing_scope"),
            ("extra_key", "rogue_key"),
            ("non_null_depth_on_blobs_error", "depth"),
        ]
        for fault, expected_field in mutations:
            with self.subTest(fault=fault, expected_field=expected_field):
                res = self._run_with_fault(fault, suite="cli")
                self.assertFalse(res.ok, f"Mutation {fault!r} unexpectedly passed!")
                all_diffs = [d for r in res.results if not r.passed for d in r.diffs]
                self.assertTrue(
                    any(expected_field in d for d in all_diffs),
                    f"Mutation {fault!r} failed but did not name {expected_field!r}: {all_diffs}",
                )

    def test_a12_read_only_mutation_and_skipped_commands_fail_loudly(self) -> None:
        # Mutating store during validate (creating a lease OR deleting a CAS blob) MUST fail.
        for mut_fault in ("mutate_during_validate", "mutate_delete_cas_blob"):
            with self.subTest(mut_fault=mut_fault):
                res_mut = self._run_with_fault(mut_fault, suite="cli")
                self.assertFalse(res_mut.ok, f"{mut_fault} unexpectedly passed!")
                all_diffs = [d for r in res_mut.results if not r.passed for d in r.diffs]
                self.assertTrue(any("read-only mutation" in d for d in all_diffs), all_diffs)

        # Code-only error on fsinspect exit 1 MUST also fail via run_cli_conformance!
        res_fsi_err = self._run_with_fault("code_only_error", suite="fsinspect")
        self.assertFalse(res_fsi_err.ok)
        fsi_diffs = [d for r in res_fsi_err.results if not r.passed for d in r.diffs]
        self.assertTrue(any("error.message" in d for d in fsi_diffs), fsi_diffs)

        # Skipping any of stats/doctor/compact/gc/seal MUST fail loudly.
        for skip_cmd in ("stats", "doctor", "compact", "gc", "seal"):
            with self.subTest(skip_cmd=skip_cmd):
                res_skip = self._run_with_fault(f"skip_{skip_cmd}", suite="cli")
                self.assertFalse(res_skip.ok, f"Skipping {skip_cmd!r} unexpectedly passed!")

        # GC claiming deletion without deleting gen-1 snapshot MUST fail on-disk verification!
        res_gc = self._run_with_fault("gc_no_delete_on_apply", suite="cli")
        self.assertFalse(res_gc.ok)
        gc_diffs = [d for r in res_gc.results if not r.passed for d in r.diffs]
        self.assertTrue(any("failed to reclaim historical snapshot" in d for d in gc_diffs), gc_diffs)

        # Seal writing wrong rows MUST fail on-disk SQLite verification!
        res_seal = self._run_with_fault("seal_bad_rows", suite="cli")
        self.assertFalse(res_seal.ok)
        seal_diffs = [d for r in res_seal.results if not r.passed for d in r.diffs]
        self.assertTrue(any("sealed_records rows" in d for d in seal_diffs), seal_diffs)

    def test_a13_a14_omitting_individual_deep_checks_fails_recognition_suite(self) -> None:
        omissions: list[tuple[str, str]] = [
            ("skip_quick_check", "corrupt-wal-corrupt-sqlite-pages"),
            ("skip_blob_refs_check", "corrupt-cas-missing-registry"),
            ("skip_blob_hash_check", "corrupt-cas-missing-blob"),
            ("skip_snapshot_sha256", "corrupt-snapshot-bad-head-sha256"),
            ("fk_as_corrupt", "healthy-wal-caller-fk-violation-distinct"),
        ]
        for fault, expected_case_prefix in omissions:
            with self.subTest(fault=fault, expected_case_prefix=expected_case_prefix):
                res = self._run_with_fault(fault, suite="recognition")
                self.assertFalse(res.ok, f"Omitting check {fault!r} unexpectedly passed!")
                failed_ids = [r.case_id for r in res.results if not r.passed]
                self.assertTrue(
                    any(cid.startswith(expected_case_prefix) for cid in failed_ids),
                    f"Expected failure in {expected_case_prefix!r}, got {failed_ids}",
                )

    def test_a19_multi_arg_cli_argv_including_path_with_spaces(self) -> None:
        # 1. Verify argument parser + splitter preserves canonical uv and node multi-token argv.
        parser = runner._build_arg_parser()
        for raw_argv, expected_tokens in (
            (
                ["--suite", "all", "--cli", "uv", "run", "--directory", "packages/python", "--frozen", "fsqlite"],
                ["uv", "run", "--directory", "packages/python", "--frozen", "fsqlite"],
            ),
            (
                ["--cli", "node", "packages/typescript/dist/cli.js", "--suite", "cli"],
                ["node", "packages/typescript/dist/cli.js"],
            ),
        ):
            parsed = parser.parse_args(raw_argv)
            tokens = runner._split_trailing_runner_flags(list(parsed.cli or []), parsed)
            self.assertEqual(tokens, expected_tokens)

        # 2. Live smoke test via runner.main() with multi-token --cli and a path containing spaces!
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = runner.main(
                [
                    "--suite",
                    "cli",
                    "--json",
                    "--conformance-dir",
                    str(CONFORMANCE_DIR),
                    "--cli",
                    sys.executable,
                    "-u",
                    str(self.spaced_stub_path),
                ]
            )
        self.assertEqual(rc, 0, stderr.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["cli"], [sys.executable, "-u", str(self.spaced_stub_path)])
        self.assertEqual(set(payload["covered_commands"]), set(runner.PUBLISHED_CLI_SUBCOMMANDS))


if __name__ == "__main__":
    unittest.main()
