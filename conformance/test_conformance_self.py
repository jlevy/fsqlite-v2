#!/usr/bin/env python3
"""Pure-stdlib unit tests for ``conformance/runner.py`` and the f2.0 corpus.

Validates:
1. ``self_check()`` corpus validation (0 errors, 0 warnings) and CLI ``--self-check --json``.
2. ``normalize_value()`` against UUIDv4, RFC 3339 UTC timestamps, paths, SQLite versions,
   host/process tokens, relocation hashes, metrics, error messages, and EVERY field in
   ``never_normalize_fields``.
3. ``parse_mountinfo()`` + ``resolve_mount_topology()`` + ``classify_linux_fstype()``
   against ALL 14 cases in ``conformance/fixtures/mountinfo/cases.json``.
4. ``load_json_strict()`` and raw-byte properties against ALL 25 files in
   ``conformance/fixtures/strict-json/cases.json`` (including E12 ``cache-with-cas.json``).
5. Materialization of ALL 31 recognition recipes in
   ``conformance/fixtures/recognition/cases.json`` plus ``requires_permission_bits`` probing.
6. E7 ``gc`` flag matrix, E10 numeric profile, E11 strictly mount-only ``fsinspect`` +
   ``<RESOLUTION_METHOD>`` normalization, and full ``E1``-``E14`` schedule coverage.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

CONFORMANCE_DIR = Path(__file__).resolve().parent
if str(CONFORMANCE_DIR) not in sys.path:
    sys.path.insert(0, str(CONFORMANCE_DIR))

import runner  # noqa: E402


class TestSelfCheckAndManifest(unittest.TestCase):
    def test_self_check_zero_errors_zero_warnings(self) -> None:
        res = runner.self_check(CONFORMANCE_DIR)
        self.assertTrue(res.ok, f"self_check failed: {res.errors}")
        self.assertEqual(res.errors, [])
        self.assertEqual(res.warnings, [])
        self.assertEqual(res.counts.get("schemas_validated"), 3)
        self.assertEqual(res.counts.get("taxonomy_error_codes"), 20)
        self.assertEqual(res.counts.get("strict_json_cases"), 25)
        self.assertEqual(res.counts.get("recognition_cases"), 31)
        self.assertEqual(res.counts.get("mountinfo_files"), 7)
        self.assertGreaterEqual(res.counts.get("dirlock_cases", 0), 20)
        self.assertEqual(res.counts.get("schedules"), 13)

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

            # Sorted traversal visits descriptor.store_id (uuid_a -> <UUID_1>) before
            # error.details.attempt_id / locks[0].token (uuid_b -> <UUID_2>).
            self.assertEqual(norm["descriptor"]["store_id"], "<UUID_1>")
            self.assertEqual(norm["error"]["details"]["attempt_id"], "<UUID_2>")
            self.assertEqual(norm["locks"][0]["token"], "<UUID_2>")
            self.assertEqual(norm["locks"][1]["token"], "<UUID_1>")

            # Timestamps
            self.assertEqual(norm["descriptor"]["created_at"], "<TIMESTAMP>")
            self.assertEqual(norm["locks"][0]["heartbeat_at"], "<TIMESTAMP>")
            self.assertEqual(norm["locks"][1]["heartbeat_at"], "<TIMESTAMP>")

            # Paths (including realpath alias, backslash conversion, embedded UUID, :memory: preservation)
            self.assertEqual(norm["path"], "<STORE_DIR>/snapshots/000000000001-<UUID_1>.sqlite")
            self.assertEqual(norm["effective_path"], "<STORE_DIR>")
            self.assertEqual(norm["resolved_ancestor"], "<ROOT>/parent")
            self.assertEqual(norm["relocation"]["effective_path"], "<ROOT>/reloc/cache")
            self.assertEqual(norm["seal"]["dest"], ":memory:")

            # SQLite version & error message
            self.assertEqual(norm["sqlite_version"], "<SQLITE_VERSION>")
            self.assertEqual(norm["error"]["message"], "<ERROR_MESSAGE>")

            # Host/process tokens & explicit null preservation (C14)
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

            # Conditional reloc_hash and metrics preservation
            self.assertEqual(norm["relocation"]["reloc_hash"], "0123456789abcdef0123456789abcdef")
            self.assertEqual(norm["db_bytes"], 4096)
            self.assertEqual(norm["duration_ms"], 12.5)

            # Fixed UUID mode + conditional reloc_hash + metric placeholders enabled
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
        # Build a nested object containing EVERY path declared in normalization.json's
        # never_normalize_fields, including UUID-like / timestamp-like values where string-typed
        # to prove never_normalize takes precedence even over fallback string matchers!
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
        # Ensure our test covers 100% of never_normalize_fields from normalization.json!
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

    def test_strict_validation_rejects_malformed_dynamic_fields(self) -> None:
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


class TestReviewESchemaContracts(unittest.TestCase):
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

        # Even on an existing store, non-null store MUST fail E11!
        non_null_store = dict(valid_envelope, store={"state": "healthy", "depth": "structural"})
        diffs = runner._assert_fsinspect_envelope(
            non_null_store, expected_exit_code=0, expected_path_exists=True
        )
        self.assertTrue(any("store must ALWAYS be null" in d for d in diffs), diffs)

        # Invalid mount.resolution_method MUST fail E11!
        bad_method = {
            **valid_envelope,
            "mount": {**valid_envelope["mount"], "resolution_method": "sbin_mount_cached"},
        }
        diffs_method = runner._assert_fsinspect_envelope(
            bad_method, expected_exit_code=0, expected_path_exists=True
        )
        self.assertTrue(any("mount.resolution_method invalid" in d for d in diffs_method), diffs_method)

    def test_schedules_cover_all_review_e_refs_and_e10_numeric_profile(self) -> None:
        sched_path = CONFORMANCE_DIR / "fixtures" / "schedules" / "schedules.json"
        data = runner.load_json_strict(sched_path)
        self.assertEqual(len(data["schedules"]), 13)

        num_prof = data["cross_language_numeric_profile"]
        self.assertEqual(num_prof["spec_ref"], "E10")
        self.assertEqual(num_prof["min_safe_integer"], -(2**53 - 1))
        self.assertEqual(num_prof["max_safe_integer"], 2**53 - 1)
        self.assertIn("9007199254740992", num_prof["rejected_tokens"])
        self.assertIn("9007199254740993", num_prof["rejected_tokens"])
        self.assertIn("-9007199254740992", num_prof["rejected_tokens"])
        self.assertIn("1e309", num_prof["rejected_tokens"])

        observed_refs: set[str] = set()
        for sched in data["schedules"]:
            observed_refs.update(sched.get("spec_refs", []))
        expected_e = {f"E{i}" for i in range(1, 15)}
        self.assertTrue(
            expected_e.issubset(observed_refs),
            f"Missing Review E refs: {sorted(expected_e - observed_refs)}",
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

                by_id = {e.mount_id: e for e in entries}
                self.assertIn(case["statx_mnt_id"], by_id)
                self.assertEqual(by_id[case["statx_mnt_id"]].mount_id, exp["mount_id"])
                if "statx_mnt_id_unique_negative" in case:
                    self.assertNotIn(case["statx_mnt_id_unique_negative"], by_id)

        # Spot-check that all high-risk topology classes are represented in the 14 cases.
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
    def test_load_json_strict_and_forensic_rules_on_all_25_files(self) -> None:
        sj_dir = CONFORMANCE_DIR / "fixtures" / "strict-json"
        data = runner.load_json_strict(sj_dir / "cases.json")
        cases = data["cases"]
        self.assertEqual(len(cases), 25)

        strict_parse_failures = {
            "strict-duplicate-format-key": "duplicate JSON object key",
            "strict-utf8-bom": "UTF-8 BOM",
            "strict-truncated": "invalid JSON",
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

    def test_materialize_all_31_recognition_recipes(self) -> None:
        rec_path = CONFORMANCE_DIR / "fixtures" / "recognition" / "cases.json"
        data = runner.load_json_strict(rec_path)
        cases = data["cases"]
        self.assertEqual(len(cases), 31)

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
                        elif cid == "corrupt-snapshot-missing-head-snapshot":
                            manifest = runner.load_json_strict(target / "commits" / "000000000001.json")
                            self.assertFalse((target / "snapshots" / manifest["snapshot"]).exists())
                        elif cid == "corrupt-snapshot-bad-head-sha256":
                            manifest = runner.load_json_strict(target / "commits" / "000000000001.json")
                            raw = (target / "snapshots" / manifest["snapshot"]).read_bytes()
                            self.assertEqual(len(raw), manifest["bytes"])
                            self.assertNotEqual(hashlib.sha256(raw).hexdigest(), manifest["sha256"])
                        elif cid == "corrupt-snapshot-receipt-gap":
                            self.assertFalse((target / "commits" / "000000000001.json").exists())
                            self.assertTrue((target / "commits" / "000000000002.json").is_file())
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
                            finally:
                                conn.close()
                            self.assertIsNotNone(row)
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
                            # Other healthy / invalid / unsupported recipes all materialize a directory with fsqlite.json.
                            self.assertTrue(target.is_dir())
                            self.assertTrue((target / "fsqlite.json").exists())
                    finally:
                        runner._restore_tree_permissions(root)

        self.assertEqual(perm_cases_checked, 2)


if __name__ == "__main__":
    unittest.main()
