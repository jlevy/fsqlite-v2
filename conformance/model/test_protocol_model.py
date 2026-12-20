#!/usr/bin/env python3
"""Comprehensive stdlib unit tests for the fsqlite f2.0 executable protocol model.

Exercises all five hardened f2.0 state-machine protocols in ``protocol_model.py``,
including exhaustive power-loss crash cuts and negative counterexample proofs
for every fault-mode flag:

1. Store initialization, ``init.intent.json``, and Gen-1 CAS (A11, B2, C4, D1, D2, E1, E3, E8, E12).
2. ``snapshot`` irrevocable ``link(2)`` CAS commits (A1, A2, A7, C5).
3. ``inbox/`` coalescing, fast-path receipt-verified unlink, and durable pruning (C1, E5).
4. Advisory ``DirLock`` publication, reclaim, reconciliation, and ``local_locks`` (A4, B3, C10, D5, E1).
5. ``CasBlobs`` dual-path durability and unified 4-phase quiescent GC (A5, A6, C2, C5, E4, E6, E7, E8).
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

MODEL_DIR = Path(__file__).resolve().parent
CONFORMANCE_DIR = MODEL_DIR.parent
if str(CONFORMANCE_DIR) not in sys.path:
    sys.path.insert(0, str(CONFORMANCE_DIR))

from model import protocol_model as pm  # noqa: E402


def _make_proc(
    host: str = "node-a",
    boot_id: str | None = "boot-1",
    pid_ns: str | None = "4026531836",
    pid: int = 1001,
    pid_start: int | None = 50_000,
    pid_start_unit: str | None = "linux_jiffies",
) -> pm.ProcessIdentity:
    return pm.ProcessIdentity(
        host=host,
        boot_id=boot_id,
        pid_namespace=pid_ns,
        pid=pid,
        pid_start=pid_start,
        pid_start_unit=pid_start_unit,
    )


def _step_until(session: object, target_step: str, max_steps: int = 50) -> None:
    """Advance a steppable protocol session until ``next_step_name == target_step``."""
    for _ in range(max_steps):
        if getattr(session, "next_step_name") == target_step:
            return
        if getattr(session, "done"):
            raise AssertionError(
                f"Session finished with {getattr(session, 'outcome')!r} "
                f"before reaching step {target_step!r}"
            )
        getattr(session, "step")()
    raise AssertionError(
        f"Session did not reach step {target_step!r} within {max_steps} steps "
        f"(at {getattr(session, 'next_step_name')!r})"
    )


def _commit_custom_snapshot(
    fs: pm.CrashableFS,
    *,
    store_dir: str = "/store",
    actor: str = "writer",
    blob_pointers: list[str] | None = None,
    blob_refs_valid: bool = True,
    sync_commits: bool = True,
    corrupt_snapshot_bytes: bytes | None = None,
) -> tuple[int, str]:
    """Commit the next snapshot generation with explicit CAS pointers/registry state."""
    desc = fs.read_json(f"{store_dir}/fsqlite.json")
    head, _ = pm.resolve_head(fs, store_dir)
    manifest, db = pm.verify_snapshot_entry(
        fs,
        store_dir,
        head,
        expected_store_id=desc["store_id"],
        expected_blobs_mode=desc["blobs_mode"],
    )
    new_db = json.loads(json.dumps(db))
    new_db["counter"] = int(new_db["counter"]) + 1
    if blob_pointers is not None:
        new_db["blob_pointers"] = list(blob_pointers)
    if desc["blobs_mode"] == "cas":
        new_db["fsqlite_blob_refs"] = (
            {"registry_version": 1, "columns": [["docs", "blob_sha256"]]}
            if blob_refs_valid
            else {"registry_version": 99, "columns": []}
        )

    payload = pm.encode_db(new_db)
    target = head + 1
    att = f"{actor}-g{target}"
    snap_name = f"{pm.gen_str(target)}-{att}.sqlite"
    snap_path = f"{store_dir}/snapshots/{snap_name}"
    fs.write_file(snap_path, payload, excl=True, actor=actor)
    fs.sync_file(snap_path, actor=actor)
    fs.sync_dir(f"{store_dir}/snapshots", actor=actor)

    mdoc = {
        "version": target,
        "attempt_id": att,
        "snapshot": snap_name,
        "parent_snapshot": manifest["snapshot"],
        "store_id": desc["store_id"],
        "schema_version": new_db["user_version"],
        "sha256": pm.sha256_hex(payload),
        "bytes": len(payload),
        "created_at": "2026-12-20T00:00:00.000Z",
        "writer_id": actor,
    }
    tmp_m = f"{store_dir}/commits/.tmp-{att}.json"
    fs.write_json(tmp_m, mdoc, excl=True, actor=actor)
    fs.sync_file(tmp_m, actor=actor)
    fs.link(tmp_m, f"{store_dir}/commits/{pm.gen_str(target)}.json", actor=actor)
    if sync_commits:
        fs.sync_dir(f"{store_dir}/commits", actor=actor)
        fs.unlink(tmp_m, actor=actor)

    if corrupt_snapshot_bytes is not None:
        fs.write_file(snap_path, corrupt_snapshot_bytes, excl=False, actor="corruptor")
        fs.sync_file(snap_path, actor="corruptor")

    return target, snap_name


# ---------------------------------------------------------------------------
# Model 1 — init() + init.intent.json + Gen-1 CAS (A11, B2, C4, D1, D2)
# ---------------------------------------------------------------------------


class TestModel1InitProtocol(unittest.TestCase):
    def test_compatible_concurrent_open_or_create_snapshot_and_wal(self) -> None:
        for engine in ("snapshot", "wal"):
            with self.subTest(engine=engine):
                fs = pm.CrashableFS(local_locks=True)
                procs = pm.ProcessTable()
                p1 = _make_proc(pid=101, pid_start=1001)
                p2 = _make_proc(pid=102, pid_start=1002)
                procs.register(p1)
                procs.register(p2)

                opts = pm.StoreOptions(
                    engine=engine,
                    durability="authoritative",
                    blobs_mode="cas" if engine == "snapshot" else "none",
                    schema_version=2,
                )
                s1 = pm.InitSession(
                    fs, procs, p1, "a1", opts, mode="open_or_create", generated_store_id="sid-a1"
                )
                s2 = pm.InitSession(
                    fs, procs, p2, "a2", opts, mode="open_or_create", generated_store_id="sid-a2"
                )

                # Interleave step-by-step: s1 acquires init.lock and stages baseline while s2 contends.
                _step_until(s1, "prepare_baseline")
                s2.step()  # pre_check -> acquire_lock
                s2.step()  # lock stage
                s2.step()  # lock publish_rename -> ENOTEMPTY (inspect_stale)
                s1.run()
                s2.run()

                self.assertIsInstance(s1.outcome, pm.Ack)
                self.assertIsInstance(s2.outcome, pm.Ack)
                assert isinstance(s1.outcome, pm.Ack)
                assert isinstance(s2.outcome, pm.Ack)
                self.assertEqual(s1.outcome.value["store_id"], "sid-a1")
                self.assertEqual(s2.outcome.value["store_id"], "sid-a1")
                self.assertTrue(s2.outcome.value["adopted"])
                self.assertFalse(fs.is_file("/store/init.intent.json"))
                sid = pm.assert_initialized_store_durable(fs, opts, expected_store_id="sid-a1")
                self.assertEqual(sid, "sid-a1")

    def test_conflicting_concurrent_and_strict_init_rejected(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        procs = pm.ProcessTable()
        p1 = _make_proc(pid=201)
        p2 = _make_proc(pid=202)
        p3 = _make_proc(pid=203)
        procs.register(p1)
        procs.register(p2)
        procs.register(p3)

        opts_a = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=1)
        opts_conflict = pm.StoreOptions(engine="snapshot", blobs_mode="cas", schema_version=1)

        s1 = pm.InitSession(
            fs, procs, p1, "init-a", opts_a, mode="init", generated_store_id="sid-init-a"
        )
        # Crash s1 after durable init.intent.json publication (before descriptor).
        _step_until(s1, "prepare_baseline")
        procs.kill(p1)

        # Strict init() sees surviving init.intent.json -> STORE_ALREADY_EXISTS.
        s_strict = pm.InitSession(fs, procs, p2, "strict-b", opts_a, mode="init")
        out_strict = s_strict.run()
        self.assertIsInstance(out_strict, pm.ErrorOutcome)
        assert isinstance(out_strict, pm.ErrorOutcome)
        self.assertEqual(out_strict.error_code, "STORE_ALREADY_EXISTS")

        # Conflicting open_or_create() sees init.intent.json -> STORE_CONFIG_CONFLICT.
        s_conf = pm.InitSession(fs, procs, p3, "conf-c", opts_conflict, mode="open_or_create")
        out_conf = s_conf.run()
        self.assertIsInstance(out_conf, pm.ErrorOutcome)
        assert isinstance(out_conf, pm.ErrorOutcome)
        self.assertEqual(out_conf.error_code, "STORE_CONFIG_CONFLICT")
        # init.intent.json must still survive so a compatible initializer can complete.
        self.assertTrue(fs.is_file("/store/init.intent.json"))

        # Compatible open_or_create() succeeds and publishes fsqlite.json.
        s_ok = pm.InitSession(fs, procs, p2, "compat-d", opts_a, mode="open_or_create")
        out_ok = s_ok.run()
        self.assertIsInstance(out_ok, pm.Ack)
        pm.assert_initialized_store_durable(fs, opts_a, expected_store_id="sid-init-a")

        # Post-init strict init() -> STORE_ALREADY_EXISTS; conflicting open_or_create -> STORE_CONFIG_CONFLICT.
        out_strict_after = pm.InitSession(fs, procs, p2, "strict-e", opts_a, mode="init").run()
        self.assertEqual(out_strict_after, pm.ErrorOutcome("STORE_ALREADY_EXISTS", "StoreAlreadyExistsError", "Store already exists"))
        out_conf_after = pm.InitSession(
            fs, procs, p3, "conf-f", opts_conflict, mode="open_or_create"
        ).run()
        self.assertIsInstance(out_conf_after, pm.ErrorOutcome)
        assert isinstance(out_conf_after, pm.ErrorOutcome)
        self.assertEqual(out_conf_after.error_code, "STORE_CONFIG_CONFLICT")

    def test_crash_before_and_after_gen1_link_recovers_cleanly(self) -> None:
        opts = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=3)
        for stop_step in (
            "link_gen1",
            "sync_gen1_commits",
            "publish_descriptor",
            "sync_descriptor_and_cleanup",
        ):
            with self.subTest(crash_before=stop_step):
                fs = pm.CrashableFS(local_locks=True)
                procs = pm.ProcessTable()
                p1 = _make_proc(pid=301)
                procs.register(p1)

                s1 = pm.InitSession(
                    fs,
                    procs,
                    p1,
                    "a1",
                    opts,
                    mode="open_or_create",
                    generated_store_id="sid-stable",
                )
                _step_until(s1, stop_step)
                procs.kill(p1)

                # Explore every power-loss crash variant at this cut and verify recovery!
                variants = fs.crash_variants()
                self.assertGreaterEqual(len(variants), 1)
                for idx, crashed_fs in enumerate(variants):
                    rec_procs = pm.ProcessTable()
                    p_rec = _make_proc(pid=400 + idx)
                    rec_procs.register(p_rec)
                    rec = pm.InitSession(
                        crashed_fs,
                        rec_procs,
                        p_rec,
                        f"rec-{idx}",
                        opts,
                        mode="open_or_create",
                        generated_store_id="sid-other",
                    )
                    out = rec.run()
                    self.assertIsInstance(out, pm.Ack, f"variant {idx} failed: {out}")
                    assert isinstance(out, pm.Ack)
                    # init.intent.json was already durable before prepare_baseline,
                    # so EVERY post-crash recovery MUST preserve sid-stable!
                    self.assertEqual(out.value["store_id"], "sid-stable")
                    pm.assert_initialized_store_durable(
                        crashed_fs, opts, expected_store_id="sid-stable"
                    )

    def test_two_consecutive_crashes_reclaiming_init_lock_with_surviving_intent(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        procs = pm.ProcessTable()
        opts = pm.StoreOptions(engine="snapshot", blobs_mode="cas", schema_version=4)

        # Crash 1: Initializer A publishes init.intent.json + gen-1, crashes before publish_descriptor.
        p_a = _make_proc(pid=501)
        procs.register(p_a)
        s_a = pm.InitSession(
            fs, procs, p_a, "init-a", opts, mode="open_or_create", generated_store_id="sid-origin"
        )
        _step_until(s_a, "publish_descriptor")
        procs.kill(p_a)
        self.assertTrue(fs.is_file("/store/init.intent.json"))
        self.assertEqual(pm.current_lock_owner_token(fs, lock_name="init"), "init-init-a")

        # Crash 2: Initializer B reclaims A's stale init.lock, reads surviving init.intent.json,
        # verifies/adopts gen-1, and crashes BEFORE publish_descriptor.
        p_b = _make_proc(pid=502)
        procs.register(p_b)
        s_b = pm.InitSession(
            fs, procs, p_b, "init-b", opts, mode="open_or_create", generated_store_id="sid-b"
        )
        _step_until(s_b, "publish_descriptor")
        procs.kill(p_b)
        self.assertTrue(fs.is_file("/store/init.intent.json"))
        self.assertEqual(pm.current_lock_owner_token(fs, lock_name="init"), "init-init-b")

        # Conflicting Initializer X tries to reclaim after 2 crashes -> MUST fail with STORE_CONFIG_CONFLICT!
        p_x = _make_proc(pid=503)
        procs.register(p_x)
        bad_opts = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=4)
        out_x = pm.InitSession(fs, procs, p_x, "init-x", bad_opts, mode="open_or_create").run()
        self.assertIsInstance(out_x, pm.ErrorOutcome)
        assert isinstance(out_x, pm.ErrorOutcome)
        self.assertEqual(out_x.error_code, "STORE_CONFIG_CONFLICT")
        self.assertTrue(fs.is_file("/store/init.intent.json"))

        # Initializer C reclaims/acquires lock, finishes publishing fsqlite.json with sid-origin!
        p_c = _make_proc(pid=504)
        procs.register(p_c)
        s_c = pm.InitSession(
            fs, procs, p_c, "init-c", opts, mode="open_or_create", generated_store_id="sid-c"
        )
        out_c = s_c.run()
        self.assertIsInstance(out_c, pm.Ack)
        assert isinstance(out_c, pm.Ack)
        self.assertEqual(out_c.value["store_id"], "sid-origin")
        self.assertFalse(fs.is_file("/store/init.intent.json"))
        pm.assert_initialized_store_durable(fs, opts, expected_store_id="sid-origin")

    def test_lost_link_reply_gen1_eexist_and_io_reconciliation_d1(self) -> None:
        for fault_kind, errno in (("lost_reply_eexist", "EIO"), ("lost_reply_io", "ETIMEDOUT")):
            with self.subTest(fault_kind=fault_kind):
                fs = pm.CrashableFS(local_locks=True)
                procs = pm.ProcessTable()
                p1 = _make_proc(pid=601)
                procs.register(p1)
                opts = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=1)

                fs.add_fault(
                    pm.FaultRule(
                        op="link",
                        path_contains="commits/000000000001.json",
                        kind=fault_kind,
                        errno=errno,
                        remaining=1,
                    )
                )
                s1 = pm.InitSession(
                    fs,
                    procs,
                    p1,
                    "a1",
                    opts,
                    mode="init",
                    generated_store_id="sid-d1",
                    generated_attempt_id="att-d1-own",
                )
                out = s1.run()
                self.assertIsInstance(out, pm.Ack)
                assert isinstance(out, pm.Ack)
                self.assertEqual(out.value["store_id"], "sid-d1")
                pm.assert_initialized_store_durable(fs, opts, expected_store_id="sid-d1")

    def test_gen1_post_link_sync_dir_failure_preserves_all_files_and_returns_unknown(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        procs = pm.ProcessTable()
        p1 = _make_proc(pid=611)
        p2 = _make_proc(pid=612)
        procs.register(p1)
        procs.register(p2)
        opts = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=1)

        s1 = pm.InitSession(
            fs,
            procs,
            p1,
            "a1",
            opts,
            mode="open_or_create",
            generated_store_id="sid-syncfail",
            generated_attempt_id="att-syncfail",
        )
        _step_until(s1, "sync_gen1_commits")
        fs.add_fault(pm.FaultRule(op="sync_dir", path_contains="/commits", kind="io_error", errno="EIO"))
        out = s1.run()

        self.assertIsInstance(out, pm.OutcomeUnknown)
        assert isinstance(out, pm.OutcomeUnknown)
        self.assertEqual(out.attempt_id, "att-syncfail")
        self.assertEqual(out.version, 1)
        # All files MUST be preserved!
        self.assertTrue(fs.is_file("/store/commits/000000000001.json"))
        self.assertTrue(fs.is_file("/store/commits/.tmp-att-syncfail.json"))
        self.assertTrue(fs.is_file("/store/snapshots/000000000001-att-syncfail.sqlite"))
        self.assertTrue(fs.is_file("/store/init.intent.json"))

        # Subsequent open_or_create cleanly adopts gen-1 and finishes initialization.
        out2 = pm.InitSession(fs, procs, p2, "a2", opts, mode="open_or_create").run()
        self.assertIsInstance(out2, pm.Ack)
        pm.assert_initialized_store_durable(fs, opts, expected_store_id="sid-syncfail")

    def test_concurrent_open_or_create_adoption_sync_dir_barrier(self) -> None:
        for engine in ("snapshot", "wal"):
            with self.subTest(engine=engine):
                fs = pm.CrashableFS(local_locks=True)
                procs = pm.ProcessTable()
                p1 = _make_proc(pid=701)
                p2 = _make_proc(pid=702)
                procs.register(p1)
                procs.register(p2)
                opts = pm.StoreOptions(engine=engine, blobs_mode="none", schema_version=1)

                # Initializer 1 links fsqlite.json and PAUSES before sync_dir(/store)!
                s1 = pm.InitSession(
                    fs, procs, p1, "a1", opts, mode="open_or_create", generated_store_id="sid-bar"
                )
                _step_until(s1, "sync_descriptor_and_cleanup")
                self.assertTrue(fs.is_file("/store/fsqlite.json"))

                # Initializer 2 adopts via pre_check; mandatory sync barriers make store crash-durable!
                s2 = pm.InitSession(fs, procs, p2, "a2", opts, mode="open_or_create")
                out2 = s2.run()
                self.assertIsInstance(out2, pm.Ack)
                assert isinstance(out2, pm.Ack)
                self.assertTrue(out2.value["adopted"])
                self.assertEqual(out2.value["store_id"], "sid-bar")

                # Even BEFORE s1 resumes, ALL power-loss crash variants MUST preserve fsqlite.json + baseline!
                pm.assert_initialized_store_durable(fs, opts, expected_store_id="sid-bar")

    def test_negative_counterexamples_init_fault_modes(self) -> None:
        # 1. skip_adoption_sync_barriers -> adopted Ack loses fsqlite.json on power loss!
        fs = pm.CrashableFS(local_locks=True)
        procs = pm.ProcessTable()
        p1, p2 = _make_proc(pid=801), _make_proc(pid=802)
        procs.register(p1)
        procs.register(p2)
        opts = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=1)
        s1 = pm.InitSession(fs, procs, p1, "a1", opts, mode="open_or_create", generated_store_id="sid-1")
        _step_until(s1, "sync_descriptor_and_cleanup")
        s2_buggy = pm.InitSession(
            fs,
            procs,
            p2,
            "a2",
            opts,
            mode="open_or_create",
            bug_mode=pm.InitFaultMode(skip_adoption_sync_barriers=True),
        )
        self.assertIsInstance(s2_buggy.run(), pm.Ack)
        with self.assertRaisesRegex(AssertionError, "fsqlite.json lost after crash"):
            pm.assert_initialized_store_durable(fs, opts, expected_store_id="sid-1")

        # 2. unlink_gen1_snapshot_on_eexist_blindly -> deletes own winning gen-1 snapshot!
        fs2 = pm.CrashableFS(local_locks=True)
        procs2 = pm.ProcessTable()
        procs2.register(p1)
        fs2.add_fault(
            pm.FaultRule(
                op="link",
                path_contains="commits/000000000001.json",
                kind="lost_reply_eexist",
                remaining=1,
            )
        )
        s_blind = pm.InitSession(
            fs2,
            procs2,
            p1,
            "a1",
            opts,
            mode="init",
            generated_store_id="sid-blind",
            bug_mode=pm.InitFaultMode(unlink_gen1_snapshot_on_eexist_blindly=True),
        )
        self.assertIsInstance(s_blind.run(), pm.Ack)
        with self.assertRaisesRegex(pm.CorruptStoreError, "Missing snapshot payload"):
            pm.verify_snapshot_entry(fs2, "/store", 1, expected_store_id="sid-blind")
        with self.assertRaises(pm.CorruptStoreError):
            pm.assert_initialized_store_durable(fs2, opts, expected_store_id="sid-blind")

        # 3. omit_init_intent -> conflicting second initializer corrupts store identity after crash!
        fs3 = pm.CrashableFS(local_locks=True)
        procs3 = pm.ProcessTable()
        procs3.register(p1)
        procs3.register(p2)
        s_omit_a = pm.InitSession(
            fs3,
            procs3,
            p1,
            "a1",
            opts,
            mode="open_or_create",
            generated_store_id="sid-a",
            bug_mode=pm.InitFaultMode(omit_init_intent=True),
        )
        _step_until(s_omit_a, "publish_descriptor")
        procs3.kill(p1)
        s_omit_b = pm.InitSession(
            fs3,
            procs3,
            p2,
            "a2",
            opts,
            mode="open_or_create",
            generated_store_id="sid-b-conflict",
            bug_mode=pm.InitFaultMode(omit_init_intent=True),
        )
        out_omit_b = s_omit_b.run()
        # B fails verification because gen-1 has sid-a while B invented sid-b-conflict,
        # OR fails with CORRUPT_STORE instead of seamlessly adopting sid-a!
        self.assertIsInstance(out_omit_b, pm.ErrorOutcome)
        assert isinstance(out_omit_b, pm.ErrorOutcome)
        self.assertEqual(out_omit_b.error_code, "CORRUPT_STORE")

        # 4. unlink_intent_before_descriptor_sync -> crash drops fsqlite.json while keeping intent unlink,
        #    permanently stranding orphaned baseline without init.intent.json!
        fs4 = pm.CrashableFS(local_locks=True)
        procs4 = pm.ProcessTable()
        procs4.register(p1)
        s_early = pm.InitSession(
            fs4,
            procs4,
            p1,
            "a1",
            opts,
            mode="open_or_create",
            generated_store_id="sid-early",
            bug_mode=pm.InitFaultMode(unlink_intent_before_descriptor_sync=True),
        )
        _step_until(s_early, "sync_descriptor_and_cleanup")
        fs4.add_fault(pm.FaultRule(op="sync_dir", path_contains="/store", kind="io_error", errno="EIO"))
        out_early = s_early.run()
        self.assertIsInstance(out_early, pm.ErrorOutcome)
        bricked_variants = 0
        for crashed in fs4.crash_variants():
            if not crashed.is_file("/store/fsqlite.json") and not crashed.is_file("/store/init.intent.json"):
                rec_procs = pm.ProcessTable()
                rec_procs.register(p2)
                rec_out = pm.InitSession(crashed, rec_procs, p2, "rec", opts, mode="open_or_create").run()
                self.assertIsInstance(rec_out, pm.ErrorOutcome)
                assert isinstance(rec_out, pm.ErrorOutcome)
                self.assertEqual(rec_out.error_code, "CORRUPT_STORE")
                bricked_variants += 1
        self.assertGreater(bricked_variants, 0, "Expected buggy early unlink to produce a bricked crash variant")

        # 5. E1 negative counterexample: delete_other_unlinked_gen1_in_branch_b -> destroys paused A's gen-1 payload!
        fs5 = pm.CrashableFS(local_locks=False)
        procs5 = pm.ProcessTable()
        p_a = _make_proc(host="host-a", boot_id="boot-a", pid=811)
        p_b = _make_proc(host="host-b", boot_id="boot-b", pid=812)
        procs5.register(p_a)
        procs5.register(p_b)
        s_a = pm.InitSession(
            fs5,
            procs5,
            p_a,
            "a",
            opts,
            mode="open_or_create",
            generated_store_id="sid-e1-bug",
            generated_attempt_id="att-a",
        )
        _step_until(s_a, "link_gen1")
        fs5.advance_clock(60_001)
        s_b_bug = pm.InitSession(
            fs5,
            procs5,
            p_b,
            "b",
            opts,
            mode="open_or_create",
            generated_store_id="sid-other",
            generated_attempt_id="att-b",
            bug_mode=pm.InitFaultMode(delete_other_unlinked_gen1_in_branch_b=True),
        )
        _step_until(s_b_bug, "link_gen1")
        # Buggy B deleted A's unlinked gen-1 snapshot; A now wakes up and links slot 1!
        self.assertFalse(fs5.is_file("/store/snapshots/000000000001-att-a.sqlite"))
        s_a.step()  # link_gen1 wins slot 1 pointing to deleted snapshot!
        with self.assertRaisesRegex(pm.CorruptStoreError, "Missing snapshot payload"):
            pm.verify_snapshot_entry(fs5, "/store", 1, expected_store_id="sid-e1-bug")

        # 6. E3 negative counterexample (a): direct O_CREAT|O_EXCL on init.intent.json leaves 0-byte brick!
        fs6 = pm.CrashableFS(local_locks=True)
        procs6 = pm.ProcessTable()
        procs6.register(p1)
        procs6.register(p2)
        s_direct = pm.InitSession(
            fs6,
            procs6,
            p1,
            "a1",
            opts,
            mode="open_or_create",
            generated_store_id="sid-direct",
            bug_mode=pm.InitFaultMode(direct_o_creat_excl_on_intent=True),
        )
        _step_until(s_direct, "write_direct_intent")
        procs6.kill(p1)
        self.assertTrue(fs6.is_file("/store/init.intent.json"))
        self.assertEqual(fs6.read_file("/store/init.intent.json"), b"")
        out_direct_rec = pm.InitSession(fs6, procs6, p2, "rec", opts, mode="open_or_create").run()
        self.assertIsInstance(out_direct_rec, pm.ErrorOutcome)
        assert isinstance(out_direct_rec, pm.ErrorOutcome)
        self.assertEqual(out_direct_rec.error_code, "CORRUPT_STORE")

        # 7. E3 negative counterexample (b): skipping sync_dir on adopting existing intent allows
        #    a crash during the first shared payload write to drop init.intent.json while keeping
        #    the orphaned payload, permanently bricking recovery!
        fs7 = pm.CrashableFS(local_locks=True)
        procs7 = pm.ProcessTable()
        procs7.register(p1)
        procs7.register(p2)
        p3 = _make_proc(pid=803)
        procs7.register(p3)
        wal_opts = pm.StoreOptions(engine="wal", blobs_mode="none", schema_version=1)
        s_creator = pm.InitSession(
            fs7, procs7, p1, "a1", wal_opts, mode="open_or_create", generated_store_id="sid-nosync"
        )
        _step_until(s_creator, "sync_intent_dir")  # init.intent.json is linked visibly, UNSYNCED!
        procs7.kill(p1)
        s_adopter_bug = pm.InitSession(
            fs7,
            procs7,
            p2,
            "a2",
            wal_opts,
            mode="open_or_create",
            bug_mode=pm.InitFaultMode(skip_adopt_intent_sync_dir=True),
        )
        _step_until(s_adopter_bug, "prepare_baseline")
        # Without adoption sync_dir, init.intent.json is STILL unsynced at first payload write!
        self.assertTrue(any(not v.is_file("/store/init.intent.json") for v in fs7.crash_variants()))
        # Inject EIO on sync_dir(/store) right after data.sqlite is linked:
        fs7.add_fault(pm.FaultRule(op="sync_dir", path_contains="/store", kind="io_error", errno="EIO"))
        out_adopter_bug = s_adopter_bug.run()
        self.assertIsInstance(out_adopter_bug, pm.ErrorOutcome)
        stranded_variants = 0
        for crashed in fs7.crash_variants():
            if crashed.is_file("/store/data.sqlite") and not crashed.is_file(
                "/store/init.intent.json"
            ):
                rec_procs = pm.ProcessTable()
                rec_procs.register(p3)
                out_str = pm.InitSession(
                    crashed, rec_procs, p3, "rec", wal_opts, mode="open_or_create"
                ).run()
                self.assertIsInstance(out_str, pm.ErrorOutcome)
                assert isinstance(out_str, pm.ErrorOutcome)
                self.assertEqual(out_str.error_code, "CORRUPT_STORE")
                stranded_variants += 1
        self.assertGreater(
            stranded_variants,
            0,
            "Expected skip_adopt_intent_sync_dir to strand data.sqlite without init.intent.json",
        )

    def test_e1_branch_b_never_deletes_paused_attempt_both_link_orderings(self) -> None:
        opts = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=2)
        for winner in ("A", "B"):
            with self.subTest(link_winner=winner):
                fs = pm.CrashableFS(local_locks=False)
                procs = pm.ProcessTable()
                p_a = _make_proc(host="host-a", boot_id="boot-a", pid=1101)
                p_b = _make_proc(host="host-b", boot_id="boot-b", pid=1102)
                procs.register(p_a)
                procs.register(p_b)

                # A creates init.intent.json, builds gen-1 snapshot att-a, and pauses before link_gen1.
                s_a = pm.InitSession(
                    fs,
                    procs,
                    p_a,
                    "a",
                    opts,
                    mode="open_or_create",
                    generated_store_id="sid-e1",
                    generated_attempt_id="att-a",
                )
                _step_until(s_a, "link_gen1")

                # TTL expires while A is paused; B reclaims init.lock and enters Branch B with fresh UUID att-b.
                fs.advance_clock(60_001)
                s_b = pm.InitSession(
                    fs,
                    procs,
                    p_b,
                    "b",
                    opts,
                    mode="open_or_create",
                    generated_store_id="sid-unused",
                    generated_attempt_id="att-b",
                )
                _step_until(s_b, "link_gen1")

                # E1: B MUST NOT have deleted A's unlinked snapshot or tmp manifest!
                self.assertTrue(fs.is_file("/store/snapshots/000000000001-att-a.sqlite"))
                self.assertTrue(fs.is_file("/store/commits/.tmp-att-a.json"))
                self.assertTrue(fs.is_file("/store/snapshots/000000000001-att-b.sqlite"))
                self.assertTrue(fs.is_file("/store/commits/.tmp-att-b.json"))

                if winner == "A":
                    # Ordering 1: A links slot 1 first, then B hits EEXIST and adopts A's readable gen-1 target!
                    s_a.step()  # link_gen1 wins slot 1 with att-a
                    out_b = s_b.run()
                    out_a = s_a.run()
                    expected_snap = "000000000001-att-a.sqlite"
                    loser_snap = "000000000001-att-b.sqlite"
                else:
                    # Ordering 2: B links slot 1 first, then A hits EEXIST and adopts B's readable gen-1 target!
                    s_b.step()  # link_gen1 wins slot 1 with att-b
                    out_a = s_a.run()
                    out_b = s_b.run()
                    expected_snap = "000000000001-att-b.sqlite"
                    loser_snap = "000000000001-att-a.sqlite"

                self.assertIsInstance(out_a, pm.Ack)
                self.assertIsInstance(out_b, pm.Ack)
                self.assertFalse(fs.is_file(f"/store/snapshots/{loser_snap}"))
                manifest, _ = pm.verify_snapshot_entry(fs, "/store", 1, expected_store_id="sid-e1")
                self.assertEqual(manifest["snapshot"], expected_snap)
                pm.assert_initialized_store_durable(fs, opts, expected_store_id="sid-e1")

    def test_e3_init_intent_crash_cuts_0byte_midwrite_and_postlink_adoption(self) -> None:
        opts = pm.StoreOptions(engine="snapshot", blobs_mode="none", schema_version=2)

        # Cuts 1 & 2: crash at 0-byte temp and mid-write temp leave NO init.intent.json;
        # EVERY crash variant recovers cleanly!
        for cut_step in ("write_intent_partial", "finish_intent_tmp"):
            with self.subTest(cut=cut_step):
                fs = pm.CrashableFS(local_locks=True)
                procs = pm.ProcessTable()
                p1 = _make_proc(pid=1201)
                procs.register(p1)
                s1 = pm.InitSession(
                    fs, procs, p1, "a1", opts, mode="open_or_create", generated_store_id="sid-first"
                )
                _step_until(s1, cut_step)
                self.assertFalse(fs.is_file("/store/init.intent.json"))
                self.assertTrue(fs.is_file("/store/init.intent.json.tmp.a1"))
                if cut_step == "write_intent_partial":
                    self.assertEqual(fs.read_file("/store/init.intent.json.tmp.a1"), b"")
                else:
                    raw_partial = fs.read_file("/store/init.intent.json.tmp.a1")
                    self.assertGreater(len(raw_partial), 0)
                    with self.assertRaises(ValueError):
                        json.loads(raw_partial.decode("utf-8"))
                procs.kill(p1)

                for idx, crashed in enumerate(fs.crash_variants()):
                    rec_procs = pm.ProcessTable()
                    p_rec = _make_proc(pid=1250 + idx)
                    rec_procs.register(p_rec)
                    rec = pm.InitSession(
                        crashed,
                        rec_procs,
                        p_rec,
                        f"rec-{idx}",
                        opts,
                        mode="open_or_create",
                        generated_store_id=f"sid-rec-{idx}",
                    )
                    out = rec.run()
                    self.assertIsInstance(out, pm.Ack, f"variant {idx} failed: {out}")
                    pm.assert_initialized_store_durable(
                        crashed, opts, expected_store_id=f"sid-rec-{idx}"
                    )

        # Cut 3: post-link pre-sync adoption -> adopter MUST sync_dir(<store_dir>) BEFORE
        # writing shared payloads so init.intent.json NEVER vanishes while payloads survive!
        fs3 = pm.CrashableFS(local_locks=True)
        procs3 = pm.ProcessTable()
        p_a, p_b = _make_proc(pid=1301), _make_proc(pid=1302)
        procs3.register(p_a)
        procs3.register(p_b)
        s_a = pm.InitSession(
            fs3, procs3, p_a, "a", opts, mode="open_or_create", generated_store_id="sid-e3"
        )
        _step_until(s_a, "sync_intent_dir")  # init.intent.json linked visibly, UNSYNCED!
        self.assertTrue(fs3.is_file("/store/init.intent.json"))
        self.assertTrue(any(not v.is_file("/store/init.intent.json") for v in fs3.crash_variants()))
        procs3.kill(p_a)

        s_b = pm.InitSession(
            fs3, procs3, p_b, "b", opts, mode="open_or_create", generated_store_id="sid-b"
        )
        # Immediately upon adopting init.intent.json (STRICTLY BEFORE prepare_baseline writes
        # any shared payload!), init.intent.json MUST already be durable across ALL crash variants!
        _step_until(s_b, "prepare_baseline")
        self.assertTrue(all(v.is_file("/store/init.intent.json") for v in fs3.crash_variants()))
        _step_until(s_b, "publish_descriptor")
        procs3.kill(p_b)

        variants = fs3.crash_variants()
        self.assertGreaterEqual(len(variants), 1)
        for idx, crashed in enumerate(variants):
            # Because adopter executed sync_dir(/store) before writing gen-1,
            # init.intent.json MUST survive in EVERY post-crash variant!
            self.assertTrue(crashed.is_file("/store/init.intent.json"))
            rec_procs = pm.ProcessTable()
            p_rec = _make_proc(pid=1350 + idx)
            rec_procs.register(p_rec)
            out = pm.InitSession(
                crashed, rec_procs, p_rec, f"rec-{idx}", opts, mode="open_or_create"
            ).run()
            self.assertIsInstance(out, pm.Ack, f"variant {idx} failed: {out}")
            assert isinstance(out, pm.Ack)
            self.assertEqual(out.value["store_id"], "sid-e3")
            pm.assert_initialized_store_durable(crashed, opts, expected_store_id="sid-e3")

    def test_e12_init_rejects_cache_with_cas_before_touching_filesystem(self) -> None:
        for engine in ("wal", "snapshot"):
            for mode in ("init", "open_or_create"):
                with self.subTest(engine=engine, mode=mode):
                    fs = pm.CrashableFS(local_locks=True)
                    procs = pm.ProcessTable()
                    p1 = _make_proc(pid=1401)
                    procs.register(p1)
                    bad_opts = pm.StoreOptions(
                        engine=engine,
                        durability="cache",
                        blobs_mode="cas",
                        schema_version=1,
                    )
                    out = pm.InitSession(fs, procs, p1, "a1", bad_opts, mode=mode).run()
                    self.assertIsInstance(out, pm.ErrorOutcome)
                    assert isinstance(out, pm.ErrorOutcome)
                    self.assertEqual(out.error_code, "INVALID_ARGUMENT")
                    self.assertFalse(fs.exists("/store"))


# ---------------------------------------------------------------------------
# Model 2 — snapshot Irrevocable link(2) CAS (A1, A2, A7, C5)
# ---------------------------------------------------------------------------


class TestModel2SnapshotCAS(unittest.TestCase):
    def test_irrevocable_link_paused_before_sync_dir_counter_is_2_never_3(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs, initial_counter=0)

        w_a = pm.SnapshotCounterWriter(fs, "writer-A", delta=1)
        w_b = pm.SnapshotCounterWriter(fs, "writer-B", delta=1)

        # Writer A links N+1 (gen 2) and PAUSES before sync_dir(commits/)!
        _step_until(w_a, "sync_commit_dir")
        self.assertTrue(fs.is_file("/store/commits/000000000002.json"))

        # Writer B reads gen 2 (counter=1) and commits gen 3 (counter=2)!
        out_b = w_b.run()
        self.assertEqual(out_b, pm.Ack(version=3, value="writer-B-a1"))

        # Writer A resumes sync_dir(commits/) and acknowledges gen 2 (NEVER rolls back/retries!).
        out_a = w_a.run()
        self.assertEqual(out_a, pm.Ack(version=2, value="writer-A-a1"))
        self.assertEqual(w_a.callbacks_invoked, 1)
        self.assertEqual(w_b.callbacks_invoked, 1)

        # Final counter MUST be 2 (NEVER 3!), and snapshot N+1 MUST remain intact across all crashes.
        for variant in fs.crash_variants():
            head, head_db = pm.assert_snapshot_store_invariants(variant, acked_versions={2, 3})
            self.assertEqual(head, 3)
            self.assertEqual(head_db["counter"], 2)
            m2, db2 = pm.verify_snapshot_entry(variant, "/store", 2)
            self.assertEqual(m2["attempt_id"], "writer-A-a1")
            self.assertEqual(db2["counter"], 1)

    def test_concurrent_cas_race_retryable_and_non_retryable(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs, initial_counter=0)

        w_a = pm.SnapshotCounterWriter(fs, "writer-A", delta=1, retryable=True)
        w_b = pm.SnapshotCounterWriter(fs, "writer-B", delta=1, retryable=True)

        # Both read gen 1 and stage gen 2.
        _step_until(w_a, "link_commit")
        _step_until(w_b, "link_commit")

        # B wins gen 2; A hits EEXIST, cleans own loser files, retries from gen 2, wins gen 3.
        self.assertIsInstance(w_b.run(), pm.Ack)
        self.assertIsInstance(w_a.run(), pm.Ack)
        self.assertEqual(w_b.outcome, pm.Ack(version=2, value="writer-B-a1"))
        self.assertEqual(w_a.outcome, pm.Ack(version=3, value="writer-A-a2"))
        self.assertFalse(fs.is_file("/store/snapshots/000000000002-writer-A-a1.sqlite"))

        head, head_db = pm.assert_snapshot_store_invariants(fs, acked_versions={2, 3})
        self.assertEqual(head, 3)
        self.assertEqual(head_db["counter"], 2)

        # Non-retryable writer losing CAS race returns Conflict.
        w_c = pm.SnapshotCounterWriter(fs, "writer-C", delta=1, retryable=False)
        w_d = pm.SnapshotCounterWriter(fs, "writer-D", delta=1, retryable=False)
        _step_until(w_c, "link_commit")
        _step_until(w_d, "link_commit")
        self.assertIsInstance(w_d.run(), pm.Ack)
        out_c = w_c.run()
        self.assertIsInstance(out_c, pm.Conflict)
        assert isinstance(out_c, pm.Conflict)
        self.assertEqual(out_c.error_code, "WRITE_CONFLICT")
        self.assertFalse(fs.is_file("/store/snapshots/000000000004-writer-C-a1.sqlite"))

    def test_lost_link_reply_eexist_and_io_reconcile_own_attempt(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs, initial_counter=0)

        # 1. Lost reply returning EEXIST on own linked receipt.
        fs.add_fault(
            pm.FaultRule(
                op="link",
                path_contains="commits/000000000002.json",
                kind="lost_reply_eexist",
                remaining=1,
            )
        )
        w1 = pm.SnapshotCounterWriter(fs, "w1", delta=1)
        out1 = w1.run()
        self.assertEqual(out1, pm.Ack(version=2, value="w1-a1"))
        self.assertEqual(w1.callbacks_invoked, 1)

        # 2. Lost reply returning ETIMEDOUT on own linked receipt.
        fs.add_fault(
            pm.FaultRule(
                op="link",
                path_contains="commits/000000000003.json",
                kind="lost_reply_io",
                errno="ETIMEDOUT",
                remaining=1,
            )
        )
        w2 = pm.SnapshotCounterWriter(fs, "w2", delta=1)
        out2 = w2.run()
        self.assertEqual(out2, pm.Ack(version=3, value="w2-a1"))
        self.assertEqual(w2.callbacks_invoked, 1)

        for variant in fs.crash_variants():
            head, head_db = pm.assert_snapshot_store_invariants(variant, acked_versions={2, 3})
            self.assertEqual(head, 3)
            self.assertEqual(head_db["counter"], 2)

    def test_post_link_sync_dir_failure_returns_outcome_unknown_and_preserves_all_files(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs, initial_counter=0)

        w = pm.SnapshotCounterWriter(fs, "writer-u", delta=1)
        _step_until(w, "sync_commit_dir")
        fs.add_fault(pm.FaultRule(op="sync_dir", path_contains="/commits", kind="io_error", errno="EIO"))
        out = w.run()

        self.assertIsInstance(out, pm.OutcomeUnknown)
        assert isinstance(out, pm.OutcomeUnknown)
        self.assertEqual(out.attempt_id, "writer-u-a1")
        self.assertEqual(out.version, 2)
        # ALL files MUST be preserved!
        self.assertTrue(fs.is_file("/store/commits/000000000002.json"))
        self.assertTrue(fs.is_file("/store/commits/.tmp-writer-u-a1.json"))
        self.assertTrue(fs.is_file("/store/snapshots/000000000002-writer-u-a1.sqlite"))

    def test_eopnotsupp_on_link_cleans_staging_files(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs, initial_counter=0)
        fs.add_fault(
            pm.FaultRule(
                op="link",
                path_contains="commits/000000000002.json",
                kind="eopnotsupp",
                remaining=1,
            )
        )
        out = pm.SnapshotCounterWriter(fs, "w-eop", delta=1).run()
        self.assertIsInstance(out, pm.ErrorOutcome)
        assert isinstance(out, pm.ErrorOutcome)
        self.assertEqual(out.error_code, "IO_ERROR")
        self.assertFalse(fs.is_file("/store/commits/000000000002.json"))
        self.assertFalse(fs.is_file("/store/commits/.tmp-w-eop-a1.json"))
        self.assertFalse(fs.is_file("/store/snapshots/000000000002-w-eop-a1.sqlite"))

    def test_base_copy_corruption_detection_c5_before_callback(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs, initial_counter=5)

        # Silently corrupt gen-1 snapshot bytes without updating manifest sha256.
        snap_path = "/store/snapshots/000000000001-init.sqlite"
        orig = bytearray(fs.read_file(snap_path))
        orig[-1] ^= 0x01
        fs.write_file(snap_path, bytes(orig), excl=False)
        fs.sync_file(snap_path)

        w = pm.SnapshotCounterWriter(fs, "writer-c5", delta=1)
        out = w.run()
        self.assertIsInstance(out, pm.ErrorOutcome)
        assert isinstance(out, pm.ErrorOutcome)
        self.assertEqual(out.error_code, "CORRUPT_STORE")
        self.assertEqual(w.callbacks_invoked, 0)

    def test_negative_counterexample_naive_rollback_and_retry_yields_counter_3(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs, initial_counter=0)

        w_a = pm.SnapshotCounterWriter(
            fs,
            "writer-A",
            delta=1,
            bug_mode=pm.SnapshotFaultMode(naive_unlink_and_retry_if_head_advanced=True),
        )
        w_b = pm.SnapshotCounterWriter(fs, "writer-B", delta=1)

        _step_until(w_a, "sync_commit_dir")
        self.assertEqual(w_b.run(), pm.Ack(version=3, value="writer-B-a1"))
        out_a = w_a.run()
        self.assertEqual(out_a, pm.Ack(version=4, value="writer-A-a2"))

        # Buggy rollback double-applied A's increment (counter == 3!) AND punched a gap at gen 2!
        head, _ = pm.resolve_head(fs)
        self.assertEqual(head, 4)
        _, head_db = pm.verify_snapshot_entry(fs, "/store", 4)
        self.assertEqual(head_db["counter"], 3)
        with self.assertRaisesRegex(AssertionError, "Gap-free receipt invariant violated"):
            pm.assert_snapshot_store_invariants(fs)


# ---------------------------------------------------------------------------
# Model 3 — inbox/ Coalescing & Durable Cleanup (C1)
# ---------------------------------------------------------------------------


class TestModel3InboxCoalescing(unittest.TestCase):
    def test_all_crash_cuts_across_drain_and_prune_guarantee_exact_once(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs)
        pm.produce_inbox_envelope(fs, "env-1")
        pm.produce_inbox_envelope(fs, "env-2")
        expected = {"env-1", "env-2"}

        drainer = pm.InboxDrainerSession(fs, "drainer-1")
        cut_names: list[str] = []
        while not drainer.done:
            cut_names.append(drainer.next_step_name)
            drainer.step()
            # Explore EVERY power-loss crash variant after EVERY single step!
            variants_checked = pm.assert_inbox_exactly_once_across_crashes(fs, expected)
            self.assertGreaterEqual(variants_checked, 1)

        self.assertEqual(
            cut_names,
            ["scan", "stage_commit", "link_commit", "sync_commit_dir", "post_unlink_inbox", "post_sync_inbox"],
        )
        self.assertIsInstance(drainer.outcome, pm.Ack)
        self.assertEqual(pm.list_pending_envelopes(fs), [])

        # Now test InboxPrunerSession across every step too.
        pruner = pm.InboxPrunerSession(fs, "pruner-1", ["env-1", "env-2"])
        while not pruner.done:
            pruner.step()
            pm.assert_inbox_exactly_once_across_crashes(fs, expected)

        self.assertIsInstance(pruner.outcome, pm.Ack)
        _, head_db = pm.assert_snapshot_store_invariants(fs)
        self.assertEqual(head_db["applied_events"], ["env-1", "env-2"])
        self.assertEqual(head_db["fsqlite_inbox_applied"], [])

    def test_fast_path_unlink_and_unsynced_inbox_prune_cuts_preserve_exact_once(self) -> None:
        # 1. Fast-path idempotent unlink when D1 pauses right after link_commit (unsynced!).
        fs1 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs1)
        pm.produce_inbox_envelope(fs1, "e-fast")

        d1 = pm.InboxDrainerSession(fs1, "d1")
        _step_until(d1, "sync_commit_dir")

        d2 = pm.InboxDrainerSession(fs1, "d2")
        fast_steps: list[str] = []
        while not d2.done:
            fast_steps.append(d2.next_step_name)
            d2.step()
            pm.assert_inbox_exactly_once_across_crashes(fs1, {"e-fast"})
        self.assertEqual(
            fast_steps, ["scan", "fast_sync_commits", "fast_unlink_inbox", "fast_sync_inbox"]
        )

        # 2. Hardened pruner encountering an unsynced inbox unlink MUST sync inbox/ before pruning!
        fs2 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs2)
        pm.produce_inbox_envelope(fs2, "e-prune")

        d3 = pm.InboxDrainerSession(fs2, "d3")
        _step_until(d3, "post_sync_inbox")  # unlink(inbox/e-prune.json) is live but UNSYNCED!
        self.assertFalse(fs2.is_file("/store/inbox/e-prune.json"))

        pruner = pm.InboxPrunerSession(fs2, "pruner-safe", ["e-prune"])
        prune_steps: list[str] = []
        while not pruner.done:
            prune_steps.append(pruner.next_step_name)
            pruner.step()
            pm.assert_inbox_exactly_once_across_crashes(fs2, {"e-prune"})
        self.assertEqual(prune_steps, ["check_absence", "sync_inbox_absence", "commit_prune"])

    def test_concurrent_drainers_and_sync_failure_preserve_inbox(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs)
        pm.produce_inbox_envelope(fs, "e1")
        pm.produce_inbox_envelope(fs, "e2")

        d_a = pm.InboxDrainerSession(fs, "dA")
        d_b = pm.InboxDrainerSession(fs, "dB")
        _step_until(d_a, "link_commit")
        _step_until(d_b, "link_commit")

        # d_b wins gen 2; d_a loses CAS race, preserves inbox files, retries via fast-path.
        self.assertIsInstance(d_b.run(), pm.Ack)
        self.assertIsInstance(d_a.run(), pm.Ack)
        pm.assert_inbox_exactly_once_across_crashes(fs, {"e1", "e2"})

        # Post-link sync_dir(commits/) failure preserves ALL inbox files!
        pm.produce_inbox_envelope(fs, "e3")
        d_fail = pm.InboxDrainerSession(fs, "dFail")
        _step_until(d_fail, "sync_commit_dir")
        fs.add_fault(pm.FaultRule(op="sync_dir", path_contains="/commits", kind="io_error", errno="EIO"))
        out = d_fail.run()
        self.assertIsInstance(out, pm.OutcomeUnknown)
        self.assertTrue(fs.is_file("/store/inbox/e3.json"))
        pm.assert_inbox_exactly_once_across_crashes(fs, {"e1", "e2", "e3"})

    def test_negative_counterexamples_inbox_fault_modes(self) -> None:
        # 1. skip_sync_commits_before_post_unlink -> loses acknowledged envelope on crash!
        fs1 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs1)
        pm.produce_inbox_envelope(fs1, "e-lost-1")
        d_bug1 = pm.InboxDrainerSession(
            fs1,
            "d-bug1",
            bug_mode=pm.InboxFaultMode(skip_sync_commits_before_post_unlink=True),
        )
        self.assertIsInstance(d_bug1.run(), pm.Ack)
        with self.assertRaisesRegex(AssertionError, "Inbox lost or unexpected event"):
            pm.assert_inbox_exactly_once_across_crashes(fs1, {"e-lost-1"})

        # 2. skip_sync_commits_before_fast_unlink -> fast-path drainer loses envelope on crash!
        fs2 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs2)
        pm.produce_inbox_envelope(fs2, "e-lost-2")
        d_pause = pm.InboxDrainerSession(fs2, "d-pause")
        _step_until(d_pause, "sync_commit_dir")  # commits/000000000002.json is UNSYNCED!
        d_bug2 = pm.InboxDrainerSession(
            fs2,
            "d-bug2",
            bug_mode=pm.InboxFaultMode(skip_sync_commits_before_fast_unlink=True),
        )
        self.assertIsInstance(d_bug2.run(), pm.Ack)
        with self.assertRaisesRegex(AssertionError, "Inbox lost or unexpected event"):
            pm.assert_inbox_exactly_once_across_crashes(fs2, {"e-lost-2"})

        # 3. skip_sync_inbox_before_prune -> premature pruning double-applies envelope after crash!
        fs3 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs3)
        pm.produce_inbox_envelope(fs3, "e-dup")
        d_u = pm.InboxDrainerSession(fs3, "d-u")
        _step_until(d_u, "post_sync_inbox")  # unlink(inbox/e-dup.json) is UNSYNCED!
        p_bug = pm.InboxPrunerSession(
            fs3,
            "p-bug",
            ["e-dup"],
            bug_mode=pm.InboxFaultMode(skip_sync_inbox_before_prune=True),
        )
        self.assertIsInstance(p_bug.run(), pm.Ack)
        with self.assertRaisesRegex(AssertionError, "Inbox double-applied event after crash"):
            pm.assert_inbox_exactly_once_across_crashes(fs3, {"e-dup"})

        # 4. E5 negative counterexample: skip_fast_path_snapshot_checksum_verify trusts tampered
        #    same-length fsqlite_inbox_applied and permanently deletes pending inbox/env-B.json!
        fs4 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs4)
        pm.produce_inbox_envelope(fs4, "env-A")
        self.assertIsInstance(pm.InboxDrainerSession(fs4, "d-init").run(), pm.Ack)
        pm.produce_inbox_envelope(fs4, "env-B")
        m2 = fs4.read_json("/store/commits/000000000002.json")
        snap_path = f"/store/snapshots/{m2['snapshot']}"
        orig_raw = fs4.read_file(snap_path)
        tampered = orig_raw.replace(b'"env-A"', b'"env-B"')
        self.assertEqual(len(tampered), len(orig_raw))
        fs4.write_file(snap_path, tampered, excl=False, actor="tamper")
        fs4.sync_file(snap_path, actor="tamper")
        d_bug_e5 = pm.InboxDrainerSession(
            fs4,
            "d-bug-e5",
            bug_mode=pm.InboxFaultMode(skip_fast_path_snapshot_checksum_verify=True),
        )
        self.assertIsInstance(d_bug_e5.run(), pm.Ack)
        # Buggy fast-path deleted pending env-B.json without ever applying it!
        self.assertFalse(fs4.is_file("/store/inbox/env-B.json"))

    def test_e5_fast_path_verifies_snapshot_length_and_sha256_before_unlink(self) -> None:
        # Setup: gen 2 applied "env-A"; "env-B" (same byte length) is pending in inbox/.
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs)
        pm.produce_inbox_envelope(fs, "env-A")
        self.assertIsInstance(pm.InboxDrainerSession(fs, "d-init").run(), pm.Ack)
        pm.produce_inbox_envelope(fs, "env-B")

        m2 = fs.read_json("/store/commits/000000000002.json")
        snap_path = f"/store/snapshots/{m2['snapshot']}"
        orig_raw = fs.read_file(snap_path)

        # Case 1: Same-length tamper replacing "env-A" with "env-B" (passes quick_check + byte length,
        # breaks SHA-256 against commits/000000000002.json) -> CorruptStoreError, inbox/ intact!
        fs_same_len = fs.clone()
        tampered_same = orig_raw.replace(b'"env-A"', b'"env-B"')
        self.assertEqual(len(tampered_same), m2["bytes"])
        self.assertNotEqual(pm.sha256_hex(tampered_same), m2["sha256"])
        fs_same_len.write_file(snap_path, tampered_same, excl=False, actor="tamper")
        fs_same_len.sync_file(snap_path, actor="tamper")

        out_same = pm.InboxDrainerSession(fs_same_len, "d-e5-sha").run()
        self.assertIsInstance(out_same, pm.ErrorOutcome)
        assert isinstance(out_same, pm.ErrorOutcome)
        self.assertEqual(out_same.error_code, "CORRUPT_STORE")
        self.assertTrue(fs_same_len.is_file("/store/inbox/env-B.json"))

        # Case 2: Length-altered tamper -> CorruptStoreError, inbox/ intact!
        fs_diff_len = fs.clone()
        tampered_len = orig_raw.replace(b'"env-A"', b'"env-B"') + b" "
        self.assertNotEqual(len(tampered_len), m2["bytes"])
        fs_diff_len.write_file(snap_path, tampered_len, excl=False, actor="tamper")
        fs_diff_len.sync_file(snap_path, actor="tamper")

        out_len = pm.InboxDrainerSession(fs_diff_len, "d-e5-len").run()
        self.assertIsInstance(out_len, pm.ErrorOutcome)
        assert isinstance(out_len, pm.ErrorOutcome)
        self.assertEqual(out_len.error_code, "CORRUPT_STORE")
        self.assertTrue(fs_diff_len.is_file("/store/inbox/env-B.json"))


# ---------------------------------------------------------------------------
# Model 4 — Advisory DirLock (A4, B3, C10, D5)
# ---------------------------------------------------------------------------


class TestModel4DirLock(unittest.TestCase):
    def test_atomic_non_empty_dir_rename_heartbeat_and_release_across_crashes(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        procs = pm.ProcessTable()
        p1 = _make_proc(pid=1001)
        procs.register(p1)

        lock = pm.DirLockSession(fs, procs, p1, token="tok-1")
        while not lock.done:
            lock.step()
            for variant in fs.crash_variants():
                pm.assert_dirlock_invariants(variant, require_non_empty_if_present=True)

        self.assertTrue(lock.held)
        self.assertEqual(pm.current_lock_owner_token(fs), "tok-1")

        # Heartbeat advances mtime_ms.
        t0 = fs.stat_mtime_ms(lock.lock_owner)
        fs.advance_clock(5_000)
        self.assertTrue(lock.heartbeat())
        self.assertEqual(fs.stat_mtime_ms(lock.lock_owner), t0 + 5_000)

        # Token-scoped release removes lock cleanly and durably across crashes.
        lock.release()
        self.assertFalse(lock.held)
        self.assertIsNone(pm.current_lock_owner_token(fs))
        for variant in fs.crash_variants():
            self.assertIsNone(pm.current_lock_owner_token(variant))

    def test_a4_delayed_second_reclaimer_does_not_steal_fresh_owner(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        procs = pm.ProcessTable()
        p0, p1, p2 = _make_proc(pid=10), _make_proc(pid=11), _make_proc(pid=12)
        procs.register(p0)
        procs.register(p1)
        procs.register(p2)

        owner0 = pm.DirLockSession(fs, procs, p0, token="tok-0")
        self.assertIsInstance(owner0.run(), pm.Ack)
        procs.kill(p0)  # Owner 0 dies!

        rec1 = pm.DirLockSession(fs, procs, p1, token="tok-1", max_attempts=3)
        rec2 = pm.DirLockSession(fs, procs, p2, token="tok-2", max_attempts=3)

        # Both reclaimers observe tok-0 as stale and queue up to reclaim!
        _step_until(rec1, "reclaim")
        _step_until(rec2, "reclaim")

        # Reclaimer 1 finishes reclaiming and acquires fresh lock with tok-1.
        self.assertEqual(rec1.run(), pm.Ack(value="tok-1"))
        self.assertTrue(rec1.held)
        self.assertEqual(pm.current_lock_owner_token(fs), "tok-1")

        # Delayed Reclaimer 2 now executes token-scoped reclaim(tok-0) -> MUST NOT disturb tok-1!
        out2 = rec2.run()
        self.assertIsInstance(out2, pm.ErrorOutcome)
        assert isinstance(out2, pm.ErrorOutcome)
        self.assertEqual(out2.error_code, "LOCK_TIMEOUT")
        self.assertFalse(rec2.held)
        self.assertEqual(pm.current_lock_owner_token(fs), "tok-1")
        pm.assert_dirlock_invariants(fs, require_non_empty_if_present=True)

    def test_c10_post_rename_sync_failure_and_lost_rename_reply_reconcile_token_scoped(self) -> None:
        # 1. Post-rename sync_dir(locks/) failure -> token-scoped release frees lock immediately!
        fs = pm.CrashableFS(local_locks=False)
        procs = pm.ProcessTable()
        p1, p2 = _make_proc(pid=21), _make_proc(pid=22)
        procs.register(p1)
        procs.register(p2)

        l1 = pm.DirLockSession(fs, procs, p1, token="tok-a")
        _step_until(l1, "sync_locks_dir")
        fs.add_fault(pm.FaultRule(op="sync_dir", path_contains="/locks", kind="io_error", errno="EIO"))
        out1 = l1.run()
        self.assertIsInstance(out1, pm.ErrorOutcome)
        assert isinstance(out1, pm.ErrorOutcome)
        self.assertEqual(out1.error_code, "IO_ERROR")
        self.assertFalse(l1.held)
        self.assertIsNone(pm.current_lock_owner_token(fs))

        # Live Owner B immediately acquires without waiting for TTL!
        l2 = pm.DirLockSession(fs, procs, p2, token="tok-b")
        self.assertEqual(l2.run(), pm.Ack(value="tok-b"))
        l2.release()

        # 2. Lost rename reply (rename actually succeeded on server, returned EIO) -> token-scoped release!
        fs.add_fault(
            pm.FaultRule(
                op="rename", path_contains="gc.lock", kind="lost_reply_io", errno="EIO", remaining=1
            )
        )
        l3 = pm.DirLockSession(fs, procs, p1, token="tok-c")
        out3 = l3.run()
        self.assertIsInstance(out3, pm.ErrorOutcome)
        self.assertFalse(l3.held)
        self.assertIsNone(pm.current_lock_owner_token(fs))
        self.assertEqual(pm.DirLockSession(fs, procs, p2, token="tok-d").run(), pm.Ack(value="tok-d"))

    def test_b3_local_locks_false_shared_hostname_different_boot_id_non_stealing(self) -> None:
        # Shared mount (local_locks=False): same hostname + different boot_id MUST NOT steal before TTL!
        fs = pm.CrashableFS(local_locks=False)
        procs = pm.ProcessTable()
        p_a = _make_proc(host="shared-pod", boot_id="boot-A", pid=1, pid_start=100)
        p_b = _make_proc(host="shared-pod", boot_id="boot-B", pid=1, pid_start=200)
        procs.register(p_a)
        procs.register(p_b)

        l_a = pm.DirLockSession(fs, procs, p_a, token="tok-a", ttl_ms=60_000)
        self.assertEqual(l_a.run(), pm.Ack(value="tok-a"))

        # At exact TTL boundary (elapsed == ttl_ms), NOT stale (strict `>`).
        fs.advance_clock(60_000)
        out_b_early = pm.DirLockSession(fs, procs, p_b, token="tok-b", max_attempts=2).run()
        self.assertIsInstance(out_b_early, pm.ErrorOutcome)
        assert isinstance(out_b_early, pm.ErrorOutcome)
        self.assertEqual(out_b_early.error_code, "LOCK_TIMEOUT")
        self.assertEqual(pm.current_lock_owner_token(fs), "tok-a")

        # 1 ms past TTL (elapsed > ttl_ms) -> stale, reclaim succeeds!
        fs.advance_clock(1)
        out_b_after = pm.DirLockSession(fs, procs, p_b, token="tok-b2", max_attempts=3).run()
        self.assertEqual(out_b_after, pm.Ack(value="tok-b2"))
        self.assertEqual(pm.current_lock_owner_token(fs), "tok-b2")

        # Contrast: on local_locks=True, same host + different boot_id IS valid reboot proof!
        fs_local = pm.CrashableFS(local_locks=True)
        l_local_a = pm.DirLockSession(fs_local, procs, p_a, token="tok-la", ttl_ms=60_000)
        self.assertEqual(l_local_a.run(), pm.Ack(value="tok-la"))
        out_local_b = pm.DirLockSession(fs_local, procs, p_b, token="tok-lb", max_attempts=3).run()
        self.assertEqual(out_local_b, pm.Ack(value="tok-lb"))

        # Same host + same boot_id + same pid_ns: recycled pid_start (same unit) IS stale;
        # incomparable pid_start_unit is NOT falsely treated as stale!
        fs_rec = pm.CrashableFS(local_locks=True)
        procs_rec = pm.ProcessTable()
        p_old = _make_proc(host="box", boot_id="b1", pid_ns="10", pid=77, pid_start=111, pid_start_unit="linux_jiffies")
        p_new = _make_proc(host="box", boot_id="b1", pid_ns="10", pid=77, pid_start=222, pid_start_unit="linux_jiffies")
        p_obs = _make_proc(host="box", boot_id="b1", pid_ns="10", pid=88, pid_start=333, pid_start_unit="linux_jiffies")
        procs_rec.register(p_old)
        procs_rec.register(p_obs)
        l_old = pm.DirLockSession(fs_rec, procs_rec, p_old, token="tok-old", ttl_ms=60_000)
        l_old.run()
        # PID 77 recycled with different pid_start (same unit) -> stale!
        procs_rec.register(p_new)
        owner_doc = fs_rec.read_json(l_old.lock_owner)
        self.assertTrue(pm.is_lock_owner_stale(fs_rec, procs_rec, p_obs, owner_doc, l_old.lock_owner))
        # Different unit -> incomparable, MUST NOT treat as recycled!
        p_diff_unit = _make_proc(host="box", boot_id="b1", pid_ns="10", pid=77, pid_start=999, pid_start_unit="darwin_epoch_us")
        procs_rec.register(p_diff_unit)
        self.assertFalse(pm.is_lock_owner_stale(fs_rec, procs_rec, p_obs, owner_doc, l_old.lock_owner))

    def test_d5_quiescent_only_abandoned_lock_staging_cleanup(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs)
        procs = pm.ProcessTable()
        p_gc = _make_proc(pid=99)
        procs.register(p_gc)

        # Simulate a crashed process leaving locks/.tmp-abandoned/owner-abandoned.json.
        crashed_lock = pm.DirLockSession(fs, procs, _make_proc(pid=98), token="abandoned")
        _step_until(crashed_lock, "publish_rename")
        fs.sync_dir("/store/locks")
        self.assertTrue(fs.is_dir("/store/locks/.tmp-abandoned"))

        # 1. Non-quiescent destructive GC refuses and preserves staging dir.
        out_non_q = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=False, quiescent=False)
        self.assertEqual(
            out_non_q,
            pm.ErrorOutcome("QUIESCENCE_REQUIRED", "QuiescenceRequiredError", "Destructive gc requires quiescent=True"),
        )
        self.assertTrue(fs.is_dir("/store/locks/.tmp-abandoned"))

        # 2. Dry-run reports abandoned staging dir without deleting it.
        out_dry = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=True, quiescent=False)
        self.assertIsInstance(out_dry, pm.Ack)
        assert isinstance(out_dry, pm.Ack)
        self.assertEqual(out_dry.value["abandoned_lock_tmps"], [".tmp-abandoned"])
        self.assertTrue(fs.is_dir("/store/locks/.tmp-abandoned"))

        # 3. Quiescent GC removes abandoned staging dir safely and durably!
        out_q = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=False, quiescent=True)
        self.assertIsInstance(out_q, pm.Ack)
        assert isinstance(out_q, pm.Ack)
        self.assertEqual(out_q.value["cleaned_lock_tmps"], [".tmp-abandoned"])
        for variant in fs.crash_variants():
            self.assertFalse(variant.is_dir("/store/locks/.tmp-abandoned"))

    def test_negative_counterexamples_dirlock_fault_modes(self) -> None:
        # 1. path_based_rename_reclaim -> delayed reclaimer steals live Owner 1's lock!
        fs1 = pm.CrashableFS(local_locks=True)
        procs1 = pm.ProcessTable()
        p0, p1, p2 = _make_proc(pid=1), _make_proc(pid=2), _make_proc(pid=3)
        for p in (p0, p1, p2):
            procs1.register(p)
        pm.DirLockSession(fs1, procs1, p0, token="tok-0").run()
        procs1.kill(p0)
        rec1 = pm.DirLockSession(fs1, procs1, p1, token="tok-1")
        rec2_buggy = pm.DirLockSession(
            fs1,
            procs1,
            p2,
            token="tok-2",
            bug_mode=pm.DirLockFaultMode(path_based_rename_reclaim=True),
        )
        _step_until(rec1, "reclaim")
        _step_until(rec2_buggy, "reclaim")
        self.assertEqual(rec1.run(), pm.Ack(value="tok-1"))
        self.assertEqual(rec2_buggy.run(), pm.Ack(value="tok-2"))
        # Mutual exclusion broken: BOTH rec1 and rec2_buggy believe they hold the lock!
        self.assertTrue(rec1.held and rec2_buggy.held)
        self.assertEqual(pm.current_lock_owner_token(fs1), "tok-2")

        # 2. skip_post_rename_sync_reconcile -> leaked lock blocks live contender after IoError!
        fs2 = pm.CrashableFS(local_locks=False)
        procs2 = pm.ProcessTable()
        procs2.register(p1)
        procs2.register(p2)
        l_bug = pm.DirLockSession(
            fs2,
            procs2,
            p1,
            token="tok-leak",
            bug_mode=pm.DirLockFaultMode(skip_post_rename_sync_reconcile=True),
        )
        _step_until(l_bug, "sync_locks_dir")
        fs2.add_fault(pm.FaultRule(op="sync_dir", path_contains="/locks", kind="io_error", errno="EIO"))
        self.assertIsInstance(l_bug.run(), pm.ErrorOutcome)
        self.assertFalse(l_bug.held)
        # Lock leaked on disk -> Owner 2 hits LOCK_TIMEOUT!
        self.assertEqual(pm.current_lock_owner_token(fs2), "tok-leak")
        out_blocked = pm.DirLockSession(fs2, procs2, p2, token="tok-waiter", max_attempts=2).run()
        self.assertIsInstance(out_blocked, pm.ErrorOutcome)
        assert isinstance(out_blocked, pm.ErrorOutcome)
        self.assertEqual(out_blocked.error_code, "LOCK_TIMEOUT")

        # 3. trust_boot_id_on_shared_mount -> steals live lock on local_locks=False!
        fs3 = pm.CrashableFS(local_locks=False)
        procs3 = pm.ProcessTable()
        pa = _make_proc(host="same-host", boot_id="boot-1", pid=10)
        pb = _make_proc(host="same-host", boot_id="boot-2", pid=10)
        procs3.register(pa)
        procs3.register(pb)
        la = pm.DirLockSession(fs3, procs3, pa, token="tok-live", ttl_ms=60_000)
        la.run()
        lb_bug = pm.DirLockSession(
            fs3,
            procs3,
            pb,
            token="tok-thief",
            bug_mode=pm.DirLockFaultMode(trust_boot_id_on_shared_mount=True),
        )
        self.assertEqual(lb_bug.run(), pm.Ack(value="tok-thief"))
        self.assertTrue(la.held and lb_bug.held)

        # 4. skip_tmp_dir_sync -> post-crash empty lock directory!
        fs4 = pm.CrashableFS(local_locks=True)
        procs4 = pm.ProcessTable()
        procs4.register(p1)
        l_nosync = pm.DirLockSession(
            fs4,
            procs4,
            p1,
            token="tok-empty",
            bug_mode=pm.DirLockFaultMode(skip_tmp_dir_sync=True),
        )
        self.assertEqual(l_nosync.run(), pm.Ack(value="tok-empty"))
        empty_detected = False
        for variant in fs4.crash_variants():
            try:
                pm.assert_dirlock_invariants(variant, require_non_empty_if_present=True)
            except AssertionError as exc:
                self.assertIn("is empty", str(exc))
                empty_detected = True
        self.assertTrue(empty_detected, "Expected skip_tmp_dir_sync to yield an empty lock dir after crash")


# ---------------------------------------------------------------------------
# Model 5 — CasBlobs Dual-Path Durability & Quiescent GC (A5, A6, C2, C5)
# ---------------------------------------------------------------------------


class TestModel5CasBlobsAndGC(unittest.TestCase):
    def test_a5_dual_path_eexist_durability_zero_dangling_pointers_across_crashes(self) -> None:
        fs = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs, blobs_mode="cas")
        payload = b"fsqlite-f2-cas-payload-dual-path"
        digest = pm.sha256_hex(payload)

        w1 = pm.CasBlobWriterSession(fs, "w1", payload)
        w2 = pm.CasBlobWriterSession(fs, "w2", payload)

        # W1 creates shard dir (unsynced in blobs/cas) and links H (unsynced in shard),
        # then PAUSES right before sync_shard_dir!
        _step_until(w1, "sync_shard_dir")
        self.assertTrue(fs.is_file(w1.blob_path))

        # W2 writes identical blob, hits EEXIST, verifies SHA-256, syncs file + shard + cas,
        # and commits SQLite pointer (gen 2) BEFORE W1 resumes!
        out_w2 = w2.run()
        self.assertEqual(out_w2, pm.Ack(version=2, value=digest))
        self.assertTrue(w2._dedup_hit)

        # Explore ALL power-loss crash variants -> ZERO dangling pointers!
        checked = pm.assert_cas_pointers_durable_across_crashes(
            fs, expected_blobs={digest: payload}
        )
        self.assertGreaterEqual(checked, 1)

        # W1 resuming afterwards also succeeds cleanly with zero dangling pointers.
        out_w1 = w1.run()
        self.assertEqual(out_w1, pm.Ack(version=3, value=digest))
        pm.assert_cas_pointers_durable_across_crashes(fs, expected_blobs={digest: payload})

    def test_corrupt_existing_cas_blob_on_eexist_fails_closed(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs, blobs_mode="cas")
        payload = b"valid-blob-bytes"
        digest = pm.sha256_hex(payload)
        shard_dir = f"/store/blobs/cas/{digest[:2]}"
        fs.ensure_dir(shard_dir)
        fs.write_file(f"{shard_dir}/{digest}", b"CORRUPTED-BYTES", excl=True)
        fs.sync_file(f"{shard_dir}/{digest}")
        fs.sync_dir(shard_dir)

        out = pm.CasBlobWriterSession(fs, "w-corrupt", payload).run()
        self.assertIsInstance(out, pm.ErrorOutcome)
        assert isinstance(out, pm.ErrorOutcome)
        self.assertEqual(out.error_code, "CORRUPT_STORE")
        # Head must remain at gen 1 (no dangling/corrupt pointer committed).
        head, _ = pm.resolve_head(fs)
        self.assertEqual(head, 1)

    def test_quiescent_gc_gating_protected_checksums_and_sweep(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs, blobs_mode="cas")
        procs = pm.ProcessTable()
        p_gc = _make_proc(pid=900)
        procs.register(p_gc)

        b1, b2, b3 = b"blob-one", b"blob-two", b"blob-three"
        h1, h2, h3 = pm.sha256_hex(b1), pm.sha256_hex(b2), pm.sha256_hex(b3)

        # Gen 2 references b1; Gen 3 references b2 (drops b1); Gen 4 references b2 + b3.
        self.assertEqual(pm.CasBlobWriterSession(fs, "w1", b1).run(), pm.Ack(version=2, value=h1))
        # Write b2 and b3 into CAS via CasBlobWriterSession, then commit gen 3 (b2 only) and gen 4 (b2, b3).
        for b in (b2, b3):
            h = pm.sha256_hex(b)
            sdir = f"/store/blobs/cas/{h[:2]}"
            fs.ensure_dir(sdir)
            fs.write_file(f"{sdir}/{h}", b, excl=True)
            fs.sync_file(f"{sdir}/{h}")
            fs.sync_dir(sdir)
        _commit_custom_snapshot(fs, actor="g3", blob_pointers=[h2])
        _commit_custom_snapshot(fs, actor="g4", blob_pointers=[h2, h3])
        # Leave an abandoned blobs/.tmp-leftover file too.
        fs.write_file("/store/blobs/.tmp-leftover", b"junk", excl=True)
        fs.sync_file("/store/blobs/.tmp-leftover")
        fs.sync_dir("/store/blobs")

        # 1. Invalid retain < 1 -> INVALID_ARGUMENT.
        bad_ret = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=True, retain=0)
        self.assertIsInstance(bad_ret, pm.ErrorOutcome)
        assert isinstance(bad_ret, pm.ErrorOutcome)
        self.assertEqual(bad_ret.error_code, "INVALID_ARGUMENT")

        # 2. Destructive without quiescent=True -> QUIESCENCE_REQUIRED, zero deletions.
        out_req = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=False, quiescent=False, retain=2)
        self.assertIsInstance(out_req, pm.ErrorOutcome)
        assert isinstance(out_req, pm.ErrorOutcome)
        self.assertEqual(out_req.error_code, "QUIESCENCE_REQUIRED")
        self.assertTrue(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))

        # 3. Dry-run reports exact reclaimable candidates without mutating store.
        out_dry = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=True, quiescent=False, retain=2)
        self.assertIsInstance(out_dry, pm.Ack)
        assert isinstance(out_dry, pm.Ack)
        self.assertEqual(len(out_dry.value["reclaim_snaps"]), 2)  # gens 1 and 2
        self.assertEqual(out_dry.value["reclaim_blobs"], [h1])
        self.assertTrue(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))

        # 4. Protected snapshot corruption fails closed BEFORE deleting anything (C5)!
        fs_corrupt = fs.clone()
        m3 = fs_corrupt.read_json("/store/commits/000000000003.json")
        fs_corrupt.write_file(f"/store/snapshots/{m3['snapshot']}", b"BROKEN-DB", excl=False)
        fs_corrupt.sync_file(f"/store/snapshots/{m3['snapshot']}")
        out_c5 = pm.run_quiescent_gc(fs_corrupt, procs, p_gc, dry_run=False, quiescent=True, retain=2)
        self.assertIsInstance(out_c5, pm.ErrorOutcome)
        assert isinstance(out_c5, pm.ErrorOutcome)
        self.assertEqual(out_c5.error_code, "CORRUPT_STORE")
        # Nothing deleted!
        self.assertTrue(fs_corrupt.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))
        self.assertTrue(fs_corrupt.is_file("/store/snapshots/000000000001-init.sqlite"))

        # 5. Invalid fsqlite_blob_refs registry_version in protected DB fails closed!
        fs_badreg = fs.clone()
        _commit_custom_snapshot(fs_badreg, actor="badreg", blob_pointers=[h2], blob_refs_valid=False)
        out_reg = pm.run_quiescent_gc(fs_badreg, procs, p_gc, dry_run=False, quiescent=True, retain=2)
        self.assertIsInstance(out_reg, pm.ErrorOutcome)
        assert isinstance(out_reg, pm.ErrorOutcome)
        self.assertEqual(out_reg.error_code, "CORRUPT_STORE")

        # 6. Clean quiescent sweep reclaims gens 1-2 snapshots, blob h1, and .tmp-leftover,
        #    while preserving permanent commits/1..4 receipts and live blobs h2 & h3!
        out_sweep = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=False, quiescent=True, retain=2)
        self.assertIsInstance(out_sweep, pm.Ack)
        assert isinstance(out_sweep, pm.Ack)
        self.assertEqual(len(out_sweep.value["reclaimed_snaps"]), 2)
        self.assertEqual(out_sweep.value["reclaimed_blobs"], [h1])
        self.assertFalse(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))
        self.assertFalse(fs.is_file("/store/blobs/.tmp-leftover"))
        pm.assert_cas_pointers_durable_across_crashes(
            fs,
            expected_blobs={h2: b2, h3: b3},
            allow_reclaimed_historical=True,
        )

    def test_negative_counterexamples_cas_and_gc_fault_modes(self) -> None:
        payload = b"cas-negative-proof-payload"
        digest = pm.sha256_hex(payload)

        # 1. skip_eexist_sync_shard_dir -> dangling CAS blob pointer after crash!
        fs1 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs1, blobs_mode="cas")
        w1 = pm.CasBlobWriterSession(fs1, "w1", payload)
        _step_until(w1, "sync_shard_dir")
        w2_bug1 = pm.CasBlobWriterSession(
            fs1, "w2", payload, bug_mode=pm.CasBlobFaultMode(skip_eexist_sync_shard_dir=True)
        )
        self.assertEqual(w2_bug1.run(), pm.Ack(version=2, value=digest))
        with self.assertRaisesRegex(AssertionError, "Dangling CAS blob pointer after crash"):
            pm.assert_cas_pointers_durable_across_crashes(fs1, expected_blobs={digest: payload})

        # 2. skip_eexist_sync_cas_dir -> dangling CAS blob pointer (missing shard dir) after crash!
        fs2 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs2, blobs_mode="cas")
        w1_2 = pm.CasBlobWriterSession(fs2, "w1", payload)
        _step_until(w1_2, "sync_shard_dir")
        w2_bug2 = pm.CasBlobWriterSession(
            fs2, "w2", payload, bug_mode=pm.CasBlobFaultMode(skip_eexist_sync_cas_dir=True)
        )
        self.assertEqual(w2_bug2.run(), pm.Ack(version=2, value=digest))
        with self.assertRaisesRegex(AssertionError, "Dangling CAS blob pointer after crash"):
            pm.assert_cas_pointers_durable_across_crashes(fs2, expected_blobs={digest: payload})

        # 3. skip_eexist_sync_file -> pre-existing unsynced blob bytes vanish on crash!
        fs3 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs3, blobs_mode="cas")
        shard_dir = f"/store/blobs/cas/{digest[:2]}"
        fs3.ensure_dir(shard_dir)
        fs3.write_file(f"{shard_dir}/{digest}", payload, excl=True)  # Deliberately NO sync_file!
        fs3.sync_dir(shard_dir)
        fs3.sync_dir("/store/blobs/cas")
        w2_bug3 = pm.CasBlobWriterSession(
            fs3, "w2", payload, bug_mode=pm.CasBlobFaultMode(skip_eexist_sync_file=True)
        )
        self.assertEqual(w2_bug3.run(), pm.Ack(version=2, value=digest))
        with self.assertRaisesRegex(AssertionError, "Corrupt CAS blob bytes after crash"):
            pm.assert_cas_pointers_durable_across_crashes(fs3, expected_blobs={digest: payload})

        # 4. GCFaultMode(skip_protected_checksum_check=True) -> deletes live blob when protected DB is corrupt!
        fs4 = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs4, blobs_mode="cas")
        procs4 = pm.ProcessTable()
        p_gc = _make_proc(pid=950)
        procs4.register(p_gc)
        self.assertEqual(pm.CasBlobWriterSession(fs4, "w1", payload).run(), pm.Ack(version=2, value=digest))
        _commit_custom_snapshot(fs4, actor="g3", blob_pointers=[])
        # Corrupt protected gen 2 (retain=2 protects gens 2 and 3; gen 2 is sole referrer to `digest`!).
        m2 = fs4.read_json("/store/commits/000000000002.json")
        fs4.write_file(f"/store/snapshots/{m2['snapshot']}", b"CORRUPT-BYTES", excl=False)
        fs4.sync_file(f"/store/snapshots/{m2['snapshot']}")
        out_bug_gc = pm.run_quiescent_gc(
            fs4,
            procs4,
            p_gc,
            dry_run=False,
            quiescent=True,
            retain=2,
            bug_mode=pm.GCFaultMode(skip_protected_checksum_check=True),
        )
        self.assertIsInstance(out_bug_gc, pm.Ack)
        # Buggy GC silently ignored corrupt gen 2 and deleted its live blob AND gen 1 snapshot!
        self.assertFalse(fs4.is_file(f"/store/blobs/cas/{digest[:2]}/{digest}"))
        self.assertFalse(fs4.is_file("/store/snapshots/000000000001-init.sqlite"))

        # 5. GCFaultMode(skip_head_sync_before_delete=True) -> deletes gen-1 snapshot while gen-2 commit unsynced!
        fs5 = pm.CrashableFS(local_locks=False)
        pm.bootstrap_snapshot_store(fs5, blobs_mode="none")
        procs5 = pm.ProcessTable()
        procs5.register(p_gc)
        _commit_custom_snapshot(fs5, actor="unsynced-head", sync_commits=False)
        out_bug_gc2 = pm.run_quiescent_gc(
            fs5,
            procs5,
            p_gc,
            dry_run=False,
            quiescent=True,
            retain=1,
            bug_mode=pm.GCFaultMode(skip_head_sync_before_delete=True),
        )
        self.assertIsInstance(out_bug_gc2, pm.Ack)
        # Crash dropping unsynced commits/000000000002.json leaves HEAD=1 with DELETED snapshot!
        broken_head_found = False
        for variant in fs5.crash_variants():
            try:
                pm.assert_snapshot_store_invariants(variant, allow_reclaimed_historical=True)
            except pm.CorruptStoreError as exc:
                self.assertIn("Missing snapshot payload", str(exc))
                broken_head_found = True
        self.assertTrue(
            broken_head_found,
            "Expected skip_head_sync_before_delete to leave HEAD=1 missing its snapshot after crash",
        )

        # 6. E4 negative counterexample: sweeping blobs BEFORE durably retiring excluded snapshots
        #    leaves a still-present snapshot referencing a deleted CAS blob on crash between phases!
        fs6 = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs6, blobs_mode="cas")
        procs6 = pm.ProcessTable()
        procs6.register(p_gc)
        b_old, b_live = b"blob-old-gen2", b"blob-live-gen3"
        h_old, h_live = pm.sha256_hex(b_old), pm.sha256_hex(b_live)
        self.assertEqual(pm.CasBlobWriterSession(fs6, "w1", b_old).run(), pm.Ack(version=2, value=h_old))
        sdir_live = f"/store/blobs/cas/{h_live[:2]}"
        fs6.ensure_dir(sdir_live)
        fs6.write_file(f"{sdir_live}/{h_live}", b_live, excl=True)
        fs6.sync_file(f"{sdir_live}/{h_live}")
        fs6.sync_dir(sdir_live)
        _commit_custom_snapshot(fs6, actor="g3", blob_pointers=[h_live])
        gc_rev = pm.QuiescentGCSession(
            fs6,
            procs6,
            p_gc,
            dry_run=False,
            quiescent=True,
            retain=1,
            bug_mode=pm.GCFaultMode(sweep_blobs_before_retiring_snapshots=True),
        )
        # Pause right after Phase 4 swept h_old BEFORE Phase 3 retired gen 2!
        _step_until(gc_rev, "phase3_retire_snapshots")
        self.assertFalse(fs6.is_file(f"/store/blobs/cas/{h_old[:2]}/{h_old}"))
        with self.assertRaisesRegex(AssertionError, "Dangling CAS blob pointer after crash"):
            pm.assert_cas_pointers_durable_across_crashes(
                fs6, expected_blobs={h_old: b_old, h_live: b_live}, allow_reclaimed_historical=True
            )

        # 7. E6 negative counterexample: ignoring read_latest freshness on unqualified shared mount
        #    with stale commits/ cache misclassifies commit 3 as orphan and deletes its snapshot + blob!
        fs7 = pm.CrashableFS(local_locks=False, coherent_mount_profile=False)
        pm.bootstrap_snapshot_store(fs7, blobs_mode="cas")
        procs7 = pm.ProcessTable()
        procs7.register(p_gc)
        self.assertEqual(pm.CasBlobWriterSession(fs7, "w1", b_old).run(), pm.Ack(version=2, value=h_old))
        self.assertEqual(pm.CasBlobWriterSession(fs7, "w2", b_live).run(), pm.Ack(version=3, value=h_live))
        m3_path = fs7.read_json("/store/commits/000000000003.json")["snapshot"]
        fs7.inject_stale_commits_cache(visible_max_version=2, stale_negative_versions={3})
        out_stale_bug = pm.run_quiescent_gc(
            fs7,
            procs7,
            p_gc,
            dry_run=False,
            quiescent=True,
            retain=1,
            bug_mode=pm.GCFaultMode(skip_read_latest_freshness_guard=True),
        )
        self.assertIsInstance(out_stale_bug, pm.Ack)
        # Buggy GC deleted committed HEAD 3's snapshot AND its unique live blob h_live!
        self.assertFalse(fs7.is_file(f"/store/snapshots/{m3_path}"))
        self.assertFalse(fs7.is_file(f"/store/blobs/cas/{h_live[:2]}/{h_live}"))

    def test_e4_unified_4phase_gc_crash_between_phase3_and_phase4_and_standalone_sweep(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs, blobs_mode="cas")
        procs = pm.ProcessTable()
        p_gc = _make_proc(pid=1501)
        procs.register(p_gc)

        b1, b2, b3, b_orphan = b"e4-blob-1", b"e4-blob-2", b"e4-blob-3", b"e4-blob-orphan"
        h1, h2, h3, h_orphan = (
            pm.sha256_hex(b1),
            pm.sha256_hex(b2),
            pm.sha256_hex(b3),
            pm.sha256_hex(b_orphan),
        )
        self.assertEqual(pm.CasBlobWriterSession(fs, "w1", b1).run(), pm.Ack(version=2, value=h1))
        for b in (b2, b3, b_orphan):
            h = pm.sha256_hex(b)
            sdir = f"/store/blobs/cas/{h[:2]}"
            fs.ensure_dir(sdir)
            fs.write_file(f"{sdir}/{h}", b, excl=True)
            fs.sync_file(f"{sdir}/{h}")
            fs.sync_dir(sdir)
        _commit_custom_snapshot(fs, actor="g3", blob_pointers=[h2])
        _commit_custom_snapshot(fs, actor="g4", blob_pointers=[h2, h3])

        # 1. Standalone blob sweep (retire_snapshots=False) MUST mark ALL still-present
        #    committed snapshots 1..H (preserving gen-2's h1 even when retain=1!), while
        #    sweeping genuinely unreferenced h_orphan.
        fs_standalone = fs.clone()
        out_standalone = pm.run_quiescent_gc(
            fs_standalone,
            procs,
            p_gc,
            dry_run=False,
            quiescent=True,
            retain=1,
            retire_snapshots=False,
        )
        self.assertIsInstance(out_standalone, pm.Ack)
        assert isinstance(out_standalone, pm.Ack)
        self.assertEqual(out_standalone.value["reclaimed_snaps"], [])
        self.assertEqual(out_standalone.value["reclaimed_blobs"], [h_orphan])
        self.assertTrue(fs_standalone.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))
        pm.assert_cas_pointers_durable_across_crashes(
            fs_standalone, expected_blobs={h1: b1, h2: b2, h3: b3}, allow_reclaimed_historical=False
        )

        # 2. Unified 4-phase GC paused strictly between Phase 3 (snapshot retirement) and Phase 4
        #    (blob sweep): EVERY crash variant passes validate --deep --blobs (zero dangling pointers)!
        gc_sess = pm.QuiescentGCSession(
            fs, procs, p_gc, dry_run=False, quiescent=True, retain=2, actor="gc-e4"
        )
        _step_until(gc_sess, "phase4_sweep_blobs")
        # Excluded snapshots gens 1 & 2 are ALREADY durably retired; h1 & h_orphan still exist until Phase 4.
        m2 = fs.read_json("/store/commits/000000000002.json")
        self.assertFalse(fs.is_file("/store/snapshots/000000000001-init.sqlite"))
        self.assertFalse(fs.is_file(f"/store/snapshots/{m2['snapshot']}"))
        self.assertTrue(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))
        # Crash RIGHT HERE (kill GC process between Phase 3 and Phase 4)!
        procs.kill(p_gc)
        pm.assert_cas_pointers_durable_across_crashes(
            fs, expected_blobs={h2: b2, h3: b3}, allow_reclaimed_historical=True
        )
        # Fresh GC after crash reclaims stale gc.lock, completes Phase 4 cleanly!
        for idx, crashed in enumerate(fs.crash_variants()):
            rec_procs = pm.ProcessTable()
            p_rec = _make_proc(pid=1550 + idx)
            rec_procs.register(p_rec)
            out_rec = pm.run_quiescent_gc(
                crashed, rec_procs, p_rec, dry_run=False, quiescent=True, retain=2
            )
            self.assertIsInstance(out_rec, pm.Ack, f"variant {idx} failed: {out_rec}")
            self.assertFalse(crashed.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))
            self.assertFalse(crashed.is_file(f"/store/blobs/cas/{h_orphan[:2]}/{h_orphan}"))
            pm.assert_cas_pointers_durable_across_crashes(
                crashed, expected_blobs={h2: b2, h3: b3}, allow_reclaimed_historical=True
            )

    def test_e8_retain_1_to_2_to_1_with_legally_reclaimed_historical_snapshot(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs, blobs_mode="cas")
        procs = pm.ProcessTable()
        p_gc = _make_proc(pid=1601)
        procs.register(p_gc)

        b1, b2 = b"e8-gen2-blob", b"e8-gen3-blob"
        h1, h2 = pm.sha256_hex(b1), pm.sha256_hex(b2)
        self.assertEqual(pm.CasBlobWriterSession(fs, "w1", b1).run(), pm.Ack(version=2, value=h1))
        sdir2 = f"/store/blobs/cas/{h2[:2]}"
        fs.ensure_dir(sdir2)
        fs.write_file(f"{sdir2}/{h2}", b2, excl=True)
        fs.sync_file(f"{sdir2}/{h2}")
        fs.sync_dir(sdir2)
        _commit_custom_snapshot(fs, actor="g3", blob_pointers=[h2])

        # Step 1: retain=1 at H=3 reclaims gens 1 and 2 + h1, keeping commits/1..3 and gen 3 + h2.
        out1 = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=False, quiescent=True, retain=1)
        self.assertIsInstance(out1, pm.Ack)
        assert isinstance(out1, pm.Ack)
        self.assertEqual(len(out1.value["reclaimed_snaps"]), 2)
        self.assertEqual(out1.value["reclaimed_blobs"], [h1])

        # Step 2: grow retain 1 -> 2 at fixed H=3 (gen 2 is legally reclaimed with intact receipt!).
        out2 = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=False, quiescent=True, retain=2)
        self.assertIsInstance(out2, pm.Ack)
        assert isinstance(out2, pm.Ack)
        self.assertEqual(out2.value["reclaimed_snaps"], [])
        self.assertEqual(out2.value["reclaimed_blobs"], [])

        # Step 3: shrink retain 2 -> 1 at fixed H=3 -> still clean!
        out3 = pm.run_quiescent_gc(fs, procs, p_gc, dry_run=False, quiescent=True, retain=1)
        self.assertIsInstance(out3, pm.Ack)

        # Contrast 1: Negative counterexample (old strict window requirement) fails retain 1 -> 2!
        out_bug = pm.run_quiescent_gc(
            fs,
            procs,
            p_gc,
            dry_run=False,
            quiescent=True,
            retain=2,
            bug_mode=pm.GCFaultMode(require_all_window_snapshots_present=True),
        )
        self.assertIsInstance(out_bug, pm.ErrorOutcome)
        assert isinstance(out_bug, pm.ErrorOutcome)
        self.assertEqual(out_bug.error_code, "CORRUPT_STORE")

        # Contrast 2: Missing HEAD H=3 is ALWAYS CORRUPT_STORE (never legally reclaimed)!
        fs_missing_head = fs.clone()
        m3 = fs_missing_head.read_json("/store/commits/000000000003.json")
        fs_missing_head.unlink(f"/store/snapshots/{m3['snapshot']}")
        fs_missing_head.sync_dir("/store/snapshots")
        out_no_head = pm.run_quiescent_gc(
            fs_missing_head, procs, p_gc, dry_run=False, quiescent=True, retain=1
        )
        self.assertIsInstance(out_no_head, pm.ErrorOutcome)
        assert isinstance(out_no_head, pm.ErrorOutcome)
        self.assertEqual(out_no_head.error_code, "CORRUPT_STORE")

        # Contrast 3: open_or_create() adoption at H=3 with legally reclaimed gen-1 snapshot succeeds!
        opts = pm.StoreOptions(engine="snapshot", durability="authoritative", blobs_mode="cas", schema_version=1)
        out_adopt = pm.InitSession(fs, procs, p_gc, "adopt-e8", opts, mode="open_or_create").run()
        self.assertIsInstance(out_adopt, pm.Ack)

    def test_e6_stale_cached_head_negative_lookup_and_receipt_gap_guards_on_gc(self) -> None:
        procs = pm.ProcessTable()
        p_gc = _make_proc(pid=1701)
        procs.register(p_gc)

        b2, b3 = b"e6-blob-gen2", b"e6-blob-gen3-unique"
        h2, h3 = pm.sha256_hex(b2), pm.sha256_hex(b3)

        def _build_shared_store(*, coherent: bool) -> tuple[pm.CrashableFS, str]:
            fs = pm.CrashableFS(local_locks=False, coherent_mount_profile=coherent)
            pm.bootstrap_snapshot_store(fs, blobs_mode="cas")
            self.assertEqual(pm.CasBlobWriterSession(fs, "w2", b2).run(), pm.Ack(version=2, value=h2))
            sdir3 = f"/store/blobs/cas/{h3[:2]}"
            fs.ensure_dir(sdir3)
            fs.write_file(f"{sdir3}/{h3}", b3, excl=True)
            fs.sync_file(f"{sdir3}/{h3}")
            fs.sync_dir(sdir3)
            _commit_custom_snapshot(fs, actor="g3", blob_pointers=[h3])
            snap3 = fs.read_json("/store/commits/000000000003.json")["snapshot"]
            return fs, snap3

        # 1. Qualified coherent mount with stale readdir(commits/) max=2 -> read_latest forward-probes
        #    commit 3, protects snap3 + unique blob h3, and cleanly reclaims gens 1-2 + h2!
        fs_coh, snap3 = _build_shared_store(coherent=True)
        fs_coh.inject_stale_commits_cache(visible_max_version=2, stale_negative_versions={3})
        out_coh = pm.run_quiescent_gc(fs_coh, procs, p_gc, dry_run=False, quiescent=True, retain=1)
        self.assertIsInstance(out_coh, pm.Ack)
        self.assertTrue(fs_coh.is_file(f"/store/snapshots/{snap3}"))
        self.assertTrue(fs_coh.is_file(f"/store/blobs/cas/{h3[:2]}/{h3}"))
        self.assertFalse(fs_coh.is_file(f"/store/blobs/cas/{h2[:2]}/{h2}"))

        # 2. Unqualified shared mount (coherent_mount_profile=False) -> fails closed with
        #    NON_LOCAL_MOUNT and ZERO deletions!
        fs_unqual, snap3_u = _build_shared_store(coherent=False)
        fs_unqual.inject_stale_commits_cache(visible_max_version=2, stale_negative_versions={3})
        out_unqual = pm.run_quiescent_gc(
            fs_unqual, procs, p_gc, dry_run=False, quiescent=True, retain=1
        )
        self.assertIsInstance(out_unqual, pm.ErrorOutcome)
        assert isinstance(out_unqual, pm.ErrorOutcome)
        self.assertEqual(out_unqual.error_code, "NON_LOCAL_MOUNT")
        self.assertTrue(fs_unqual.is_file(f"/store/snapshots/{snap3_u}"))
        self.assertTrue(fs_unqual.is_file(f"/store/blobs/cas/{h3[:2]}/{h3}"))
        self.assertTrue(fs_unqual.is_file(f"/store/blobs/cas/{h2[:2]}/{h2}"))

        # 3. Uncertain negative-lookup revalidation on H+1 -> fails closed with IO_ERROR and ZERO deletions!
        fs_unc, snap3_unc = _build_shared_store(coherent=True)
        fs_unc.inject_stale_commits_cache(visible_max_version=2, uncertain_lookup_versions={3})
        out_unc = pm.run_quiescent_gc(fs_unc, procs, p_gc, dry_run=False, quiescent=True, retain=1)
        self.assertIsInstance(out_unc, pm.ErrorOutcome)
        assert isinstance(out_unc, pm.ErrorOutcome)
        self.assertEqual(out_unc.error_code, "IO_ERROR")
        self.assertTrue(fs_unc.is_file(f"/store/snapshots/{snap3_unc}"))
        self.assertTrue(fs_unc.is_file(f"/store/blobs/cas/{h3[:2]}/{h3}"))
        self.assertTrue(fs_unc.is_file(f"/store/blobs/cas/{h2[:2]}/{h2}"))

        # 4. Incomplete receipt inventory (gap at commits/000000000002.json) -> fails closed
        #    with CORRUPT_STORE and ZERO deletions!
        fs_gap, snap3_gap = _build_shared_store(coherent=True)
        fs_gap.unlink("/store/commits/000000000002.json")
        fs_gap.sync_dir("/store/commits")
        out_gap = pm.run_quiescent_gc(fs_gap, procs, p_gc, dry_run=False, quiescent=True, retain=1)
        self.assertIsInstance(out_gap, pm.ErrorOutcome)
        assert isinstance(out_gap, pm.ErrorOutcome)
        self.assertEqual(out_gap.error_code, "CORRUPT_STORE")
        self.assertTrue(fs_gap.is_file("/store/snapshots/000000000001-init.sqlite"))
        self.assertTrue(fs_gap.is_file(f"/store/snapshots/{snap3_gap}"))
        self.assertTrue(fs_gap.is_file(f"/store/blobs/cas/{h2[:2]}/{h2}"))
        self.assertTrue(fs_gap.is_file(f"/store/blobs/cas/{h3[:2]}/{h3}"))

    def test_e7_unified_cli_gc_flag_matrix(self) -> None:
        fs = pm.CrashableFS(local_locks=True)
        pm.bootstrap_snapshot_store(fs, blobs_mode="cas")
        procs = pm.ProcessTable()
        p_gc = _make_proc(pid=1801)
        procs.register(p_gc)

        b1, b2 = b"e7-blob-1", b"e7-blob-2"
        h1, h2 = pm.sha256_hex(b1), pm.sha256_hex(b2)
        self.assertEqual(pm.CasBlobWriterSession(fs, "w1", b1).run(), pm.Ack(version=2, value=h1))
        sdir2 = f"/store/blobs/cas/{h2[:2]}"
        fs.ensure_dir(sdir2)
        fs.write_file(f"{sdir2}/{h2}", b2, excl=True)
        fs.sync_file(f"{sdir2}/{h2}")
        fs.sync_dir(sdir2)
        _commit_custom_snapshot(fs, actor="g3", blob_pointers=[h2])

        # Preview-only flag combinations MUST return Ack(dry_run=True) with ZERO deletions!
        for label, kwargs in (
            ("bare", {"apply": False, "dry_run": False, "quiescent": False}),
            ("--dry-run", {"apply": False, "dry_run": True, "quiescent": False}),
            ("--quiescent", {"apply": False, "dry_run": False, "quiescent": True}),
            ("--dry-run --quiescent", {"apply": False, "dry_run": True, "quiescent": True}),
        ):
            with self.subTest(mode=label):
                out = pm.cli_gc_run(fs, procs, p_gc, retain=1, **kwargs)
                self.assertIsInstance(out, pm.Ack)
                assert isinstance(out, pm.Ack)
                self.assertTrue(out.value["dry_run"])
                self.assertTrue(fs.is_file("/store/snapshots/000000000001-init.sqlite"))
                self.assertTrue(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))

        # --apply alone -> QUIESCENCE_REQUIRED, zero deletions!
        out_apply_only = pm.cli_gc_run(fs, procs, p_gc, apply=True, quiescent=False, retain=1)
        self.assertIsInstance(out_apply_only, pm.ErrorOutcome)
        assert isinstance(out_apply_only, pm.ErrorOutcome)
        self.assertEqual(out_apply_only.error_code, "QUIESCENCE_REQUIRED")
        self.assertTrue(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))

        # --dry-run --apply (with or without --quiescent) -> INVALID_ARGUMENT, zero deletions!
        for q in (False, True):
            out_conflict = pm.cli_gc_run(fs, procs, p_gc, apply=True, dry_run=True, quiescent=q, retain=1)
            self.assertIsInstance(out_conflict, pm.ErrorOutcome)
            assert isinstance(out_conflict, pm.ErrorOutcome)
            self.assertEqual(out_conflict.error_code, "INVALID_ARGUMENT")
            self.assertTrue(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))

        # --retain 0 -> INVALID_ARGUMENT, zero deletions!
        out_ret0 = pm.cli_gc_run(fs, procs, p_gc, apply=True, quiescent=True, retain=0)
        self.assertIsInstance(out_ret0, pm.ErrorOutcome)
        assert isinstance(out_ret0, pm.ErrorOutcome)
        self.assertEqual(out_ret0.error_code, "INVALID_ARGUMENT")

        # ONLY --apply --quiescent deletes!
        out_del = pm.cli_gc_run(fs, procs, p_gc, apply=True, quiescent=True, retain=1)
        self.assertIsInstance(out_del, pm.Ack)
        assert isinstance(out_del, pm.Ack)
        self.assertFalse(out_del.value["dry_run"])
        self.assertFalse(fs.is_file("/store/snapshots/000000000001-init.sqlite"))
        self.assertFalse(fs.is_file(f"/store/blobs/cas/{h1[:2]}/{h1}"))
        self.assertTrue(fs.is_file(f"/store/blobs/cas/{h2[:2]}/{h2}"))


if __name__ == "__main__":
    unittest.main()
