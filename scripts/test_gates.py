#!/usr/bin/env python3
"""Unit tests and negative probes for repository quality gates.

Covers:
1. `scripts/check_docs.py` positive validation and negative editorial/link/footer probes.
2. `Makefile` failure propagation across multi-command recipes (Review A finding A19)
   and `permission-bits` error handling.
"""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_docs  # noqa: E402

VALID_FOOTER = (
    "<!-- This document follows common-doc-guidelines.md.\n"
    "See github.com/jlevy/practical-prose and review guidelines before editing.\n"
    "-->\n"
)

OUTER_MAKE_VARS = (
    "MAKEFLAGS",
    "MFLAGS",
    "MAKELEVEL",
    "MAKEOVERRIDES",
    "GNUMAKEFLAGS",
)


def _write_text(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _write_executable(path: Path, content: str) -> Path:
    _write_text(path, content)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class CheckDocsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fsqlite-check-docs-")
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_doc(self, rel_path: str, content: str) -> Path:
        return _write_text(self.repo / rel_path, content)

    def test_valid_doc_passes(self) -> None:
        self._make_doc(
            "docs/target.md",
            f"# Target\n\nValid target document.\n\n{VALID_FOOTER}",
        )
        doc = self._make_doc(
            "README.md",
            (
                "# Example\n\n"
                "See [target](docs/target.md#target) and "
                "[upstream](https://example.com/docs).\n\n"
                f"{VALID_FOOTER}"
            ),
        )
        self.assertEqual(check_docs.check_file(doc, self.repo), [])

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = check_docs.main(self.repo)
        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("2 Markdown files", stdout.getvalue())

    def test_rejects_machine_local_users_path(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nPath: /Users/alice/foo/bar.txt\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("machine-local path" in err for err in errors), errors)

    def test_rejects_machine_local_home_path(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nPath: /home/bob/project\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("machine-local path" in err for err in errors), errors)

    def test_rejects_file_url(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nSee [local](file:///tmp/example.md).\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("machine-local path" in err for err in errors), errors)

    def test_rejects_broken_local_link(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nSee [missing](docs/does-not-exist.md).\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("broken local link" in err for err in errors), errors)

    def test_rejects_escaping_relative_link(self) -> None:
        _write_text(self.root / "outside.md", "# Outside\n")
        doc = self._make_doc(
            "docs/nested/guide.md",
            f"# Bad\n\nSee [escape](../../../outside.md).\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("link escapes repository" in err for err in errors), errors)

    def test_rejects_escaping_two_level_relative_link(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nSee [escape](../../outside.md).\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("link escapes repository" in err for err in errors), errors)

    def test_rejects_absolute_local_link(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nSee [abs](/etc/hosts).\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("absolute local path" in err for err in errors), errors)

    def test_rejects_em_dash_in_unmanaged_prose(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nThis sentence\u2014uses an em dash.\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("em dash or en dash" in err for err in errors), errors)

    def test_rejects_en_dash_in_unmanaged_prose(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bad\n\nPages 1\u20135 use an en dash.\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("em dash or en dash" in err for err in errors), errors)

    def test_allows_em_dash_inside_tbd_managed_block(self) -> None:
        doc = self._make_doc(
            "AGENTS.md",
            (
                "# Agents\n\n"
                "<!-- BEGIN TBD INTEGRATION v1 -->\n"
                "Managed tool prose \u2014 allowed here.\n"
                "<!-- END TBD INTEGRATION -->\n\n"
                "Maintained prose without dashes.\n\n"
                f"{VALID_FOOTER}"
            ),
        )
        self.assertEqual(check_docs.check_file(doc, self.repo), [])

    def test_rejects_missing_footer(self) -> None:
        doc = self._make_doc("README.md", "# No Footer\n\nPlain body text.\n")
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(
            any("missing required common-doc-guidelines.md footer" in err for err in errors),
            errors,
        )

    def test_rejects_footer_placed_mid_document(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Mid Footer\n\n{VALID_FOOTER}\nTrailing prose after footer.\n",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("trailing HTML comment" in err for err in errors), errors)

    def test_rejects_footer_followed_by_another_comment(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Not Trailing\n\n{VALID_FOOTER}\n<!-- trailing note -->\n",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("trailing HTML comment" in err for err in errors), errors)

    def test_rejects_footer_followed_by_code_block(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Not Trailing\n\n{VALID_FOOTER}\n```text\ntrailing code\n```\n",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("trailing HTML comment" in err for err in errors), errors)

    def test_rejects_footer_in_bare_prose_at_eof(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Bare Footer\n\n{check_docs.FOOTER_MARKER}\n",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(any("trailing HTML comment" in err for err in errors), errors)

    def test_rejects_duplicate_footers(self) -> None:
        doc = self._make_doc(
            "README.md",
            f"# Duplicate\n\n{VALID_FOOTER}\nBody text.\n\n{VALID_FOOTER}",
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(
            any("multiple common-doc-guidelines.md footers" in err for err in errors),
            errors,
        )

    def test_rejects_duplicate_footer_markers_in_single_comment(self) -> None:
        doc = self._make_doc(
            "README.md",
            (
                "# Duplicate Marker\n\n"
                f"<!-- {check_docs.FOOTER_MARKER}\n{check_docs.FOOTER_MARKER}\n-->\n"
            ),
        )
        errors = check_docs.check_file(doc, self.repo)
        self.assertTrue(
            any("multiple common-doc-guidelines.md footers" in err for err in errors),
            errors,
        )

    def test_refuses_empty_file_list(self) -> None:
        # Also ensure skipped directories do not count as maintained Markdown files.
        self._make_doc(".git/ignored.md", "# Ignored\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = check_docs.main(self.repo)
        self.assertEqual(rc, 1)
        self.assertIn("no Markdown files found", stderr.getvalue())


class MakefileGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="fsqlite-make-gates-")
        self.root = Path(self._tmp.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.stub_bin = self.root / "stub-bin"
        self.stub_bin.mkdir()
        self.probe_tmp = self.root / "probe-tmp"
        self.probe_tmp.mkdir()
        self.stub_log = self.root / "stub.log"

        shutil.copy2(REPO_DIR / "Makefile", self.workspace / "Makefile")
        (self.workspace / "scripts").mkdir()
        shutil.copy2(
            REPO_DIR / "scripts" / "check_docs.py",
            self.workspace / "scripts" / "check_docs.py",
        )
        _write_text(
            self.workspace / "scripts" / "test_dummy.py",
            (
                "import unittest\n\n"
                "class DummyGateTest(unittest.TestCase):\n"
                "    def test_ok(self) -> None:\n"
                "        self.assertTrue(True)\n"
            ),
        )
        _write_text(
            self.workspace / "conformance" / "runner.py",
            (
                "import os, sys\n"
                "log = os.environ.get('STUB_LOG')\n"
                "if log:\n"
                "    with open(log, 'a', encoding='utf-8') as f:\n"
                "        f.write('conformance-runner ' + ' '.join(sys.argv[1:]) + '\\n')\n"
                "if os.environ.get('FAIL_CONFORMANCE_SELF_CHECK') == '1':\n"
                "    raise SystemExit(1)\n"
                "raise SystemExit(0)\n"
            ),
        )
        _write_text(
            self.workspace / "conformance" / "test_dummy_conformance.py",
            (
                "import os, unittest\n\n"
                "class DummyConformanceTest(unittest.TestCase):\n"
                "    def test_conformance_stub(self) -> None:\n"
                "        log = os.environ.get('STUB_LOG')\n"
                "        if log:\n"
                "            with open(log, 'a', encoding='utf-8') as f:\n"
                "                f.write('conformance-unittest\\n')\n"
                "        self.assertNotEqual(os.environ.get('FAIL_CONFORMANCE_TESTS'), '1')\n"
            ),
        )
        _write_text(
            self.workspace / "README.md",
            f"# Stub Repo\n\nMinimal valid document.\n\n{VALID_FOOTER}",
        )

        # Sentinel manifests activating all three language gates.
        _write_text(self.workspace / "Cargo.toml", "[workspace]\nmembers = []\n")
        _write_text(
            self.workspace / "packages" / "python" / "pyproject.toml",
            '[project]\nname = "fsqlite-stub"\nversion = "0.0.0"\n',
        )
        _write_text(
            self.workspace / "packages" / "typescript" / "package.json",
            '{"name": "fsqlite-stub", "version": "0.0.0"}\n',
        )

        # Fake toolchain binaries on PATH.
        _write_executable(
            self.stub_bin / "cargo",
            (
                "#!/bin/sh\n"
                'if [ -n "${STUB_LOG:-}" ]; then printf "cargo %s\\n" "$*" >> "$STUB_LOG"; fi\n'
                'if [ "$1" = "${FAIL_CARGO_SUBCMD:-__NEVER__}" ]; then exit 1; fi\n'
                "exit 0\n"
            ),
        )
        _write_executable(
            self.stub_bin / "uv",
            (
                "#!/bin/sh\n"
                'if [ -n "${STUB_LOG:-}" ]; then printf "uv %s\\n" "$*" >> "$STUB_LOG"; fi\n'
                'case "$*" in\n'
                '    *"${FAIL_UV_MATCH:-__NEVER__}"*) exit 1 ;;\n'
                "esac\n"
                "exit 0\n"
            ),
        )
        _write_executable(
            self.stub_bin / "pnpm",
            (
                "#!/bin/sh\n"
                'if [ -n "${STUB_LOG:-}" ]; then printf "pnpm %s\\n" "$*" >> "$STUB_LOG"; fi\n'
                'case "$*" in\n'
                '    *"${FAIL_PNPM_MATCH:-__NEVER__}"*) exit 1 ;;\n'
                "esac\n"
                "exit 0\n"
            ),
        )
        _write_executable(
            self.stub_bin / "uvx",
            (
                "#!/bin/sh\n"
                'if [ -n "${STUB_LOG:-}" ]; then printf "uvx %s\\n" "$*" >> "$STUB_LOG"; fi\n'
                'if [ "${FAIL_UVX:-0}" = "1" ]; then exit 1; fi\n'
                "exit 0\n"
            ),
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_make(
        self,
        *targets: str,
        extra_env: dict[str, str] | None = None,
        extra_path_dirs: list[Path] | None = None,
        unset_vars: tuple[str, ...] = (),
    ) -> subprocess.CompletedProcess[str]:
        if self.stub_log.exists():
            self.stub_log.unlink()
        env = os.environ.copy()
        for key in OUTER_MAKE_VARS + unset_vars:
            env.pop(key, None)
        path_parts = [str(d) for d in (extra_path_dirs or [])] + [
            str(self.stub_bin),
            env.get("PATH", ""),
        ]
        env["PATH"] = os.pathsep.join(part for part in path_parts if part)
        env["PYTHON"] = sys.executable
        env["STUB_LOG"] = str(self.stub_log)
        env["TMPDIR"] = str(self.probe_tmp)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["make", *targets],
            cwd=self.workspace,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _logged_commands(self) -> list[str]:
        if not self.stub_log.exists():
            return []
        return self.stub_log.read_text(encoding="utf-8").splitlines()

    def test_rust_check_passes_with_clean_stubs(self) -> None:
        result = self._run_make("rust-check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        logged = self._logged_commands()
        self.assertEqual(len(logged), 3, logged)
        self.assertTrue(logged[0].startswith("cargo fmt "))
        self.assertTrue(logged[1].startswith("cargo clippy "))
        self.assertTrue(logged[2].startswith("cargo test "))

    def test_rust_check_fails_when_cargo_fmt_fails_and_later_commands_succeed(self) -> None:
        result = self._run_make("rust-check", extra_env={"FAIL_CARGO_SUBCMD": "fmt"})
        self.assertNotEqual(result.returncode, 0, "cargo fmt failure was masked")
        logged = self._logged_commands()
        self.assertTrue(any(cmd.startswith("cargo fmt ") for cmd in logged), logged)
        self.assertFalse(any(cmd.startswith("cargo test ") for cmd in logged), logged)

    def test_rust_check_fails_when_cargo_clippy_fails_and_cargo_test_succeeds(self) -> None:
        result = self._run_make("rust-check", extra_env={"FAIL_CARGO_SUBCMD": "clippy"})
        self.assertNotEqual(result.returncode, 0, "cargo clippy failure was masked")
        logged = self._logged_commands()
        self.assertTrue(any(cmd.startswith("cargo fmt ") for cmd in logged), logged)
        self.assertTrue(any(cmd.startswith("cargo clippy ") for cmd in logged), logged)
        self.assertFalse(any(cmd.startswith("cargo test ") for cmd in logged), logged)

    def test_python_check_passes_with_clean_stubs(self) -> None:
        result = self._run_make("python-check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        logged = self._logged_commands()
        self.assertEqual(len(logged), 4, logged)
        self.assertIn("ruff check .", logged[0])
        self.assertIn("ruff format --check .", logged[1])
        self.assertIn("basedpyright", logged[2])
        self.assertIn("pytest", logged[3])

    def test_python_check_fails_when_ruff_check_fails_and_pytest_succeeds(self) -> None:
        result = self._run_make("python-check", extra_env={"FAIL_UV_MATCH": "ruff check ."})
        self.assertNotEqual(result.returncode, 0, "ruff check failure was masked")
        logged = self._logged_commands()
        self.assertTrue(any("ruff check ." in cmd for cmd in logged), logged)
        self.assertFalse(any("pytest" in cmd for cmd in logged), logged)

    def test_python_check_fails_when_ruff_format_fails_and_pytest_succeeds(self) -> None:
        result = self._run_make(
            "python-check", extra_env={"FAIL_UV_MATCH": "ruff format --check"}
        )
        self.assertNotEqual(result.returncode, 0, "ruff format failure was masked")
        logged = self._logged_commands()
        self.assertTrue(any("ruff format --check" in cmd for cmd in logged), logged)
        self.assertFalse(any("pytest" in cmd for cmd in logged), logged)

    def test_python_check_fails_when_basedpyright_fails_and_pytest_succeeds(self) -> None:
        result = self._run_make("python-check", extra_env={"FAIL_UV_MATCH": "basedpyright"})
        self.assertNotEqual(result.returncode, 0, "basedpyright failure was masked")
        logged = self._logged_commands()
        self.assertTrue(any("basedpyright" in cmd for cmd in logged), logged)
        self.assertFalse(any("pytest" in cmd for cmd in logged), logged)

    def test_ts_check_passes_with_clean_stubs(self) -> None:
        result = self._run_make("ts-check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        logged = self._logged_commands()
        self.assertEqual(logged, ["pnpm --dir packages/typescript verify"])

    def test_ts_check_fails_when_pnpm_verify_fails(self) -> None:
        result = self._run_make("ts-check", extra_env={"FAIL_PNPM_MATCH": "verify"})
        self.assertNotEqual(result.returncode, 0, "pnpm verify failure was masked")

    def test_python_fix_propagates_ruff_check_failure(self) -> None:
        result = self._run_make("python-fix", extra_env={"FAIL_UV_MATCH": "ruff check --fix"})
        self.assertNotEqual(result.returncode, 0, "ruff check --fix failure was masked")
        logged = self._logged_commands()
        self.assertFalse(any("ruff format ." in cmd for cmd in logged), logged)

    def test_ts_fix_propagates_pnpm_format_failure(self) -> None:
        result = self._run_make("ts-fix", extra_env={"FAIL_PNPM_MATCH": "format"})
        self.assertNotEqual(result.returncode, 0, "pnpm format failure was masked")
        logged = self._logged_commands()
        self.assertFalse(any("lint" in cmd for cmd in logged), logged)

    def test_conformance_check_passes_with_clean_stubs(self) -> None:
        result = self._run_make("conformance-check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        logged = self._logged_commands()
        self.assertEqual(logged, ["conformance-runner --self-check", "conformance-unittest"])

    def test_conformance_check_fails_when_self_check_fails_and_unittest_would_pass(self) -> None:
        result = self._run_make(
            "conformance-check", extra_env={"FAIL_CONFORMANCE_SELF_CHECK": "1"}
        )
        self.assertNotEqual(result.returncode, 0, "conformance self-check failure was masked")
        logged = self._logged_commands()
        self.assertEqual(logged, ["conformance-runner --self-check"])

    def test_conformance_check_fails_when_unittest_fails(self) -> None:
        result = self._run_make(
            "conformance-check", extra_env={"FAIL_CONFORMANCE_TESTS": "1"}
        )
        self.assertNotEqual(result.returncode, 0, "conformance unittest failure was masked")
        logged = self._logged_commands()
        self.assertEqual(logged, ["conformance-runner --self-check", "conformance-unittest"])

    def test_make_check_passes_with_clean_stubs(self) -> None:
        result = self._run_make("check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        logged = self._logged_commands()
        self.assertTrue(any(cmd.startswith("uvx ") for cmd in logged), logged)
        self.assertIn("conformance-runner --self-check", logged)
        self.assertIn("conformance-unittest", logged)
        self.assertTrue(any("pytest" in cmd for cmd in logged), logged)
        self.assertTrue(any(cmd.startswith("pnpm ") for cmd in logged), logged)
        self.assertTrue(any(cmd.startswith("cargo test ") for cmd in logged), logged)

    def test_make_check_propagates_conformance_self_check_failure(self) -> None:
        result = self._run_make("check", extra_env={"FAIL_CONFORMANCE_SELF_CHECK": "1"})
        self.assertNotEqual(result.returncode, 0, "make check masked conformance self-check failure")
        logged = self._logged_commands()
        self.assertIn("conformance-runner --self-check", logged)
        self.assertNotIn("conformance-unittest", logged)
        self.assertFalse(any(cmd.startswith("cargo ") for cmd in logged), logged)

    def test_make_check_propagates_conformance_unittest_failure(self) -> None:
        result = self._run_make("check", extra_env={"FAIL_CONFORMANCE_TESTS": "1"})
        self.assertNotEqual(result.returncode, 0, "make check masked conformance unittest failure")
        logged = self._logged_commands()
        self.assertIn("conformance-unittest", logged)
        self.assertFalse(any(cmd.startswith("cargo ") for cmd in logged), logged)

    def test_make_check_propagates_rust_fmt_failure(self) -> None:
        result = self._run_make("check", extra_env={"FAIL_CARGO_SUBCMD": "fmt"})
        self.assertNotEqual(result.returncode, 0, "make check masked cargo fmt failure")

    def test_make_check_propagates_python_ruff_failure(self) -> None:
        result = self._run_make("check", extra_env={"FAIL_UV_MATCH": "ruff check ."})
        self.assertNotEqual(result.returncode, 0, "make check masked ruff check failure")

    def test_make_check_propagates_ts_verify_failure(self) -> None:
        result = self._run_make("check", extra_env={"FAIL_PNPM_MATCH": "verify"})
        self.assertNotEqual(result.returncode, 0, "make check masked pnpm verify failure")

    def test_permission_bits_chmod_failure_exits_nonzero_and_cleans_probe(self) -> None:
        bad_chmod_dir = self.root / "bad-chmod-bin"
        bad_chmod_dir.mkdir()
        _write_executable(
            bad_chmod_dir / "chmod",
            "#!/bin/sh\necho 'chmod: simulated failure' >&2\nexit 1\n",
        )
        result = self._run_make(
            "permission-bits",
            extra_path_dirs=[bad_chmod_dir],
            unset_vars=("FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS",),
        )
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertNotIn("can read a mode-000 file", combined)
        self.assertEqual(list(self.probe_tmp.iterdir()), [])

        for target in ("python-check", "ts-check", "rust-check"):
            lang_result = self._run_make(
                target,
                extra_path_dirs=[bad_chmod_dir],
                unset_vars=("FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS",),
            )
            self.assertNotEqual(
                lang_result.returncode,
                0,
                f"{target} masked permission-bits failure",
            )
            self.assertEqual(self._logged_commands(), [])
            self.assertEqual(list(self.probe_tmp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
