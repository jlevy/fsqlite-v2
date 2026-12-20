# Single local quality entry point for the polyglot fsqlite repository.
# `make check` is the handoff gate: if it passes locally, CI should pass.

.DEFAULT_GOAL := help

UV ?= uv
UVX ?= uvx
PYTHON ?= python3
PNPM ?= pnpm
CARGO ?= cargo
FLOWMARK_SPEC ?= flowmark-rs==0.4.0

.PHONY: help check fix test lint typecheck format format-check \
	docs-format docs-format-check check-docs conformance-check test-gates check-tbd permission-bits \
	python-check python-fix ts-check ts-fix rust-target-owner rust-check rust-fix rust-audit

help:
	@echo "make check              Full handoff gate (docs, conformance, gate tests, and all active language suites)"
	@echo "make fix                Auto-format Markdown and apply machine-applicable code fixes"
	@echo "make test               Run all active language test suites and conformance checks"
	@echo "make lint               Run linters across all active language packages"
	@echo "make typecheck          Run type checkers across all active language packages"
	@echo "make format             Auto-format Markdown (alias for docs-format; use make fix for source code)"
	@echo "make format-check       Verify Markdown formatting (alias for docs-format-check; use make check for source code)"
	@echo "make docs-format        Auto-format Markdown with pinned $(FLOWMARK_SPEC)"
	@echo "make docs-format-check  Check Markdown formatting with pinned $(FLOWMARK_SPEC)"
	@echo "make check-docs         Verify doc links, editorial rules, and guideline footers"
	@echo "make conformance-check  Validate f2.0 conformance corpus, runner self-tests, and protocol models"
	@echo "make test-gates         Run unit tests for repository quality gate scripts"
	@echo "make check-tbd          Verify tbd repository health (tbd doctor)"

check: docs-format-check check-docs conformance-check test-gates python-check ts-check rust-check

fix: docs-format python-fix ts-fix rust-fix

format: docs-format

format-check: docs-format-check

test: conformance-check python-check ts-check rust-check

lint: python-check ts-check rust-check

typecheck: python-check ts-check rust-check

docs-format:
	$(UVX) --isolated --no-build --from $(FLOWMARK_SPEC) flowmark --auto --inplace --nobackup .

docs-format-check:
	$(UVX) --isolated --no-build --from $(FLOWMARK_SPEC) flowmark --auto --check .

check-docs:
	$(PYTHON) scripts/check_docs.py

conformance-check:
	@set -e; \
	$(PYTHON) conformance/runner.py --self-check \
	&& $(PYTHON) -m unittest discover -s conformance -p 'test_*.py' -v

test-gates:
	$(PYTHON) -m unittest discover -s scripts -p 'test_*.py' -v

check-tbd:
	tbd doctor

# Probe Unix mode-bit enforcement before EACCES tests so root containers never pass vacuously.
permission-bits:
	@set -e; \
	case "$$(uname -s)" in MINGW*|MSYS*|CYGWIN*|Windows_NT) exit 0;; esac; \
	if [ "$${FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS:-}" = 1 ]; then exit 0; fi; \
	probe="$$(mktemp "$${TMPDIR:-/tmp}/fsqlite-perm.XXXXXX")" || exit 1; \
	chmod 000 "$$probe" || { rm -f "$$probe"; exit 1; }; \
	if cat "$$probe" >/dev/null 2>&1; then \
		rm -f "$$probe"; \
		echo "error: this process can read a mode-000 file (root or CAP_DAC_OVERRIDE)."; \
		echo "       Set FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS=1 to opt out locally."; \
		exit 1; \
	fi; \
	rm -f "$$probe"

# Language gates activate automatically as each package lands in its implementation phase.
python-check:
	@set -e; \
	if [ -f packages/python/pyproject.toml ]; then \
		$(MAKE) permission-bits \
		&& $(UV) run --directory packages/python --frozen ruff check . \
		&& $(UV) run --directory packages/python --frozen ruff format --check . \
		&& $(UV) run --directory packages/python --frozen basedpyright \
		&& $(UV) run --directory packages/python --frozen pytest; \
	else \
		echo "python-check: skipped (packages/python not initialized yet)"; \
	fi

python-fix:
	@set -e; \
	if [ -f packages/python/pyproject.toml ]; then \
		$(UV) run --directory packages/python --frozen ruff check --fix . \
		&& $(UV) run --directory packages/python --frozen ruff format .; \
	fi

ts-check:
	@set -e; \
	if [ -f packages/typescript/package.json ]; then \
		$(MAKE) permission-bits \
		&& $(PNPM) --dir packages/typescript verify; \
	else \
		echo "ts-check: skipped (packages/typescript not initialized yet)"; \
	fi

ts-fix:
	@set -e; \
	if [ -f packages/typescript/package.json ]; then \
		$(PNPM) --dir packages/typescript format \
		&& $(PNPM) --dir packages/typescript lint; \
	fi

# Guard against accidental shared CARGO_TARGET_DIR collisions across worktrees.
rust-target-owner:
	@set -e; \
	if [ -f Cargo.toml ]; then \
		tdir="$${CARGO_TARGET_DIR:-target}"; \
		mkdir -p "$$tdir"; \
		stamp="$$tdir/.fsqlite-target-owner"; \
		owner="$$(pwd -P)"; \
		if [ -f "$$stamp" ]; then \
			existing="$$(cat "$$stamp")"; \
			if [ "$$existing" != "$$owner" ]; then \
				echo "error: Cargo target dir '$$tdir' belongs to '$$existing', not '$$owner'."; \
				echo "       Use a per-worktree CARGO_TARGET_DIR or clean '$$tdir'."; \
				exit 1; \
			fi; \
		else \
			printf '%s\n' "$$owner" > "$$stamp"; \
		fi; \
	fi

rust-check:
	@set -e; \
	if [ -f Cargo.toml ]; then \
		$(MAKE) permission-bits \
		&& $(MAKE) rust-target-owner \
		&& $(CARGO) fmt --all -- --check \
		&& $(CARGO) clippy --locked --workspace --all-targets --all-features -- -D warnings \
		&& $(CARGO) test --locked --workspace --all-features; \
	else \
		echo "rust-check: skipped (Cargo.toml not initialized yet)"; \
	fi

rust-fix:
	@set -e; \
	if [ -f Cargo.toml ]; then \
		$(CARGO) fmt --all; \
	fi

rust-audit:
	@set -e; \
	if [ -f Cargo.toml ]; then \
		$(CARGO) deny --locked check; \
	else \
		echo "rust-audit: skipped (Cargo.toml not initialized yet)"; \
	fi
