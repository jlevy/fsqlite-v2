# Polyglot Engineering Guidelines

`fsqlite` maintains three first-class implementations (Python, TypeScript, and Rust)
around one language-neutral `f2.0` store format and one shared conformance suite.
Every package and crate in this repository follows the toolchain floors, durability
contracts, and parity gates below.

Read [Core Principles, Goals, and Guidelines](design-principles.md) for the design
invariants, [System Architecture](architecture.md) for subsystem boundaries, the
[Normative `f2.0` Format Specification](format-spec.md) for exact on-disk rules, and
[Supply-Chain Security](../SUPPLY-CHAIN-SECURITY.md) before introducing or upgrading any
dependency. The phased delivery schedule lives in the
[Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md).

## Repository and Package Architecture

Each directory in the repository owns one clear surface:

| Path | Phase | Role |
| --- | --- | --- |
| `docs/` | Phase 1 | Language-independent principles, architecture, `f2.0` format spec, polyglot guidelines, and active plans |
| `conformance/` | Phase 1 onward | Single source of truth for black-box `f2.0` fixtures, crash/race specs, cross-language interop tests, and CLI goldens |
| `packages/python/` | Phase 2 | Pure-Python library and CLI (`py3-none-any` wheel) over stdlib `sqlite3` with zero runtime dependencies |
| `packages/typescript/` | Phase 3 | Pure-TypeScript ESM library and CLI over built-in `node:sqlite` with zero runtime dependencies |
| `crates/fsqlite-core` | Phase 4 | Pure Rust core library over bundled `rusqlite` with zero CLI dependencies |
| `crates/fsqlite` | Phase 4 | Thin Rust CLI binary plus `[lib]` exporting `run_process` and re-exporting `fsqlite-core` |
| `scripts/` | Phase 1 onward | Repository-wide editorial, link, formatting, and supply-chain verification scripts |

`conformance/` is the authority for cross-language behavior.
Any change to store recognition, commit invariants, error classification, or CLI exit
codes updates [format-spec.md](format-spec.md) and `conformance/` in the same pull
request before or alongside language code changes.

### Why Pure Python Beats PyO3 and Maturin Here

Python does not wrap the Rust crate with PyO3 or Maturin.
Two physical facts drive that choice:

1. **SQLite already executes in C.** Query parsing, B-tree traversal, FTS5 indexing, WAL
   frame I/O, and transactional locking all run inside `libsqlite3` via Python’s stdlib
   `sqlite3`. Because `fsqlite` never requires SQLite’s optional Session extension,
   Python’s stdlib driver already exposes the complete SQLite feature set.
2. **The `fsqlite` control plane is thin POSIX glue.** Mount checks, JSON manifests,
   `DirLock` metadata, atomic `link(2)` / `rename(2)` publication, and `fcntl`
   durability barriers run on control paths where Python overhead is negligible compared
   to filesystem I/O.

Shipping `packages/python` as a pure-Python `py3-none-any` wheel eliminates
multi-platform binary wheel matrices (`manylinux`, `musllinux`, macOS `arm64`/`x86_64`,
Windows), avoids CPython ABI rebuilds on every minor Python release, requires no Rust
toolchain for Python contributors, and plugs directly into hash-pinned desktop Python
bundles (`pylock.toml --require-hashes --no-build`). Rust still ships as a native
library (`fsqlite-core`) and standalone native CLI (`fsqlite`) for Rust applications and
environments without Python or Node.

## Universal Cross-Language Rules

Every implementation in Python, TypeScript, and Rust enforces these five rules
identically.

### Unified Handoff Gate (`make check` and `make fix`)

The root [Makefile](../Makefile) defines the single local and CI quality entry point:

- **`make check` (verify-only):** Never mutates files.
  Runs Markdown formatting checks (`flowmark-rs==0.4.0`), `scripts/check_docs.py`
  (links, footers, editorial rules, zero machine-local paths), and every active language
  gate (`python-check`, `ts-check`, `rust-check`). If `make check` passes locally, CI
  should pass.
- **`make fix` (autofix):** Applies safe Markdown formatting (`make docs-format`) and
  language auto-formatters (`ruff`, `prettier`, `rustfmt`).
- **Automatic phase activation:** Each language gate checks for its package manifest
  (`packages/python/pyproject.toml`, `packages/typescript/package.json`, `Cargo.toml`)
  so `make check` stays green throughout phased rollout without dead stubs.
- **`permission-bits` guard:** Before any `EACCES` negative test runs,
  `make permission-bits` creates a temporary file, sets mode `000`, and confirms reading
  it fails. Environments running as `root` or holding `CAP_DAC_OVERRIDE` fail loudly
  instead of letting permission tests pass vacuously.
  Local overrides require setting `FSQLITE_TEST_ALLOW_NO_PERMISSION_BITS=1` explicitly.
- **`target-owner` guard for Rust worktrees:** When `crates/` is active, the Rust build
  and test targets enforce a worktree-local target-directory ownership stamp (or
  isolated `CARGO_TARGET_DIR`) so concurrent Git worktrees never silently clobber each
  other’s build outputs or execute stale binaries built on another branch.

### macOS Durability Barrier Contract

On macOS (Darwin), plain POSIX `fsync(2)` flushes kernel buffer pages to the drive’s
volatile write cache without issuing a hardware cache flush.
A power loss after `fsync(2)` can still lose acknowledged commits.

Every durable file commit and parent-directory barrier on Apple platforms MUST implement
the exact three-step fallback chain:

1. Call `fcntl(fd, F_FULLFSYNC)` first (flushes the drive write cache on APFS and HFS+).
2. If that fails with `ENOTSUP`, `EINVAL`, or `ENOTTY` (for example on certain external
   or virtual filesystems), fall back to `fcntl(fd, F_BARRIERFSYNC)` (Darwin constant
   `85`, enforcing a write-ordering barrier).
3. Fall back to POSIX `fsync(fd)` only when neither Darwin `fcntl` command is supported.

Apply this barrier both to the staged file descriptor before publication and to the
parent directory descriptor (`O_RDONLY | O_DIRECTORY`) immediately after atomic
`rename(2)` or `link(2)` publication.

Per-language implementation rules:

- **Python:** Implement one shared `fsync_durable(fd)` helper calling
  `fcntl.fcntl(fd, fcntl.F_FULLFSYNC)`, falling back to `fcntl.fcntl(fd, 85)`
  (`F_BARRIERFSYNC`), and finally `os.fsync(fd)`. Never call bare `os.fsync()` on
  durable commit paths or directory barriers.
- **TypeScript (Node.js):** Route every durable barrier through one centralized module
  (`fsyncFileDurable` and `fsyncDirDurable`) wrapping `fs.fsyncSync(fd)`. Verify libuv’s
  `F_FULLFSYNC` behavior on the supported Node release lines for both regular files and
  directory descriptors, and cover platform edge cases in conformance tests rather than
  scattering raw `fsyncSync` calls.
- **Rust:** Do not rely on `File::sync_all()` alone for uniform `F_BARRIERFSYNC`
  fallback or directory descriptors across targets.
  Centralize `libc::fcntl(fd, libc::F_FULLFSYNC)` -> `libc::fcntl(fd, 85)` ->
  `File::sync_all()` / `libc::fsync(fd)` inside one audited `fsync_durable` helper in
  `fsqlite-core`, isolating `unsafe` strictly inside that small platform module.

### Unix `fcntl` Close-Drops-Lock Prevention

POSIX mandates that closing *any* file descriptor referring to an open inode within a
process releases *all* `fcntl` byte-range locks held by that process on that inode,
across every thread and connection.
Violating this rule silently strips locks from an active SQLite connection and invites
database corruption.

All three implementations enforce three concrete safeguards:

1. **Long-lived connections per store per process:** A `wal` store handle keeps one
   long-lived connection (or one dedicated writer and one reader connection) open for
   the lifetime of the handle.
   Library code never opens and closes transient extra SQLite connections against a live
   `wal` database file while another connection is active in the same process.
2. **Deferred-close handle guard for raw FD inspection:** In-process helpers that
   inspect, stat, or validate an active store never run raw `open()` followed by
   `close()` on the live database inode (`db.sqlite`). Metadata checks use `stat(2)` /
   `lstat(2)` (which open no descriptor).
   Any code path that must open a raw descriptor on a store file checks a process-wide
   registry keyed by `(st_dev, st_ino)` and forbids or defers closing raw descriptors on
   live locked inodes while transactions are active.
3. **Multi-threaded regression coverage:** Every language test suite runs a
   multi-threaded regression test proving that concurrent status checks and metadata
   reads never drop an active writer’s POSIX lock.

### Deterministic Directory Traversal and Path Safety

Code that scans, validates, compacts, or garbage-collects store directories obeys four
rules:

- **Sort before observing or mutating:** Sort directory entries explicitly by UTF-8 byte
  order before computing reports, matching manifests, or executing GC. Never depend on
  filesystem `readdir` order.
- **No accidental symlink traversal:** Inspect entries with `lstat` and open sensitive
  targets with `O_NOFOLLOW` where available.
  Never follow symlinks escaping the store root.
- **Verify containment after resolution:** Check resolved paths against the resolved
  store root before any destructive operation (`compact`, `gc`, `seal`, or `DirLock`
  cleanup); lexical prefix checks on unresolved paths are insufficient.
- **Propagate traversal errors honestly:** Never discard directory-read errors with
  `filter_map(Result::ok)` in Rust or bare `except`/`catch` blocks in Python and
  TypeScript. Match only named ignorable error codes (such as `ENOENT` when a concurrent
  writer reaps its own temp file) and return real errors (`EACCES`, `EIO`) to the
  caller.

### Named Constants for Timing, Retries, and Retention

Never embed unnamed numeric literals for concurrency or lifecycle thresholds inside
engine logic.
Define every timeout, retry backoff interval, jitter cap, reader lease TTL,
GC grace window, WAL checkpoint size limit, and snapshot retention count as a named,
documented constant in one dedicated constants module per language, matching the
normative defaults in [format-spec.md](format-spec.md).

## Python Package Standards (`packages/python`)

The Python implementation follows `simple-modern-uv` and `tbd` Python conventions:

- **Runtime floor and layout:** Python `3.12+` using a `src/fsqlite/` layout
  (`packages/python/src/fsqlite/` and `packages/python/tests/`), including a PEP 561
  `py.typed` marker and a console entry point exposing `fsqlite`.
- **Zero runtime dependencies:** Import only Python standard library modules (`sqlite3`,
  `fcntl`, `os`, `pathlib`, `json`, `hashlib`, `ctypes` where needed for Darwin
  `statfs`). Validate `sqlite3.sqlite_version_info` against the SQLite floor declared in
  [format-spec.md](format-spec.md).
- **Environment and supply chain:** Manage environments exclusively with `uv`
  (`>= 0.11.26`), governed by root [uv.toml](../uv.toml) (`exclude-newer = "14 days"`,
  `no-build = true`). Commit `packages/python/uv.lock` and pass `--frozen` to every
  `uv run` command in `Makefile` and CI.
- **Linting and formatting (`ruff`):** Enforce `ruff check .` and
  `ruff format --check .` with `line-length = 100`.
- **Strict static typing (`basedpyright`):** Run `basedpyright` in strict mode
  (`typeCheckingMode = "strict"`) with zero untyped public APIs and zero suppressed type
  errors without a specific inline justification.
- **Testing (`pytest`):** Cover unit behavior, atomic-publication fault injection,
  `EACCES` permission tests (guarded by `make permission-bits`), multi-threaded `fcntl`
  close-guard tests, and multi-process `os._exit()` / `SIGKILL` crash tests spawning
  real child subprocesses.
- **Wheel packaging:** Build a pure-Python `py3-none-any` wheel (for example via
  `uv_build` or `hatchling`) and verify in CI that the built wheel installs cleanly in
  an isolated virtual environment under `--no-build` and is compatible with desktop
  `pylock.toml --require-hashes --no-build` workflows.

## TypeScript Package Standards (`packages/typescript`)

The TypeScript implementation targets modern Node runtimes with native SQLite support:

- **Runtime floor and module format:** Node `>=22.18.0 <23 || ^24.0.0 || >=26.0.0`, pure
  ESM (`"type": "module"`), and zero runtime dependencies (`node:sqlite`, `node:fs`,
  `node:path`, `node:crypto`, `node:os`).
- **Package manager and supply chain:** Use `pnpm` with `pnpm-workspace.yaml` enforcing
  `minimumReleaseAge: 20160` (14 days in minutes), `minimumReleaseAgeStrict: true`,
  `strictDepBuilds: true`, `trustPolicy: no-downgrade`, `blockExoticSubdeps: true`, and
  explicit `allowBuilds` denials.
  Install with `pnpm install --frozen-lockfile --ignore-scripts`.
- **Strict compilation (`tsc`):** Run `tsc --noEmit` with `strict: true`,
  `noUncheckedIndexedAccess: true`, and `exactOptionalPropertyTypes: true`.
- **Linting and formatting:** Run ESLint with `--max-warnings 0` and Prettier in
  verify-only mode (`prettier --check`).
- **Bundling and package verification:** Build clean ESM bundles and `.d.ts`
  declarations with `tsdown`, validate package exports and types with `publint`, and run
  a `pnpm test:package` gate that packs the tarball, installs it in a clean directory,
  imports the library API, and executes the `fsqlite` CLI binary.
- **Testing (`node:test`):** Use Node’s built-in `node:test` runner for correctness
  tests, failure-injection probes, `SIGKILL` multi-process child tests, and CLI
  exit-code goldens, keeping `pnpm verify` as the single package gate wired into
  `make ts-check`.

## Rust Workspace Standards (`crates/`)

The Rust workspace separates pure library logic from CLI presentation, following `tbd`
Rust guidelines and the `jlevy/fdu` two-crate layout:

- **Two-crate workspace boundary:**
  - `crates/fsqlite-core`: Pure library crate built over `rusqlite` with `bundled`
    SQLite (`>= 3.51.3`, FTS5 enabled, Session extension not required).
    CI runs a dependency-graph check (`cargo tree -p fsqlite-core`) asserting that
    `fsqlite-core` contains zero CLI dependencies (`clap`, `anyhow`, terminal styling
    crates). Public errors use structured typed enums rather than opaque stringly-typed
    boxes.
  - `crates/fsqlite`: Thin CLI binary (`src/main.rs`) paired with a `[lib]` target
    (`src/lib.rs`) that re-exports `fsqlite-core` and exposes `run_process` taking
    explicit arguments and I/O streams.
    Integration tests exercise both in-process `run_process` calls and compiled
    subprocess executions.
- **Toolchain pinning and MSRV:** Pin the development toolchain in
  `rust-toolchain.toml`, declare an explicit MSRV (`rust-version`) in workspace
  `Cargo.toml`, and run a dedicated CI job that compiles and tests on the declared MSRV
  (never `cargo check` alone).
- **Unsafe isolation and workspace lints:** Set `unsafe_code = "deny"` at the workspace
  level. Allow narrowly scoped, documented `#[allow(unsafe_code)]` blocks only inside the
  small OS syscall module (`F_FULLFSYNC` / `F_BARRIERFSYNC`, Darwin `statfs`,
  `kill(pid, 0)`).
- **Formatting, linting, and feature gates:**
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`
  - `cargo test --locked --workspace --all-features`
  - `cargo test --locked -p fsqlite-core --no-default-features`
- **Lockfile, audit, and worktree hygiene:** Commit `Cargo.lock` and pass `--locked` to
  every Cargo command.
  Run `make rust-audit` (`cargo deny --locked check`) against root
  [deny.toml](../deny.toml) to enforce advisory, license, duplicate-version, and
  registry policies. Enforce a per-worktree `target-owner` stamp so parallel branches
  never share or overwrite compiled artifacts silently.
- **Optional binary wheel channel:** Python users install the pure-Python
  `packages/python` package.
  Only if a standalone native Rust CLI wheel for `uvx` users is requested in a later
  phase should a separate Maturin `bindings = "bin"` package be evaluated;
  `packages/python` never adopts PyO3 bindings.

## Shared Conformance and Parity Testing (`conformance/`)

Every implementation proves compliance against the same black-box corpus under
`conformance/`:

### Black-Box Fixture Vectors

Declarative JSON test cases and pre-built store fixtures exercise every `f2.0` contract
independently of language internals:

- All six store recognition states (`not-a-store`, `invalid`, `unsupported`, `corrupt`,
  `in-flight`, `healthy`)
- `fsqlite.json` schema validation, unknown-field handling, and forward-compatibility
  refusal
- `PRAGMA application_id` verification and `PRAGMA user_version` / `NewerSchemaError`
  enforcement
- `snapshot` commit manifest resolution, reader lease scanning, and grace-period GC
  eligibility
- `blobs` verification for `ProjectionManifest`, `CacheBlobs`, and `CasBlobs` (including
  ABA-safe GC checks)
- `DirLock` owner parsing, TTL expiry, and same-host dead-PID (`ESRCH`) reclamation

### Portable CLI Exit-Code Goldens

Golden tests verify human-readable output structure, JSON output schemas, and exact
process exit codes for every CLI subcommand (`info`, `validate`, `stats`, `compact`,
`seal`, `gc`, `doctor`, `fsinspect`) across Python, TypeScript, and Rust.

Goldens assert normalized fields and portable patterns; they never embed
machine-specific absolute paths, wall-clock timestamps, live PIDs, random UUIDs, or
OS-dependent `strerror` phrasing.

### Cross-Language Interoperability Matrix

Automated matrix tests verify full pairwise interoperability (`Python <-> TypeScript`,
`Python <-> Rust`, `TypeScript <-> Rust`) against shared store directories:

1. Create and populate a `wal` store (with FTS5, triggers, and `blobs`) in Runtime A;
   open, query, validate, compact, and seal it in Runtime B.
2. Publish multiple `snapshot` generations (and `inbox/` batches) from Runtime A and
   Runtime B concurrently; validate commit history, reader leases, and GC results from
   Runtime C.
3. Verify identical exit codes and structured JSON output from `fsqlite info`,
   `fsqlite validate`, and `fsqlite stats` across all three CLIs on the same directory.

### Negative Probes and Crash-Point Injection

Parity tests explicitly exercise failure paths rather than happy paths alone:

- **Malformed and partial state:** Corrupt `fsqlite.json`, truncated snapshot SQLite
  files, orphaned staging files, dangling `inbox/` envelopes, stale `DirLock`
  directories (distinguishing provably dead same-host PIDs from live PIDs and
  foreign-host PIDs).
- **Permission failures (`EACCES`):** Mode-000 directories and read-only store
  directories (verifying `read_only_guest()` succeeds without writing sidecars while
  mutating commands fail closed), guarded by `make permission-bits`.
- **Commit-boundary fault injection and `SIGKILL` stress:** Inject failures before,
  during, and after `rename(2)` / `link(2)` publication, and run multi-process
  `os._exit()` / `SIGKILL` loops asserting zero wedged locks, zero torn reads, and clean
  recovery on the next open.
- **Explicit network-mount test separation:** Local CI runs single-host POSIX and
  simulated-mount detection tests.
  Real cross-host NFS behavior is validated in a dedicated opt-in cross-host harness
  documented alongside `conformance/` so local results are never misreported as
  cross-host proof.

## Supply-Chain and Release Discipline

All three ecosystems share one supply-chain and release contract governed by
[SUPPLY-CHAIN-SECURITY.md](../SUPPLY-CHAIN-SECURITY.md):

- **Uniform 14-day release cool-off:** Enforced in [uv.toml](../uv.toml)
  (`exclude-newer = "14 days"`), `pnpm-workspace.yaml` (`minimumReleaseAge: 20160`),
  Cargo dependency reviews alongside [deny.toml](../deny.toml), and
  `.github/dependabot.yml`.
- **No install-time code execution:** `no-build = true` in `uv.toml`, `--ignore-scripts`
  and `strictDepBuilds: true` in `pnpm`, and manual inspection of every new Rust
  `build.rs` or proc-macro crate.
- **Hardened CI workflows:** Pin every GitHub Action to a full 40-character commit SHA
  with a version comment, set minimal `permissions: { contents: read }`, and configure
  `persist-credentials: false` on checkout.
- **No agent self-approval:** Agents never self-approve supply-chain exceptions or audit
  ignores.
- **Maintainer-run OIDC releases:** Agents never create git tags, GitHub releases, or
  package publications (`PyPI`, `npm`, `crates.io`). Maintainers run releases through
  OIDC trusted publishing with zero long-lived registry tokens stored in repository
  secrets, building artifacts once and verifying packaged-artifact installs before
  publishing.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
