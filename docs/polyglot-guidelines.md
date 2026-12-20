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

Every implementation in Python, TypeScript, and Rust enforces these six rules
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

### macOS Durability Barrier and Mount Inspection Contract

On macOS (Darwin), plain POSIX `fsync(2)` flushes kernel buffer pages to the drive’s
volatile write cache without issuing a hardware cache flush.
A power loss after `fsync(2)` can still lose acknowledged commits.

Every durable file commit and parent-directory barrier on Apple platforms MUST implement
the exact three-step fallback chain and MUST fall through ONLY on unsupported-operation
errors (`{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`), NEVER masking `EIO`, `ENOSPC`,
`EBADF`, `EACCES`, or `EROFS`:

1. Call `fcntl(fd, F_FULLFSYNC)` (`51`) first (flushes the drive write cache on APFS and
   HFS+).
2. If that fails with `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` (for example on certain
   external or virtual filesystems), fall back to `fcntl(fd, F_BARRIERFSYNC)` (Darwin
   constant `85`, enforcing a write-ordering barrier).
3. Fall back to POSIX `fsync(fd)` only when `F_BARRIERFSYNC` also fails with
   `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`.
4. Propagate `EIO`, `ENOSPC`, `EBADF`, `EACCES`, `EROFS`, or any other non-unsupported
   error immediately.

Apply this barrier both to the staged file descriptor before publication and to the
parent directory descriptor (`O_RDONLY | O_DIRECTORY`) immediately after atomic
`rename(2)` or `link(2)` publication.

Per-language implementation rules:

- **Python:** Implement one shared `fsync_durable(fd)` helper calling
  `fcntl.fcntl(fd, fcntl.F_FULLFSYNC)`, falling back strictly on
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` to `fcntl.fcntl(fd, 85)` (`F_BARRIERFSYNC`),
  and finally `os.fsync(fd)`. Never mask `EIO` and never call bare `os.fsync()` on
  durable commit paths or directory barriers.
  Mount inspection calls Darwin `statfs(2)` directly via `ctypes`.
- **Rust:** Do not rely on `File::sync_all()` alone for uniform `F_BARRIERFSYNC`
  fallback, error discrimination, or directory descriptors across targets.
  Centralize `libc::fcntl(fd, libc::F_FULLFSYNC)` -> `libc::fcntl(fd, 85)` ->
  `libc::fsync(fd)` (falling through strictly on
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`, never masking `EIO`) inside one audited
  `fsync_durable` helper in `fsqlite-core`, isolating `unsafe` strictly inside that
  small platform module alongside Darwin `statfs(2)`.
- **TypeScript (Node.js) on macOS (explicit feasibility constraints):** Two Node runtime
  limits on Darwin must be handled honestly without silently relaxing durability or
  adding native C/N-API dependencies:
  1. **Bundled libuv `fs.fsyncSync` `EIO`-masking caveat:** Bundled libuv in Node 22.18
     and 24.x attempts `F_FULLFSYNC` and `F_BARRIERFSYNC` internally, but falls through
     to the next call on *any* error rather than only
     `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`. If `F_FULLFSYNC` fails with `EIO` and a
     fallback succeeds, JavaScript cannot recover the masked `EIO`. Route all barriers
     through one centralized module (`fsyncFileDurable` and `fsyncDirDurable`), and
     before freezing Phase 3 either run the standalone Node/macOS feasibility probe
     (injecting initial `EIO` vs.
     `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` on files and directories) to verify an
     approved zero-native-dependency runtime mechanism satisfying strict error
     propagation, or adopt source-based narrowing of Node/macOS authoritative support as
     an explicitly recorded deliberate scope decision.
  2. **Read-only mount inspection on macOS:** Node’s `fs.statfsSync` exposes neither
     Darwin `MNT_LOCAL` flags nor `f_fstypename`. On macOS, Node mount inspection uses a
     read-only `/sbin/mount` lookup cached per `st_dev` (still writing nothing to disk
     and making zero `flock` calls), failing closed on parse uncertainty and tested
     against APFS, NFS, and FUSE mounts in the Phase 3 feasibility probe.

### Unix `fcntl` Close-Drops-Lock Prevention, Thread Ownership, and `fork()` Safety

POSIX mandates that closing *any* file descriptor referring to an open inode within a
process releases *all* `fcntl` byte-range locks held by that process on that inode.
Ordinary connections opened through a *single* `libsqlite3` library instance share
SQLite’s internal `unixInodeInfo` deferred-close tracking; the lock-drop hazard occurs
when application or library code performs **raw file-descriptor `open()` / `close()`
cycles** against the live database inode (`data.sqlite`) or loads **separately linked
SQLite libraries** in the same process, bypassing SQLite’s internal tracking and
silently stripping locks from an active connection.

All three implementations enforce five concrete safeguards:

1. **Long-lived connections per store per process:** A `wal` store handle keeps
   long-lived connections open for the lifetime of the handle rather than opening and
   closing transient SQLite connections against a live `wal` database file.
2. **Deferred-close handle guard for raw FD inspection (`data.sqlite`):** In-process
   helpers that inspect, stat, or validate an active store never run raw `open()`
   followed by `close()` on the live database inode (`data.sqlite`). Metadata checks use
   `stat(2)` / `lstat(2)` (which open no descriptor).
   Any code path that must open a raw descriptor on a store file checks a process-wide
   registry keyed by `(st_dev, st_ino)` and forbids or defers closing raw descriptors on
   live locked inodes while transactions are active.
3. **Whole-callback thread ownership:** A store connection is owned exclusively by the
   calling thread for the entire duration of a `read()`, `write()`, or
   `write_retryable()` callback.
   Library code rejects concurrent cross-thread access on an active callback connection
   and blocks handle teardown until active callbacks finish.
4. **Registry-level post-`fork()` rejection:** Both the process-wide connection registry
   and every store handle record `creator_pid`. Every path-based entry point
   (`recognize_store`, `validate_store`, `open_store`, `open_read_only_guest`) and every
   handle method checks `creator_pid == os.getpid()` **before acquiring any inherited
   registry lock/mutex or touching SQLite**, failing closed immediately with
   `HandleOwnershipError` in a forked child without touching inherited connections or
   blocking on inherited mutexes.
5. **Multi-threaded and post-`fork()` regression coverage:** Every language test suite
   runs multi-threaded regression tests proving that concurrent status checks and
   metadata reads never drop an active writer’s POSIX lock, plus a `fork()` test that
   forks during an active parent transaction and verifies prompt `HandleOwnershipError`
   refusal on path-based `recognize_store(path)`, new `open_store(path)`,
   `open_read_only_guest(path)`, and inherited handle methods.

### Cross-Language `DirLock` Wire Units and Owner Identity

Because `DirLock` metadata (`locks/<name>.lock/owner-<token>.json`) is written by one
runtime and inspected by another, every implementation MUST emit and parse identical
platform wire units:

- **`boot_id`:** Lowercase canonical UUID string from `/proc/sys/kernel/random/boot_id`
  on Linux or `sysctl kern.bootsessionuuid` on macOS (`null` if unavailable).
  Never serialize formatted `kern.boottime` text.
- **`pid_namespace`:** On Linux, the decimal inode string parsed from
  `readlink("/proc/self/ns/pid")` (for example, `"4026531836"` from `pid:[4026531836]`);
  `null` where unsupported (such as macOS). Hostnames alone never prove a shared PID
  namespace.
- **`pid_start` and `pid_start_unit`:** Integer OS process start value paired with its
  explicit wire unit (`"linux_jiffies"` from `/proc/<pid>/stat` field 22 after the last
  `')'` on Linux; `"darwin_epoch_us"` exact integer microseconds from Darwin
  `KERN_PROC_PID` `p_starttime` on macOS; both `null` if unavailable).
- **Fail-closed comparison, post-rename sync recovery, and staging isolation:**
  Same-host dead-PID reclaim requires matching `host`, matching non-null `boot_id`,
  matching non-null `pid_namespace` on Linux, and matching `pid_start_unit` before
  evaluating `pid_start` differences; missing or incomparable identity fields are
  treated as insufficient evidence of death.
  Cross-host and fallback TTL expiration compares against the filesystem clock
  (`fs_now`) rather than local host wall clock alone.
  If `sync_dir(locks/)` fails after `rename()`, acquisition reconciles ambiguous
  publication by `token` and executes token-scoped release (`unlink` + `rmdir`) so a
  live owner is never stranded.
  Lock staging directories (`locks/.tmp-<token>/`) are left strictly to their owner
  online and collected only under explicit `quiescent=True`.
- **Shared golden vectors:** `conformance/` supplies nonzero-subsecond owner-identity
  golden vectors and tests live foreign-runtime lock contention before testing genuine
  PID reuse.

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
engine logic. Define every timeout, retry backoff interval, jitter cap, `DirLock` TTL,
`inbox/` replay-pruning window, WAL checkpoint size limit, and snapshot retention count
as a named, documented constant in one dedicated constants module per language, matching
the normative defaults in [format-spec.md](format-spec.md).

## Python Package Standards (`packages/python`)

The Python implementation follows `simple-modern-uv` and `tbd` Python conventions:

- **Runtime floor and layout:** Python `3.12+` using a `src/fsqlite/` layout
  (`packages/python/src/fsqlite/` and `packages/python/tests/`), including a PEP 561
  `py.typed` marker and a console entry point exposing `fsqlite`.
- **Zero runtime dependencies:** Import only Python standard library modules (`sqlite3`,
  `fcntl`, `os`, `pathlib`, `json`, `hashlib`, `ctypes` where needed for Darwin
  `statfs`). Enforce the patched SQLite floor (`>= 3.51.3` by default, failing closed
  with `UnsupportedSqliteVersionError`) against the actual `libsqlite3` linked into
  `sqlite3.sqlite_version_info` rather than assuming support from the Python version.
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
  `node:path`, `node:crypto`, `node:os`). Enforce the patched SQLite floor (`>= 3.51.3`
  by default) against the actual `libsqlite3` bundled into `node:sqlite`, enforce
  single-statement guarded rejection of `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`,
  `ROLLBACK`, `SAVEPOINT`, and `RELEASE` before execution on both `Tx` and `ReadTx`
  without requiring `DatabaseSync.setAuthorizer` (unavailable on the Node 22 floor), use
  exact Node `BigInt` stat calls (`{ bigint: true }`) and SQLite `BigInt` reads
  (`setReadBigInts(true)`) for `ProjectionManifest` `size_bytes`/`mtime_ns`/`ctime_ns`
  alongside 8-byte big-endian unsigned `BLOB` storage for `dev`/`ino`, and settle the
  Phase 3 macOS scope gate (read-only `/sbin/mount` cached per `st_dev` and libuv
  `fs.fsyncSync` error handling via feasibility probe or explicitly recorded
  source-based narrowing) before freezing Phase 3 macOS authoritative support.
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
`conformance/`. Parity is defined by **observable contract rules** (strict input
acceptance, schemas, error codes, exit codes, and explicit normalization of
nondeterministic fields) rather than fragile byte-for-byte comparisons against a single
reference runtime.

### Observable Parity and Strict JSON Acceptance Rules

Before any implementation serves as a comparison oracle, `conformance/` locks down four
cross-language parity contracts with shared raw-byte fixtures and expected JSON plus
exit-code pairs:

- **Strict JSON acceptance and cross-language numeric profile:** All three parsers MUST
  reject duplicate object keys (including duplicate `format` keys), reject non-integer
  numeric encodings (decimals such as `1179865420.0` or scientific exponents such as
  `1.17986542e9`) for schema integer fields like `app_id` and `version`, reject invalid
  UTF-8 or trailing bytes, enforce exact byte caps (`<= 64 KiB` descriptors, `<= 16 KiB`
  manifests, `init.intent.json`, and owner files; `<= 1 MiB` inbox envelopes), apply
  uniform unknown-field rules defined in [format-spec.md](format-spec.md), and enforce
  one cross-language numeric profile on all cross-language JSON payloads (including
  `inbox/` `payload` values) before callback entry: finite IEEE 754 binary64 numbers
  with integral values limited to the safe integer range `±(2^53 - 1)`, enforcing the
  integral safe-integer check **after binary64 rounding as well** (rejecting literals
  such as `9007199254740991.5` that Python and Node round to `9007199254740992` before
  callback entry), normalizing `-0` and `-0.0` to `0`, and rejecting unsafe integers and
  overflowing exponents across Python, TypeScript, and Rust (encode larger IDs as
  strings; retain the stricter raw-token integer checks for schema integer fields).
- **Canonical CLI flags, keyword-only/named GC options, and complete normalized
  envelopes across exits `0`-`4`:** Every `--json` CLI subcommand (`info`, `validate`,
  `stats`, `doctor`, `fsinspect`, `compact`, `gc`, `seal`) shares identical flag
  spellings (including all four `validate [--deep] [--blobs]` combinations where
  `--blobs` requires `--deep` and `blobs_mode == "cas"`, and
  `gc [--apply] [--dry-run] [--quiescent] [--retain N]` where bare `gc`, `--dry-run`,
  and `--quiescent` alone preview with `dry_run=True`, `--apply` alone returns
  `QuiescenceRequiredError`, `--dry-run --apply` returns `InvalidArgumentError`, and
  ONLY `--apply --quiescent` deletes; library APIs mirror this without positional
  ambiguity via Python keyword-only
  `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)` rejecting both
  positional boolean orders before I/O and named option objects/structs in TypeScript
  and Rust), complete normalized `--json` result and error envelopes across every exit
  code `0`-`4` (with explicit `null` for unavailable fields such as `descriptor`,
  `checks`, or `error`), strictly mount-only `fsinspect` success (`exit 0`, zero writes,
  `store: null` ALWAYS, including on empty directories, non-existent paths, and existing
  stores; use `info` for store inspection), `depth` and `checks` on `info`/`validate`,
  `effective_path` and `sharing_scope` (`"shared-local"`, `"process-private-disk"`, or
  `"process-memory"`) on `info`/`fsinspect`, `has_external_blobs` on `seal`, and strict
  separation between `IoError` (`exit 1`, including `SQLITE_IOERR`) and `corrupt`
  (`exit 3`).
- **Deterministic normalization of nondeterministic fields:** Golden comparisons apply
  an explicit normalizer that validates and replaces generated UUIDs (`store_id`,
  `attempt_id`, `token`, `epoch`), RFC 3339 timestamps, live PIDs, hostnames, absolute
  paths, `mount.resolution_method` (`<RESOLUTION_METHOD>`), and OS-specific `strerror`
  text with typed placeholders before asserting structural equality.
- **Language-neutral raw-byte oracle fixtures:** Raw-byte store directories paired with
  expected JSON and exit-code artifacts live in `conformance/` so Python, TypeScript,
  and Rust validate against the specification directly rather than drifting with one
  runtime’s quirks.

### Black-Box Fixture Vectors

Declarative JSON test cases, raw-byte fixtures, and pre-built store trees exercise every
`f2.0` contract independently of language internals:

- All six store recognition states (`not-a-store`, `invalid`, `unsupported`, `corrupt`,
  `in-flight`, `healthy`) across structural `recognize()` (`O(1)` in database byte size;
  `O(H)` in permanent receipt count on `snapshot`) and deep `validate(deep=True)` with
  complete normalized JSON envelopes across exits `0`-`4`, `IoError` (`exit 1`) vs.
  `corrupt` (`exit 3`), `durability="cache"` + `blobs_mode="cas"` classified as
  `invalid` (`InvalidArgumentError` on `init()`), all four `--deep`/`--blobs` flag
  combinations, permanent `commits/1..H` (enforcing exact
  `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding) + HEAD +
  still-present `< H` verification (distinguishing legally reclaimed `< H` history
  including reclaimed generation 1 on `open_or_create` once `H > 1` from damaged present
  files or missing `H`), always validating `fsqlite_blob_refs` structure and targets
  under `--deep` when `blobs_mode == "cas"`, and strictly mount-only `fsinspect`
  (`exit 0`, `store: null` always across empty directory, missing child, and existing
  store, zero writes, `mount.resolution_method` validated and normalized to
  `<RESOLUTION_METHOD>`)
- `fsqlite.json` strict JSON parsing, duplicate-key rejection, integer-encoding
  rejection, cross-language safe-integer binary64 payload profile (`±(2^53 - 1)`,
  rejecting binary64-rounded unsafe integers such as `9007199254740991.5` before
  callback entry, normalizing `-0` to `0`, and rejecting overflowing exponents),
  `blobs_mode` persistence and `durability="cache"` + `blobs_mode="cas"` rejection,
  unknown-field handling, forward-compatibility refusal, unified create-only publication
  sequence (`O_CREAT | O_EXCL` same-directory temp file -> `sync_file` -> `close` ->
  `link` -> `sync_dir` BEFORE `unlink`, preserving evidence on any failed barrier)
  across `init.intent.json` (plus `sync_dir(<store_dir>)` after adopting an existing
  intent), WAL `data.sqlite` baseline, and `fsqlite.json` descriptor, generation-1
  receipt-first `EEXIST` reconciliation enforcing exact
  `<12-digit-version>-<attempt_id>.sqlite` filename binding, Branch B fresh-UUID rebuild
  with zero cleanup of other attempts (leaving unknown orphans to quiescent GC), and
  `sync_dir(commits/)` / `sync_dir(<store_dir>)` adoption barriers
- `PRAGMA application_id`, `fsqlite_meta(store_id)` binding, SQLite `>= 3.51.3`
  admission, per-transaction `user_version <= handle.schema_version` /
  `NewerSchemaError` enforcement, single-statement guarded `Tx`
  (`!sqlite3_get_autocommit` / `in_transaction`, `TransactionAbortedError` after
  `INSERT OR ROLLBACK` or `RAISE(ROLLBACK)`, rejecting `ATTACH`, `DETACH`, `BEGIN`,
  `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`, `RELEASE`, raw DB handles, and Python
  `executescript()` before execution across all three bindings including Node 22 without
  `setAuthorizer`, rolling back active transactions on failed revision bump or `COMMIT`
  such as deferred FK `SQLITE_CONSTRAINT_FOREIGNKEY` while retiring unconfirmed
  connections and preserving constraint errors without retry, and gating `snapshot`
  publication strictly on recorded `COMMIT` success), single-statement guarded read-only
  `ReadTx` (`PRAGMA query_only = ON`, the same pre-execution rejection list including
  `ATTACH` and nested `SAVEPOINT`/`ROLLBACK TO`, `ReadOnlyTransactionError` rejecting
  DML/DDL in `read()`, and permanent invalidation via `!sqlite3_get_autocommit` /
  `in_transaction` across statements, iteration errors, and callback return), and
  `cached_projection` vacuum-invariant columns plus persisted `vacuum_state` (`0`/`1`)
  bypassing cache fills/reuse after a mid-`VACUUM` crash
- Linux `STATX_MNT_ID` (for `/proc/self/mountinfo` field 1) vs.
  `STATX_MNT_ID_UNIQUE` (strictly for `statmount(2)`) mount resolution, plus fail-closed
  rejected cache roots with explicit `allow_private_fallback=True`
  (`"process-private-disk"`, never `"shared-local"`) and `allow_memory_fallback=True`
  (`"process-memory"`)
- `snapshot` predecessor durability (`sync_dir(commits/)` after validating observed
  parent head `N` and BEFORE linking `commits/<N+1>.json` in every publisher including
  `inbox/` coalescing, keeping the post-link barrier and leaving no child receipt on
  failed parent barrier), base-copy SHA-256 verification against `parent_receipt.sha256`
  before user code (including reflinks), irrevocable `link(2)` CAS publication (exact
  `<12-digit-version>-<attempt_id>.sqlite` receipt filename binding on reconciliation in
  both mismatch directions, requiring distinct `attempt_id` AND distinct payload to
  prove loss, preserving all files and prohibiting replay on mismatch,
  `CommitOutcomeUnknownError`), permanent gap-free `commits/1..H` receipts from
  generation 1, 100% read-only `read()` / `read_latest()` with zero lease files
  (`leases/` reserved), empty-listing probes, bounded `read_latest` revalidation on
  stale-cached-head `ENOENT` after offline GC before reporting `corrupt` (separating
  inability to establish freshness from a true missing current head), unified ordered
  quiescent GC under `locks/gc.lock/` (Python keyword-only
  `gc(*, dry_run: bool = True, quiescent: bool = False, retain: int = 2)` rejecting both
  positional boolean orders before I/O, named options in TS/Rust, `--apply --quiescent`,
  requiring `read_latest` freshness, complete `commits/1..H` verification with exact
  receipt filename binding, and `sync_dir`, preflighting HEAD `H`, still-present
  historical members of `max(1, H - retain + 1)..H`, and `fsqlite_blob_refs` ->
  computing live blob set -> durably retiring excluded snapshots -> sweeping blobs;
  standalone blob sweep marks all still-present committed snapshots; `1 -> 2 -> 1`
  retention growth at same head succeeds), and `inbox/` safe-integer binary64 payload
  enforcement (including binary64-rounded unsafe integer rejection and `-0`
  normalization) plus predecessor and post-link `sync_dir(commits/)` and
  observed-snapshot length + SHA-256 verification against the same receipt before
  fast-path unlink (`CorruptStoreError` on mismatch) + `sync_dir(inbox/)` +
  replay-window pruning
- `blobs` verification for separated `blobs/cas/` and `blobs/cache/`,
  `durability="cache"` + `blobs_mode="cas"` disallowance, `ProjectionManifest` pre/post
  `stat` stability retries plus lossless 5-field
  `(dev, ino, ctime_ns, size_bytes, mtime_ns)` identity storage (`dev`/`ino` as 8-byte
  big-endian unsigned `BLOB`s and exact 64-bit / Node `BigInt` values for
  `size_bytes`/`mtime_ns`/`ctime_ns`, round-tripping adjacent nanoseconds and both sides
  of `2^63` across Python, TypeScript, and Rust) and verified pre-read source-clock
  lower bound for `racy` evaluation (excluding arbitrary neighbor file `mtime`s),
  `CasBlobs` dual-path durability with the explicit `blobs/.tmp-<uuid>` same-filesystem
  staging exception, shard/parent barriers, and pointer-last retention, unified ordered
  quiescent GC via `fsqlite_blob_refs` (live hash, orphan, and malformed retained
  registry leaving inventory unchanged with zero deletions; online `wal` `CasBlobs` GC
  deferred out of `f2.0`), and database-only `seal()` `has_external_blobs` reporting
- Advisory `DirLock` atomic rename/release, post-rename `sync_dir(locks/)` token
  reconciliation and release, quiescent-only collection of abandoned `locks/.tmp-*`,
  canonical wire units (`boot_id`, `pid_namespace`, `pid_start` + `pid_start_unit`),
  nonzero-subsecond golden vectors, live foreign-runtime contention, and `fs_now` TTL
  expiry

### Portable CLI Exit-Code Goldens

Golden tests verify human-readable output structure, actual on-disk inventory, complete
normalized `--json` envelopes across every exit code `0`-`4` (explicit `null` for
unavailable fields), canonical CLI flags (including all four
`validate [--deep] [--blobs]` combinations and the exact
`gc [--apply] [--dry-run] [--quiescent] [--retain N]` matrix: bare `gc`, `--dry-run`,
and `--quiescent` alone preview with zero deletions; `--apply` alone returns
`QuiescenceRequiredError`; `--dry-run --apply` returns `InvalidArgumentError`; ONLY
`--apply --quiescent` deletes), strictly mount-only `fsinspect` (`exit 0`, `store: null`
always across empty dir, missing child, and existing store, zero writes, normalizing
`mount.resolution_method` to `<RESOLUTION_METHOD>`), and exact process exit codes for
every `--json` CLI subcommand (`info`, `validate`, `stats`, `doctor`, `fsinspect`,
`compact`, `gc`, `seal`) across Python, TypeScript, and Rust using the shared
normalization contract above.

### Cross-Language Interoperability Matrix

Automated matrix tests verify full pairwise interoperability (`Python <-> TypeScript`,
`Python <-> Rust`, `TypeScript <-> Rust`) against shared store directories:

1. Create and populate a `wal` store (with `durability="authoritative"`, FTS5, triggers,
   and `CasBlobs` registered in `fsqlite_blob_refs`) in Runtime A; after Runtime A
   exits, open, query, validate (`--deep` and `--deep --blobs`), compact,
   garbage-collect (`--apply --quiescent` with one live hash, one orphan, and a
   malformed-registry zero-deletion negative check), and seal it in Runtime B.
2. Publish multiple `snapshot` generations (and `inbox/` batches exercising the
   safe-integer binary64 boundary) from Runtime A and Runtime B concurrently; validate
   permanent gap-free `commits/1..H` receipts, 100% read-only reads (zero lease files),
   and unified ordered quiescent GC (`--apply --quiescent`, including `1 -> 2 -> 1`
   retention growth) results from Runtime C.
3. Contend on advisory `DirLock` between a live Runtime A holder and Runtime B contender
   before exercising genuine dead-PID reclamation.
4. Round-trip `ProjectionManifest` rows containing adjacent nanosecond timestamps (such
   as `1797781183000000001` vs.
   `1797781183000000002`) and unsigned `dev`/`ino` values on both sides of `2^63`
   (8-byte big-endian `BLOB`s) across Python, TypeScript (using Node `BigInt` stats and
   reads), and Rust without precision loss or bind errors, and verify identical
   pre-execution rejection of `ATTACH` and nested `SAVEPOINT` / `ROLLBACK TO` across all
   three bindings.
5. Verify identical exit codes and complete normalized structured JSON envelopes
   (normalizing `mount.resolution_method` to `<RESOLUTION_METHOD>`, and asserting
   `fsinspect` `store: null` always with zero writes on an empty directory, missing
   child path, and existing store) from `fsqlite info`, `fsqlite validate`,
   `fsqlite stats`, and `fsqlite fsinspect` across all three CLIs on the same directory.

### Negative Probes and Crash-Point Injection

Parity tests explicitly exercise failure paths rather than happy paths alone:

- **Malformed, tampered, and partial state:** Corrupt `fsqlite.json` (including
  duplicate keys, float-encoded `app_id`, and disallowed `durability="cache"` +
  `blobs_mode="cas"`), unsafe integers beyond `±(2^53 - 1)`, binary64-rounded unsafe
  integers (such as `9007199254740991.5`), `-0` normalization, and overflowing exponents
  in `inbox/` payloads rejected before callback entry, malformed commit receipts
  violating exact `<12-digit-version>-<attempt_id>.sqlite` binding (tested in both
  mismatch directions on a lost `link` reply preserving all files and prohibiting
  replay, and rejected by `validate` and GC preflight), positional boolean arguments to
  Python `gc(True, False)` and `gc(False, True)` rejected before I/O, truncated or
  silently byte-altered snapshot SQLite files (rejected before write callbacks, before
  `CasBlobs` marking, and on fast-path `inbox/` cleanup where length and `quick_check`
  still pass but receipt SHA-256 mismatches, returning `CorruptStoreError` and leaving
  inputs queued), unified staging/`sync_dir`-before-`unlink` syscall-order and
  failed-barrier inventory checks across `init.intent.json` (before first byte,
  mid-write, post-link before `sync_dir`, adopter first payload write), WAL
  `data.sqlite` baseline, `fsqlite.json` descriptor, and `blobs/.tmp-<uuid>` (preserving
  evidence on every failed barrier), Branch B race testing both orderings of A’s `link`
  and B’s fresh-UUID rebuild (never deleting A’s winning payload), `SQLITE_IOERR` during
  `quick_check` returning `IoError` (`exit 1`) rather than `corrupt` (`exit 3`), invalid
  `--blobs` and `gc` flag combinations (`--blobs` without `--deep` or on non-CAS stores,
  `--apply` alone, `--dry-run --apply`), invalid retained `fsqlite_blob_refs` leaving
  snapshot and blob inventory completely unchanged, orphaned staging files, dangling
  `inbox/` envelopes, and stale advisory `DirLock` directories (distinguishing provably
  dead same-host PIDs from live PIDs, foreign PID namespaces, and foreign-host PIDs,
  while leaving `locks/.tmp-*` untouched online).
- **Transaction guard, failed-commit rollback, mid-`VACUUM` crash, and post-`fork()`
  regressions:** Caught `INSERT OR ROLLBACK` and trigger `RAISE(ROLLBACK)` followed by
  another statement inside `write()` asserting `TransactionAbortedError` and zero
  committed changes; failed revision bump or `COMMIT` while SQLite still holds an active
  transaction (tested with deferred foreign-key `SQLITE_CONSTRAINT_FOREIGNKEY` under
  `DEFERRABLE INITIALLY DEFERRED`) asserting `ROLLBACK` if active (or connection
  retirement if unconfirmed), preserved underlying constraint error without retrying the
  callback (even in `write_retryable()`), unchanged rows and revision, immediate reuse
  by another writer, and zero snapshot publication; pre-execution single-statement
  rejection of `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`, `SAVEPOINT`
  (including nested ORM `SAVEPOINT item` / `ROLLBACK TO item`), `RELEASE`, raw DB
  handles, and Python `executescript()` on both `Tx` and `ReadTx` (including on Node 22
  without `setAuthorizer`), asserting unchanged `database_list` after rollback and
  handle reuse and zero second-database side effects on a CAS conflict; DML/DDL inside
  `read()` asserting `ReadOnlyTransactionError` and unchanged rows and revision;
  automatic read-transaction rollback inside `read()` (for example under a SQLite heap
  allocation limit) asserting permanent `ReadTx` invalidation with
  `TransactionAbortedError` on both the next SQL statement and an immediate caught-error
  return; crash mid-`VACUUM` leaving `vacuum_state = 1` asserting `cached_projection`
  bypass; and `fork()` during a parent transaction asserting prompt
  `HandleOwnershipError` on path-based `recognize_store`, `open_store`, and
  `open_read_only_guest`.
- **Permission failures (`EACCES`) and guest reads:** Mode-000 directories and read-only
  store directories verifying `EACCES` propagation (`exit 1`) and confirming
  `read_only_guest()` either uses SQLite-coordinated reads or fails closed with
  `GuestReadRequiresExportError` without mutating the store, guarded by
  `make permission-bits`.
- **Commit-boundary fault injection and `SIGKILL` stress:** Inject failures before,
  during, and after `rename(2)` / `link(2)` publication (including `F1` predecessor
  durability crash cuts pausing Writer A after linking 2 and Writer B after linking 3
  before barriers, asserting `sync_dir(commits/)` before linking `N+1` preserves a
  complete surviving prefix and a failed parent barrier leaves no child receipt; lost
  `link` replies on generation 1 and later generations including both mismatch
  directions of receipt `attempt_id` vs.
  `snapshot` filename; unreadable destinations; post-link sync failures raising
  `CommitOutcomeUnknownError`; one-shot `DirLock` post-rename `sync_dir(locks/)` errors
  verifying token-scoped release while the process stays alive; all `C1`
  durable-receipt-before-cleanup crash cuts across `inbox/` post-commit/fast-path
  unlink, `retain=1` GC, and `fsqlite_inbox_applied` pruning; an inter-phase crash
  between `gc` snapshot retirement and `CasBlobs` sweep asserting
  `validate --deep --blobs` passes on restart; stale reader cached head `42` + cached
  negative lookup for `43` resuming after offline `retain=1` GC retiring `42` succeeding
  via bounded `read_latest` revalidation vs.
  a genuinely missing current head `43` still reporting `corrupt` and bounded freshness
  inability reported separately; independently cached directories and negative lookups
  with commit `H` completed before GC starts; and `ProjectionManifest` two-second
  source/store clock offset, future-dated neighbor file `mtime` in the delayed-rescan
  fixture asserting both digest and derived rows update, timestamp-preserving rename,
  and same-size in-place restore), test single-invocation `write()` vs.
  `write_retryable()` post-callback conflicts, inject initial `EIO` vs.
  `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` on durability barriers, and run multi-process
  `os._exit()` / `SIGKILL` loops asserting zero wedged locks, zero torn reads, and clean
  recovery on the next open.
- **Explicit network-mount test separation:** Local CI runs single-host POSIX,
  hidden-child Linux mount-topology (comparing `STATX_MNT_ID` against `mountinfo` field
  1 and `STATX_MNT_ID_UNIQUE` against `statmount(2)`), two-process rejected-cache-root
  relocation checks (`allow_private_fallback=True` vs.
  fail-closed default), and simulated-mount detection tests.
  Real cross-host NFSv4.1 behavior is validated in a dedicated opt-in two-host harness
  documented alongside `conformance/` so local results are never misreported as
  cross-host proof, and passing NFSv4.1 tests qualify only that tested coherence profile
  rather than SMB, 9p, or FUSE.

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
