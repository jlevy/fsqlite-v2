# fsqlite

**Fast, concurrent, flock-free SQLite and hybrid blob storage for Python, TypeScript,
and Rust.**

`fsqlite` is a lightweight, server-free SQLite toolkit for multi-process local
applications and coding agents.
It packages ordinary SQLite with a filesystem-aware store protocol, hybrid plain-file
blob storage, and coarse directory locking so independent servers, CLIs, desktop apps,
and background workers share data cleanly without `flock`, without database daemons, and
without losing SQLite features.

## Why fsqlite Exists

Modern local-first tools run several processes against one shared directory: multiple
local web or RPC servers, a native desktop shell, short-lived CLI commands, background
sync workers, and coding agents.
Standard SQLite is fast and durable, yet multi-process applications repeatedly
re-implement the same fragile plumbing:

- **`BEGIN DEFERRED` lock-upgrade deadlocks** that return `SQLITE_BUSY` immediately
  instead of honoring `busy_timeout`.
- **Reader-blocks-writer stalls** in rollback-journal mode when a long read holds out
  concurrent writers.
- **The Unix `fcntl` close-drops-lock hazard**, where raw file-descriptor `open`/`close`
  cycles on an active SQLite file or separately linked SQLite libraries in one process
  silently drop another thread’s POSIX lock.
- **Unreliable `flock` and WAL `-shm` on network mounts** (NFS, SMB, 9p, FUSE), which
  are common in cloud-agent sandboxes where `$HOME` is network-backed.
- **WAL growth, freelist bloat, and descending-insert B-tree fragmentation** after bulk
  API backfills.
- **Mixed blob and metadata storage**, where stuffing multi-kilobyte payloads into
  SQLite creates overflow-page bloat while writing thousands of tiny 100-byte sidecar
  files wastes 40x space on 4 KiB filesystem blocks.

`fsqlite` solves these failure modes once behind one language-neutral directory contract
(`f2.0`), targeting zero-dependency implementations in Python (`sqlite3`) and TypeScript
(`node:sqlite`) plus a native Rust crate (`rusqlite`). Multi-language support,
multi-host network mount support, and latency figures below are **design targets until
measured** and validated against the shared conformance suite (`conformance/`).

## Core Capabilities

- **Right engine for the filesystem (`wal` and `snapshot`):**
  - **`wal` (default on verified local persistent disk):** Hardened SQLite WAL
    (requiring patched SQLite `>= 3.51.3` by default, `BEGIN IMMEDIATE`,
    single-invocation `write()` with opt-in `write_retryable()`, single-statement
    guarded `Tx` rejecting `ATTACH`, `DETACH`, `BEGIN`, `COMMIT`, `END`, `ROLLBACK`,
    `SAVEPOINT`, `RELEASE`, raw DB handles, Python `executescript()`, and post-rollback
    statements with `TransactionAbortedError` while rolling back any failed revision
    bump or `COMMIT` that still holds an active transaction, retiring the connection if
    unconfirmed, and preserving constraint errors without callback retry, guarded
    read-only `ReadTx` with `PRAGMA query_only = ON`, `ReadOnlyTransactionError`, the
    same single-statement guarded rejection list compatible with Node 22 without
    `setAuthorizer`, and permanent invalidation on automatic SQLite rollback,
    `busy_timeout`, per-process connection registry with path-level post-`fork()`
    rejection (`HandleOwnershipError`), vacuum-safe `(epoch, revision, vacuum_state)`
    warm-cache hooks, `compact(vacuum=False)`, SQLite-coordinated `read_only_guest()`,
    and atomic database-only `seal()`). Targets zero external `flock`, sub-millisecond
    reads, ~1 to 5 ms multi-server writes (design targets until measured), and automatic
    crash recovery after `os._exit()` or `SIGKILL`.
  - **`snapshot` (for qualified shared mounts or immutable versioned exports):**
    Lock-free atomic compare-and-swap publication via irrevocable no-replace `link(2)`
    on permanent gap-free commit manifests (`commits/1..H` ->
    `snapshots/<12-digit-version>-<attempt_id>.sqlite`, enforcing exact receipt filename
    binding on all reconciliation, validation, and GC preflight paths) using local
    private SQLite staging with base-copy SHA-256 verification before mutation,
    predecessor durability (`sync_dir(commits/)` after validating observed parent head
    `N` before linking `commits/<N+1>.json`, keeping the post-link barrier too), and
    publication gated on recorded `COMMIT` success (skipping publication and rolling
    back active transactions on failed revision bump or `COMMIT`), 100% read-only reads
    (no lease files written during reads; `leases/` reserved for future online GC;
    bounded `read_latest` revalidation on stale-cached-head `ENOENT` after offline GC
    before reporting `corrupt`), unified ordered quiescent GC (`--apply --quiescent`,
    requiring `read_latest` freshness and complete `1..H` receipt verification while
    protecting still-present retained history; online concurrent destructive GC deferred
    out of `f2.0`), reflink support on local filesystems, and an optional append-only
    `inbox/` for bursty multi-writer batching with safe-integer binary64 JSON payloads
    plus predecessor and post-link `sync_dir(commits/)` and snapshot length/SHA-256
    verification before unlink.
    Zero `flock`, zero shared-mount SQLite locks, zero `-shm`, and zero `SIGKILL` lock
    wedges; shared-mount qualification is scoped to tested coherence profiles (initially
    two-host NFSv4.1) rather than assumed across SMB, 9p, or FUSE.
- **SQLite feature parity within guarded transactions:** Both engines run ordinary
  SQLite with zero Session-extension dependency.
  FTS5, triggers, `ALTER TABLE` transactional migrations, `AUTOINCREMENT`,
  `ON CONFLICT`, virtual tables, and `ANALYZE` work natively.
  Query builders and ORMs integrate through single-transaction SQL execution on guarded
  `Tx` and `ReadTx` handles while `fsqlite` owns transaction boundaries and rejects
  caller-issued nested `SAVEPOINT`, `ROLLBACK TO`, and `RELEASE` before execution
  (guarded nested savepoints are deferred out of `f2.0`).
- **Automatic cloud-agent cache safety:** Read-only OS mount detection (separating
  `local_locks` from `persistent` so `tmpfs`/`ramfs` serve caches only, with zero
  `flock` probes) refuses live `wal` on non-local or volatile authoritative mounts,
  auto-relocates disposable `durability="cache"` stores off NFS `$HOME` onto verified
  `0700` local directories (`FSQLITE_LOCAL_CACHE_ROOT`, `$XDG_RUNTIME_DIR`, or
  `$TMPDIR`/`/tmp`), fails closed on rejected cache roots by default, surfaces
  `effective_path` and `sharing_scope`, and keeps both private local-disk fallback
  (`allow_private_fallback=True`, `"process-private-disk"`) and process-local `:memory:`
  fallback (`allow_memory_fallback=True`, `"process-memory"`) strictly opt-in.
- **First-class hybrid blobs (`blobs`):** Standardizes the three-tier split (`Tier 0`
  flat atomic JSON <= 512 KiB to 1 MiB and <= ~1,000 rows, `Tier 1` compact SQLite for
  `> 1,000` rows and tiny `< 2 to 4 KiB` metadata, `Tier 2` plain/CAS disk files for
  `>= 4 to 16 KiB` payloads) across separated subtrees (`blobs/cas/` and `blobs/cache/`)
  and explicit authority models (`CacheBlobs`, `CasBlobs` for
  `durability="authoritative"` stores only with persisted `blobs_mode`, transactional
  `fsqlite_blob_refs`, and unified ordered quiescent GC, and `ProjectionManifest` with
  lossless 5-field `(dev, ino, ctime_ns, size_bytes, mtime_ns)` identity storage using
  8-byte big-endian unsigned `BLOB`s for `dev`/`ino` and exact 64-bit / Node `BigInt`
  values for sizes and timestamps plus a verified pre-read source-filesystem-clock lower
  bound for `racy` re-hash safety).
- **Advisory coarse `DirLock`:** Replaces `flock` for directory-level maintenance
  (`compact`, mirror refreshes, rebuilds, GC) via atomic rename of a non-empty staging
  directory containing token-named `owner-<token>.json`, canonical cross-language host
  and PID identity, cancellable polling, instant same-host dead-PID (`ESRCH`)
  reclamation, token-scoped `unlink` + `rmdir` release (including post-rename sync
  recovery), and explicit quiescence plus apply intent (`gc --apply --quiescent` /
  Python keyword-only `gc(dry_run=False, quiescent=True)` and named options in
  TypeScript and Rust) for all destructive GC in `f2.0` (bare `gc`, `--dry-run`, and
  `--quiescent` alone preview; `--apply` alone returns `QuiescenceRequiredError`;
  `--dry-run --apply` returns `InvalidArgumentError`).
- **Polyglot parity:** One normative format (`f2.0`), one language-neutral black-box
  conformance suite (`conformance/`), structural `recognize` (`O(1)` in database byte
  size; `O(H)` in permanent receipt count on `snapshot`) vs.
  deep `validate --deep [--blobs]`, complete normalized `--json` envelopes across exits
  `0`-`4` (including strictly mount-only `fsinspect` with `store: null` always), and one
  schema-agnostic operator CLI
  (`fsqlite info | validate | stats | compact | seal | gc | doctor | fsinspect`).

## Repository Layout

```text
docs/                         # Core principles, architecture, f2.0 format spec, polyglot guidelines
docs/project/specs/active/    # Active implementation planning specs tracked with tbd beads
conformance/                  # Language-neutral f2.0 fixtures, crash/race tests, CLI goldens
packages/python/              # Pure-Python package & CLI over stdlib sqlite3 (zero runtime deps)
packages/typescript/          # Pure-TypeScript package & CLI over node:sqlite (zero runtime deps)
crates/                       # Rust fsqlite-core library & fsqlite native CLI over rusqlite
scripts/                      # Repository-wide doc, editorial, and supply-chain verification gates
```

## Documentation

Start with the [documentation map](docs/README.md):

- [Core Principles, Goals, and Guidelines](docs/design-principles.md): why `fsqlite`
  makes each trade-off and the invariants every change must uphold.
- [System Architecture](docs/architecture.md): detailed design of the `wal` engine,
  `snapshot` CAS engine, mount detection, hybrid blobs, and `DirLock`.
- [Normative `f2.0` Format Specification](docs/format-spec.md): exact on-disk layout,
  state recognition, durability barriers, and concurrency contracts shared across
  languages.
- [Polyglot Engineering Guidelines](docs/polyglot-guidelines.md): Python, TypeScript,
  and Rust tooling, conformance, durability, and packaging rules.
- [Implementation Plan Spec](docs/project/specs/active/plan-2026-12-15-fsqlite-toolkit.md):
  phased build plan linked to `tbd` beads.

## Development

Run the single handoff gate locally (see [CONTRIBUTING.md](CONTRIBUTING.md) and
[SUPPLY-CHAIN-SECURITY.md](SUPPLY-CHAIN-SECURITY.md)):

```bash
make check        # full handoff gate: Markdown format, doc links/rules, and active language suites
make fix          # auto-format Markdown and apply machine-applicable code fixes
make check-docs   # verify links, footers, and editorial rules
```

## License

MIT. See [LICENSE](LICENSE).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
