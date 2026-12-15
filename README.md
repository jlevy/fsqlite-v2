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
- **The Unix `fcntl` close-drops-lock hazard**, where opening and closing an unrelated
  file descriptor on an active SQLite file in one thread silently drops another thread’s
  POSIX lock.
- **Unreliable `flock` and WAL `-shm` on network mounts** (NFS, SMB, 9p, FUSE), which
  are common in cloud-agent sandboxes where `$HOME` is network-backed.
- **WAL growth, freelist bloat, and descending-insert B-tree fragmentation** after bulk
  API backfills.
- **Mixed blob and metadata storage**, where stuffing multi-kilobyte payloads into
  SQLite creates overflow-page bloat while writing thousands of tiny 100-byte sidecar
  files wastes 40x space on 4 KiB filesystem blocks.

`fsqlite` solves these failure modes once behind one language-neutral directory contract
(`f2.0`), with zero-dependency implementations in Python (`sqlite3`) and TypeScript
(`node:sqlite`) plus a native Rust crate (`rusqlite`).

## Core Capabilities

- **Right engine for the filesystem (`wal` and `snapshot`):**
  - **`wal` (default on verified local disk):** Hardened SQLite WAL (`>= 3.51.3`,
    `BEGIN IMMEDIATE`, `busy_timeout`, jittered retry, long-lived per-process connection
    guard, `(epoch, revision)` warm-cache hooks, `compact()`, `read_only_guest()`,
    atomic `seal()`). Zero external `flock`, sub-millisecond reads, ~1 to 5 ms
    multi-server writes, and instant crash recovery after `os._exit()` or `SIGKILL`.
  - **`snapshot` (for NFS/9p/SMB mounts or immutable versioned exports):** Lock-free
    atomic compare-and-swap publication via no-replace `link(2)` on commit manifests
    (`commits/<N>.json` -> `snapshots/<N>-<uuid>.sqlite`), lock-free reader leases,
    grace-period GC, reflink support, and an optional append-only `inbox/` for bursty
    multi-writer batching.
    Zero `flock`, zero `fcntl`, zero `-shm`, and zero `SIGKILL` lock wedges.
- **100% SQLite feature parity:** Both engines run ordinary SQLite with zero
  Session-extension dependency.
  FTS5, triggers, `ALTER TABLE` transactional migrations, `AUTOINCREMENT`,
  `ON CONFLICT`, virtual tables, `ANALYZE`, and ORMs work natively.
- **Automatic cloud-agent cache safety:** Fast read-only OS mount detection (no
  subprocess `flock` fork) refuses live WAL on non-local mounts, automatically relocates
  disposable `durability="cache"` stores off NFS `$HOME` onto verified local
  temp/runtime directories, and falls back cleanly when no local disk exists.
- **First-class hybrid blobs (`blobs`):** Standardizes the three-tier split (flat JSON
  <= 1 MiB, compact SQLite for > 1,000 rows and tiny < 2 to 4 KiB metadata, plain/CAS
  disk files for >= 4 to 16 KiB blobs) across explicit authority models (`CacheBlobs`,
  `CasBlobs`, and `ProjectionManifest`).
- **Coarse `DirLock` (`mkdir`):** Replaces `flock` for directory-level maintenance
  (`VACUUM`, mirror refreshes, staging, GC) with `owner.json` metadata, cancellable
  polling, and instant same-host dead-PID (`ESRCH`) reclamation.
- **Polyglot parity:** One normative format (`f2.0`), one language-neutral black-box
  conformance suite (`conformance/`), and one schema-agnostic operator CLI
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
