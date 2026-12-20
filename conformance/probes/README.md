# Node.js and macOS Feasibility Probe (`A17`, `A18`, and Open Decision `D4`)

This directory holds the standalone zero-dependency Node.js feasibility probe for
Parallel Pre-Freeze Gate #2 (Review items `A17` and `A18`, and Open Decision `D4` in the
[Implementation Plan](../../docs/project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)).
It evaluates two macOS runtime constraints documented in
[docs/format-spec.md](../../docs/format-spec.md) and
[docs/polyglot-guidelines.md](../../docs/polyglot-guidelines.md) before freezing Phase 3
(`packages/typescript`):

1. Read-only mount inspection on macOS when `fs.statfsSync` omits Darwin `f_flags`
   (`MNT_LOCAL`) and `f_fstypename`.
2. Bundled libuv `fs.fsyncSync(fd)` behavior on regular files, directories
   (`O_RDONLY | O_DIRECTORY`), and Darwin `F_FULLFSYNC` `EIO` error handling.

## Running the Probe

Run directly with Node `>= 22.18` or `24.x` (zero dependencies, pure ESM):

```bash
node conformance/probes/node_macos_probe.mjs
node conformance/probes/node_macos_probe.mjs --json
node conformance/probes/node_macos_probe.mjs --path / --json
node conformance/probes/node_macos_probe.mjs --json --iterations 1000 --path /tmp
```

The JSON report separates four top-level sections so empirical runtime results are never
conflated with build-specific source analysis or unmeasured checks:

- `measured`: Genuinely observed runtime facts on the current host, plus explicit
  `false` markers for unmeasured live checks (`injected_eio_fallback_measured`,
  `injected_allowed_fallbacks_measured`, `flock_syscall_audit_measured`).
- `synthetic_checks`: In-process unit checks covering positive-allowlist mount
  classification, fail-closed cache behavior on mixed valid and malformed `/sbin/mount`
  output or conflicting `st_dev` entries, cross-volume lookup parity, libuv version
  audit gating, and dynamic recommendation gating.
- `source_audit`: Build-labeled source analysis of libuv `deps/uv/src/unix/fs.c` for
  audited versions (`["1.50.0", "1.51.0", "1.52.1"]`), dynamically returning
  `"unknown_unverified_build"` for any other `process.versions.uv`.
- `gate_assessment`: Dynamically gated status and `d4_recommendation` computed from the
  measured checks, synthetic self-tests, host platform, and libuv audit match.
  The probe exits non-zero (`1`) if any synthetic self-test or measured basic check
  fails.

## Empirically Measured Results (macOS Darwin `arm64`, Node `24.19.0` / libuv `1.52.1`)

Captured locally via `node conformance/probes/node_macos_probe.mjs --json` and
`--path / --json` on `darwin/arm64` (OS release `25.5.0`, Node `24.19.0`, bundled libuv
`1.52.1`):

| Check | Empirically Measured Result | Assessment |
| --- | --- | --- |
| Built-in `node:sqlite` version | `3.53.3` (`ENABLE_FTS5=true`) | Passes `>= 3.51.3` admission floor |
| `fs.statfsSync(path)` keys | `bavail`, `bfree`, `blocks`, `bsize`, `ffree`, `files`, `frsize`, `type` (`type=26`) | Missing Darwin `f_flags` (`MNT_LOCAL`) and `f_fstypename` |
| `/sbin/mount` live parsing | 13 of 13 live mounts parsed (`0` unparsed, `0` conflicting `st_dev`), 12 `st_dev` buckets | APFS volume-group `/` and `/System/Volumes/Data` share `st_dev` with identical classification |
| `/sbin/mount` cold spawn | `~8-11 ms` (`1` total spawn) | One-time per-process startup cost |
| Cached per-`st_dev` warm lookup (1,000x) | `~20-25 us` mean (`~20 us` p50, `~31 us` p95) on `TMPDIR`; `~5 us` mean (`~3 us` p50) on `/` | Low warm overhead with zero additional spawns |
| Cross-volume `target_volume` and `temp_volume` | Reported separately; tested both APFS target with APFS `TMPDIR` and HFS+ target with APFS `TMPDIR` | Read-only fixture compares against `temp_volume`, avoiding false cross-volume failures |
| Read-only directory probe (`0500`, missing child) | Passed (`0` files created, matched `temp_volume` baseline) | Zero-write lookup verified on read-only directory |
| `fs.fsyncSync` regular file (`O_RDWR`) | Succeeded (`~4.0-4.8 ms` median over 5 flushes) | Ordinary writable file sync succeeds on APFS |
| `fs.fsyncSync` regular file (`O_RDONLY \| O_NOFOLLOW`) | Succeeded (`0.008-3.0 ms` observed across runs) | Supports `CasBlobs` `EEXIST` read-only target sync |
| `fs.fsyncSync` directory (`O_RDONLY \| O_DIRECTORY`) | Succeeded (`O_DIRECTORY=1048576`) | Ordinary directory descriptor sync succeeds on Darwin |
| `fs.fsyncSync` closed/invalid descriptor | Threw `EBADF` | Ordinary invalid-descriptor error propagates |
| Raw `fcntl(2)` in Node stdlib | Not exposed (`false`) | Pure ESM JS cannot call `F_FULLFSYNC` directly or inspect intermediate `errno` |
| Live injected `EIO` and allowed-fallback fsync tests | Not measured (`injected_eio_fallback_measured=false`, `injected_allowed_fallbacks_measured=false`) | Not exercised by this standalone script |
| Syscall-level `flock` audit | Not measured (`flock_syscall_audit_measured=false`) | No kernel syscall trace recorded by this script |

### Synthetic In-Process Self-Tests

In addition to live host measurements, `node_macos_probe.mjs` executes 27 deterministic
in-process self-tests (`synthetic_checks.all_passed=true`):

- **Positive-allowlist mount classification (16 cases):** Verifies that only allowlisted
  local disk filesystems (`apfs` and `hfs`) with the Darwin `local` flag classify as
  `local-disk` (`local_locks=true, persistent=true`); `tmpfs` with `local` classifies as
  `volatile-local` (`local_locks=true, persistent=false`); `nfs` and `smbfs` classify as
  `persistent-shared` (`local_locks=false, persistent=true`); and unrecognized
  filesystems (`(unclassifiedfs, local)`), FUSE variants (`(fuse.sshfs, local)`,
  `macfuse`, `osxfuse`, `fusefs`), `webdav`, `autofs`, `devfs`, allowlisted filesystems
  missing `local`, and malformed lines all fail closed as `classification="unknown"`
  (`local_locks=false, persistent=false`).
- **Fail-closed mount cache behavior (6 cases):** Verifies that mixed valid and
  malformed `/sbin/mount` output, ambiguous conflicting `st_dev` entries across distinct
  filesystem classifications, and `/sbin/mount` execution errors all fail closed without
  populating the positive cache (`byDev.size === 0`), while benign APFS firmlinked
  volume groups and cross-volume APFS target vs.
  HFS+ temp lookups resolve cleanly in a single spawn.
- **Source-audit version gating and dynamic recommendation gating (5 cases):** Verifies
  that unverified libuv builds report `"unknown_unverified_build"` and that
  `gate_assessment.d4_recommendation` blocks or remains pending whenever mount checks,
  synthetic checks, or libuv audit version matching fail.

## Source-Audited Libuv Behavior (Not a Live Fault-Injection Measurement)

The Darwin `EIO`-masking assessment in `source_audit` comes strictly from inspecting
bundled libuv source (`deps/uv/src/unix/fs.c`, `uv__fs_fsync` / `uv__fs_work` on
`__APPLE__`) for the specific audited libuv versions `["1.50.0", "1.51.0", "1.52.1"]`.
It is **not** a live syscall fault-injection measurement.

In those audited libuv builds, the Darwin `fsync` implementation executes:

1. Call `fcntl(fd, 51)` (`F_FULLFSYNC`). If it returns `0`, return success; otherwise
   fall through unconditionally without checking `errno`.
2. Call `fcntl(fd, 85)` (`F_BARRIERFSYNC`). If it returns `0`, return success; otherwise
   fall through unconditionally without checking `errno`.
3. Call `fsync(fd)` and return its result.

Because those audited libuv builds do not restrict fallback to unsupported-operation
errors (`{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`), an initial hardware `EIO` from
`F_FULLFSYNC` is masked whenever `F_BARRIERFSYNC` or `fsync(fd)` returns `0`.
Closed-descriptor `EBADF` propagates only because all three syscalls fail with `EBADF`.
If the probe runs on any other libuv version outside `["1.50.0", "1.51.0", "1.52.1"]`,
`source_audit` sets `matches_audited_libuv_build: false` and reports
`"unknown_unverified_build"` instead of asserting a constant.

## Unmeasured and Pending Coverage for Full Authoritative macOS Support

If the project pursues full `f2.0` `durability="authoritative"` parity on Node.js/macOS
without native addons, the following items remain **unmeasured and pending** before that
freeze gate can close:

1. **Injected Darwin `fsync` fault coverage on Node 22.18+ and Node 24.x:** Live
   fault-injection tests on both regular files and directories
   (`O_RDONLY | O_DIRECTORY`) comparing an injected initial `EIO` from `F_FULLFSYNC`
   against each allowed unsupported-operation fallback (`ENOTSUP`, `EOPNOTSUPP`,
   `EINVAL`, `ENOTTY`).
2. **Real non-local mount coverage on macOS:** Live `/sbin/mount` runs against real
   mounted NFS and FUSE/macFUSE volumes (the local macOS run observed APFS and HFS+
   volumes, while NFS, SMB, FUSE, and failure modes were tested via synthetic vectors).
3. **Kernel-level `flock` verification:** Tracing the probe or TypeScript mount
   inspector under `dtruss` or equivalent OS tracing if syscall-level proof of zero
   `flock` calls is required (`flock_syscall_audit_measured: false` in `measured`;
   static inspection confirms `node_macos_probe.mjs` calls no locking APIs).

## Phase 3 Open Decision `D4` Scope Options

In `node_macos_probe.mjs`, `gate_assessment.d4_recommendation` is gated dynamically on
all measured mount checks, basic fsync and SQLite checks, synthetic self-tests, host
platform, and `source_audit.matches_audited_libuv_build`.

Aligned with Open Decision `D4` in the
[Implementation Plan](../../docs/project/specs/active/plan-2026-12-15-fsqlite-toolkit.md),
Phase 3 (`packages/typescript`) has two explicit paths before freeze:

1. **Adopt deliberate source-based narrowing of Node.js/macOS authoritative support
   (explicit `D4` scope decision):**
   - Approve read-only `/sbin/mount` cached per `st_dev` with positive-allowlist
     classification and fail-closed cache handling for macOS mount inspection in
     `packages/typescript` (while continuing to use `/proc/self/mountinfo` or
     `statmount(2)` on Linux).
   - Adopt **source-based narrowing** explicitly based on the audited libuv
     `deps/uv/src/unix/fs.c` behavior rather than claiming unverified power-cut
     `EIO`-non-masking durability on Node.js/macOS or adding a native C/N-API addon:
     - Document Node.js on macOS as non-power-cut `EIO`-hardened on audited libuv
       builds.
     - Default Node.js on macOS to `durability="cache"`, and require an explicit caller
       acknowledgment option (for example, `allowUnverifiedMacosFsync: true` or
       equivalent opt-in) to open `durability="authoritative"` stores from Node.js on
       Darwin, failing closed otherwise.
     - Preserve full `durability="authoritative"` parity on Linux across Python,
       TypeScript, and Rust, and full Darwin `F_FULLFSYNC` `EIO`-preservation parity on
       macOS in Python (`packages/python`) and Rust (`crates/fsqlite-core`).
2. **Keep the Phase 3 Node.js/macOS authoritative gate open until live verification
   completes:**
   - Do not mark full authoritative Node.js/macOS support as verified until the
     unmeasured items above (Node 22.18+ and 24.x file and directory injected-`EIO` vs.
     `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` measurements and live NFS/FUSE mount runs)
     are completed and recorded against an approved zero-native-dependency runtime
     mechanism.

Revisit source-based narrowing only if upstream libuv/Node restricts Darwin
`uv__fs_fsync` fallback strictly to `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` or exposes
an equivalent built-in strict barrier API, and live fault-injection tests confirm that
behavior on supported Node releases.

## References

- [node_macos_probe.mjs](node_macos_probe.mjs)
- [Normative `f2.0` Format Specification](../../docs/format-spec.md)
- [Polyglot Engineering Guidelines](../../docs/polyglot-guidelines.md)
- [Implementation Plan](../../docs/project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
