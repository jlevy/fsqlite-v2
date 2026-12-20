# Node.js / macOS Feasibility Probe (`A17` / Open Decision `D4`)

This directory holds the standalone zero-dependency Node.js feasibility probe for
Parallel Pre-Freeze Gate #2 (Review item `A17` and Open Decision `D4` in the
[Implementation Plan](../../docs/project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)).
It measures the two macOS runtime constraints documented in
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
node conformance/probes/node_macos_probe.mjs --json --iterations 1000 --path /tmp
```

## Measured Results (macOS Darwin `arm64`, Node `24.19.0`)

Captured locally via `node conformance/probes/node_macos_probe.mjs --json` on
`darwin/arm64` (OS release `25.5.0`, Node `24.19.0`, bundled libuv `1.52.1`):

| Check | Measured Result | Assessment |
| --- | --- | --- |
| Built-in `node:sqlite` version | `3.53.3` (`ENABLE_FTS5=true`) | Passes `>= 3.51.3` admission floor |
| `fs.statfsSync(path)` keys | `bavail`, `bfree`, `blocks`, `bsize`, `ffree`, `files`, `frsize`, `type` (`type=26`) | Missing `f_flags` (`MNT_LOCAL`) and `f_fstypename` |
| `/sbin/mount` parsing | 13 of 13 live mounts parsed (`0` unparsed), 12 `st_dev` buckets | APFS volume-group `/` and `/System/Volumes/Data` share `st_dev` cleanly |
| `/sbin/mount` cold spawn | `7.351 ms` (1 total spawn) | One-time per-process startup cost |
| Cached per-`st_dev` warm lookup (1,000x) | `25.774 us` mean, `22.333 us` p50, `36.166 us` p95 (`285.2x` speedup) | Negligible overhead, zero additional spawns |
| Read-only directory probe (`0500`, missing child) | Passed (`0` files created, `0` `flock` calls) | Strictly read-only, safe for `fsinspect` and `recognize` |
| Synthetic mount classification (10 vectors) | 10 of 10 passed (APFS, HFS+, NFS, SMB, macFUSE, osxfuse, fusefs, autofs, tmpfs, malformed) | Fail-closed classification verified |
| `fs.fsyncSync` regular file (`O_RDWR`) | Succeeded (`5.957 ms` median over 5 flushes) | Hardware flush latency consistent with `F_FULLFSYNC` |
| `fs.fsyncSync` regular file (`O_RDONLY \| O_NOFOLLOW`) | Succeeded (`3.832 ms`) | Supports `CasBlobs` `EEXIST` read-only target sync |
| `fs.fsyncSync` directory (`O_RDONLY \| O_DIRECTORY`) | Succeeded (`4.019 ms` median over 5 flushes; `O_DIRECTORY=1048576`) | Directory durability barrier works on Darwin |
| `fs.fsyncSync` closed/invalid descriptor | Threw `EBADF` | Propagates `EBADF` because all fallback calls fail with `EBADF` |
| Raw `fcntl(2)` in Node stdlib | Not exposed (`false`) | Pure ESM JS cannot call `F_FULLFSYNC` or inspect intermediate `errno` |

### Bundled Libuv `fs.fsyncSync` Darwin `EIO`-Masking Confirmation

Inspection of bundled libuv `1.52.1` (`deps/uv/src/unix/fs.c`, `_uv__fs_work` /
`uv__fs_fsync` on `__APPLE__`) in Node `24.19.0` confirms the exact Darwin syscall
sequence:

1. Call `fcntl(fd, 51)` (`F_FULLFSYNC`). If return value is `0`, return success.
   Otherwise fall through unconditionally without inspecting `errno`.
2. Call `fcntl(fd, 85)` (`F_BARRIERFSYNC`). If return value is `0`, return success.
   Otherwise fall through unconditionally without inspecting `errno`.
3. Call `fsync(fd)` and return its result.

Because libuv does not restrict fallback to unsupported-operation errors
(`{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}`), an initial hardware `EIO` returned by
`F_FULLFSYNC` is silently masked if `F_BARRIERFSYNC` or plain `fsync(fd)` returns `0`.
No zero-native-dependency Node.js standard library API exposes raw `fcntl(2)` to
implement strict error discrimination in JavaScript.

## Phase 3 Open Decision `D4` Recommendation

Based on the measured results above, adopt the following Phase 3 (`packages/typescript`)
contract before freeze:

1. **Mount inspection on macOS (`approved`):** Use read-only `/sbin/mount` execution
   cached per `st_dev` in `packages/typescript` on Darwin.
   It requires zero native addons, performs zero filesystem writes and zero `flock`
   calls, resolves APFS firmlinked volume groups cleanly via `st_dev`, fails closed on
   unparseable output or unknown filesystems, and runs in `~22 us` p50 after a single
   `~7 ms` cold spawn. Linux continues to use `/proc/self/mountinfo` (`statx`
   `STATX_MNT_ID` or visible parent-ID topology) or `statmount(2)`.
2. **Authoritative durability on Node.js/macOS (`narrow explicitly`):** Do not silently
   claim `f2.0` `EIO`-non-masking power-cut durability on Node.js/macOS, and do not add
   a native C or N-API addon dependency.
   Instead:
   - Document Node.js on macOS as **non-power-cut `EIO`-hardened** due to bundled libuv
     `uv__fs_fsync` error masking.
   - Default Node.js on macOS to `durability="cache"` workflows, and require an explicit
     caller acknowledgment option (for example, `allowUnverifiedMacosFsync: true` or
     equivalent explicit opt-in) to open `durability="authoritative"` stores from
     Node.js on Darwin, failing closed otherwise.
   - Keep full `durability="authoritative"` parity on **Linux across Python, TypeScript,
     and Rust**, and full Apple hardware-barrier `EIO`-preservation parity on **macOS in
     Python (`packages/python`) and Rust (`crates/fsqlite-core`)**.

Revisit this narrowing only if upstream libuv/Node restricts Darwin `uv__fs_fsync`
fallback strictly to `{ENOTSUP, EOPNOTSUPP, EINVAL, ENOTTY}` or exposes an equivalent
built-in strict barrier API.

## References

- [node_macos_probe.mjs](node_macos_probe.mjs)
- [Normative `f2.0` Format Specification](../../docs/format-spec.md)
- [Polyglot Engineering Guidelines](../../docs/polyglot-guidelines.md)
- [Implementation Plan](../../docs/project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
