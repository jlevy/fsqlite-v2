# fsqlite `f2.0` Conformance Corpus

This directory holds the language-neutral `f2.0` conformance schemas, raw-byte fixtures,
decision vectors, and schedule catalog defined by the
[Normative `f2.0` Format Specification](../docs/format-spec.md).
Python, TypeScript, and Rust implementations validate directly against this corpus so
cross-language parity is grounded in the specification rather than any single runtime.

## Directory Layout

All runners discover the corpus from a single top-level index at
[manifest.json](manifest.json):

```text
conformance/
  README.md                               # Corpus layout and adapter CLI contract
  manifest.json                           # Top-level discovery index (format_version: f2.0)
  schemas/
    error-taxonomy.json                   # Canonical library errors, JSON codes, and exits 0-4
    cli-envelopes.json                    # Normalized --json envelopes across all 8 subcommands
    normalization.json                    # Deterministic golden-comparison normalization rules
  fixtures/
    strict-json/                          # Raw-byte fsqlite.json fixtures + cases.json
    recognition/cases.json                # Declarative store-state recipes + EACCES probes
    mountinfo/                            # Real Linux /proc/self/mountinfo files + cases.json
    dirlock/cases.json                    # Cross-language owner-<token>.json & reclaim vectors
    schedules/schedules.json              # Catalog of all normative conformance categories
```

Additional harness components such as the CLI conformance runner
(`conformance/runner.py`), executable protocol model (`conformance/model/`), and runtime
feasibility probes (`conformance/probes/`) consume [manifest.json](manifest.json) and
these schemas directly.

## Schema Contracts

- **[schemas/error-taxonomy.json](schemas/error-taxonomy.json):** Defines every
  normative typed error (`library_error`), canonical `error.code` (`json_code`), CLI
  `exit_code` (`0` through `4`), recognition state mapping, and required `error.details`
  keys (`attempt_id` and `version` for `COMMIT_OUTCOME_UNKNOWN`; `format` for
  `UNSUPPORTED_FORMAT`).
- **[schemas/cli-envelopes.json](schemas/cli-envelopes.json):** Defines normalized
  `--json` envelopes for all store subcommands (`info`, `validate`, `stats`, `doctor`,
  `compact`, `gc`, `seal`) with explicit `null` values for every unavailable top-level
  key and all six `checks` keys across exits `0` through `4`, all four
  `validate [--deep] [--blobs]` flag combinations, the strictly mount-only `fsinspect`
  envelope (`exit 0`, zero writes, `store: null` always across empty, missing, and
  existing store paths), the unified `gc` flag matrix (`--dry-run | --apply`,
  `--quiescent`, `--retain <N>`: bare `gc`, `--dry-run`, `--quiescent`, and
  `--dry-run --quiescent` preview; `--apply` alone raises `QuiescenceRequiredError`;
  `--dry-run --apply` raises `InvalidArgumentError`; only `--apply --quiescent`
  deletes), and database-only `seal` (`has_external_blobs`).
- **[schemas/normalization.json](schemas/normalization.json):** Specifies structural
  validation followed by deterministic replacement of UUIDv4 values (`<UUID>` /
  `<UUID_1>`), UTC RFC 3339 timestamps (`<TIMESTAMP>`), store paths (`<STORE_DIR>` /
  `<ROOT>`), SQLite versions (`<SQLITE_VERSION>`), `mount.resolution_method` enum values
  (`<RESOLUTION_METHOD>`), host/process tokens (`<HOST>`, `<PID>`, `<BOOT_ID>`,
  `<PID_NS>`, `<PID_START>`, `<WRITER_ID>`), variable byte/duration metrics, and
  diagnostic `error.message` text while prohibiting normalization of error codes, exit
  codes, enums, or check verdicts.

## Fixture Suites

- **[fixtures/strict-json/cases.json](fixtures/strict-json/cases.json):** 27 raw-byte
  `fsqlite.json` files on disk covering valid `wal`, `snapshot`, and `wal+cas`
  descriptors, duplicate `"format"` keys, decimal/exponent/string/boolean `app_id`
  encodings, non-JSON numeric constants (`NaN`, `Infinity`) rejected before format
  dispatch, wrong `app_id`, unknown `f2.0` keys, forbidden `durability="cache"` paired
  with `blobs_mode="cas"` (`cache-with-cas.json`), leading UTF-8 BOM (`0xEF 0xBB 0xBF`),
  exact `65537`-byte oversized JSON, `f1.0`/`f3.0` unsupported format dispatch, invalid
  enum/UUID/timestamp values, truncated JSON, and non-object JSON arrays.
- **[fixtures/recognition/cases.json](fixtures/recognition/cases.json):** 37 declarative
  directory-setup recipes for all six recognition states (`not-a-store`, `in-flight`,
  `invalid`, `unsupported`, `corrupt`, `healthy`) across structural and deep checks
  (including isolated snapshot manifest SHA-256 mismatch, surgically corrupted WAL
  B-tree pages, independent CAS registry and CAS blob negative cases, and distinct
  caller `foreign_key_violations` reporting), plus non-root `EACCES` permission probes
  (`requires_permission_bits: true`) that MUST propagate `IoError` (`exit 1`).
- **[fixtures/mountinfo/cases.json](fixtures/mountinfo/cases.json):** Raw Linux
  `/proc/self/mountinfo` files testing hidden-child NFS over-mounts, stacked
  same-mountpoint over-mounts (`parent_id` equal to shadowed `mount_id`), `STATX_MNT_ID`
  vs. forbidden `STATX_MNT_ID_UNIQUE` joins, octal-escaped mount points (`\040`, `\011`,
  `\134`), volatile `tmpfs`/`ramfs` (`local_locks=true, persistent=false`), unverified
  `overlay` and FUSE fail-closed classification, NFSv4.1 shared mounts, and local disks
  (`ext4`, `xfs`, `btrfs`).
- **[fixtures/dirlock/cases.json](fixtures/dirlock/cases.json):** Cross-language
  `owner-<token>.json` wire vectors with nonzero-subsecond Darwin `darwin_epoch_us`
  microseconds, Linux `/proc/<pid>/stat` parsing samples with spaces and parentheses in
  `comm`, explicit `platform` (`linux` vs.
  `darwin`) `pid_namespace` checks (two equal non-null namespaces on Linux; `null` valid
  on Darwin), `boot_id` and `local_locks` reclaim gating, `EPERM` treated as alive,
  missing or incomparable `pid_start` routing to strict `fs_now_ms - mtime_ms > ttl_ms`
  boundary expiry.
- **[fixtures/schedules/schedules.json](fixtures/schedules/schedules.json):** Structured
  catalog of all 13 normative conformance categories, the Cross-Language JSON Numeric
  Profile (`+-(2^53 - 1)` finite binary64 safe-integer boundary including post-rounding
  rejection of `9007199254740991.5`), and black-box schedules spanning `A1`-`A18`,
  `A20`-`A23`, `A26`-`A27`, `B1`-`B8`, `C1`-`C17`, `D1`-`D8`, `E1`-`E14`, and
  `F1`-`F10`.

## Adapter CLI Contract (`--cli`)

Any conforming Python, TypeScript, or Rust implementation connects to the black-box
conformance runner by passing separate command argv tokens after `--cli` (place runner
flags such as `--suite` or `--json` before `--cli`, quoting only individual arguments as
needed):

```bash
# Python implementation
python3 conformance/runner.py --cli uv run --directory packages/python --frozen fsqlite

# TypeScript implementation
python3 conformance/runner.py --cli node packages/typescript/dist/cli.js

# Rust implementation
python3 conformance/runner.py --cli target/debug/fsqlite
```

The CLI executable invoked via `--cli` MUST satisfy four rules:

1. **Consistent subcommand and flag spellings:** Implement `info`, `validate [--deep]
   [--blobs]`, `stats`, `doctor`, `fsinspect`, `compact [--vacuum]`, `gc [--dry-run |
   --apply] [--quiescent] [--retain <N>]`, and `seal <dir> <dest>`, each accepting
   `--json`.
2. **Single UTF-8 JSON object on stdout:** Emit exactly one JSON object to stdout under
   `--json` matching [schemas/cli-envelopes.json](schemas/cli-envelopes.json) with no
   omitted keys and explicit `null` for every unavailable field.
3. **Exact process exit codes (`0` through `4`):** Exit `0` for healthy/success
   (including strictly mount-only `fsinspect`), `1` for operational/argument/I/O errors,
   `2` for `in-flight`, `3` for `corrupt`, and `4` for `not-a-store`, `invalid`, or
   `unsupported`.
4. **Non-root permission gate:** Run `make permission-bits` before executing cases
   marked `requires_permission_bits: true` so `EACCES` tests never pass vacuously under
   `root` or `CAP_DAC_OVERRIDE`.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
