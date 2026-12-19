# Contributing to fsqlite

Contributions are welcome.
Correctness and concurrency changes should start by naming the durable invariant at
stake and adding a failing regression test (or conformance vector) before implementing
the fix.

## Development Setup

Install `uv` (`>= 0.11.26`) and Python `3.12+` for repository checks and the Python
package. Install Node (`>= 22.18.0 < 23 || ^24.0.0 || >= 26.0.0`) with `pnpm` when
working on `packages/typescript/`, and stable Rust (`cargo`, `rustfmt`, `clippy`,
`cargo-deny`) when working on `crates/`.

Run the unified handoff gate before opening or updating a pull request:

```bash
make check
```

Focused targets:

```bash
make fix            # format Markdown (flowmark) and apply safe lint/format fixes
make check-docs     # verify links, editorial rules, and guideline footers
make docs-format    # auto-format Markdown with pinned flowmark-rs==0.4.0
make check-tbd      # check tbd repository health
```

## Engineering Expectations

- Read [docs/design-principles.md](docs/design-principles.md),
  [docs/format-spec.md](docs/format-spec.md), and
  [docs/polyglot-guidelines.md](docs/polyglot-guidelines.md) before changing on-disk
  layouts, locking rules, or public APIs.
- Keep Python (`packages/python`) and TypeScript (`packages/typescript`) runtime
  dependency-free.
- Never introduce `flock` or SQLite Session extension requirements.
- Make destructive maintenance (`compact`, `gc`, cache replacement) fail closed
  (requiring explicit quiescence where the format contract demands it) and cover failure
  paths with automated tests.
  Automated store repair is out of scope for `f2.0`.
- Update [docs/format-spec.md](docs/format-spec.md) and `conformance/` in the same pull
  request whenever an on-disk invariant changes.
- Follow [SUPPLY-CHAIN-SECURITY.md](SUPPLY-CHAIN-SECURITY.md) before adding or upgrading
  any development or build dependency.
- Follow [common-doc-guidelines.md](https://github.com/jlevy/practical-prose) for all
  Markdown documentation; `AGENTS.md` is excluded from `flowmark` so the `tbd`-managed
  block remains verbatim, while `scripts/check_docs.py` checks links, footers, and
  editorial rules across all maintained Markdown files.

## Reporting Bugs

Open a GitHub issue with your OS, filesystem type and mount options, language runtime
and SQLite version (`sqlite3.sqlite_version` or `node -v`), a minimal reproduction, and
the output of `fsqlite doctor` and `fsqlite fsinspect`. Avoid attaching private database
contents.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
