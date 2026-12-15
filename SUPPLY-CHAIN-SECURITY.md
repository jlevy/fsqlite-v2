# Supply-Chain Security

This repository applies a uniform cross-ecosystem supply-chain baseline across Python
(`uv`), TypeScript (`pnpm`), Rust (`cargo`), and GitHub Actions.
The governing policy is the `tbd` `supply-chain-hardening` guideline and the
[Supply Chain Hardening guidebook](https://github.com/jlevy/supply-chain-hardening).

## Core Policy

1. **Zero runtime dependencies in Python and TypeScript.** `packages/python` uses
   Python’s standard library (`sqlite3`, `fcntl`, `os`, `pathlib`, `json`, `hashlib`);
   `packages/typescript` uses Node’s built-in modules (`node:sqlite`, `node:fs`,
   `node:crypto`, `node:path`). Any runtime dependency in Rust (`crates/fsqlite-core`)
   requires an explicit architectural justification and passes `cargo-deny`.
2. **14-day release cool-off everywhere.** New versions of direct or transitive
   dependencies (including development, lint, test, and CI tooling) must have been
   published for at least 14 full days before adoption unless a maintainer-approved,
   time-limited exception is recorded in this file.
3. **No install-time code execution.**
   - **Python (`uv`):** `uv.toml` enforces `exclude-newer = "14 days"` and
     `no-build = true` (wheels only; no sdist `setup.py` execution).
     Install with `--frozen`.
   - **TypeScript (`pnpm`):** `pnpm-workspace.yaml` enforces `minimumReleaseAge: 20160`,
     `minimumReleaseAgeStrict: true`, `strictDepBuilds: true`,
     `trustPolicy: no-downgrade`, `blockExoticSubdeps: true`, and explicit `allowBuilds`
     denials. Install with `--frozen-lockfile --ignore-scripts`.
   - **Rust (`cargo`):** Commit `Cargo.lock`, run every Cargo command with `--locked`,
     inspect every new `build.rs` and proc-macro crate, and enforce `deny.toml`
     (`cargo-deny`) for advisories, licenses, and unknown registries.
4. **Pinned zero-install runners and GitHub Actions.**
   - Never invoke unpinned `npx`, `uvx`, `pnpm dlx`, or `curl | sh`. Tools invoked
     through `uvx` (such as `flowmark-rs==0.4.0` in `Makefile`) use exact versions with
     `--isolated --no-build`.
   - Pin every GitHub Action in `.github/workflows/` to a full 40-character commit SHA
     with a version comment, declare minimal `permissions: { contents: read }`, and set
     `persist-credentials: false` on checkout.
5. **Dependabot cooldown.** `.github/dependabot.yml` enforces a 14-day cooldown on all
   automated update proposals.

## Dependency Change Workflow

Before adding or upgrading any dependency:

1. Confirm the dependency is genuinely needed and check its repository, maintainers,
   license, and build scripts.
2. Verify the target version has cleared the 14-day cool-off.
3. Regenerate only the affected lockfile (`uv.lock`, `pnpm-lock.yaml`, or `Cargo.lock`)
   and inspect the lock diff.
4. Run the ecosystem audit (`pip-audit`, `pnpm audit`, or `cargo deny --locked check`)
   and `make check`.
5. Commit the lockfile alongside the manifest change.

## Exceptions

**Agents never self-approve supply-chain exceptions.** If an urgent security fix inside
the 14-day window or a temporary audit ignore is required, prepare a record below naming
the exact package and version (or advisory ID), technical scope, rationale, maintainer
approval date, and a review date no more than 90 days ahead.

### Active Exceptions

None.

### Resolved Exceptions

None.

## Release Controls

- Agents never create git tags, GitHub releases, or registry publications.
- Maintainers publish releases through OIDC trusted publishing (PyPI, npm, crates.io)
  with no long-lived registry tokens stored in repository secrets, following
  `tbd guidelines release-engineering-rules`.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
