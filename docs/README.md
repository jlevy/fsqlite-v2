# fsqlite Documentation

This directory holds the durable, language-independent design, specification, and
engineering guidelines for `fsqlite`. Read them in order when onboarding or before
changing on-disk formats, concurrency contracts, or cross-language APIs.

## Reading Order

1. [Core Principles, Goals, and Guidelines](design-principles.md): why `fsqlite` exists,
   explicit goals and non-goals, the ten invariants every implementation must uphold,
   and decision boundaries against plain SQLite and client/server databases.
2. [System Architecture](architecture.md): end-to-end design of the `wal` engine,
   `snapshot` CAS engine, read-only mount-locality detection, hybrid blob storage
   (`blobs`), and coarse `DirLock`.
3. [Normative `f2.0` Format Specification](format-spec.md): exact directory layout,
   `fsqlite.json` schema, recognition state machine, commit and GC invariants,
   durability barriers, and CLI exit-code contract shared across Python, TypeScript, and
   Rust.
4. [Polyglot Engineering Guidelines](polyglot-guidelines.md): language-specific
   conventions, toolchains, quality gates, packaging rules, and shared conformance
   testing across Python, TypeScript, and Rust.

## Active Project Plans

Implementation phases, milestones, and bead links live under
`docs/project/specs/active/`:

- [fsqlite Polyglot Toolkit Implementation Plan](project/specs/active/plan-2026-12-15-fsqlite-toolkit.md)

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
