# `fsqlite` (TypeScript / Node.js)

Zero-dependency TypeScript implementation of the `fsqlite` `f2.0` SQLite and hybrid blob
toolkit over Node.js built-in `node:sqlite`.

## Requirements

- Node.js `>= 22.18.0 < 23 || ^24.0.0 || >= 26.0.0` (built-in `node:sqlite` linked with
  SQLite `>= 3.51.3`).
- On macOS (`darwin`), `fsqlite` uses cached read-only `/sbin/mount` lookup per `st_dev`
  and honors the `A17` / `D4` scope decision regarding libuv `fs.fsyncSync` `EIO`
  masking (see [conformance/probes/README.md](../../conformance/probes/README.md)).

## Development

From the repository root:

```bash
make ts-check
make check
```

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
