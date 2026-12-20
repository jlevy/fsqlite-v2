//! Core library for `fsqlite` `f2.0`.

pub mod blobs;
pub mod dirlock;
pub mod durability;
pub mod errors;
pub mod gc;
pub mod inbox;
pub mod json_strict;
pub mod mount;
pub mod recognize;
pub mod snapshot;
pub mod wal;

pub use errors::{ErrorKind, FsqliteError, Result};
pub use rusqlite::types::Value as SqlValue;

/// Minimum required SQLite version for concurrent `f2.0` WAL admission (`3.51.3`).
pub const MIN_SQLITE_VERSION: (u32, u32, u32) = (3, 51, 3);

/// Return the linked/bundled SQLite version string reported by `rusqlite`.
#[must_use]
pub fn sqlite_version() -> &'static str {
    rusqlite::version()
}

/// Parse a dotted `major.minor.patch` SQLite version string into a comparable 3-tuple.
#[must_use]
pub fn parse_sqlite_version(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch_raw = parts.next()?;
    let patch_digits: String = patch_raw.chars().take_while(char::is_ascii_digit).collect();
    let patch = patch_digits.parse::<u32>().ok()?;
    Some((major, minor, patch))
}

/// Return the parsed linked/bundled SQLite version tuple.
#[must_use]
pub fn sqlite_version_tuple() -> Option<(u32, u32, u32)> {
    parse_sqlite_version(sqlite_version())
}

/// Verify that the linked/bundled SQLite version satisfies [`MIN_SQLITE_VERSION`] (`3.51.3`).
pub fn check_sqlite_version() -> Result<(u32, u32, u32)> {
    let raw = sqlite_version();
    let parsed = parse_sqlite_version(raw).ok_or_else(|| {
        FsqliteError::unsupported_sqlite_version(format!(
            "Unable to parse linked SQLite version string: {raw:?}."
        ))
    })?;
    if parsed < MIN_SQLITE_VERSION {
        return Err(FsqliteError::unsupported_sqlite_version(format!(
            "Linked SQLite version {raw} is older than required minimum {}.{}.{}.",
            MIN_SQLITE_VERSION.0, MIN_SQLITE_VERSION.1, MIN_SQLITE_VERSION.2
        )));
    }
    Ok(parsed)
}
