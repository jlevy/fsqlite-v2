//! Strict RFC 8259 JSON acceptance rules, Cross-Language JSON Numeric Profile (`E10`),
//! bounded `O_NOFOLLOW` regular-file reading, and `fsqlite.json` descriptor parsing.
//!
//! Implements `docs/format-spec.md#strict-json-acceptance-rules` and
//! `docs/format-spec.md#fsqlitejson-schema`.

use std::ffi::CString;
use std::fmt;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

use crate::errors::{FsqliteError, Result};

/// Canonical `f2.0` store format string.
pub const FORMAT_VERSION: &str = "f2.0";
/// Canonical `PRAGMA application_id` (`0x4653514C` / `"FSQL"`).
pub const APP_ID: i64 = 0x4653_514C;

pub const MAX_DESCRIPTOR_BYTES: usize = 65_536;
pub const MAX_MANIFEST_BYTES: usize = 16_384;
pub const MAX_INTENT_BYTES: usize = 16_384;
pub const MAX_OWNER_BYTES: usize = 16_384;
pub const MAX_INBOX_BYTES: usize = 1_048_576;

/// Minimum safe IEEE-754 binary64 integer: `-(2^53 - 1)`.
pub const SAFE_INT_MIN: i64 = -9_007_199_254_740_991;
/// Maximum safe IEEE-754 binary64 integer: `+(2^53 - 1)`.
pub const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;
pub const INT32_MIN: i64 = i32::MIN as i64;
pub const INT32_MAX: i64 = i32::MAX as i64;

/// UTF-8 byte-order mark rejected by strict JSON parsing.
pub const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];

/// Exact required key set of an `f2.0` `fsqlite.json` store descriptor.
pub const DESCRIPTOR_REQUIRED_KEYS: [&str; 7] = [
    "format",
    "store_id",
    "engine",
    "durability",
    "blobs_mode",
    "app_id",
    "created_at",
];

const MAX_NESTING_DEPTH: usize = 128;

/// Error raised when raw JSON bytes violate `f2.0` Strict JSON Acceptance Rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictJsonError {
    pub message: String,
}

impl StrictJsonError {
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StrictJsonError {}

/// Failure modes for [`read_bounded_regular_file`].
#[derive(Debug)]
pub enum BoundedReadError {
    /// Target path does not exist (`ENOENT`).
    NotFound(std::io::Error),
    /// Target path is a symlink (`ELOOP`), directory (`EISDIR`), FIFO, socket, or device.
    NonRegularFile(String),
    /// Target regular file exceeds the caller-specified byte cap.
    TooLarge(String),
    /// OS permission or hardware I/O error (`EACCES`, `EPERM`, `EIO`, etc.).
    Io(FsqliteError),
}

impl fmt::Display for BoundedReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(err) => write!(f, "file not found: {err}"),
            Self::NonRegularFile(msg) | Self::TooLarge(msg) => f.write_str(msg),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for BoundedReadError {}

/// Configuration options for [`parse_json_strict_bytes`].
#[derive(Debug, Clone)]
pub struct StrictJsonOptions<'a> {
    /// Optional byte length ceiling checked BEFORE UTF-8 decoding.
    pub max_bytes: Option<usize>,
    /// Object keys requiring an exact raw JSON integer token matching `^(0|-?[1-9][0-9]*)$`
    /// within `[SAFE_INT_MIN, SAFE_INT_MAX]`.
    pub schema_int_keys: &'a [&'a str],
    /// Object keys requiring either `null` or an exact raw JSON integer token within
    /// `[SAFE_INT_MIN, SAFE_INT_MAX]`.
    pub nullable_schema_int_keys: &'a [&'a str],
    /// When `true`, enforces the `E10` Cross-Language JSON Numeric Profile on all numbers.
    pub validate_payload_numbers: bool,
}

impl Default for StrictJsonOptions<'_> {
    fn default() -> Self {
        Self {
            max_bytes: None,
            schema_int_keys: &[],
            nullable_schema_int_keys: &[],
            validate_payload_numbers: true,
        }
    }
}

/// Validated `fsqlite` `f2.0` `fsqlite.json` store descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreDescriptor {
    pub format: String,
    pub store_id: String,
    pub engine: String,
    pub durability: String,
    pub blobs_mode: String,
    pub app_id: i64,
    pub created_at: String,
}

impl StoreDescriptor {
    /// Serialize to a [`serde_json::Value`] object containing the exact 7 descriptor keys.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut obj = Map::with_capacity(7);
        obj.insert("format".to_owned(), Value::String(self.format.clone()));
        obj.insert("store_id".to_owned(), Value::String(self.store_id.clone()));
        obj.insert("engine".to_owned(), Value::String(self.engine.clone()));
        obj.insert(
            "durability".to_owned(),
            Value::String(self.durability.clone()),
        );
        obj.insert(
            "blobs_mode".to_owned(),
            Value::String(self.blobs_mode.clone()),
        );
        obj.insert("app_id".to_owned(), Value::Number(self.app_id.into()));
        obj.insert(
            "created_at".to_owned(),
            Value::String(self.created_at.clone()),
        );
        Value::Object(obj)
    }
}

// ---------------------------------------------------------------------------
// Format & identifier helpers
// ---------------------------------------------------------------------------

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

/// Return `true` iff `s` is a canonical lowercase RFC 4122 UUIDv4 string.
#[must_use]
pub fn is_valid_uuidv4(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if ch != b'-' {
                    return false;
                }
            }
            14 => {
                if ch != b'4' {
                    return false;
                }
            }
            19 => {
                if !matches!(ch, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !is_lower_hex(ch) {
                    return false;
                }
            }
        }
    }
    true
}

/// Return `true` iff `s` is a canonical lowercase hyphenated UUID string (any version).
#[must_use]
pub fn is_valid_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        match idx {
            8 | 13 | 18 | 23 => {
                if ch != b'-' {
                    return false;
                }
            }
            _ => {
                if !is_lower_hex(ch) {
                    return false;
                }
            }
        }
    }
    true
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Return `true` iff `s` is a valid calendar RFC 3339 UTC timestamp ending in `Z`
/// (`YYYY-MM-DDTHH:MM:SS[.f{1,9}]Z`).
#[must_use]
pub fn is_valid_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    // Minimum length: "YYYY-MM-DDTHH:MM:SSZ" (20 bytes)
    if b.len() < 20 || b[b.len() - 1] != b'Z' {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_ascii_digits(&b[0..4]),
        parse_ascii_digits(&b[5..7]),
        parse_ascii_digits(&b[8..10]),
        parse_ascii_digits(&b[11..13]),
        parse_ascii_digits(&b[14..16]),
        parse_ascii_digits(&b[17..19]),
    ) else {
        return false;
    };

    if year == 0 || !(1..=12).contains(&month) {
        return false;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return false;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return false;
    }

    // Optional fractional seconds: `.` followed by 1..=9 ASCII digits before trailing `Z`.
    let tail = &b[19..b.len() - 1];
    if tail.is_empty() {
        return true;
    }
    if tail[0] != b'.' {
        return false;
    }
    let frac = &tail[1..];
    (1..=9).contains(&frac.len()) && frac.iter().all(u8::is_ascii_digit)
}

/// Return `true` iff `s` is a lowercase 64-character hexadecimal SHA-256 string.
#[must_use]
pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(is_lower_hex)
}

/// Return `true` iff `name` is a safe single path segment with no traversal or NUL bytes.
#[must_use]
pub fn is_safe_single_segment(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Generate a canonical lowercase RFC 4122 UUIDv4 string.
#[must_use]
pub fn new_uuidv4() -> String {
    uuid::Uuid::new_v4().hyphenated().to_string()
}

/// Compute the lowercase hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Convert Unix epoch days (1970-01-01 = 0) to proleptic Gregorian `(year, month, day)`.
///
/// Uses Howard Hinnant's `civil_from_days` algorithm.
#[must_use]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Format a [`SystemTime`] as strict RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
#[must_use]
pub fn format_system_time_rfc3339_utc(time: SystemTime) -> String {
    let (total_secs, micros) = match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => (dur.as_secs() as i64, dur.subsec_micros()),
        Err(err) => {
            let dur = err.duration();
            let secs = dur.as_secs() as i64;
            let nanos = dur.subsec_nanos();
            if nanos == 0 {
                (-secs, 0)
            } else {
                (-secs - 1, (1_000_000_000 - nanos) / 1_000)
            }
        }
    };
    let days = total_secs.div_euclid(86_400);
    let sec_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

/// Return current UTC timestamp formatted as strict RFC 3339 ending in `Z`.
#[must_use]
pub fn utc_now_iso() -> String {
    format_system_time_rfc3339_utc(SystemTime::now())
}

// ---------------------------------------------------------------------------
// Custom RFC 8259 recursive-descent strict JSON parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedTokenKind {
    ExactInt(i64),
    NegativeZeroInt,
    Other,
}

struct StrictParser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    options: &'a StrictJsonOptions<'a>,
}

impl<'a> StrictParser<'a> {
    fn new(text: &'a str, options: &'a StrictJsonOptions<'a>) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            pos: 0,
            options,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_root(mut self) -> std::result::Result<Value, StrictJsonError> {
        self.skip_ws();
        let (value, _) = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(StrictJsonError::new(format!(
                "Trailing characters after JSON value at byte offset {}.",
                self.pos
            )));
        }
        Ok(value)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> std::result::Result<(Value, ParsedTokenKind), StrictJsonError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(StrictJsonError::new(format!(
                "JSON nesting depth exceeds maximum of {MAX_NESTING_DEPTH}."
            )));
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| StrictJsonError::new("Unexpected end of JSON input."))?;

        match b {
            b'{' => {
                let obj = self.parse_object(depth + 1)?;
                Ok((Value::Object(obj), ParsedTokenKind::Other))
            }
            b'[' => {
                let arr = self.parse_array(depth + 1)?;
                Ok((Value::Array(arr), ParsedTokenKind::Other))
            }
            b'"' => {
                let s = self.parse_string()?;
                Ok((Value::String(s), ParsedTokenKind::Other))
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok((Value::Bool(true), ParsedTokenKind::Other))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok((Value::Bool(false), ParsedTokenKind::Other))
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok((Value::Null, ParsedTokenKind::Other))
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(StrictJsonError::new(format!(
                "Unexpected byte 0x{b:02x} at byte offset {} (non-JSON token or syntax error).",
                self.pos
            ))),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> std::result::Result<(), StrictJsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(StrictJsonError::new(format!(
                "Invalid JSON literal at byte offset {}.",
                self.pos
            )))
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> std::result::Result<Map<String, Value>, StrictJsonError> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.pos += 1;
        self.skip_ws();

        let mut map = Map::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(map);
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(StrictJsonError::new(format!(
                    "Expected JSON object string key at byte offset {}.",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err(StrictJsonError::new(format!(
                    "Duplicate JSON object key: {key:?}."
                )));
            }

            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(StrictJsonError::new(format!(
                    "Expected ':' after object key at byte offset {}.",
                    self.pos
                )));
            }
            self.pos += 1;

            let (val, tok_kind) = self.parse_value(depth)?;

            if self.options.schema_int_keys.contains(&key.as_str()) {
                match tok_kind {
                    ParsedTokenKind::ExactInt(n) if (SAFE_INT_MIN..=SAFE_INT_MAX).contains(&n) => {}
                    ParsedTokenKind::ExactInt(n) => {
                        return Err(StrictJsonError::new(format!(
                            "Schema integer field {key:?} value {n} is outside safe integer range."
                        )));
                    }
                    ParsedTokenKind::NegativeZeroInt | ParsedTokenKind::Other => {
                        return Err(StrictJsonError::new(format!(
                            "Schema integer field {key:?} requires an exact JSON integer token."
                        )));
                    }
                }
            } else if self
                .options
                .nullable_schema_int_keys
                .contains(&key.as_str())
                && !val.is_null()
            {
                match tok_kind {
                    ParsedTokenKind::ExactInt(n) if (SAFE_INT_MIN..=SAFE_INT_MAX).contains(&n) => {}
                    ParsedTokenKind::ExactInt(n) => {
                        return Err(StrictJsonError::new(format!(
                            "Nullable schema integer field {key:?} value {n} is outside safe integer range."
                        )));
                    }
                    ParsedTokenKind::NegativeZeroInt | ParsedTokenKind::Other => {
                        return Err(StrictJsonError::new(format!(
                            "Nullable schema integer field {key:?} requires an exact JSON integer token or null."
                        )));
                    }
                }
            }

            map.insert(key, val);

            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(map);
                }
                _ => {
                    return Err(StrictJsonError::new(format!(
                        "Expected ',' or '}}' in JSON object at byte offset {}.",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> std::result::Result<Vec<Value>, StrictJsonError> {
        debug_assert_eq!(self.peek(), Some(b'['));
        self.pos += 1;
        self.skip_ws();

        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }

        loop {
            let (val, _) = self.parse_value(depth)?;
            items.push(val);

            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(items);
                }
                _ => {
                    return Err(StrictJsonError::new(format!(
                        "Expected ',' or ']' in JSON array at byte offset {}.",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> std::result::Result<u16, StrictJsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(StrictJsonError::new("Truncated \\uXXXX escape sequence."));
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a') + 10,
                b'A'..=b'F' => u16::from(b - b'A') + 10,
                _ => {
                    return Err(StrictJsonError::new(format!(
                        "Invalid hex digit in \\uXXXX escape at byte offset {}.",
                        self.pos
                    )));
                }
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> std::result::Result<String, StrictJsonError> {
        debug_assert_eq!(self.peek(), Some(b'"'));
        self.pos += 1;

        let mut out = String::new();
        let mut run_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(&self.text[run_start..self.pos]);
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                out.push_str(&self.text[run_start..self.pos]);
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| {
                    StrictJsonError::new("Unterminated escape sequence in JSON string.")
                })?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if code == 0 {
                            return Err(StrictJsonError::new(
                                "NUL byte (\\u0000) is forbidden inside JSON string values.",
                            ));
                        }
                        if (0xD800..=0xDBFF).contains(&code) {
                            // Must be immediately followed by a low surrogate \uDC00..\uDFFF.
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(StrictJsonError::new(
                                    "Lone high UTF-16 surrogate is forbidden inside JSON strings.",
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(StrictJsonError::new(
                                    "High UTF-16 surrogate followed by non-low surrogate.",
                                ));
                            }
                            let combined = 0x10000
                                + ((u32::from(code) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                StrictJsonError::new(
                                    "Invalid Unicode scalar value from surrogates.",
                                )
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(StrictJsonError::new(
                                "Lone low UTF-16 surrogate is forbidden inside JSON strings.",
                            ));
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                StrictJsonError::new("Invalid Unicode scalar value.")
                            })?;
                            out.push(ch);
                        }
                    }
                    _ => {
                        return Err(StrictJsonError::new(format!(
                            "Invalid escape character '\\{}' at byte offset {}.",
                            esc as char,
                            self.pos - 1
                        )));
                    }
                }
                run_start = self.pos;
                continue;
            }
            if b < 0x20 {
                return Err(StrictJsonError::new(format!(
                    "Unescaped control byte 0x{b:02x} is forbidden inside JSON string."
                )));
            }
            self.pos += 1;
        }

        Err(StrictJsonError::new("Unterminated JSON string literal."))
    }

    fn parse_number(&mut self) -> std::result::Result<(Value, ParsedTokenKind), StrictJsonError> {
        let start = self.pos;

        if self.peek() == Some(b'-') {
            self.pos += 1;
        }

        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(StrictJsonError::new(
                        "Leading zeros are forbidden in JSON numbers.",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(StrictJsonError::new(format!(
                    "Invalid JSON number syntax at byte offset {start}."
                )));
            }
        }

        let mut has_frac = false;
        if self.peek() == Some(b'.') {
            has_frac = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StrictJsonError::new(
                    "JSON fractional number requires at least one digit after '.'.",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let mut has_exp = false;
        if matches!(self.peek(), Some(b'e' | b'E')) {
            has_exp = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StrictJsonError::new(
                    "JSON exponent requires at least one digit.",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let token = &self.text[start..self.pos];

        if !has_frac && !has_exp {
            if token == "-0" {
                // Non-schema payloads normalize `-0` to integer `0`; schema integer keys reject it.
                return Ok((
                    Value::Number(Number::from(0_i64)),
                    ParsedTokenKind::NegativeZeroInt,
                ));
            }
            if let Ok(int_val) = token.parse::<i64>() {
                if self.options.validate_payload_numbers
                    && !(SAFE_INT_MIN..=SAFE_INT_MAX).contains(&int_val)
                {
                    return Err(StrictJsonError::new(format!(
                        "JSON integer {token:?} is outside safe binary64 integer range [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
                    )));
                }
                return Ok((
                    Value::Number(Number::from(int_val)),
                    ParsedTokenKind::ExactInt(int_val),
                ));
            }
            if self.options.validate_payload_numbers {
                return Err(StrictJsonError::new(format!(
                    "JSON integer {token:?} is outside safe binary64 integer range [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
                )));
            }
            if let Ok(u_val) = token.parse::<u64>() {
                return Ok((Value::Number(Number::from(u_val)), ParsedTokenKind::Other));
            }
            let f_val = token.parse::<f64>().map_err(|_| {
                StrictJsonError::new(format!("Failed to parse JSON number {token:?}."))
            })?;
            if !f_val.is_finite() {
                return Err(StrictJsonError::new(format!(
                    "JSON number overflows finite IEEE-754 binary64: {token:?}."
                )));
            }
            let num = Number::from_f64(f_val).ok_or_else(|| {
                StrictJsonError::new(format!("Non-finite JSON number {token:?}."))
            })?;
            return Ok((Value::Number(num), ParsedTokenKind::Other));
        }

        // Fractional or scientific-notation number token.
        let mut f_val = token
            .parse::<f64>()
            .map_err(|_| StrictJsonError::new(format!("Failed to parse JSON float {token:?}.")))?;
        if !f_val.is_finite() {
            return Err(StrictJsonError::new(format!(
                "JSON number overflows finite IEEE-754 binary64: {token:?}."
            )));
        }
        if self.options.validate_payload_numbers {
            if f_val.fract() == 0.0
                && !((SAFE_INT_MIN as f64)..=(SAFE_INT_MAX as f64)).contains(&f_val)
            {
                return Err(StrictJsonError::new(format!(
                    "JSON number {token:?} rounds to an out-of-range integer outside [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
                )));
            }
            if f_val == 0.0 {
                // Normalize -0.0 to +0.0.
                f_val = 0.0;
            }
        }
        let num = Number::from_f64(f_val)
            .ok_or_else(|| StrictJsonError::new(format!("Non-finite JSON number {token:?}.")))?;
        Ok((Value::Number(num), ParsedTokenKind::Other))
    }
}

/// Parse raw UTF-8 JSON bytes enforcing all `f2.0` Strict JSON Acceptance Rules.
pub fn parse_json_strict_bytes(
    raw: &[u8],
    options: &StrictJsonOptions<'_>,
) -> std::result::Result<Value, StrictJsonError> {
    if let Some(max_bytes) = options.max_bytes
        && raw.len() > max_bytes
    {
        return Err(StrictJsonError::new(format!(
            "JSON payload exceeds maximum size of {max_bytes} bytes (got {}).",
            raw.len()
        )));
    }
    if raw.starts_with(UTF8_BOM) {
        return Err(StrictJsonError::new(
            "UTF-8 BOM is forbidden in f2.0 JSON files.",
        ));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|err| StrictJsonError::new(format!("Invalid UTF-8 in JSON payload: {err}")))?;

    StrictParser::new(text, options).parse_root()
}

/// Parse and validate `fsqlite.json` bytes in strict `f2.0` classification order.
///
/// Step 3 (byte cap `<= 65536`, UTF-8 without BOM, valid duplicate-free RFC 8259 JSON object)
/// executes BEFORE Step 4 format dispatch (`format != "f2.0"` -> `UnsupportedFormatError`),
/// followed by strict `f2.0` key/type/value checks and `E12` (`cache` + `cas` rejection).
pub fn parse_descriptor_bytes(raw: &[u8]) -> Result<StoreDescriptor> {
    let opts = StrictJsonOptions {
        max_bytes: Some(MAX_DESCRIPTOR_BYTES),
        schema_int_keys: &[],
        nullable_schema_int_keys: &[],
        validate_payload_numbers: true,
    };
    let parsed = parse_json_strict_bytes(raw, &opts).map_err(|err| {
        FsqliteError::invalid_descriptor(format!("Invalid fsqlite.json descriptor: {err}"))
    })?;

    let obj = parsed.as_object().ok_or_else(|| {
        FsqliteError::invalid_descriptor("fsqlite.json root value must be a JSON object.")
    })?;

    // Step 4: Format dispatch BEFORE f2.0 key/field checks.
    let fmt = obj.get("format").and_then(Value::as_str).ok_or_else(|| {
        FsqliteError::invalid_descriptor("fsqlite.json missing required string 'format' field.")
    })?;
    if fmt != FORMAT_VERSION {
        return Err(FsqliteError::unsupported_format(
            format!("Unsupported fsqlite format version: '{fmt}'."),
            fmt,
        ));
    }

    // Strict f2.0 key set check (unknown or missing keys -> InvalidDescriptor).
    for key in obj.keys() {
        if !DESCRIPTOR_REQUIRED_KEYS.contains(&key.as_str()) {
            return Err(FsqliteError::invalid_descriptor(format!(
                "Unknown key in f2.0 fsqlite.json: {key:?}."
            )));
        }
    }
    for req in DESCRIPTOR_REQUIRED_KEYS {
        if !obj.contains_key(req) {
            return Err(FsqliteError::invalid_descriptor(format!(
                "Missing required key in f2.0 fsqlite.json: {req:?}."
            )));
        }
    }

    let store_id = obj["store_id"].as_str().ok_or_else(|| {
        FsqliteError::invalid_descriptor("Invalid store_id (expected lowercase UUIDv4 string).")
    })?;
    if !is_valid_uuidv4(store_id) {
        return Err(FsqliteError::invalid_descriptor(format!(
            "Invalid store_id (expected lowercase UUIDv4): {store_id:?}."
        )));
    }

    let engine = obj["engine"].as_str().ok_or_else(|| {
        FsqliteError::invalid_descriptor("Invalid engine (expected 'wal' or 'snapshot').")
    })?;
    if !matches!(engine, "wal" | "snapshot") {
        return Err(FsqliteError::invalid_descriptor(format!(
            "Invalid engine (expected 'wal' or 'snapshot'): {engine:?}."
        )));
    }

    let durability = obj["durability"].as_str().ok_or_else(|| {
        FsqliteError::invalid_descriptor(
            "Invalid durability (expected 'authoritative' or 'cache').",
        )
    })?;
    if !matches!(durability, "authoritative" | "cache") {
        return Err(FsqliteError::invalid_descriptor(format!(
            "Invalid durability (expected 'authoritative' or 'cache'): {durability:?}."
        )));
    }

    let blobs_mode = obj["blobs_mode"].as_str().ok_or_else(|| {
        FsqliteError::invalid_descriptor("Invalid blobs_mode (expected none/cache/cas/projection).")
    })?;
    if !matches!(blobs_mode, "none" | "cache" | "cas" | "projection") {
        return Err(FsqliteError::invalid_descriptor(format!(
            "Invalid blobs_mode (expected none/cache/cas/projection): {blobs_mode:?}."
        )));
    }

    // app_id must be the exact JSON integer 1179865420 (not bool, float, exponent, or str).
    // serde_json stores float tokens (1179865420.0, 1.17986542e9) as f64 where `as_i64()` is None.
    let app_id = obj["app_id"].as_i64().ok_or_else(|| {
        FsqliteError::invalid_descriptor(format!(
            "Invalid app_id (expected exact JSON integer {APP_ID})."
        ))
    })?;
    if app_id != APP_ID {
        return Err(FsqliteError::invalid_descriptor(format!(
            "Invalid app_id (expected exact JSON integer {APP_ID}, got {app_id})."
        )));
    }

    let created_at = obj["created_at"].as_str().ok_or_else(|| {
        FsqliteError::invalid_descriptor(
            "Invalid created_at (expected RFC 3339 UTC timestamp string).",
        )
    })?;
    if !is_valid_rfc3339_utc(created_at) {
        return Err(FsqliteError::invalid_descriptor(format!(
            "Invalid created_at (expected RFC 3339 UTC timestamp ending in Z): {created_at:?}."
        )));
    }

    // E12: Forbidden cross-field combination.
    if durability == "cache" && blobs_mode == "cas" {
        return Err(FsqliteError::invalid_descriptor(
            "Forbidden f2.0 descriptor combination: durability='cache' cannot be paired with blobs_mode='cas'.",
        ));
    }

    Ok(StoreDescriptor {
        format: FORMAT_VERSION.to_owned(),
        store_id: store_id.to_owned(),
        engine: engine.to_owned(),
        durability: durability.to_owned(),
        blobs_mode: blobs_mode.to_owned(),
        app_id,
        created_at: created_at.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Canonical JSON serialization
// ---------------------------------------------------------------------------

fn normalize_for_canonical_json(value: &Value) -> std::result::Result<Value, StrictJsonError> {
    match value {
        Value::Null | Value::Bool(_) => Ok(value.clone()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if !(SAFE_INT_MIN..=SAFE_INT_MAX).contains(&i) {
                    return Err(StrictJsonError::new(format!(
                        "Integer {i} outside Cross-Language JSON Numeric Profile range [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
                    )));
                }
                Ok(Value::Number(Number::from(i)))
            } else if let Some(u) = n.as_u64() {
                if u > SAFE_INT_MAX as u64 {
                    return Err(StrictJsonError::new(format!(
                        "Integer {u} outside Cross-Language JSON Numeric Profile range [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
                    )));
                }
                Ok(Value::Number(Number::from(u)))
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(StrictJsonError::new(format!(
                        "Non-finite float cannot be serialized to strict JSON: {f}."
                    )));
                }
                if f.fract() == 0.0 && !((SAFE_INT_MIN as f64)..=(SAFE_INT_MAX as f64)).contains(&f)
                {
                    return Err(StrictJsonError::new(format!(
                        "Float {f} equals out-of-range integer outside [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
                    )));
                }
                let norm = if f == 0.0 { 0.0 } else { f };
                let num = Number::from_f64(norm).ok_or_else(|| {
                    StrictJsonError::new("Failed to encode finite float to JSON number.")
                })?;
                Ok(Value::Number(num))
            } else {
                Err(StrictJsonError::new("Unsupported JSON number value."))
            }
        }
        Value::String(s) => {
            if s.contains('\0') {
                return Err(StrictJsonError::new(
                    "NUL byte is forbidden inside JSON string values.",
                ));
            }
            Ok(Value::String(s.clone()))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(normalize_for_canonical_json(item)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(map) => {
            // serde_json::Map is backed by BTreeMap (default features), guaranteeing sorted keys.
            let mut out = Map::new();
            for (k, v) in map {
                if k.contains('\0') {
                    return Err(StrictJsonError::new(
                        "NUL byte is forbidden inside JSON object keys.",
                    ));
                }
                out.insert(k.clone(), normalize_for_canonical_json(v)?);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Serialize `value` to deterministic UTF-8 JSON bytes with sorted keys, no BOM, and finite
/// `E10`-compliant numbers.
pub fn canonical_json_bytes(value: &Value) -> std::result::Result<Vec<u8>, StrictJsonError> {
    let normalized = normalize_for_canonical_json(value)?;
    serde_json::to_vec(&normalized)
        .map_err(|err| StrictJsonError::new(format!("Failed to serialize canonical JSON: {err}")))
}

// ---------------------------------------------------------------------------
// Bounded O_NOFOLLOW regular-file reading
// ---------------------------------------------------------------------------

/// Extract modification timestamp in nanoseconds from a POSIX `libc::stat` structure.
#[must_use]
#[allow(clippy::unnecessary_cast)]
pub fn stat_mtime_ns(st: &libc::stat) -> i64 {
    (st.st_mtime as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(st.st_mtime_nsec as i64)
}

/// Open `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`, verify `S_ISREG` via `fstat`, enforce
/// `max_bytes`, and return `(bytes, stat)`.
pub fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
) -> std::result::Result<(Vec<u8>, libc::stat), BoundedReadError> {
    let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        BoundedReadError::Io(FsqliteError::invalid_argument(format!(
            "Path contains interior NUL byte: {}",
            path.display()
        )))
    })?;

    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let raw_fd = loop {
        // SAFETY: `cpath` is a valid NUL-terminated path string and `flags` requires no mode arg.
        let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
        if fd >= 0 {
            break fd;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return match err.raw_os_error() {
            Some(libc::ENOENT) => Err(BoundedReadError::NotFound(err)),
            Some(libc::ELOOP | libc::EISDIR) => Err(BoundedReadError::NonRegularFile(format!(
                "Path is a symlink or directory, not a regular file: {}",
                path.display()
            ))),
            _ => Err(BoundedReadError::Io(FsqliteError::from_io_error(
                err,
                format!("Failed to open {}", path.display()),
            ))),
        };
    };

    // SAFETY: `raw_fd` was just returned as a valid owned file descriptor from `open`.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `owned_fd` is open and `st` is valid writable memory for `fstat`.
    if unsafe { libc::fstat(owned_fd.as_raw_fd(), &mut st) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(BoundedReadError::Io(FsqliteError::from_io_error(
            err,
            format!("Failed to fstat {}", path.display()),
        )));
    }

    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(BoundedReadError::NonRegularFile(format!(
            "Path is not a regular file: {}",
            path.display()
        )));
    }

    if st.st_size < 0 || (st.st_size as u64) > (max_bytes as u64) {
        return Err(BoundedReadError::TooLarge(format!(
            "File {} exceeds maximum size of {max_bytes} bytes (st_size={}).",
            path.display(),
            st.st_size
        )));
    }

    let initial_cap = usize::try_from(st.st_size).unwrap_or(0).min(max_bytes);
    let mut data = Vec::with_capacity(initial_cap);
    let limit = max_bytes.saturating_add(1);
    let mut chunk = [0_u8; 8192];

    while data.len() < limit {
        let to_read = chunk.len().min(limit - data.len());
        // SAFETY: `owned_fd` is open and `chunk[..to_read]` is valid writable memory.
        let n = unsafe {
            libc::read(
                owned_fd.as_raw_fd(),
                chunk.as_mut_ptr().cast::<libc::c_void>(),
                to_read,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(BoundedReadError::Io(FsqliteError::from_io_error(
                err,
                format!("Failed to read {}", path.display()),
            )));
        }
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n as usize]);
    }

    if data.len() > max_bytes {
        return Err(BoundedReadError::TooLarge(format!(
            "File {} exceeds maximum size of {max_bytes} bytes.",
            path.display()
        )));
    }

    Ok((data, st))
}
