//! Comprehensive conformance and live integration tests for `fsqlite-core` `f2.0` primitives.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::fd::RawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use fsqlite_core::dirlock::{
    DirLock, DirLockHooks, DirLockOptions, Kill0Result, LocalIdentity, LockPlatform,
    OWNER_REQUIRED_KEYS, OwnerLivenessInfo, OwnerMetadata, PidProbeResult, PidStartUnit,
    encode_darwin_pid_start, evaluate_owner_stale, evaluate_owner_stale_detailed,
    get_local_identity, inspect_locks_readonly, normalize_boot_id, parse_linux_pid_namespace,
    parse_linux_proc_stat, parse_owner_metadata, validate_owner_value,
};
use fsqlite_core::durability::{
    DARWIN_F_BARRIERFSYNC, DARWIN_F_FULLFSYNC, DARWIN_FALLBACK_ERRNOS, DurabilityPlatform,
    PublishOptions, canonical_publish_create_only, canonical_publish_create_only_with_ops,
    fs_now_ms, sync_dir, sync_dir_with_ops, sync_fd, sync_fd_with_ops, sync_file_with_ops,
};
use fsqlite_core::errors::{ERROR_REGISTRY, ErrorKind, FsqliteError};
use fsqlite_core::json_strict::{
    APP_ID, BoundedReadError, FORMAT_VERSION, MAX_DESCRIPTOR_BYTES, SAFE_INT_MAX, SAFE_INT_MIN,
    StrictJsonOptions, canonical_json_bytes, format_system_time_rfc3339_utc, is_valid_rfc3339_utc,
    is_valid_uuidv4, new_uuidv4, parse_descriptor_bytes, parse_json_strict_bytes,
    read_bounded_regular_file, sha256_hex, utc_now_iso,
};
use fsqlite_core::mount::{
    MountClassification, MountInfo, RelocationOptions, SharingScope, admit_mount,
    canonical_relocation_hash, classify_fstype, mount_admission_action, parse_mountinfo,
    resolve_mount, resolve_mountinfo_topology, resolve_relocation_with,
};
use fsqlite_core::{
    MIN_SQLITE_VERSION, check_sqlite_version, parse_sqlite_version, sqlite_version,
    sqlite_version_tuple,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "fsqlite-core-{prefix}-{}-{}",
            std::process::id(),
            new_uuidv4()
        ));
        fs::create_dir_all(&base).expect("create temp test dir");
        Self { path: base }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn conformance_dir() -> PathBuf {
    repo_root().join("conformance")
}

fn read_json(path: &Path) -> Value {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed to parse JSON {}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// 0. Bundled SQLite version guard (>= 3.51.3)
// ---------------------------------------------------------------------------

#[test]
fn test_bundled_sqlite_version_meets_minimum() {
    let ver_str = sqlite_version();
    println!("bundled_sqlite_version={ver_str}");
    let parsed = sqlite_version_tuple().expect("parse rusqlite version");
    assert!(
        parsed >= MIN_SQLITE_VERSION,
        "bundled SQLite {ver_str} ({parsed:?}) must be >= {MIN_SQLITE_VERSION:?}"
    );
    let checked = check_sqlite_version().expect("check_sqlite_version should pass");
    assert_eq!(checked, parsed);

    assert_eq!(parse_sqlite_version("3.51.2"), Some((3, 51, 2)));
    assert!(parse_sqlite_version("3.51.2").unwrap() < MIN_SQLITE_VERSION);
    assert_eq!(parse_sqlite_version("3.51.3"), Some((3, 51, 3)));
    assert!(parse_sqlite_version("3.51.3").unwrap() >= MIN_SQLITE_VERSION);
    assert_eq!(parse_sqlite_version("3.52.0-beta"), Some((3, 52, 0)));
    assert_eq!(parse_sqlite_version("invalid"), None);
}

// ---------------------------------------------------------------------------
// 1. Error taxonomy conformance (all 20 canonical errors)
// ---------------------------------------------------------------------------

#[test]
fn test_error_taxonomy_matches_conformance_schema() {
    let taxonomy = read_json(&conformance_dir().join("schemas/error-taxonomy.json"));
    let envelopes = read_json(&conformance_dir().join("schemas/cli-envelopes.json"));

    let expected_error_keys: HashSet<String> =
        envelopes["shared_objects"]["error"]["required_keys"]
            .as_array()
            .expect("required_keys array")
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
    assert_eq!(
        expected_error_keys,
        ["code", "name", "message", "details"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );

    let schema_errors = taxonomy["errors"].as_array().expect("errors array");
    assert_eq!(schema_errors.len(), 20);
    assert_eq!(ERROR_REGISTRY.len(), 20);

    for entry in schema_errors {
        let code = entry["json_code"].as_str().unwrap();
        let expected_name = entry["library_error"].as_str().unwrap();
        let expected_exit = entry["exit_code"].as_i64().unwrap() as i32;
        let expected_state = entry["envelope_state"].as_str().unwrap();
        let expected_retryable = entry["retryable_in_write_retryable"].as_bool().unwrap();
        let req_details = entry["required_details"].as_array().unwrap();

        let kind = ErrorKind::from_code(code)
            .unwrap_or_else(|| panic!("missing ErrorKind for json_code {code}"));
        let meta = kind.metadata();
        assert_eq!(meta.code, code);
        assert_eq!(meta.name, expected_name);
        assert_eq!(meta.exit_code, expected_exit);
        assert_eq!(meta.envelope_state, expected_state);
        assert_eq!(meta.retryable_in_write_retryable, expected_retryable);

        // Exercise every canonical constructor explicitly.
        let err = match kind {
            ErrorKind::NonLocalMount => FsqliteError::non_local_mount("diag"),
            ErrorKind::UnsupportedSqliteVersion => FsqliteError::unsupported_sqlite_version("diag"),
            ErrorKind::NewerSchema => FsqliteError::newer_schema("diag"),
            ErrorKind::StoreAlreadyExists => FsqliteError::store_already_exists("diag"),
            ErrorKind::StoreConfigConflict => FsqliteError::store_config_conflict("diag"),
            ErrorKind::WriteConflict => FsqliteError::write_conflict("diag"),
            ErrorKind::CommitOutcomeUnknown => {
                FsqliteError::commit_outcome_unknown("indeterminate", new_uuidv4(), 43)
            }
            ErrorKind::TransactionAborted => FsqliteError::transaction_aborted("diag"),
            ErrorKind::ReadOnlyTransaction => FsqliteError::read_only_transaction("diag"),
            ErrorKind::QuiescenceRequired => FsqliteError::quiescence_required("diag"),
            ErrorKind::GuestReadRequiresExport => FsqliteError::guest_read_requires_export("diag"),
            ErrorKind::LockTimeout => FsqliteError::lock_timeout("diag"),
            ErrorKind::HandleOwnershipViolation => FsqliteError::handle_ownership_violation("diag"),
            ErrorKind::InvalidArgument => FsqliteError::invalid_argument("diag"),
            ErrorKind::IoError => FsqliteError::io_error("diag"),
            ErrorKind::CorruptStore => FsqliteError::corrupt_store("diag"),
            ErrorKind::StoreInFlight => FsqliteError::store_in_flight("diag"),
            ErrorKind::InvalidDescriptor => FsqliteError::invalid_descriptor("diag"),
            ErrorKind::UnsupportedFormat => FsqliteError::unsupported_format("future", "f3.0"),
            ErrorKind::NotAStore => FsqliteError::not_a_store("diag"),
        };

        assert_eq!(err.code, code);
        assert_eq!(err.name, expected_name);
        assert_eq!(err.exit_code, expected_exit);
        assert_eq!(err.envelope_state, expected_state);
        assert_eq!(err.retryable_in_write_retryable(), expected_retryable);
        assert!(!err.to_string().is_empty());

        let payload = err.to_json_value();
        let obj = payload.as_object().expect("4-key object");
        let keys: HashSet<String> = obj.keys().cloned().collect();
        assert_eq!(keys, expected_error_keys);
        assert_eq!(obj["code"].as_str(), Some(code));
        assert_eq!(obj["name"].as_str(), Some(expected_name));
        assert!(!obj["message"].as_str().unwrap().is_empty());
        let details = obj["details"].as_object().expect("details object");
        for req_key in req_details {
            let k = req_key.as_str().unwrap();
            assert!(
                details.contains_key(k),
                "missing required detail {k} on {code}"
            );
        }
    }

    // Blank message falls back to non-empty default message.
    let blank = FsqliteError::not_a_store("   ");
    assert!(!blank.message.is_empty());

    // from_io_error preserves errno in details["errno"].
    let io_err = FsqliteError::from_io_error(
        std::io::Error::from_raw_os_error(libc::EIO),
        "disk barrier failed",
    );
    assert_eq!(io_err.kind, ErrorKind::IoError);
    assert_eq!(io_err.code, "IO_ERROR");
    assert_eq!(io_err.raw_os_errno(), Some(libc::EIO));
    assert!(io_err.message.contains("disk barrier failed"));
}

// ---------------------------------------------------------------------------
// 2. Strict JSON & descriptor conformance vectors (all 27 raw-byte files)
// ---------------------------------------------------------------------------

#[test]
fn test_strict_json_all_27_descriptor_vectors() {
    let dir = conformance_dir().join("fixtures/strict-json");
    let catalog = read_json(&dir.join("cases.json"));
    let cases = catalog["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 27);

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let file = case["file"].as_str().unwrap();
        let raw = fs::read(dir.join(file))
            .unwrap_or_else(|e| panic!("failed to read fixture {file}: {e}"));

        if case["descriptor_valid"].as_bool().unwrap() {
            let desc = parse_descriptor_bytes(&raw)
                .unwrap_or_else(|e| panic!("case {id} ({file}) expected valid, got {e}"));
            assert_eq!(desc.format, FORMAT_VERSION, "case {id}");
            assert_eq!(desc.app_id, APP_ID, "case {id}");
            assert!(is_valid_uuidv4(&desc.store_id), "case {id}");
            assert!(is_valid_rfc3339_utc(&desc.created_at), "case {id}");
            assert_eq!(
                desc.to_json_value()["format"],
                Value::String("f2.0".to_owned())
            );
        } else {
            let err = parse_descriptor_bytes(&raw)
                .expect_err(&format!("case {id} ({file}) expected error"));
            assert_eq!(
                err.code,
                case["expected_error_code"].as_str().unwrap(),
                "case {id}"
            );
            assert_eq!(
                err.name,
                case["expected_error_name"].as_str().unwrap(),
                "case {id}"
            );
            assert_eq!(
                err.exit_code,
                case["expected_exit_code"].as_i64().unwrap() as i32,
                "case {id}"
            );
            let expected_details = case["expected_error_details"].as_object().unwrap();
            assert_eq!(&err.details, expected_details, "case {id}");
        }
    }
}

#[test]
fn test_cross_language_numeric_profile_e10_and_strict_json_rules() {
    let schedules = read_json(&conformance_dir().join("fixtures/schedules/schedules.json"));
    let profile = &schedules["cross_language_numeric_profile"];
    assert_eq!(profile["min_safe_integer"].as_i64(), Some(SAFE_INT_MIN));
    assert_eq!(profile["max_safe_integer"].as_i64(), Some(SAFE_INT_MAX));

    let default_opts = StrictJsonOptions::default();

    for tok_val in profile["accepted_boundary_tokens"].as_array().unwrap() {
        let token = tok_val.as_str().unwrap();
        let raw = format!("{{\"n\": {token}}}");
        let parsed = parse_json_strict_bytes(raw.as_bytes(), &default_opts)
            .unwrap_or_else(|e| panic!("boundary token {token} should parse: {e}"));
        let expected: i64 = token.parse().unwrap();
        assert_eq!(parsed["n"].as_i64(), Some(expected));
    }

    for tok_val in profile["rejected_tokens"].as_array().unwrap() {
        let token = tok_val.as_str().unwrap();
        let raw = format!("{{\"n\": {token}}}");
        assert!(
            parse_json_strict_bytes(raw.as_bytes(), &default_opts).is_err(),
            "E10 token {token} must be rejected"
        );
    }
    // Also reject huge exponents like 1e400.
    assert!(parse_json_strict_bytes(br#"{"n": 1e400}"#, &default_opts).is_err());

    // Negative zero normalization in non-schema payloads.
    let neg_zero =
        parse_json_strict_bytes(br#"{"i": -0, "f": -0.0, "arr": [-0, -0.0]}"#, &default_opts)
            .expect("neg zero payload");
    assert_eq!(neg_zero["i"].as_i64(), Some(0));
    let f_val = neg_zero["f"].as_f64().unwrap();
    assert_eq!(f_val, 0.0);
    assert!(f_val.is_sign_positive());
    assert_eq!(neg_zero["arr"][0].as_i64(), Some(0));
    let arr_f = neg_zero["arr"][1].as_f64().unwrap();
    assert_eq!(arr_f, 0.0);
    assert!(arr_f.is_sign_positive());

    // Schema integer fields strictly reject -0, .0, exponent, string, bool, null.
    let schema_opts = StrictJsonOptions {
        max_bytes: None,
        schema_int_keys: &["version"],
        nullable_schema_int_keys: &["pid_start"],
        validate_payload_numbers: true,
    };
    for bad in ["-0", "1.0", "1e0", "\"1\"", "true", "false", "null"] {
        let payload = format!("{{\"version\": {bad}}}");
        assert!(
            parse_json_strict_bytes(payload.as_bytes(), &schema_opts).is_err(),
            "schema int key should reject {bad}"
        );
    }
    let good = parse_json_strict_bytes(br#"{"version": 0, "pid_start": null}"#, &schema_opts)
        .expect("valid schema int + nullable int");
    assert_eq!(good["version"].as_i64(), Some(0));
    assert!(good["pid_start"].is_null());

    // Nested duplicate keys, NUL bytes, lone surrogates, invalid UTF-8, trailing garbage, BOM.
    for bad_raw in [
        br#"{"a": "hello\u0000world"}"#.as_slice(),
        br#"{"a\u0000b": 1}"#.as_slice(),
        br#"{"a": "\uD800"}"#.as_slice(),
        br#"{"a": "\uDC00"}"#.as_slice(),
        br#"{"a": "\uD800\u0041"}"#.as_slice(),
        br#"{"a": 1, "a": 2}"#.as_slice(),
        br#"{"outer": {"dup": 1, "dup": 2}}"#.as_slice(),
        br#"{"a": 1} trailing"#.as_slice(),
        br#"{"a": 01}"#.as_slice(),
        br#"{"a": 1,}"#.as_slice(),
        br#"[1,]"#.as_slice(),
        b"\xef\xbb\xbf{}",
        b"\xff\xfe",
    ] {
        assert!(
            parse_json_strict_bytes(bad_raw, &default_opts).is_err(),
            "expected strict JSON rejection for {bad_raw:?}"
        );
    }

    // Valid surrogate pair decodes properly.
    let emoji = parse_json_strict_bytes(br#"{"e": "\uD83D\uDE00"}"#, &default_opts)
        .expect("valid UTF-16 surrogate pair");
    assert_eq!(emoji["e"].as_str(), Some("😀"));

    // RFC 3339 calendar validation + generator.
    assert_eq!(
        format_system_time_rfc3339_utc(UNIX_EPOCH),
        "1970-01-01T00:00:00.000000Z"
    );
    assert_eq!(
        format_system_time_rfc3339_utc(UNIX_EPOCH + Duration::new(1_709_210_096, 789_000)),
        "2024-02-29T12:34:56.000789Z"
    );
    assert!(is_valid_rfc3339_utc(&utc_now_iso()));
    assert!(is_valid_rfc3339_utc("2026-12-15T23:00:00.123456789Z"));
    assert!(is_valid_rfc3339_utc("2024-02-29T00:00:00Z"));
    assert!(!is_valid_rfc3339_utc("2026-02-29T00:00:00Z"));
    assert!(!is_valid_rfc3339_utc("2026-02-30T00:00:00Z"));
    assert!(!is_valid_rfc3339_utc("2026-12-15T23:00:00+00:00"));

    // Canonical JSON bytes: sorted keys, -0.0 normalized to 0.0, SHA-256 hex check.
    let mut obj = Map::new();
    obj.insert(
        "b".to_owned(),
        Value::Number(serde_json::Number::from_f64(-0.0).unwrap()),
    );
    obj.insert("a".to_owned(), json!(1));
    let canon = canonical_json_bytes(&Value::Object(obj)).expect("canonical JSON");
    assert_eq!(canon, br#"{"a":1,"b":0.0}"#);
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn test_read_bounded_regular_file_guards() {
    let tmp = TempDir::new("bounded-read");
    let reg = tmp.path().join("desc.json");
    fs::write(&reg, br#"{"ok":true}"#).unwrap();

    let (raw, st) =
        read_bounded_regular_file(&reg, MAX_DESCRIPTOR_BYTES).expect("read regular file");
    assert_eq!(raw, br#"{"ok":true}"#);
    assert_eq!(st.st_mode & libc::S_IFMT, libc::S_IFREG);

    let link = tmp.path().join("link.json");
    symlink(&reg, &link).unwrap();
    assert!(matches!(
        read_bounded_regular_file(&link, MAX_DESCRIPTOR_BYTES),
        Err(BoundedReadError::NonRegularFile(_))
    ));

    let sub = tmp.path().join("adir");
    fs::create_dir(&sub).unwrap();
    assert!(matches!(
        read_bounded_regular_file(&sub, MAX_DESCRIPTOR_BYTES),
        Err(BoundedReadError::NonRegularFile(_))
    ));

    let big = tmp.path().join("big.json");
    fs::write(&big, vec![b' '; 101]).unwrap();
    assert!(matches!(
        read_bounded_regular_file(&big, 100),
        Err(BoundedReadError::TooLarge(_))
    ));

    assert!(matches!(
        read_bounded_regular_file(&tmp.path().join("missing.json"), 100),
        Err(BoundedReadError::NotFound(_))
    ));

    // Non-root EACCES must propagate as IoError (never downgraded).
    // SAFETY: `geteuid` is always safe to call.
    if unsafe { libc::geteuid() } != 0 {
        let unreadable = tmp.path().join("unreadable.json");
        fs::write(&unreadable, b"{}").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let res = read_bounded_regular_file(&unreadable, 100);
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();
        match res {
            Err(BoundedReadError::Io(err)) => {
                assert_eq!(err.kind, ErrorKind::IoError);
                assert_eq!(err.raw_os_errno(), Some(libc::EACCES));
            }
            other => panic!("expected BoundedReadError::Io(EACCES), got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Durability barrier & F9 create-only publication tests
// ---------------------------------------------------------------------------

#[test]
fn test_darwin_durability_fault_injection_and_posix_fsync() {
    // Posix / Linux path calls fsync directly and wraps EIO.
    let mut seen = Vec::new();
    sync_fd_with_ops(
        19,
        DurabilityPlatform::Posix,
        |_, _| panic!("fcntl must not be called on non-Darwin POSIX"),
        |fd| {
            seen.push(fd);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(seen, vec![19]);

    let posix_err = sync_fd_with_ops(
        19,
        DurabilityPlatform::Posix,
        |_, _| Ok(()),
        |_| Err(std::io::Error::from_raw_os_error(libc::EIO)),
    )
    .unwrap_err();
    assert_eq!(posix_err.kind, ErrorKind::IoError);
    assert_eq!(posix_err.raw_os_errno(), Some(libc::EIO));

    // Darwin fatal errnos propagate immediately WITHOUT falling back!
    for fatal_errno in [
        libc::EIO,
        libc::ENOSPC,
        libc::EBADF,
        libc::EACCES,
        libc::EROFS,
    ] {
        let calls = RefCell::new(Vec::new());
        let err = sync_fd_with_ops(
            42,
            DurabilityPlatform::Darwin,
            |_, cmd| {
                calls.borrow_mut().push(("fcntl", cmd));
                Err(std::io::Error::from_raw_os_error(fatal_errno))
            },
            |fd| {
                calls.borrow_mut().push(("fsync", fd));
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::IoError);
        assert_eq!(err.raw_os_errno(), Some(fatal_errno));
        assert_eq!(*calls.borrow(), vec![("fcntl", DARWIN_F_FULLFSYNC)]);
    }

    // Each of the 4 allowed Darwin fallback errnos walks F_FULLFSYNC -> F_BARRIERFSYNC -> fsync
    // identically on files AND directories!
    let tmp = TempDir::new("durability");
    let target_file = tmp.path().join("f.bin");
    fs::write(&target_file, b"abc").unwrap();

    for fallback_errno in DARWIN_FALLBACK_ERRNOS {
        // 1. F_FULLFSYNC fallback -> F_BARRIERFSYNC succeeds.
        let mut calls_step2 = Vec::new();
        sync_fd_with_ops(
            7,
            DurabilityPlatform::Darwin,
            |_, cmd| {
                calls_step2.push(("fcntl", cmd));
                if cmd == DARWIN_F_FULLFSYNC {
                    Err(std::io::Error::from_raw_os_error(fallback_errno))
                } else {
                    Ok(())
                }
            },
            |_| panic!("fsync should not run when F_BARRIERFSYNC succeeds"),
        )
        .unwrap();
        assert_eq!(
            calls_step2,
            vec![
                ("fcntl", DARWIN_F_FULLFSYNC),
                ("fcntl", DARWIN_F_BARRIERFSYNC),
            ]
        );

        // 2. Both fcntls fail with fallback errno on a real file -> fsync succeeds.
        let file_calls = RefCell::new(Vec::new());
        sync_file_with_ops(
            &target_file,
            DurabilityPlatform::Darwin,
            |_, cmd| {
                file_calls.borrow_mut().push(("fcntl", cmd));
                Err(std::io::Error::from_raw_os_error(fallback_errno))
            },
            |_| {
                file_calls.borrow_mut().push(("fsync", 0));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *file_calls.borrow(),
            vec![
                ("fcntl", DARWIN_F_FULLFSYNC),
                ("fcntl", DARWIN_F_BARRIERFSYNC),
                ("fsync", 0),
            ]
        );

        // 3. Same fallback ladder applies identically to sync_dir!
        let dir_calls = RefCell::new(Vec::new());
        sync_dir_with_ops(
            tmp.path(),
            DurabilityPlatform::Darwin,
            |_, cmd| {
                dir_calls.borrow_mut().push(("fcntl", cmd));
                Err(std::io::Error::from_raw_os_error(fallback_errno))
            },
            |_| {
                dir_calls.borrow_mut().push(("fsync", 0));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            *dir_calls.borrow(),
            vec![
                ("fcntl", DARWIN_F_FULLFSYNC),
                ("fcntl", DARWIN_F_BARRIERFSYNC),
                ("fsync", 0),
            ]
        );

        // 4. F_BARRIERFSYNC fatal EIO MUST NOT fall back to fsync!
        let barrier_calls = RefCell::new(Vec::new());
        let err = sync_fd_with_ops(
            7,
            DurabilityPlatform::Darwin,
            |_, cmd| {
                barrier_calls.borrow_mut().push(("fcntl", cmd));
                if cmd == DARWIN_F_FULLFSYNC {
                    Err(std::io::Error::from_raw_os_error(fallback_errno))
                } else {
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                }
            },
            |fd| {
                barrier_calls.borrow_mut().push(("fsync", fd));
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.raw_os_errno(), Some(libc::EIO));
        assert_eq!(
            *barrier_calls.borrow(),
            vec![
                ("fcntl", DARWIN_F_FULLFSYNC),
                ("fcntl", DARWIN_F_BARRIERFSYNC),
            ]
        );
    }
}

#[test]
fn test_live_fs_now_and_f9_create_only_publish() {
    let tmp = TempDir::new("f9-publish");

    // Live fs_now_ms leaves zero leftover .clock-* probe files.
    let now_ms = fs_now_ms(tmp.path()).expect("fs_now_ms");
    assert!(now_ms > 1_600_000_000_000);
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

    // F9 canonical publish: verify exact syscall order and permissions.
    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let ev1 = Arc::clone(&events);
    let ev2 = Arc::clone(&events);
    let ev3 = Arc::clone(&events);

    let opts = PublishOptions {
        temp_prefix: "fsqlite.json.tmp",
        tmp_name: None,
        mode: 0o600,
        unlink_tmp_on_eexist: false,
    };
    let (published, tmp_used) = canonical_publish_create_only_with_ops(
        tmp.path(),
        "fsqlite.json",
        br#"{"hello":"world"}"#,
        &opts,
        move |fd: RawFd| {
            ev1.lock().unwrap().push("sync_fd");
            sync_fd(fd)
        },
        move |src, dst| {
            ev2.lock().unwrap().push("link");
            fs::hard_link(src, dst)
        },
        move |dir| {
            ev3.lock().unwrap().push("sync_dir");
            // Before sync_dir finishes, staged temp file MUST still exist!
            let tmps: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with("fsqlite.json.tmp.")
                })
                .collect();
            assert_eq!(tmps.len(), 1);
            sync_dir(dir)
        },
    )
    .expect("F9 publish succeeds");

    assert!(published);
    assert_eq!(*events.lock().unwrap(), vec!["sync_fd", "link", "sync_dir"]);
    assert!(!tmp_used.exists());
    let target = tmp.path().join("fsqlite.json");
    assert_eq!(fs::read(&target).unwrap(), br#"{"hello":"world"}"#);
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);

    // EEXIST preserves existing target and preserves tmp_path by default for reconciliation.
    let (published2, tmp2) = canonical_publish_create_only(
        tmp.path(),
        "fsqlite.json",
        br#"{"hello":"second"}"#,
        "fsqlite.json.tmp",
        0o600,
    )
    .expect("EEXIST returns Ok(false, tmp)");
    assert!(!published2);
    assert!(tmp2.exists());
    assert_eq!(fs::read(&target).unwrap(), br#"{"hello":"world"}"#);
    fs::remove_file(&tmp2).unwrap();

    // Failed post-link sync_dir MUST preserve tmp_path and target as crash evidence!
    let opts2 = PublishOptions {
        temp_prefix: "second.json.tmp",
        tmp_name: None,
        mode: 0o600,
        unlink_tmp_on_eexist: false,
    };
    let err = canonical_publish_create_only_with_ops(
        tmp.path(),
        "second.json",
        b"{}",
        &opts2,
        sync_fd,
        |src, dst| fs::hard_link(src, dst),
        |_| Err(FsqliteError::from_errno(libc::EIO, "injected sync_dir EIO")),
    )
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::IoError);
    assert!(tmp.path().join("second.json").exists());
    let preserved_tmps: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("second.json.tmp.")
        })
        .collect();
    assert_eq!(preserved_tmps.len(), 1);

    // Ambiguous link() error preserves tmp_path; deterministic EOPNOTSUPP cleans it up.
    let ambig_opts = PublishOptions {
        temp_prefix: "ambig.json.tmp",
        tmp_name: None,
        mode: 0o600,
        unlink_tmp_on_eexist: false,
    };
    assert!(
        canonical_publish_create_only_with_ops(
            tmp.path(),
            "ambig.json",
            b"{}",
            &ambig_opts,
            sync_fd,
            |_, _| Err(std::io::Error::from_raw_os_error(libc::EIO)),
            sync_dir,
        )
        .is_err()
    );
    let ambig_tmps: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("ambig.json.tmp.")
        })
        .collect();
    assert_eq!(ambig_tmps.len(), 1);

    let nolink_opts = PublishOptions {
        temp_prefix: "nolink.json.tmp",
        tmp_name: None,
        mode: 0o600,
        unlink_tmp_on_eexist: false,
    };
    assert!(
        canonical_publish_create_only_with_ops(
            tmp.path(),
            "nolink.json",
            b"{}",
            &nolink_opts,
            sync_fd,
            |_, _| Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP)),
            sync_dir,
        )
        .is_err()
    );
    let nolink_tmps: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("nolink.json.tmp.")
        })
        .collect();
    assert!(nolink_tmps.is_empty());
}

// ---------------------------------------------------------------------------
// 4. Mount topology, admission matrix, and cache relocation (all 14 cases)
// ---------------------------------------------------------------------------

#[test]
fn test_mountinfo_all_14_conformance_vectors() {
    let dir = conformance_dir().join("fixtures/mountinfo");
    let catalog = read_json(&dir.join("cases.json"));
    let cases = catalog["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 14);

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let file = case["file"].as_str().unwrap();
        let target_path = case["target_path"].as_str().unwrap();
        let statx_mnt_id = case["statx_mnt_id"].as_u64().unwrap();
        let expected = &case["expected"];

        let text = fs::read_to_string(dir.join(file)).unwrap();
        let entries = parse_mountinfo(&text).unwrap_or_else(|e| panic!("case {id}: {e}"));

        // Option 1: 32-bit STATX_MNT_ID direct field-1 lookup.
        let via_statx = resolve_mountinfo_topology(target_path, &entries, Some(statx_mnt_id), None);
        assert_eq!(via_statx.resolution_method, "statx_mountinfo", "case {id}");
        assert_eq!(
            via_statx.mount_id,
            expected["mount_id"].as_u64(),
            "case {id}"
        );
        assert_eq!(
            via_statx.mount_point,
            expected["mount_point"].as_str().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_statx.fstype,
            expected["fstype"].as_str().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_statx.classification.as_str(),
            expected["classification"].as_str().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_statx.local_locks,
            expected["local_locks"].as_bool().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_statx.persistent,
            expected["persistent"].as_bool().unwrap(),
            "case {id}"
        );

        // Option 2: Visible parent-ID mount tree traversal (B8 stacked over-mounts).
        let via_tree = resolve_mountinfo_topology(target_path, &entries, None, None);
        assert_eq!(via_tree.resolution_method, "mountinfo_tree", "case {id}");
        assert_eq!(
            via_tree.mount_id,
            expected["mount_id"].as_u64(),
            "case {id}"
        );
        assert_eq!(
            via_tree.mount_point,
            expected["mount_point"].as_str().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_tree.fstype,
            expected["fstype"].as_str().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_tree.classification.as_str(),
            expected["classification"].as_str().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_tree.local_locks,
            expected["local_locks"].as_bool().unwrap(),
            "case {id}"
        );
        assert_eq!(
            via_tree.persistent,
            expected["persistent"].as_bool().unwrap(),
            "case {id}"
        );

        // C12 negative check: 64-bit STATX_MNT_ID_UNIQUE must NEVER match field 1.
        if let Some(unique_id) = case
            .get("statx_mnt_id_unique_negative")
            .and_then(Value::as_u64)
        {
            let neg = resolve_mountinfo_topology(target_path, &entries, Some(unique_id), None);
            assert_eq!(
                neg.classification,
                MountClassification::Unknown,
                "case {id}"
            );
            assert!(!neg.local_locks, "case {id}");
            assert!(!neg.persistent, "case {id}");
            assert_eq!(neg.resolution_method, "unknown", "case {id}");
        }

        // Full 4-cell admission matrix verification.
        for (mode_key, expected_adm) in expected["admission"].as_object().unwrap() {
            let (engine, durability) = mode_key.split_once('+').unwrap();
            let action = mount_admission_action(&via_tree, engine, durability).unwrap();
            assert_eq!(
                action.as_str(),
                expected_adm["action"].as_str().unwrap(),
                "case {id} mode {mode_key}"
            );
            match action.as_str() {
                "allow" => {
                    assert!(admit_mount(&via_tree, engine, durability, false, false).unwrap());
                }
                "allow_qualified" => {
                    assert!(!admit_mount(&via_tree, engine, durability, false, false).unwrap());
                    assert!(admit_mount(&via_tree, engine, durability, true, false).unwrap());
                }
                "refuse_unless_explicit" => {
                    assert!(!admit_mount(&via_tree, engine, durability, false, false).unwrap());
                    assert!(admit_mount(&via_tree, engine, durability, false, true).unwrap());
                }
                _ => {
                    assert!(!admit_mount(&via_tree, engine, durability, false, false).unwrap());
                }
            }
        }
    }

    // Malformed mountinfo input fails cleanly.
    assert!(parse_mountinfo("29 1 259:2 / / rw ext4 /dev/sda1 rw\n").is_err());
    assert!(parse_mountinfo("29 1 259:2 / /bad\\999path rw - ext4 /dev/sda1 rw\n").is_err());
}

#[test]
fn test_darwin_fstype_classification_and_live_resolve_mount() {
    assert_eq!(
        classify_fstype("apfs", Some(true), "darwin"),
        (MountClassification::LocalDisk, true, true)
    );
    assert_eq!(
        classify_fstype("hfs", Some(true), "darwin"),
        (MountClassification::LocalDisk, true, true)
    );
    // Missing MNT_LOCAL on Darwin MUST fail closed.
    assert_eq!(
        classify_fstype("apfs", Some(false), "darwin"),
        (MountClassification::Unknown, false, false)
    );
    assert_eq!(
        classify_fstype("apfs", None, "darwin"),
        (MountClassification::Unknown, false, false)
    );
    for denied in [
        "macfuse",
        "osxfuse",
        "fusefs",
        "fuse.sshfs",
        "autofs",
        "devfs",
        "overlay",
    ] {
        assert_eq!(
            classify_fstype(denied, Some(true), "darwin"),
            (MountClassification::Unknown, false, false)
        );
    }
    for shared in ["nfs", "nfs4", "smbfs", "cifs", "afpfs", "9p", "virtiofs"] {
        assert_eq!(
            classify_fstype(shared, Some(true), "darwin"),
            (MountClassification::PersistentShared, false, true)
        );
    }

    // Live resolve_mount on non-existent child performs ZERO writes.
    let tmp = TempDir::new("live-mount");
    let missing_child = tmp.path().join("does/not/exist");
    let info = resolve_mount(&missing_child).expect("resolve_mount");
    assert!(!tmp.path().join("does").exists());
    let mount_json = info.to_json_value();
    let keys: HashSet<String> = mount_json.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "fstype",
            "local_locks",
            "persistent",
            "mount_point",
            "resolution_method",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
    #[cfg(target_os = "macos")]
    {
        assert_eq!(info.resolution_method, "statfs");
        assert!(info.local_locks);
    }
    #[cfg(target_os = "linux")]
    {
        assert!(matches!(
            info.resolution_method.as_str(),
            "statx_mountinfo" | "mountinfo_tree"
        ));
        assert!(info.local_locks);
    }
    assert!(info.device_id.is_some());
}

#[test]
fn test_canonical_relocation_hash_and_cache_relocation() {
    let tmp = TempDir::new("relocation");
    let real_parent = tmp.path().join("real_parent");
    fs::create_dir(&real_parent).unwrap();
    let sym_parent = tmp.path().join("sym_parent");
    symlink(&real_parent, &sym_parent).unwrap();

    let (canon_before, hash_before) =
        canonical_relocation_hash(&sym_parent.join("future/store")).unwrap();
    let (canon_direct, hash_direct) =
        canonical_relocation_hash(&real_parent.join("future/store")).unwrap();
    assert_eq!(canon_before, canon_direct);
    assert_eq!(hash_before, hash_direct);
    assert_eq!(hash_before.len(), 32);

    fs::create_dir_all(real_parent.join("future/store")).unwrap();
    let (canon_after, hash_after) =
        canonical_relocation_hash(&sym_parent.join("future/store")).unwrap();
    assert_eq!(canon_after, canon_before);
    assert_eq!(hash_after, hash_before);

    let nfs_mount = MountInfo {
        fstype: "nfs4".to_owned(),
        mount_point: "/mnt/nfs".to_owned(),
        classification: MountClassification::PersistentShared,
        local_locks: false,
        persistent: true,
        resolution_method: "mountinfo_tree".to_owned(),
        device_id: None,
        mount_id: None,
    };
    let local_mount = MountInfo {
        fstype: "ext4".to_owned(),
        mount_point: "/".to_owned(),
        classification: MountClassification::LocalDisk,
        local_locks: true,
        persistent: true,
        resolution_method: "mountinfo_tree".to_owned(),
        device_id: None,
        mount_id: None,
    };

    let wal_cache_opts = RelocationOptions {
        engine: "wal",
        durability: "cache",
        allow_private_fallback: false,
        allow_memory_fallback: false,
        create_dirs: true,
    };

    // Shared relocation via FSQLITE_LOCAL_CACHE_ROOT across distinct user envs.
    let shared_root = tmp.path().join("shared_cache_root");
    let env_a = HashMap::from([
        (
            "FSQLITE_LOCAL_CACHE_ROOT".to_owned(),
            shared_root.to_string_lossy().into_owned(),
        ),
        (
            "TMPDIR".to_owned(),
            tmp.path().join("t1").to_string_lossy().into_owned(),
        ),
    ]);
    let env_b = HashMap::from([
        (
            "FSQLITE_LOCAL_CACHE_ROOT".to_owned(),
            shared_root.to_string_lossy().into_owned(),
        ),
        (
            "TMPDIR".to_owned(),
            tmp.path().join("t2").to_string_lossy().into_owned(),
        ),
    ]);
    let reloc_a = resolve_relocation_with(
        &real_parent.join("future/store"),
        &nfs_mount,
        &wal_cache_opts,
        &env_a,
        |_| Ok(local_mount.clone()),
    )
    .unwrap();
    let reloc_b = resolve_relocation_with(
        &sym_parent.join("future/store"),
        &nfs_mount,
        &wal_cache_opts,
        &env_b,
        |_| Ok(local_mount.clone()),
    )
    .unwrap();
    assert!(reloc_a.relocated);
    assert_eq!(reloc_a.sharing_scope, SharingScope::SharedLocal);
    assert_eq!(reloc_a.effective_path, reloc_b.effective_path);
    assert_eq!(
        fs::metadata(&reloc_a.effective_path).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::metadata(&shared_root).unwrap().mode() & 0o777, 0o700);

    // Pre-squatted 0755 root MUST be rejected and fall through to XDG_RUNTIME_DIR (C15).
    let bad_root = tmp.path().join("squatted_0755");
    fs::create_dir(&bad_root).unwrap();
    fs::set_permissions(&bad_root, fs::Permissions::from_mode(0o755)).unwrap();
    let good_xdg = tmp.path().join("good_xdg");
    let env_fallback = HashMap::from([
        (
            "FSQLITE_LOCAL_CACHE_ROOT".to_owned(),
            bad_root.to_string_lossy().into_owned(),
        ),
        (
            "XDG_RUNTIME_DIR".to_owned(),
            good_xdg.to_string_lossy().into_owned(),
        ),
    ]);
    let reloc_fallback = resolve_relocation_with(
        &real_parent.join("future/store"),
        &nfs_mount,
        &wal_cache_opts,
        &env_fallback,
        |_| Ok(local_mount.clone()),
    )
    .unwrap();
    assert_eq!(reloc_fallback.sharing_scope, SharingScope::SharedLocal);
    assert!(
        reloc_fallback.effective_path.starts_with(
            &good_xdg
                .join("fsqlite-cache")
                .to_string_lossy()
                .into_owned()
        )
    );

    // Symlink candidate root MUST also be rejected.
    let sym_root = tmp.path().join("sym_root");
    symlink(&shared_root, &sym_root).unwrap();
    let env_sym = HashMap::from([
        (
            "FSQLITE_LOCAL_CACHE_ROOT".to_owned(),
            sym_root.to_string_lossy().into_owned(),
        ),
        (
            "XDG_RUNTIME_DIR".to_owned(),
            good_xdg.to_string_lossy().into_owned(),
        ),
    ]);
    let reloc_sym = resolve_relocation_with(
        &real_parent.join("future/store"),
        &nfs_mount,
        &wal_cache_opts,
        &env_sym,
        |_| Ok(local_mount.clone()),
    )
    .unwrap();
    assert!(
        reloc_sym.effective_path.starts_with(
            &good_xdg
                .join("fsqlite-cache")
                .to_string_lossy()
                .into_owned()
        )
    );

    // Fail closed with NonLocalMountError when all shared candidates fail verification.
    let err = resolve_relocation_with(
        &real_parent.join("future/store"),
        &nfs_mount,
        &wal_cache_opts,
        &HashMap::from([(
            "FSQLITE_LOCAL_CACHE_ROOT".to_owned(),
            bad_root.to_string_lossy().into_owned(),
        )]),
        |_| Ok(nfs_mount.clone()),
    )
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::NonLocalMount);

    // Opt-in allow_private_fallback -> process-private-disk (NEVER shared-local).
    let private_base = tmp.path().join("priv_base");
    fs::create_dir(&private_base).unwrap();
    // SAFETY: `geteuid` is always safe to call.
    let euid = unsafe { libc::geteuid() };
    let squatted_tmp = private_base.join(format!("fsqlite-cache-{euid}"));
    fs::create_dir(&squatted_tmp).unwrap();
    fs::set_permissions(&squatted_tmp, fs::Permissions::from_mode(0o755)).unwrap();

    let priv_opts = RelocationOptions {
        engine: "wal",
        durability: "cache",
        allow_private_fallback: true,
        allow_memory_fallback: false,
        create_dirs: true,
    };
    let reloc_priv = resolve_relocation_with(
        &real_parent.join("future/store"),
        &nfs_mount,
        &priv_opts,
        &HashMap::from([(
            "TMPDIR".to_owned(),
            private_base.to_string_lossy().into_owned(),
        )]),
        |p| {
            if p.starts_with(&private_base) {
                Ok(local_mount.clone())
            } else {
                Ok(nfs_mount.clone())
            }
        },
    )
    .unwrap();
    assert!(reloc_priv.relocated);
    assert_eq!(reloc_priv.sharing_scope, SharingScope::ProcessPrivateDisk);
    assert_eq!(
        fs::metadata(&reloc_priv.effective_path).unwrap().mode() & 0o777,
        0o700
    );
    assert!(!reloc_priv.diagnostics.is_empty());

    // Opt-in allow_memory_fallback -> :memory: / process-memory.
    let mem_opts = RelocationOptions {
        engine: "wal",
        durability: "cache",
        allow_private_fallback: false,
        allow_memory_fallback: true,
        create_dirs: true,
    };
    let reloc_mem = resolve_relocation_with(
        &real_parent.join("future/store"),
        &nfs_mount,
        &mem_opts,
        &HashMap::new(),
        |_| Ok(nfs_mount.clone()),
    )
    .unwrap();
    assert!(reloc_mem.relocated);
    assert_eq!(reloc_mem.effective_path, ":memory:");
    assert_eq!(reloc_mem.sharing_scope, SharingScope::ProcessMemory);

    // Dry-run create_dirs=false performs ZERO writes (fsinspect contract).
    let dry_root = tmp.path().join("dry_run_cache_root");
    let dry_opts = RelocationOptions {
        engine: "wal",
        durability: "cache",
        allow_private_fallback: false,
        allow_memory_fallback: false,
        create_dirs: false,
    };
    let reloc_dry = resolve_relocation_with(
        &real_parent.join("future/store"),
        &nfs_mount,
        &dry_opts,
        &HashMap::from([(
            "FSQLITE_LOCAL_CACHE_ROOT".to_owned(),
            dry_root.to_string_lossy().into_owned(),
        )]),
        |_| Ok(local_mount.clone()),
    )
    .unwrap();
    assert!(reloc_dry.relocated);
    assert_eq!(reloc_dry.sharing_scope, SharingScope::SharedLocal);
    assert!(!dry_root.exists());
    let fsinspect_keys: HashSet<String> = reloc_dry
        .to_fsinspect_json_value()
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        fsinspect_keys,
        [
            "would_relocate_wal_cache",
            "effective_path",
            "reloc_hash",
            "sharing_scope",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
}

// ---------------------------------------------------------------------------
// 5. DirLock conformance vectors (all 35 cases) and live contention tests
// ---------------------------------------------------------------------------

#[test]
fn test_dirlock_all_35_conformance_vectors() {
    let data = read_json(&conformance_dir().join("fixtures/dirlock/cases.json"));
    let wire_vectors = data["wire_vectors"].as_array().unwrap();
    let proc_vectors = data["linux_proc_stat_vectors"].as_array().unwrap();
    let decision_cases = data["decision_cases"].as_array().unwrap();
    assert_eq!(
        wire_vectors.len() + proc_vectors.len() + decision_cases.len(),
        35
    );

    // 1. All 9 wire_vectors.
    for vec in wire_vectors {
        let id = vec["id"].as_str().unwrap();
        let filename = vec["filename"].as_str().unwrap();
        let raw = serde_json::to_vec(&vec["owner"]).unwrap();
        if vec["valid"].as_bool().unwrap() {
            let parsed = parse_owner_metadata(&raw, Some(filename))
                .unwrap_or_else(|e| panic!("wire vector {id} expected valid: {e}"));
            let obj = parsed.to_json_value();
            let keys: HashSet<String> = obj.as_object().unwrap().keys().cloned().collect();
            let expected: HashSet<String> =
                OWNER_REQUIRED_KEYS.into_iter().map(str::to_owned).collect();
            assert_eq!(keys, expected, "wire vector {id}");

            if let Some(src) = vec.get("source_inputs").and_then(Value::as_object) {
                if let Some(raw_boot) = src
                    .get("sysctl_kern_bootsessionuuid")
                    .and_then(Value::as_str)
                {
                    assert_eq!(normalize_boot_id(raw_boot), parsed.boot_id, "vector {id}");
                }
                if let Some(tv_sec) = src
                    .get("kp_proc_p_starttime_tv_sec")
                    .and_then(Value::as_i64)
                {
                    let tv_usec = src["kp_proc_p_starttime_tv_usec"].as_i64().unwrap();
                    assert_eq!(
                        Some(encode_darwin_pid_start(tv_sec, tv_usec)),
                        parsed.pid_start,
                        "vector {id}"
                    );
                    assert_eq!(parsed.pid_start_unit, Some(PidStartUnit::DarwinEpochUs));
                }
                if let Some(proc_boot) = src.get("proc_boot_id").and_then(Value::as_str) {
                    assert_eq!(normalize_boot_id(proc_boot), parsed.boot_id, "vector {id}");
                }
                if let Some(ns_link) = src.get("proc_ns_pid_readlink").and_then(Value::as_str) {
                    assert_eq!(
                        parse_linux_pid_namespace(ns_link),
                        parsed.pid_namespace,
                        "vector {id}"
                    );
                }
            }
        } else {
            assert!(
                parse_owner_metadata(&raw, Some(filename)).is_err(),
                "wire vector {id} must be rejected by parse_owner_metadata"
            );
            assert!(
                validate_owner_value(&vec["owner"], Some(filename)).is_err(),
                "wire vector {id} must be rejected by validate_owner_value"
            );
        }
    }

    // 2. All 4 linux_proc_stat_vectors.
    for vec in proc_vectors {
        let id = vec["id"].as_str().unwrap();
        if let Some(raw_stat) = vec.get("raw_stat").and_then(Value::as_str) {
            let (pid, comm, state, starttime) =
                parse_linux_proc_stat(raw_stat).unwrap_or_else(|e| panic!("vector {id}: {e}"));
            assert_eq!(pid, vec["expected_pid"].as_i64().unwrap(), "vector {id}");
            assert_eq!(comm, vec["expected_comm"].as_str().unwrap(), "vector {id}");
            assert_eq!(
                state,
                vec["expected_state"].as_str().unwrap(),
                "vector {id}"
            );
            assert_eq!(
                starttime,
                vec["expected_pid_start"].as_i64().unwrap(),
                "vector {id}"
            );
        } else {
            let raw_link = vec["raw_pid_ns_readlink"].as_str().unwrap();
            let ns = parse_linux_pid_namespace(raw_link);
            assert_eq!(
                ns.as_deref(),
                vec["expected_pid_namespace"].as_str(),
                "vector {id}"
            );
        }
    }

    // 3. All 22 decision_cases.
    for case in decision_cases {
        let id = case["id"].as_str().unwrap();
        let platform = LockPlatform::parse(case["platform"].as_str().unwrap());
        let local_locks = case["local_locks"].as_bool().unwrap();

        let lid = &case["local_identity"];
        let local_identity = LocalIdentity {
            platform,
            host: lid["host"].as_str().unwrap().to_owned(),
            boot_id: lid["boot_id"].as_str().map(str::to_owned),
            pid_namespace: lid["pid_namespace"].as_str().map(str::to_owned),
            pid: 1,
            pid_start: None,
            pid_start_unit: lid["pid_start_unit"].as_str().and_then(PidStartUnit::parse),
        };

        let ow = &case["owner"];
        let owner_view = OwnerLivenessInfo {
            host: ow["host"].as_str().unwrap().to_owned(),
            boot_id: ow["boot_id"].as_str().map(str::to_owned),
            pid_namespace: ow["pid_namespace"].as_str().map(str::to_owned),
            pid: ow["pid"].as_i64().unwrap(),
            pid_start: ow["pid_start"].as_i64(),
            pid_start_unit: ow["pid_start_unit"].as_str().and_then(PidStartUnit::parse),
            ttl_ms: ow["ttl_ms"].as_i64().unwrap(),
        };

        let probe_spec = &case["os_probe"];
        let probe_result = PidProbeResult {
            kill_0_result: Kill0Result::parse(probe_spec["kill_0_result"].as_str().unwrap())
                .unwrap(),
            observed_pid_start: probe_spec["observed_pid_start"].as_i64(),
            observed_pid_start_unit: probe_spec
                .get("observed_pid_start_unit")
                .and_then(Value::as_str)
                .and_then(PidStartUnit::parse),
        };

        let fs_now = case["clock"]["fs_now_ms"].as_i64().unwrap();
        let owner_mtime = case["clock"]["owner_mtime_ms"].as_i64().unwrap();

        let verdict = evaluate_owner_stale_detailed(
            &owner_view,
            &local_identity,
            local_locks,
            fs_now,
            owner_mtime,
            |_| probe_result.clone(),
        );
        assert_eq!(
            verdict.stale,
            case["expected"]["stale"].as_bool().unwrap(),
            "decision case {id} stale mismatch (reason={})",
            verdict.reason
        );
        assert_eq!(
            verdict.allow_instant_reclaim,
            case["expected"]["allow_instant_reclaim"].as_bool().unwrap(),
            "decision case {id} allow_instant_reclaim mismatch (reason={})",
            verdict.reason
        );
        assert_eq!(
            evaluate_owner_stale(
                &owner_view,
                &local_identity,
                local_locks,
                fs_now,
                owner_mtime,
                |_| probe_result.clone(),
            ),
            case["expected"]["stale"].as_bool().unwrap(),
            "decision case {id}"
        );
    }
}

#[test]
fn test_live_local_identity_and_dirlock_lifecycle() {
    let ident = get_local_identity();
    assert!(!ident.host.is_empty());
    assert_eq!(ident.pid, i64::from(std::process::id()));
    #[cfg(target_os = "macos")]
    {
        assert_eq!(ident.platform, LockPlatform::Darwin);
        assert!(ident.boot_id.is_some());
        assert!(ident.pid_namespace.is_none());
        assert!(ident.pid_start.unwrap() > 1_000_000_000_000_000);
        assert_eq!(ident.pid_start_unit, Some(PidStartUnit::DarwinEpochUs));
    }
    #[cfg(target_os = "linux")]
    {
        assert_eq!(ident.platform, LockPlatform::Linux);
        assert!(ident.pid_start.is_some());
        assert_eq!(ident.pid_start_unit, Some(PidStartUnit::LinuxJiffies));
    }

    let tmp = TempDir::new("dirlock-lifecycle");
    let locks_dir = tmp.path().join("locks");

    // Invalid lock name / ttl rejected with InvalidArgument.
    assert_eq!(
        DirLock::new(&locks_dir, "../escape", DirLockOptions::new(true))
            .unwrap_err()
            .kind,
        ErrorKind::InvalidArgument
    );
    let mut bad_ttl = DirLockOptions::new(true);
    bad_ttl.ttl_ms = 500;
    assert_eq!(
        DirLock::new(&locks_dir, "gc", bad_ttl).unwrap_err().kind,
        ErrorKind::InvalidArgument
    );

    // Acquire, inspect, heartbeat, contention timeout, and Drop release.
    {
        let mut opts1 = DirLockOptions::new(true);
        opts1.ttl_ms = 5_000;
        opts1.timeout_ms = 500;
        let mut lock1 = DirLock::new(&locks_dir, "gc", opts1).unwrap();
        let owner1 = lock1.acquire().expect("acquire lock1");
        assert!(lock1.is_held());
        assert_eq!(lock1.token(), Some(owner1.token.as_str()));

        let owner_file = locks_dir
            .join("gc.lock")
            .join(format!("owner-{}.json", owner1.token));
        assert!(owner_file.is_file());
        assert_eq!(fs::metadata(&owner_file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(locks_dir.join("gc.lock")).unwrap().mode() & 0o777,
            0o700
        );

        let parsed = parse_owner_metadata(
            &fs::read(&owner_file).unwrap(),
            Some(&format!("owner-{}.json", owner1.token)),
        )
        .expect("strict 10-key parse");
        assert_eq!(parsed.token, owner1.token);

        // Read-only doctor inspection leaves zero clock probe files.
        let inspected = inspect_locks_readonly(&locks_dir, true, None);
        assert_eq!(inspected.len(), 1);
        assert_eq!(inspected[0].name, "gc");
        assert!(!inspected[0].stale);
        assert_eq!(inspected[0].token.as_deref(), Some(owner1.token.as_str()));

        // Heartbeat refreshes mtime via utimensat.
        let before_meta = fs::metadata(&owner_file).unwrap();
        let before_ns = before_meta.mtime() * 1_000_000_000 + before_meta.mtime_nsec();
        thread::sleep(Duration::from_millis(15));
        assert!(lock1.heartbeat().expect("heartbeat"));
        let after_meta = fs::metadata(&owner_file).unwrap();
        let after_ns = after_meta.mtime() * 1_000_000_000 + after_meta.mtime_nsec();
        assert!(after_ns >= before_ns);

        // Contending holder times out with LockTimeout and cleans up .tmp-*.
        let mut opts2 = DirLockOptions::new(true);
        opts2.ttl_ms = 5_000;
        opts2.timeout_ms = 60;
        opts2.poll_min_ms = 10;
        opts2.poll_max_ms = 20;
        let mut lock2 = DirLock::new(&locks_dir, "gc", opts2).unwrap();
        let err = lock2.acquire().unwrap_err();
        assert_eq!(err.kind, ErrorKind::LockTimeout);
        let leftover_tmps: Vec<_> = fs::read_dir(&locks_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(leftover_tmps.is_empty());
    }

    // After Drop, lock directory is gone.
    assert!(!locks_dir.join("gc.lock").exists());
}

#[test]
fn test_dirlock_stale_reclaim_token_scoped_release_ttl_b3_and_c10() {
    let tmp = TempDir::new("dirlock-reclaim");
    let locks_dir = tmp.path().join("locks");

    // 1. Guaranteed dead PID -> instant reclaim + suspended old holder cannot touch new holder!
    let mut child = Command::new("sh")
        .arg("-c")
        .arg("exit 0")
        .spawn()
        .expect("spawn short-lived child");
    let dead_pid = i64::from(child.id());
    let _ = child.wait();

    let real_ident = get_local_identity();
    let mut dead_ident = real_ident.clone();
    dead_ident.pid = dead_pid;
    dead_ident.pid_start = Some(1);

    let mut old_opts = DirLockOptions::new(true);
    old_opts.identity = Some(dead_ident);
    let mut stale_handle = DirLock::new(&locks_dir, "init", old_opts).unwrap();
    let old_owner = stale_handle.acquire().expect("old dead-pid lock acquired");
    let lock_dir = locks_dir.join("init.lock");

    let mut new_opts = DirLockOptions::new(true);
    new_opts.timeout_ms = 2_000;
    let mut lock_new = DirLock::new(&locks_dir, "init", new_opts).unwrap();
    let acquired = lock_new.acquire().expect("reclaim dead PID lock");
    assert!(lock_new.is_held());
    assert_ne!(acquired.token, old_owner.token);
    assert!(
        !lock_dir
            .join(format!("owner-{}.json", old_owner.token))
            .exists()
    );
    assert!(
        lock_dir
            .join(format!("owner-{}.json", acquired.token))
            .is_file()
    );

    // Suspended old holder calling heartbeat() and release() MUST NOT touch lock_new!
    assert!(!stale_handle.heartbeat().expect("stale heartbeat false"));
    stale_handle.release().expect("stale release no-op");
    assert!(
        lock_dir
            .join(format!("owner-{}.json", acquired.token))
            .is_file()
    );
    lock_new.release().expect("new holder release");
    assert!(!lock_dir.exists());

    // 2. Cross-host TTL boundary: exact equality NOT stale, +1ms STALE and reclaimed.
    let maint_dir = locks_dir.join("maintenance.lock");
    fs::create_dir_all(&maint_dir).unwrap();
    let remote_token = new_uuidv4();
    let remote_owner = OwnerMetadata {
        host: "remote-host.invalid".to_owned(),
        boot_id: Some(new_uuidv4()),
        pid_namespace: None,
        pid: 4242,
        pid_start: None,
        pid_start_unit: None,
        token: remote_token.clone(),
        created_at: utc_now_iso(),
        heartbeat_at: utc_now_iso(),
        ttl_ms: 1_000,
    };
    let remote_file = maint_dir.join(format!("owner-{remote_token}.json"));
    fs::write(
        &remote_file,
        canonical_json_bytes(&remote_owner.to_json_value()).unwrap(),
    )
    .unwrap();
    let meta = fs::metadata(&remote_file).unwrap();
    let mtime_ms = (meta.mtime() * 1_000_000_000 + meta.mtime_nsec()).div_euclid(1_000_000);

    let mut boundary_opts = DirLockOptions::new(false);
    boundary_opts.timeout_ms = 0;
    boundary_opts.max_attempts = Some(1);
    let boundary_hooks = DirLockHooks {
        fs_now_ms_fn: Some(Box::new(move |_| Ok(mtime_ms + 1_000))),
        ..DirLockHooks::default()
    };
    let mut lock_boundary =
        DirLock::with_hooks(&locks_dir, "maintenance", boundary_opts, boundary_hooks).unwrap();
    assert_eq!(
        lock_boundary.acquire().unwrap_err().kind,
        ErrorKind::LockTimeout
    );
    assert!(remote_file.exists());

    let mut expired_opts = DirLockOptions::new(false);
    expired_opts.timeout_ms = 1_000;
    let expired_hooks = DirLockHooks {
        fs_now_ms_fn: Some(Box::new(move |_| Ok(mtime_ms + 1_001))),
        ..DirLockHooks::default()
    };
    let mut lock_expired =
        DirLock::with_hooks(&locks_dir, "maintenance", expired_opts, expired_hooks).unwrap();
    lock_expired.acquire().expect("reclaim expired remote lock");
    assert!(!remote_file.exists());
    lock_expired.release().unwrap();

    // 3. B3 live boot_id gating: same host + different boot_id reclaims ONLY on local_locks=true.
    let b3_dir = locks_dir.join("b3.lock");
    fs::create_dir_all(&b3_dir).unwrap();
    let b3_local_id = LocalIdentity {
        platform: LockPlatform::Linux,
        host: "shared-hostname".to_owned(),
        boot_id: Some("22222222-2222-4222-8222-222222222222".to_owned()),
        pid_namespace: Some("4026531836".to_owned()),
        pid: i64::from(std::process::id()),
        pid_start: Some(5000),
        pid_start_unit: Some(PidStartUnit::LinuxJiffies),
    };
    let prior_token = new_uuidv4();
    let prior_owner = OwnerMetadata {
        host: "shared-hostname".to_owned(),
        boot_id: Some("11111111-1111-4111-8111-111111111111".to_owned()),
        pid_namespace: Some("4026531836".to_owned()),
        pid: i64::from(std::process::id()),
        pid_start: Some(5000),
        pid_start_unit: Some(PidStartUnit::LinuxJiffies),
        token: prior_token.clone(),
        created_at: utc_now_iso(),
        heartbeat_at: utc_now_iso(),
        ttl_ms: 60_000,
    };
    let prior_file = b3_dir.join(format!("owner-{prior_token}.json"));
    fs::write(
        &prior_file,
        canonical_json_bytes(&prior_owner.to_json_value()).unwrap(),
    )
    .unwrap();
    let prior_meta = fs::metadata(&prior_file).unwrap();
    let prior_mtime_ms =
        (prior_meta.mtime() * 1_000_000_000 + prior_meta.mtime_nsec()).div_euclid(1_000_000);

    let mut shared_opts = DirLockOptions::new(false);
    shared_opts.timeout_ms = 0;
    shared_opts.max_attempts = Some(1);
    shared_opts.identity = Some(b3_local_id.clone());
    let shared_hooks = DirLockHooks {
        fs_now_ms_fn: Some(Box::new(move |_| Ok(prior_mtime_ms + 5_000))),
        ..DirLockHooks::default()
    };
    let mut shared_lock = DirLock::with_hooks(&locks_dir, "b3", shared_opts, shared_hooks).unwrap();
    assert_eq!(
        shared_lock.acquire().unwrap_err().kind,
        ErrorKind::LockTimeout
    );
    assert!(prior_file.exists());

    let mut local_opts = DirLockOptions::new(true);
    local_opts.timeout_ms = 1_000;
    local_opts.identity = Some(b3_local_id);
    let local_hooks = DirLockHooks {
        fs_now_ms_fn: Some(Box::new(move |_| Ok(prior_mtime_ms + 5_000))),
        ..DirLockHooks::default()
    };
    let mut local_lock = DirLock::with_hooks(&locks_dir, "b3", local_opts, local_hooks).unwrap();
    local_lock.acquire().expect("instant reboot reclaim");
    assert!(!prior_file.exists());
    local_lock.release().unwrap();

    // 4. C10/A8: One-shot post-rename sync_dir(locks/) failure MUST reconcile and leave no stranded lock!
    let c10_locks = tmp.path().join("c10_locks");
    fs::create_dir(&c10_locks).unwrap();
    fs::set_permissions(&c10_locks, fs::Permissions::from_mode(0o700)).unwrap();

    let failed_once = Arc::new(Mutex::new(false));
    let failed_flag = Arc::clone(&failed_once);
    let target_c10_locks = c10_locks.clone();
    let c10_hooks = DirLockHooks {
        sync_dir_fn: Some(Box::new(move |path: &Path| {
            let mut flag = failed_flag.lock().unwrap();
            if path == target_c10_locks && !*flag && target_c10_locks.join("gc.lock").is_dir() {
                *flag = true;
                return Err(FsqliteError::from_errno(
                    libc::EIO,
                    "injected post-rename sync_dir failure",
                ));
            }
            sync_dir(path)
        })),
        ..DirLockHooks::default()
    };
    let mut c10_lock1 =
        DirLock::with_hooks(&c10_locks, "gc", DirLockOptions::new(true), c10_hooks).unwrap();
    assert_eq!(c10_lock1.acquire().unwrap_err().kind, ErrorKind::IoError);
    assert!(*failed_once.lock().unwrap());
    assert!(!c10_lock1.is_held());
    assert!(!c10_locks.join("gc.lock").exists());
    assert_eq!(fs::read_dir(&c10_locks).unwrap().count(), 0);

    // Second contender immediately acquires while first process is still alive!
    let mut c10_opts2 = DirLockOptions::new(true);
    c10_opts2.timeout_ms = 500;
    let mut c10_lock2 = DirLock::new(&c10_locks, "gc", c10_opts2).unwrap();
    c10_lock2
        .acquire()
        .expect("second contender acquires immediately");
    assert!(c10_locks.join("gc.lock").is_dir());
    c10_lock2.release().unwrap();

    // 5. Unrecognized non-owner entries MUST NOT be deleted online!
    let stray_locks = tmp.path().join("stray_locks");
    let stray_lock_dir = stray_locks.join("gc.lock");
    fs::create_dir_all(&stray_lock_dir).unwrap();
    let stray_file = stray_lock_dir.join("unrecognized.txt");
    fs::write(&stray_file, "keep me for quiescent gc").unwrap();

    let mut stray_opts = DirLockOptions::new(true);
    stray_opts.timeout_ms = 20;
    stray_opts.max_attempts = Some(2);
    stray_opts.poll_min_ms = 1;
    stray_opts.poll_max_ms = 2;
    let mut stray_lock = DirLock::new(&stray_locks, "gc", stray_opts).unwrap();
    assert_eq!(
        stray_lock.acquire().unwrap_err().kind,
        ErrorKind::LockTimeout
    );
    assert!(stray_file.exists());
}
