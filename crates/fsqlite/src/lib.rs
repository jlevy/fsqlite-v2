//! `fsqlite` CLI library facade and `fsqlite-core` re-export.
//!
//! Exposes all 8 normative `f2.0` CLI subcommands with pure-stdlib argument parsing:
//! - `fsqlite info <path> [--json]`
//! - `fsqlite validate <path> [--deep] [--blobs] [--json]`
//! - `fsqlite fsinspect <path> [--json]`
//! - `fsqlite stats <path> [--json]`
//! - `fsqlite doctor <path> [--json]`
//! - `fsqlite compact <path> [--vacuum] [--json]`
//! - `fsqlite gc <path> [--dry-run] [--apply] [--quiescent] [--retain N] [--json]`
//! - `fsqlite seal <path> <dest> [--json]`

use std::io::Write;
use std::path::Path;

use serde_json::{Map, Value};

pub use fsqlite_core::*;

use fsqlite_core::gc::{GcOptions, gc_store};
use fsqlite_core::json_strict::StoreDescriptor;
use fsqlite_core::recognize::{
    ErrorEnvelopeParams, ValidateOptions, build_error_envelope_for_store_command, compact_store,
    doctor_store, inspect_filesystem, read_store_descriptor, recognize_store, seal_store,
    stats_store, validate_store,
};
use fsqlite_core::wal::CompactOptions;

/// Normative 8 published CLI subcommands in `f2.0`.
pub const PUBLISHED_SUBCOMMANDS: [&str; 8] = [
    "info",
    "validate",
    "fsinspect",
    "stats",
    "doctor",
    "compact",
    "gc",
    "seal",
];

#[derive(Debug, Clone)]
struct ParsedCliArgs {
    command: &'static str,
    json: bool,
    path: String,
    dest: Option<String>,
    deep: bool,
    blobs: bool,
    vacuum: bool,
    dry_run: bool,
    apply: bool,
    quiescent: bool,
    retain: String,
}

#[derive(Debug)]
enum ParseOutcome {
    Command(ParsedCliArgs),
    MissingSubcommand,
    Help(String),
    Version(String),
    UsageError(String),
}

fn general_help_text() -> String {
    [
        "usage: fsqlite [--json] [--version] <command> [options]",
        "",
        "Server-free, flock-free SQLite and hybrid blob store toolkit (f2.0).",
        "",
        "commands:",
        "  info <path> [--json]",
        "  validate <path> [--deep] [--blobs] [--json]",
        "  fsinspect <path> [--json]",
        "  stats <path> [--json]",
        "  doctor <path> [--json]",
        "  compact <path> [--vacuum] [--json]",
        "  gc <path> [--dry-run] [--apply] [--quiescent] [--retain N] [--json]",
        "  seal <path> <dest> [--json]",
    ]
    .join("\n")
}

fn subcommand_help_text(cmd: &str) -> String {
    match cmd {
        "info" => {
            "usage: fsqlite info <path> [--json]\n\nFast structural recognition and store summary."
                .to_owned()
        }
        "validate" => concat!(
            "usage: fsqlite validate <path> [--deep] [--blobs] [--json]\n\n",
            "Validate store structurally (default), --deep, or --deep --blobs."
        )
        .to_owned(),
        "fsinspect" => concat!(
            "usage: fsqlite fsinspect <path> [--json]\n\n",
            "Strictly read-only mount locality and WAL cache relocation inspection."
        )
        .to_owned(),
        "stats" => {
            "usage: fsqlite stats <path> [--json]\n\nRead-only storage size and counts summary."
                .to_owned()
        }
        "doctor" => concat!(
            "usage: fsqlite doctor <path> [--json]\n\n",
            "Read-only mount, SQLite, lock, and store diagnostics."
        )
        .to_owned(),
        "compact" => concat!(
            "usage: fsqlite compact <path> [--vacuum] [--json]\n\n",
            "Online WAL optimize, checkpoint, and optional VACUUM."
        )
        .to_owned(),
        "gc" => concat!(
            "usage: fsqlite gc <path> [--dry-run] [--apply] [--quiescent] [--retain N] [--json]\n\n",
            "Unified 4-phase preview or quiescent destructive garbage collection."
        )
        .to_owned(),
        "seal" => concat!(
            "usage: fsqlite seal <path> <dest> [--json]\n\n",
            "Export an immutable standalone 0600 DELETE-journal SQLite database file."
        )
        .to_owned(),
        _ => general_help_text(),
    }
}

fn lookup_subcommand(tok: &str) -> Option<&'static str> {
    PUBLISHED_SUBCOMMANDS.iter().copied().find(|&c| c == tok)
}

fn parse_cli_args(raw_argv: &[String]) -> ParseOutcome {
    let mut json = false;
    let mut idx = 0usize;

    // Top-level flags before subcommand.
    while idx < raw_argv.len() {
        let tok = raw_argv[idx].as_str();
        if tok == "--json" {
            json = true;
            idx += 1;
            continue;
        }
        if tok == "-h" || tok == "--help" {
            return ParseOutcome::Help(general_help_text());
        }
        if tok == "-V" || tok == "--version" {
            return ParseOutcome::Version(format!("fsqlite {}", env!("CARGO_PKG_VERSION")));
        }
        if tok.starts_with('-') {
            return ParseOutcome::UsageError(format!("unrecognized arguments: {tok}"));
        }
        break;
    }

    if idx >= raw_argv.len() {
        return ParseOutcome::MissingSubcommand;
    }

    let cmd_tok = raw_argv[idx].as_str();
    let Some(command) = lookup_subcommand(cmd_tok) else {
        return ParseOutcome::UsageError(format!(
            "invalid choice: {cmd_tok:?} (choose from {})",
            PUBLISHED_SUBCOMMANDS.join(", ")
        ));
    };
    idx += 1;

    let mut deep = false;
    let mut blobs = false;
    let mut vacuum = false;
    let mut dry_run = false;
    let mut apply = false;
    let mut quiescent = false;
    let mut retain = "2".to_owned();
    let mut positionals: Vec<String> = Vec::new();
    let mut end_of_options = false;

    while idx < raw_argv.len() {
        let tok = raw_argv[idx].as_str();
        idx += 1;

        if end_of_options {
            positionals.push(tok.to_owned());
            continue;
        }
        if tok == "--" {
            end_of_options = true;
            continue;
        }
        if tok == "-h" || tok == "--help" {
            return ParseOutcome::Help(subcommand_help_text(command));
        }
        if tok == "--json" {
            json = true;
            continue;
        }

        match command {
            "validate" => {
                if tok == "--deep" {
                    deep = true;
                    continue;
                }
                if tok == "--blobs" {
                    blobs = true;
                    continue;
                }
            }
            "compact" => {
                if tok == "--vacuum" {
                    vacuum = true;
                    continue;
                }
            }
            "gc" => {
                if tok == "--dry-run" {
                    dry_run = true;
                    continue;
                }
                if tok == "--apply" {
                    apply = true;
                    continue;
                }
                if tok == "--quiescent" {
                    quiescent = true;
                    continue;
                }
                if tok == "--retain" {
                    if idx >= raw_argv.len() {
                        return ParseOutcome::UsageError(
                            "argument --retain: expected one argument".to_owned(),
                        );
                    }
                    let val = raw_argv[idx].as_str();
                    if matches!(
                        val,
                        "--json" | "--dry-run" | "--apply" | "--quiescent" | "--help" | "-h"
                    ) {
                        return ParseOutcome::UsageError(
                            "argument --retain: expected one argument".to_owned(),
                        );
                    }
                    retain = val.to_owned();
                    idx += 1;
                    continue;
                }
                if let Some(val) = tok.strip_prefix("--retain=") {
                    retain = val.to_owned();
                    continue;
                }
            }
            _ => {}
        }

        if tok.starts_with('-') && tok != "-" {
            return ParseOutcome::UsageError(format!("unrecognized arguments: {tok}"));
        }
        positionals.push(tok.to_owned());
    }

    if command == "seal" {
        if positionals.len() < 2 {
            let missing = if positionals.is_empty() {
                "path, dest"
            } else {
                "dest"
            };
            return ParseOutcome::UsageError(format!(
                "the following arguments are required: {missing}"
            ));
        }
        if positionals.len() > 2 {
            return ParseOutcome::UsageError(format!(
                "unrecognized arguments: {}",
                positionals[2..].join(" ")
            ));
        }
        return ParseOutcome::Command(ParsedCliArgs {
            command,
            json,
            path: positionals[0].clone(),
            dest: Some(positionals[1].clone()),
            deep,
            blobs,
            vacuum,
            dry_run,
            apply,
            quiescent,
            retain,
        });
    }

    if positionals.is_empty() {
        return ParseOutcome::UsageError("the following arguments are required: path".to_owned());
    }
    if positionals.len() > 1 {
        return ParseOutcome::UsageError(format!(
            "unrecognized arguments: {}",
            positionals[1..].join(" ")
        ));
    }

    ParseOutcome::Command(ParsedCliArgs {
        command,
        json,
        path: positionals[0].clone(),
        dest: None,
        deep,
        blobs,
        vacuum,
        dry_run,
        apply,
        quiescent,
        retain,
    })
}

fn exit_code_for_envelope(command: &str, envelope: &Value) -> i32 {
    if command == "fsinspect" {
        return if envelope.get("ok").and_then(Value::as_bool) == Some(true) {
            0
        } else {
            1
        };
    }
    if let Some(state) = envelope.get("state").and_then(Value::as_str) {
        return match state {
            "healthy" => 0,
            "error" => 1,
            "in-flight" => 2,
            "corrupt" => 3,
            "not-a-store" | "invalid" | "unsupported" => 4,
            _ => 1,
        };
    }
    if envelope.get("ok").and_then(Value::as_bool) == Some(true) {
        0
    } else {
        1
    }
}

fn build_fsinspect_error_envelope(path: &Path, error: &FsqliteError) -> Value {
    let mut obj = Map::with_capacity(8);
    obj.insert("ok".to_owned(), Value::Bool(false));
    obj.insert(
        "path".to_owned(),
        Value::String(path.to_string_lossy().into_owned()),
    );
    obj.insert("resolved_ancestor".to_owned(), Value::Null);
    obj.insert("path_exists".to_owned(), Value::Null);
    obj.insert("mount".to_owned(), Value::Null);
    obj.insert("relocation".to_owned(), Value::Null);
    obj.insert("store".to_owned(), Value::Null);
    obj.insert("error".to_owned(), error.to_json_value());
    Value::Object(obj)
}

fn try_recover_descriptor(path: &Path) -> Option<StoreDescriptor> {
    read_store_descriptor(path).ok()
}

fn parse_retain_arg(raw_retain: &str) -> Result<usize> {
    let stripped = raw_retain.trim();
    if stripped.is_empty() {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid --retain value: {raw_retain:?}; expected integer >= 1."
        )));
    }
    let bytes = stripped.as_bytes();
    let digits = if matches!(bytes[0], b'+' | b'-') {
        &bytes[1..]
    } else {
        bytes
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid --retain value: {raw_retain:?}; expected integer >= 1."
        )));
    }
    let value = stripped.parse::<i128>().map_err(|_| {
        FsqliteError::invalid_argument(format!(
            "Invalid --retain value: {raw_retain:?}; expected integer >= 1."
        ))
    })?;
    if value < 1 {
        return Err(FsqliteError::invalid_argument(format!(
            "Invalid --retain value {stripped}; must be >= 1."
        )));
    }
    usize::try_from(value).map_err(|_| {
        FsqliteError::invalid_argument(format!(
            "Invalid --retain value {stripped}; exceeds platform integer bounds."
        ))
    })
}

fn val_str(v: Option<&Value>) -> &str {
    v.and_then(Value::as_str).unwrap_or("null")
}

fn val_display(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "null".to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn format_human_output(command: &str, envelope: &Value) -> String {
    let mut lines: Vec<String> = Vec::new();
    let Some(obj) = envelope.as_object() else {
        return envelope.to_string();
    };

    if command == "fsinspect" {
        if obj.get("ok").and_then(Value::as_bool) == Some(true) {
            let mount = obj.get("mount").and_then(Value::as_object);
            let reloc = obj.get("relocation").and_then(Value::as_object);
            lines.push(format!("path: {}", val_display(obj.get("path"))));
            lines.push(format!(
                "resolved_ancestor: {}",
                val_display(obj.get("resolved_ancestor"))
            ));
            lines.push(format!(
                "path_exists: {}",
                val_display(obj.get("path_exists"))
            ));
            if let Some(m) = mount {
                lines.push(format!(
                    "mount: {} at {} (local_locks={}, persistent={}, method={})",
                    val_display(m.get("fstype")),
                    val_display(m.get("mount_point")),
                    val_display(m.get("local_locks")),
                    val_display(m.get("persistent")),
                    val_display(m.get("resolution_method")),
                ));
            }
            if let Some(r) = reloc {
                lines.push(format!(
                    "relocation: would_relocate={}, scope={}, effective={}",
                    val_display(r.get("would_relocate_wal_cache")),
                    val_display(r.get("sharing_scope")),
                    val_display(r.get("effective_path")),
                ));
            }
            return lines.join("\n");
        }
        let err = obj.get("error").and_then(Value::as_object);
        let code = err
            .and_then(|e| e.get("code"))
            .and_then(Value::as_str)
            .unwrap_or("ERROR");
        let msg = err
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("fsinspect failed");
        return format!("error [{code}]: {msg}");
    }

    let state = obj.get("state").and_then(Value::as_str).unwrap_or("error");
    lines.push(format!("state: {state}"));
    lines.push(format!("path: {}", val_display(obj.get("path"))));

    if let Some(desc) = obj.get("descriptor").and_then(Value::as_object) {
        lines.push(format!(
            "store: format={} engine={} durability={} blobs={} id={}",
            val_display(desc.get("format")),
            val_display(desc.get("engine")),
            val_display(desc.get("durability")),
            val_display(desc.get("blobs_mode")),
            val_display(desc.get("store_id")),
        ));
    }

    if command == "info" && state == "healthy" {
        if let Some(hv) = obj.get("head_version").filter(|v| !v.is_null()) {
            lines.push(format!("head_version: {hv}"));
        }
        if let Some(wb) = obj.get("wal_bytes").filter(|v| !v.is_null()) {
            lines.push(format!("wal_bytes: {wb}"));
        }
        if let Some(uv) = obj.get("user_version").filter(|v| !v.is_null()) {
            lines.push(format!("user_version: {uv}"));
        }
        if let Some(diags) = obj.get("diagnostics").and_then(Value::as_array) {
            for diag in diags {
                lines.push(format!("diagnostic: {}", val_display(Some(diag))));
            }
        }
    } else if command == "validate" && state == "healthy" {
        let checks = obj.get("checks").and_then(Value::as_object);
        lines.push(format!(
            "depth: {} integrity={} checksums={} blobs={} fk_violations={}",
            val_display(obj.get("depth")),
            val_display(checks.and_then(|c| c.get("verified_sqlite_integrity"))),
            val_display(checks.and_then(|c| c.get("verified_checksums"))),
            val_display(checks.and_then(|c| c.get("verified_blobs"))),
            val_display(checks.and_then(|c| c.get("foreign_key_violations"))),
        ));
    } else if command == "stats"
        && let Some(st) = obj.get("stats").and_then(Value::as_object)
    {
        lines.push(format!(
            "db_bytes={} pages={}x{} freelist={}",
            val_display(st.get("db_bytes")),
            val_display(st.get("page_count")),
            val_display(st.get("page_size")),
            val_display(st.get("freelist_count")),
        ));
        if let Some(wb) = st.get("wal_bytes").filter(|v| !v.is_null()) {
            lines.push(format!(
                "wal_bytes={wb} (soft_limit={})",
                val_display(st.get("wal_soft_limit_bytes"))
            ));
        }
        if let Some(sc) = st.get("snapshot_count").filter(|v| !v.is_null()) {
            lines.push(format!(
                "snapshots={sc} receipts={}",
                val_display(st.get("receipt_count"))
            ));
        }
        lines.push(format!(
            "blobs_cas={} ({} B) blobs_cache={} ({} B)",
            val_display(st.get("blobs_cas_count")),
            val_display(st.get("blobs_cas_bytes")),
            val_display(st.get("blobs_cache_count")),
            val_display(st.get("blobs_cache_bytes")),
        ));
    } else if command == "doctor" {
        lines.push(format!(
            "sqlite: {} (supported={})",
            val_display(obj.get("sqlite_version")),
            val_display(obj.get("sqlite_version_supported")),
        ));
        let lock_count = obj
            .get("locks")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        lines.push(format!("locks: {lock_count}"));
        if let Some(findings) = obj.get("findings").and_then(Value::as_array) {
            for finding in findings {
                if let Some(f) = finding.as_object() {
                    lines.push(format!(
                        "[{}] {}: {}",
                        val_str(f.get("severity")),
                        val_str(f.get("code")),
                        val_str(f.get("message")),
                    ));
                }
            }
        }
    } else if command == "compact"
        && let Some(c) = obj.get("compact").and_then(Value::as_object)
    {
        let chk = c.get("checkpoint").and_then(Value::as_object);
        lines.push(format!(
            "compact: vacuum={} optimize={} checkpoint=({},{},{}) complete={} db_bytes={} wal_bytes={}",
            val_display(c.get("vacuum")),
            val_display(c.get("optimize_ran")),
            val_display(chk.and_then(|x| x.get("busy"))),
            val_display(chk.and_then(|x| x.get("log"))),
            val_display(chk.and_then(|x| x.get("checkpointed"))),
            val_display(c.get("checkpoint_complete")),
            val_display(c.get("db_bytes")),
            val_display(c.get("wal_bytes")),
        ));
    } else if command == "gc"
        && let Some(g) = obj.get("gc").and_then(Value::as_object)
    {
        let mode = if g.get("dry_run").and_then(Value::as_bool) == Some(true) {
            "dry-run"
        } else {
            "applied"
        };
        lines.push(format!(
            "gc ({mode}, retain={}): snapshots={}/{} orphans={}/{} blobs={}/{} staging={}/{}",
            val_display(g.get("retain")),
            val_display(g.get("deleted_snapshots")),
            val_display(g.get("reclaimable_snapshots")),
            val_display(g.get("deleted_orphans")),
            val_display(g.get("reclaimable_orphans")),
            val_display(g.get("deleted_blobs")),
            val_display(g.get("reclaimable_blobs")),
            val_display(g.get("deleted_staging")),
            val_display(g.get("reclaimable_staging")),
        ));
    } else if command == "seal"
        && let Some(s) = obj.get("seal").and_then(Value::as_object)
    {
        lines.push(format!(
            "sealed: {} ({} B, scope={}, external_blobs={}, fk_violations={})",
            val_display(s.get("dest")),
            val_display(s.get("bytes")),
            val_display(s.get("export_scope")),
            val_display(s.get("has_external_blobs")),
            val_display(s.get("foreign_key_violations")),
        ));
        if let Some(warns) = s.get("warnings").and_then(Value::as_array) {
            for warn in warns {
                lines.push(format!("warning: {}", val_display(Some(warn))));
            }
        }
    }

    if let Some(err) = obj.get("error").and_then(Value::as_object) {
        lines.push(format!(
            "error [{}]: {}",
            val_str(err.get("code")),
            val_str(err.get("message")),
        ));
    }

    lines.join("\n")
}

fn emit_output(
    command: &str,
    envelope: &Value,
    as_json: bool,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let exit_code = exit_code_for_envelope(command, envelope);
    if as_json {
        let text = serde_json::to_string_pretty(envelope).unwrap_or_else(|_| "{}".to_owned());
        let _ = writeln!(stdout, "{text}");
        let _ = stdout.flush();
    } else {
        let rendered = format_human_output(command, envelope);
        if exit_code == 0 {
            let _ = writeln!(stdout, "{rendered}");
            let _ = stdout.flush();
        } else {
            let _ = writeln!(stderr, "{rendered}");
            let _ = stderr.flush();
        }
    }
    exit_code
}

fn extract_fallback_cmd_and_path(raw_argv: &[String]) -> (&'static str, String) {
    let mut cmd = "validate";
    let mut cmd_idx: Option<usize> = None;
    for (idx, tok) in raw_argv.iter().enumerate() {
        if let Some(found) = lookup_subcommand(tok) {
            cmd = found;
            cmd_idx = Some(idx);
            break;
        }
    }
    let mut target_path = "<unspecified>".to_owned();
    if let Some(cidx) = cmd_idx {
        for tok in &raw_argv[cidx + 1..] {
            if !tok.starts_with('-') {
                target_path = tok.clone();
                break;
            }
        }
    }
    (cmd, target_path)
}

fn dispatch(args: &ParsedCliArgs) -> (&'static str, Value) {
    let command = args.command;
    let target = Path::new(&args.path);
    let sqlite_ver_str = sqlite_version();
    let sqlite_supported = sqlite_version_tuple().is_some_and(|v| v >= MIN_SQLITE_VERSION);

    match command {
        "fsinspect" => match inspect_filesystem(target) {
            Ok(env) => (command, env),
            Err(err) => (command, build_fsinspect_error_envelope(target, &err)),
        },
        "info" => match recognize_store(target) {
            Ok(env) => (command, env),
            Err(err) => {
                let desc = if err.envelope_state == "corrupt" {
                    try_recover_descriptor(target)
                } else {
                    None
                };
                let mut params = ErrorEnvelopeParams::new("info", &err, target);
                params.depth = Some("structural");
                params.descriptor = desc.as_ref();
                params.sqlite_version_str = Some(sqlite_ver_str);
                (command, build_error_envelope_for_store_command(&params))
            }
        },
        "validate" => {
            let deep = args.deep;
            let verify_blobs = args.blobs;
            // D6: --blobs without --deep requires depth=null, descriptor=null on error envelope.
            if !deep && verify_blobs {
                let err = FsqliteError::invalid_argument("--blobs requires --deep.");
                let params = ErrorEnvelopeParams::new("validate", &err, target);
                return (command, build_error_envelope_for_store_command(&params));
            }
            let req_depth = if deep { "deep" } else { "structural" };
            match validate_store(target, ValidateOptions { deep, verify_blobs }) {
                Ok(env) => (command, env),
                Err(err) => {
                    let recover_desc = err.envelope_state == "corrupt"
                        || (err.kind == ErrorKind::InvalidArgument && deep && verify_blobs);
                    let desc = if recover_desc {
                        try_recover_descriptor(target)
                    } else {
                        None
                    };
                    let mut params = ErrorEnvelopeParams::new("validate", &err, target);
                    params.depth = Some(req_depth);
                    if desc.is_some() {
                        params.effective_path = Some(target);
                        params.relocated = Some(false);
                        params.sharing_scope = Some("shared-local");
                    }
                    params.descriptor = desc.as_ref();
                    (command, build_error_envelope_for_store_command(&params))
                }
            }
        }
        "stats" => match stats_store(target) {
            Ok(env) => (command, env),
            Err(err) => {
                let desc = if err.envelope_state == "corrupt" {
                    try_recover_descriptor(target)
                } else {
                    None
                };
                let mut params = ErrorEnvelopeParams::new("stats", &err, target);
                params.depth = Some("structural");
                params.descriptor = desc.as_ref();
                (command, build_error_envelope_for_store_command(&params))
            }
        },
        "doctor" => match doctor_store(target) {
            Ok(env) => (command, env),
            Err(err) => {
                let desc = if err.envelope_state == "corrupt" {
                    try_recover_descriptor(target)
                } else {
                    None
                };
                let mut params = ErrorEnvelopeParams::new("doctor", &err, target);
                params.depth = Some("structural");
                params.descriptor = desc.as_ref();
                params.sqlite_version_str = Some(sqlite_ver_str);
                params.sqlite_version_supported = Some(sqlite_supported);
                (command, build_error_envelope_for_store_command(&params))
            }
        },
        "compact" => {
            let opts = CompactOptions {
                vacuum: args.vacuum,
                ..CompactOptions::default()
            };
            match compact_store(target, opts) {
                Ok(env) => (command, env),
                Err(err) => {
                    let desc = if err.envelope_state == "corrupt" {
                        try_recover_descriptor(target)
                    } else {
                        None
                    };
                    let err_depth = if err.envelope_state != "error" {
                        Some("structural")
                    } else {
                        None
                    };
                    let mut params = ErrorEnvelopeParams::new("compact", &err, target);
                    params.depth = err_depth;
                    params.descriptor = desc.as_ref();
                    (command, build_error_envelope_for_store_command(&params))
                }
            }
        }
        "gc" => {
            let res: Result<Value> = (|| {
                if args.dry_run && args.apply {
                    return Err(FsqliteError::invalid_argument(
                        "Cannot combine --dry-run and --apply.",
                    ));
                }
                let retain_val = parse_retain_arg(&args.retain)?;
                let effective_dry_run = !args.apply;
                let effective_quiescent = args.quiescent;
                gc_store(
                    target,
                    GcOptions {
                        dry_run: effective_dry_run,
                        quiescent: effective_quiescent,
                        retain: retain_val,
                    },
                )
            })();
            match res {
                Ok(env) => (command, env),
                Err(err) => {
                    let desc = if err.envelope_state == "corrupt" {
                        try_recover_descriptor(target)
                    } else {
                        None
                    };
                    let err_depth = if err.envelope_state == "corrupt" {
                        Some("deep")
                    } else if err.envelope_state != "error" {
                        Some("structural")
                    } else {
                        None
                    };
                    let mut params = ErrorEnvelopeParams::new("gc", &err, target);
                    params.depth = err_depth;
                    params.descriptor = desc.as_ref();
                    (command, build_error_envelope_for_store_command(&params))
                }
            }
        }
        "seal" => {
            let dest = Path::new(args.dest.as_deref().unwrap_or(""));
            match seal_store(target, dest) {
                Ok(env) => (command, env),
                Err(err) => {
                    let desc = if err.envelope_state == "corrupt" {
                        try_recover_descriptor(target)
                    } else {
                        None
                    };
                    let err_depth = if err.envelope_state != "error" {
                        Some("structural")
                    } else {
                        None
                    };
                    let mut params = ErrorEnvelopeParams::new("seal", &err, target);
                    params.depth = err_depth;
                    params.descriptor = desc.as_ref();
                    (command, build_error_envelope_for_store_command(&params))
                }
            }
        }
        other => {
            let err = FsqliteError::invalid_argument(format!("Unknown command: {other:?}"));
            let params = ErrorEnvelopeParams::new("validate", &err, target);
            ("validate", build_error_envelope_for_store_command(&params))
        }
    }
}

/// Run the `fsqlite` CLI with argv EXCLUDING `argv[0]`, writing output to `stdout`/`stderr`.
pub fn run_cli_args<I, S>(argv: I, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw_argv: Vec<String> = argv.into_iter().map(|s| s.as_ref().to_owned()).collect();
    let wants_json = raw_argv.iter().any(|t| t == "--json");

    match parse_cli_args(&raw_argv) {
        ParseOutcome::Help(text) | ParseOutcome::Version(text) => {
            let _ = writeln!(stdout, "{text}");
            let _ = stdout.flush();
            0
        }
        ParseOutcome::UsageError(msg) => {
            let invalid_err = FsqliteError::invalid_argument(&msg);
            if wants_json {
                let (fallback_cmd, fallback_path) = extract_fallback_cmd_and_path(&raw_argv);
                let fallback_p = Path::new(&fallback_path);
                let env = if fallback_cmd == "fsinspect" {
                    build_fsinspect_error_envelope(fallback_p, &invalid_err)
                } else {
                    let params = ErrorEnvelopeParams::new(fallback_cmd, &invalid_err, fallback_p);
                    build_error_envelope_for_store_command(&params)
                };
                return emit_output(fallback_cmd, &env, true, stdout, stderr);
            }
            let _ = writeln!(stderr, "fsqlite: error: {msg}");
            let _ = stderr.flush();
            1
        }
        ParseOutcome::MissingSubcommand => {
            let err = FsqliteError::invalid_argument("Missing required subcommand.");
            if wants_json {
                let params = ErrorEnvelopeParams::new("validate", &err, Path::new("<unspecified>"));
                let env = build_error_envelope_for_store_command(&params);
                return emit_output("validate", &env, true, stdout, stderr);
            }
            let _ = writeln!(stderr, "{}", general_help_text());
            let _ = stderr.flush();
            1
        }
        ParseOutcome::Command(parsed) => {
            let (command, envelope) = dispatch(&parsed);
            emit_output(command, &envelope, parsed.json, stdout, stderr)
        }
    }
}

/// Process-level CLI entry point accepting `std::env::args()` (INCLUDING `argv[0]`).
pub fn run_process<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw: Vec<String> = args
        .into_iter()
        .skip(1)
        .map(|s| s.as_ref().to_owned())
        .collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    run_cli_args(raw, &mut stdout, &mut stderr)
}
