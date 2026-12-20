#!/usr/bin/env node
/**
 * Pure Node stdlib thin CLI for fsqlite f2.0 exposing all 8 normative subcommands.
 *
 * Subcommands:
 * - `fsqlite info <path> [--json]`
 * - `fsqlite validate <path> [--deep] [--blobs] [--json]`
 * - `fsqlite fsinspect <path> [--json]`
 * - `fsqlite stats <path> [--json]`
 * - `fsqlite doctor <path> [--json]`
 * - `fsqlite compact <path> [--vacuum] [--json]`
 * - `fsqlite gc <path> [--dry-run] [--apply] [--quiescent] [--retain N] [--json]`
 * - `fsqlite seal <path> <dest> [--json]`
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { FsqliteError, InvalidArgumentError } from "./errors.js";
import { gcStore } from "./gc.js";
import type { StoreDescriptor } from "./json-strict.js";
import {
  buildErrorEnvelopeForStoreCommand,
  compactStore,
  doctorStore,
  inspectFilesystem,
  readStoreDescriptor,
  recognizeStore,
  sealStore,
  statsStore,
  validateStore,
} from "./recognize.js";
import type { CheckDepth, FsinspectEnvelope, StoreBaseEnvelope } from "./recognize.js";
import { MIN_SQLITE_VERSION, getSqliteVersion } from "./wal.js";

export const PUBLISHED_SUBCOMMANDS = [
  "info",
  "validate",
  "fsinspect",
  "stats",
  "doctor",
  "compact",
  "gc",
  "seal",
] as const;

export type PublishedSubcommand = (typeof PUBLISHED_SUBCOMMANDS)[number];

const PUBLISHED_SUBCOMMAND_SET: ReadonlySet<string> = new Set<string>(PUBLISHED_SUBCOMMANDS);

const STATE_EXIT_CODES: Readonly<Record<string, number>> = {
  healthy: 0,
  error: 1,
  "in-flight": 2,
  corrupt: 3,
  "not-a-store": 4,
  invalid: 4,
  unsupported: 4,
};

const STRICT_INT_ARG_RE = /^[+-]?[0-9]+$/;

class CliUsageError extends Error {
  constructor(message: string) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
    this.name = "CliUsageError";
  }
}

class CliHelpSignal extends Error {
  readonly helpText: string;

  constructor(helpText: string) {
    super("help");
    Object.setPrototypeOf(this, new.target.prototype);
    this.name = "CliHelpSignal";
    this.helpText = helpText;
  }
}

interface ParsedCliArgs {
  command: PublishedSubcommand;
  json: boolean;
  path: string;
  dest?: string;
  deep: boolean;
  blobs: boolean;
  vacuum: boolean;
  dryRun: boolean;
  apply: boolean;
  quiescent: boolean;
  retain: string;
}

export interface CliIo {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
}

function generalHelpText(): string {
  return [
    "usage: fsqlite [--json] <command> [options]",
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
  ].join("\n");
}

function subcommandHelpText(cmd: PublishedSubcommand): string {
  switch (cmd) {
    case "info":
      return "usage: fsqlite info <path> [--json]\n\nFast structural recognition and store summary.";
    case "validate":
      return (
        "usage: fsqlite validate <path> [--deep] [--blobs] [--json]\n\n" +
        "Validate store structurally (default), --deep, or --deep --blobs."
      );
    case "fsinspect":
      return (
        "usage: fsqlite fsinspect <path> [--json]\n\n" +
        "Strictly read-only mount locality and WAL cache relocation inspection."
      );
    case "stats":
      return "usage: fsqlite stats <path> [--json]\n\nRead-only storage size and counts summary.";
    case "doctor":
      return (
        "usage: fsqlite doctor <path> [--json]\n\n" +
        "Read-only mount, SQLite, lock, and store diagnostics."
      );
    case "compact":
      return (
        "usage: fsqlite compact <path> [--vacuum] [--json]\n\n" +
        "Online WAL optimize, checkpoint, and optional VACUUM."
      );
    case "gc":
      return (
        "usage: fsqlite gc <path> [--dry-run] [--apply] [--quiescent] [--retain N] [--json]\n\n" +
        "Unified 4-phase preview or quiescent destructive garbage collection."
      );
    case "seal":
      return (
        "usage: fsqlite seal <path> <dest> [--json]\n\n" +
        "Export an immutable standalone 0600 DELETE-journal SQLite database file."
      );
  }
}

function parseCliArgs(rawArgv: readonly string[]): ParsedCliArgs | null {
  let json = false;
  let idx = 0;

  // Top-level flags before subcommand.
  while (idx < rawArgv.length) {
    const tok = rawArgv[idx] as string;
    if (tok === "--json") {
      json = true;
      idx += 1;
      continue;
    }
    if (tok === "-h" || tok === "--help") {
      throw new CliHelpSignal(generalHelpText());
    }
    if (tok.startsWith("-")) {
      throw new CliUsageError(`unrecognized arguments: ${tok}`);
    }
    break;
  }

  if (idx >= rawArgv.length) {
    return null;
  }

  const cmdTok = rawArgv[idx] as string;
  if (!PUBLISHED_SUBCOMMAND_SET.has(cmdTok)) {
    throw new CliUsageError(
      `invalid choice: ${JSON.stringify(cmdTok)} (choose from ${PUBLISHED_SUBCOMMANDS.join(", ")})`,
    );
  }
  const command = cmdTok as PublishedSubcommand;
  idx += 1;

  let deep = false;
  let blobs = false;
  let vacuum = false;
  let dryRun = false;
  let apply = false;
  let quiescent = false;
  let retain = "2";
  const positionals: string[] = [];
  let endOfOptions = false;

  while (idx < rawArgv.length) {
    const tok = rawArgv[idx] as string;
    idx += 1;

    if (endOfOptions) {
      positionals.push(tok);
      continue;
    }
    if (tok === "--") {
      endOfOptions = true;
      continue;
    }
    if (tok === "-h" || tok === "--help") {
      throw new CliHelpSignal(subcommandHelpText(command));
    }
    if (tok === "--json") {
      json = true;
      continue;
    }

    if (command === "validate") {
      if (tok === "--deep") {
        deep = true;
        continue;
      }
      if (tok === "--blobs") {
        blobs = true;
        continue;
      }
    } else if (command === "compact") {
      if (tok === "--vacuum") {
        vacuum = true;
        continue;
      }
    } else if (command === "gc") {
      if (tok === "--dry-run") {
        dryRun = true;
        continue;
      }
      if (tok === "--apply") {
        apply = true;
        continue;
      }
      if (tok === "--quiescent") {
        quiescent = true;
        continue;
      }
      if (tok === "--retain") {
        if (idx >= rawArgv.length) {
          throw new CliUsageError("argument --retain: expected one argument");
        }
        const val = rawArgv[idx] as string;
        if (
          val === "--json" ||
          val === "--dry-run" ||
          val === "--apply" ||
          val === "--quiescent" ||
          val === "--help" ||
          val === "-h"
        ) {
          throw new CliUsageError("argument --retain: expected one argument");
        }
        retain = val;
        idx += 1;
        continue;
      }
      if (tok.startsWith("--retain=")) {
        retain = tok.slice("--retain=".length);
        continue;
      }
    }

    if (tok.startsWith("-") && tok !== "-") {
      throw new CliUsageError(`unrecognized arguments: ${tok}`);
    }
    positionals.push(tok);
  }

  if (command === "seal") {
    if (positionals.length < 2) {
      const missing = positionals.length === 0 ? "path, dest" : "dest";
      throw new CliUsageError(`the following arguments are required: ${missing}`);
    }
    if (positionals.length > 2) {
      throw new CliUsageError(`unrecognized arguments: ${positionals.slice(2).join(" ")}`);
    }
    return {
      command,
      json,
      path: positionals[0] as string,
      dest: positionals[1] as string,
      deep,
      blobs,
      vacuum,
      dryRun,
      apply,
      quiescent,
      retain,
    };
  }

  if (positionals.length < 1) {
    throw new CliUsageError("the following arguments are required: path");
  }
  if (positionals.length > 1) {
    throw new CliUsageError(`unrecognized arguments: ${positionals.slice(1).join(" ")}`);
  }

  return {
    command,
    json,
    path: positionals[0] as string,
    deep,
    blobs,
    vacuum,
    dryRun,
    apply,
    quiescent,
    retain,
  };
}

function exitCodeForEnvelope(command: string, envelope: Record<string, unknown>): number {
  if (command === "fsinspect") {
    return envelope["ok"] === true ? 0 : 1;
  }
  const state = envelope["state"];
  if (typeof state === "string" && state in STATE_EXIT_CODES) {
    return STATE_EXIT_CODES[state] as number;
  }
  return envelope["ok"] === true ? 0 : 1;
}

function buildFsinspectErrorEnvelope(targetPath: string, error: FsqliteError): FsinspectEnvelope {
  return {
    ok: false,
    path: String(targetPath),
    resolved_ancestor: null,
    path_exists: null,
    mount: null,
    relocation: null,
    store: null,
    error: error.toDict(),
  };
}

function tryRecoverDescriptor(targetPath: string): StoreDescriptor | null {
  try {
    return readStoreDescriptor(targetPath);
  } catch {
    return null;
  }
}

function parseRetainArg(rawRetain: string): number {
  const stripped = rawRetain.trim();
  if (!stripped || !STRICT_INT_ARG_RE.test(stripped)) {
    throw new InvalidArgumentError(
      `Invalid --retain value: ${JSON.stringify(rawRetain)}; expected integer >= 1.`,
    );
  }
  const value = Number(stripped);
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new InvalidArgumentError(`Invalid --retain value ${stripped}; must be >= 1.`);
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function formatHumanOutput(command: string, envelope: Record<string, unknown>): string {
  const lines: string[] = [];

  if (command === "fsinspect") {
    if (envelope["ok"] === true) {
      const mount = envelope["mount"] as Record<string, unknown>;
      const reloc = envelope["relocation"] as Record<string, unknown>;
      lines.push(`path: ${String(envelope["path"])}`);
      lines.push(`resolved_ancestor: ${String(envelope["resolved_ancestor"])}`);
      lines.push(`path_exists: ${String(envelope["path_exists"])}`);
      lines.push(
        `mount: ${String(mount["fstype"])} at ${String(mount["mount_point"])} ` +
          `(local_locks=${String(mount["local_locks"])}, persistent=${String(mount["persistent"])}, ` +
          `method=${String(mount["resolution_method"])})`,
      );
      lines.push(
        `relocation: would_relocate=${String(reloc["would_relocate_wal_cache"])}, ` +
          `scope=${String(reloc["sharing_scope"])}, effective=${String(reloc["effective_path"])}`,
      );
      return lines.join("\n");
    }
    const err = isRecord(envelope["error"]) ? envelope["error"] : {};
    return `error [${String(err["code"] ?? "ERROR")}]: ${String(err["message"] ?? "fsinspect failed")}`;
  }

  const state = String(envelope["state"] ?? "error");
  lines.push(`state: ${state}`);
  lines.push(`path: ${String(envelope["path"])}`);

  const desc = envelope["descriptor"];
  if (isRecord(desc)) {
    lines.push(
      `store: format=${String(desc["format"])} engine=${String(desc["engine"])} ` +
        `durability=${String(desc["durability"])} blobs=${String(desc["blobs_mode"])} ` +
        `id=${String(desc["store_id"])}`,
    );
  }

  if (command === "info" && state === "healthy") {
    if (envelope["head_version"] !== null && envelope["head_version"] !== undefined) {
      lines.push(`head_version: ${String(envelope["head_version"])}`);
    }
    if (envelope["wal_bytes"] !== null && envelope["wal_bytes"] !== undefined) {
      lines.push(`wal_bytes: ${String(envelope["wal_bytes"])}`);
    }
    if (envelope["user_version"] !== null && envelope["user_version"] !== undefined) {
      lines.push(`user_version: ${String(envelope["user_version"])}`);
    }
    const diags = Array.isArray(envelope["diagnostics"]) ? envelope["diagnostics"] : [];
    for (const diag of diags) {
      lines.push(`diagnostic: ${String(diag)}`);
    }
  } else if (command === "validate" && state === "healthy") {
    const checks = isRecord(envelope["checks"]) ? envelope["checks"] : {};
    lines.push(
      `depth: ${String(envelope["depth"])} integrity=${String(checks["verified_sqlite_integrity"])} ` +
        `checksums=${String(checks["verified_checksums"])} blobs=${String(checks["verified_blobs"])} ` +
        `fk_violations=${String(checks["foreign_key_violations"])}`,
    );
  } else if (command === "stats" && isRecord(envelope["stats"])) {
    const st = envelope["stats"];
    lines.push(
      `db_bytes=${String(st["db_bytes"])} pages=${String(st["page_count"])}x${String(st["page_size"])} ` +
        `freelist=${String(st["freelist_count"])}`,
    );
    if (st["wal_bytes"] !== null && st["wal_bytes"] !== undefined) {
      lines.push(
        `wal_bytes=${String(st["wal_bytes"])} (soft_limit=${String(st["wal_soft_limit_bytes"])})`,
      );
    }
    if (st["snapshot_count"] !== null && st["snapshot_count"] !== undefined) {
      lines.push(
        `snapshots=${String(st["snapshot_count"])} receipts=${String(st["receipt_count"])}`,
      );
    }
    lines.push(
      `blobs_cas=${String(st["blobs_cas_count"])} (${String(st["blobs_cas_bytes"])} B) ` +
        `blobs_cache=${String(st["blobs_cache_count"])} (${String(st["blobs_cache_bytes"])} B)`,
    );
  } else if (command === "doctor") {
    lines.push(
      `sqlite: ${String(envelope["sqlite_version"])} ` +
        `(supported=${String(envelope["sqlite_version_supported"])})`,
    );
    const locks = Array.isArray(envelope["locks"]) ? envelope["locks"] : [];
    lines.push(`locks: ${locks.length}`);
    const findings = Array.isArray(envelope["findings"]) ? envelope["findings"] : [];
    for (const finding of findings) {
      if (isRecord(finding)) {
        lines.push(
          `[${String(finding["severity"])}] ${String(finding["code"])}: ${String(finding["message"])}`,
        );
      }
    }
  } else if (command === "compact" && isRecord(envelope["compact"])) {
    const c = envelope["compact"];
    const chk = isRecord(c["checkpoint"]) ? c["checkpoint"] : {};
    lines.push(
      `compact: vacuum=${String(c["vacuum"])} optimize=${String(c["optimize_ran"])} ` +
        `checkpoint=(${String(chk["busy"])},${String(chk["log"])},${String(chk["checkpointed"])}) ` +
        `complete=${String(c["checkpoint_complete"])} db_bytes=${String(c["db_bytes"])} ` +
        `wal_bytes=${String(c["wal_bytes"])}`,
    );
  } else if (command === "gc" && isRecord(envelope["gc"])) {
    const g = envelope["gc"];
    const mode = g["dry_run"] === true ? "dry-run" : "applied";
    lines.push(
      `gc (${mode}, retain=${String(g["retain"])}): ` +
        `snapshots=${String(g["deleted_snapshots"])}/${String(g["reclaimable_snapshots"])} ` +
        `orphans=${String(g["deleted_orphans"])}/${String(g["reclaimable_orphans"])} ` +
        `blobs=${String(g["deleted_blobs"])}/${String(g["reclaimable_blobs"])} ` +
        `staging=${String(g["deleted_staging"])}/${String(g["reclaimable_staging"])}`,
    );
  } else if (command === "seal" && isRecord(envelope["seal"])) {
    const s = envelope["seal"];
    lines.push(
      `sealed: ${String(s["dest"])} (${String(s["bytes"])} B, scope=${String(s["export_scope"])}, ` +
        `external_blobs=${String(s["has_external_blobs"])}, fk_violations=${String(s["foreign_key_violations"])})`,
    );
    const warns = Array.isArray(s["warnings"]) ? s["warnings"] : [];
    for (const warn of warns) {
      lines.push(`warning: ${String(warn)}`);
    }
  }

  const err = envelope["error"];
  if (isRecord(err)) {
    lines.push(`error [${String(err["code"])}]: ${String(err["message"])}`);
  }
  return lines.join("\n");
}

function emitOutput(
  command: string,
  envelope: Record<string, unknown>,
  options: { asJson: boolean; io: Required<CliIo> },
): number {
  const exitCode = exitCodeForEnvelope(command, envelope);
  if (options.asJson) {
    options.io.stdout(`${JSON.stringify(envelope, null, 2)}\n`);
  } else {
    const rendered = formatHumanOutput(command, envelope);
    if (exitCode === 0) {
      options.io.stdout(`${rendered}\n`);
    } else {
      options.io.stderr(`${rendered}\n`);
    }
  }
  return exitCode;
}

function extractFallbackCmdAndPath(rawArgv: readonly string[]): {
  command: string;
  targetPath: string;
} {
  let command = "validate";
  let cmdIdx = -1;
  for (let i = 0; i < rawArgv.length; i += 1) {
    const tok = rawArgv[i] as string;
    if (PUBLISHED_SUBCOMMAND_SET.has(tok)) {
      command = tok;
      cmdIdx = i;
      break;
    }
  }
  let targetPath = "<unspecified>";
  if (cmdIdx >= 0) {
    for (let i = cmdIdx + 1; i < rawArgv.length; i += 1) {
      const tok = rawArgv[i] as string;
      if (!tok.startsWith("-")) {
        targetPath = tok;
        break;
      }
    }
  }
  return { command, targetPath };
}

function isSqliteVersionSupported(): { versionString: string; supported: boolean } {
  const { tuple, versionString } = getSqliteVersion();
  const supported =
    tuple[0] > MIN_SQLITE_VERSION[0] ||
    (tuple[0] === MIN_SQLITE_VERSION[0] &&
      (tuple[1] > MIN_SQLITE_VERSION[1] ||
        (tuple[1] === MIN_SQLITE_VERSION[1] && tuple[2] >= MIN_SQLITE_VERSION[2])));
  return { versionString, supported };
}

function dispatch(args: ParsedCliArgs): {
  command: PublishedSubcommand;
  envelope: StoreBaseEnvelope | FsinspectEnvelope;
} {
  const { command, path: target } = args;
  const { versionString: sqliteVerStr, supported: sqliteSupported } = isSqliteVersionSupported();

  if (command === "fsinspect") {
    try {
      return { command, envelope: inspectFilesystem(target) };
    } catch (err) {
      if (err instanceof FsqliteError) {
        return { command, envelope: buildFsinspectErrorEnvelope(target, err) };
      }
      throw err;
    }
  }

  if (command === "info") {
    try {
      return { command, envelope: recognizeStore(target) };
    } catch (err) {
      if (err instanceof FsqliteError) {
        const desc = err.envelopeState === "corrupt" ? tryRecoverDescriptor(target) : null;
        return {
          command,
          envelope: buildErrorEnvelopeForStoreCommand({
            command: "info",
            error: err,
            path: target,
            depth: "structural",
            descriptor: desc,
            sqliteVersionStr: sqliteVerStr,
          }),
        };
      }
      throw err;
    }
  }

  if (command === "validate") {
    const { deep, blobs: verifyBlobs } = args;
    // D6: --blobs without --deep requires depth=null, descriptor=null on error envelope.
    if (!deep && verifyBlobs) {
      const err = new InvalidArgumentError("--blobs requires --deep.");
      return {
        command,
        envelope: buildErrorEnvelopeForStoreCommand({
          command: "validate",
          error: err,
          path: target,
          depth: null,
          descriptor: null,
        }),
      };
    }
    const reqDepth: CheckDepth = deep ? "deep" : "structural";
    try {
      return { command, envelope: validateStore(target, { deep, verifyBlobs }) };
    } catch (err) {
      if (err instanceof FsqliteError) {
        let desc: StoreDescriptor | null = null;
        if (
          err.envelopeState === "corrupt" ||
          (err instanceof InvalidArgumentError && deep && verifyBlobs)
        ) {
          desc = tryRecoverDescriptor(target);
        }
        return {
          command,
          envelope: buildErrorEnvelopeForStoreCommand({
            command: "validate",
            error: err,
            path: target,
            depth: reqDepth,
            effectivePath: desc !== null ? target : null,
            relocated: desc !== null ? false : null,
            sharingScope: desc !== null ? "shared-local" : null,
            descriptor: desc,
          }),
        };
      }
      throw err;
    }
  }

  if (command === "stats") {
    try {
      return { command, envelope: statsStore(target) };
    } catch (err) {
      if (err instanceof FsqliteError) {
        const desc = err.envelopeState === "corrupt" ? tryRecoverDescriptor(target) : null;
        return {
          command,
          envelope: buildErrorEnvelopeForStoreCommand({
            command: "stats",
            error: err,
            path: target,
            depth: "structural",
            descriptor: desc,
          }),
        };
      }
      throw err;
    }
  }

  if (command === "doctor") {
    try {
      return { command, envelope: doctorStore(target) };
    } catch (err) {
      if (err instanceof FsqliteError) {
        const desc = err.envelopeState === "corrupt" ? tryRecoverDescriptor(target) : null;
        return {
          command,
          envelope: buildErrorEnvelopeForStoreCommand({
            command: "doctor",
            error: err,
            path: target,
            depth: "structural",
            descriptor: desc,
            sqliteVersionStr: sqliteVerStr,
            sqliteVersionSupported: sqliteSupported,
          }),
        };
      }
      throw err;
    }
  }

  if (command === "compact") {
    try {
      return { command, envelope: compactStore(target, { vacuum: args.vacuum }) };
    } catch (err) {
      if (err instanceof FsqliteError) {
        const desc = err.envelopeState === "corrupt" ? tryRecoverDescriptor(target) : null;
        const errDepth: CheckDepth = err.envelopeState !== "error" ? "structural" : null;
        return {
          command,
          envelope: buildErrorEnvelopeForStoreCommand({
            command: "compact",
            error: err,
            path: target,
            depth: errDepth,
            descriptor: desc,
          }),
        };
      }
      throw err;
    }
  }

  if (command === "gc") {
    try {
      if (args.dryRun && args.apply) {
        throw new InvalidArgumentError("Cannot combine --dry-run and --apply.");
      }
      const retainVal = parseRetainArg(args.retain);
      const effectiveDryRun = !args.apply;
      const effectiveQuiescent = args.quiescent;
      return {
        command,
        envelope: gcStore(target, {
          dryRun: effectiveDryRun,
          quiescent: effectiveQuiescent,
          retain: retainVal,
        }),
      };
    } catch (err) {
      if (err instanceof FsqliteError) {
        const desc = err.envelopeState === "corrupt" ? tryRecoverDescriptor(target) : null;
        const errDepth: CheckDepth =
          err.envelopeState === "corrupt"
            ? "deep"
            : err.envelopeState !== "error"
              ? "structural"
              : null;
        return {
          command,
          envelope: buildErrorEnvelopeForStoreCommand({
            command: "gc",
            error: err,
            path: target,
            depth: errDepth,
            descriptor: desc,
          }),
        };
      }
      throw err;
    }
  }

  // command === "seal"
  try {
    return { command, envelope: sealStore(target, args.dest as string) };
  } catch (err) {
    if (err instanceof FsqliteError) {
      const desc = err.envelopeState === "corrupt" ? tryRecoverDescriptor(target) : null;
      const errDepth: CheckDepth = err.envelopeState !== "error" ? "structural" : null;
      return {
        command,
        envelope: buildErrorEnvelopeForStoreCommand({
          command: "seal",
          error: err,
          path: target,
          depth: errDepth,
          descriptor: desc,
        }),
      };
    }
    throw err;
  }
}

/**
 * CLI entry point returning POSIX exit code (`0`, `1`, `2`, `3`, or `4`).
 */
export function main(argv?: readonly string[], ioOverrides?: CliIo): number {
  const rawArgv = argv !== undefined ? Array.from(argv) : process.argv.slice(2);
  const io: Required<CliIo> = {
    stdout: ioOverrides?.stdout ?? ((s: string) => process.stdout.write(s)),
    stderr: ioOverrides?.stderr ?? ((s: string) => process.stderr.write(s)),
  };
  const wantsJson = rawArgv.includes("--json");

  let parsed: ParsedCliArgs | null;
  try {
    parsed = parseCliArgs(rawArgv);
  } catch (err) {
    if (err instanceof CliHelpSignal) {
      io.stdout(`${err.helpText}\n`);
      return 0;
    }
    if (err instanceof CliUsageError) {
      const invalidErr = new InvalidArgumentError(err.message);
      if (wantsJson) {
        const { command: fallbackCmd, targetPath: fallbackPath } =
          extractFallbackCmdAndPath(rawArgv);
        const env =
          fallbackCmd === "fsinspect"
            ? buildFsinspectErrorEnvelope(fallbackPath, invalidErr)
            : buildErrorEnvelopeForStoreCommand({
                command: fallbackCmd,
                error: invalidErr,
                path: fallbackPath,
                depth: null,
              });
        return emitOutput(fallbackCmd, env, { asJson: true, io });
      }
      io.stderr(`fsqlite: error: ${err.message}\n`);
      return 1;
    }
    throw err;
  }

  if (parsed === null) {
    const err = new InvalidArgumentError("Missing required subcommand.");
    if (wantsJson) {
      const env = buildErrorEnvelopeForStoreCommand({
        command: "validate",
        error: err,
        path: "<unspecified>",
        depth: null,
      });
      return emitOutput("validate", env, { asJson: true, io });
    }
    io.stderr(`${generalHelpText()}\n`);
    return 1;
  }

  const { command, envelope } = dispatch(parsed);
  return emitOutput(command, envelope, { asJson: parsed.json, io });
}

function isDirectCliInvocation(): boolean {
  const invoked = process.argv[1];
  if (!invoked) {
    return false;
  }
  try {
    return fs.realpathSync(invoked) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(invoked) === fileURLToPath(import.meta.url);
  }
}

if (isDirectCliInvocation()) {
  process.exitCode = main();
}
