/**
 * Strict JSON acceptance rules, Cross-Language JSON Numeric Profile (E10),
 * and `fsqlite.json` descriptor parsing.
 *
 * Implements `docs/format-spec.md#strict-json-acceptance-rules` and
 * `docs/format-spec.md#fsqlitejson-schema`.
 */

import { createHash, randomUUID } from "node:crypto";
import * as fs from "node:fs";

import { InvalidDescriptorError, IoError, UnsupportedFormatError } from "./errors.js";

export const FORMAT_VERSION = "f2.0" as const;
export const APP_ID = 0x4653514c; // 1179865420 ("FSQL")

export const MAX_DESCRIPTOR_BYTES = 65_536;
export const MAX_MANIFEST_BYTES = 16_384;
export const MAX_INTENT_BYTES = 16_384;
export const MAX_OWNER_BYTES = 16_384;
export const MAX_INBOX_BYTES = 1_048_576;

export const SAFE_INT_MIN = -9007199254740991; // -(2^53 - 1)
export const SAFE_INT_MAX = 9007199254740991; // +(2^53 - 1)
export const INT32_MIN = -2147483648;
export const INT32_MAX = 2147483647;

const SAFE_INT_MIN_BIG = BigInt(SAFE_INT_MIN);
const SAFE_INT_MAX_BIG = BigInt(SAFE_INT_MAX);

export const UTF8_BOM: Readonly<Buffer> = Buffer.from([0xef, 0xbb, 0xbf]);

export const UUIDV4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const UUID_ANY_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const RFC3339_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?Z$/;
export const SHA256_RE = /^[0-9a-f]{64}$/;
export const EXACT_INT_TOKEN_RE = /^(?:0|-?[1-9][0-9]*)$/;

export type StoreEngine = "wal" | "snapshot";
export type StoreDurability = "authoritative" | "cache";
export type StoreBlobsMode = "none" | "cache" | "cas" | "projection";

export const VALID_ENGINES: ReadonlySet<string> = new Set<StoreEngine>(["wal", "snapshot"]);
export const VALID_DURABILITIES: ReadonlySet<string> = new Set<StoreDurability>([
  "authoritative",
  "cache",
]);
export const VALID_BLOBS_MODES: ReadonlySet<string> = new Set<StoreBlobsMode>([
  "none",
  "cache",
  "cas",
  "projection",
]);
export const DESCRIPTOR_REQUIRED_KEYS: ReadonlySet<string> = new Set<string>([
  "format",
  "store_id",
  "engine",
  "durability",
  "blobs_mode",
  "app_id",
  "created_at",
]);

const MAX_JSON_DEPTH = 512;

export class StrictJsonError extends Error {
  constructor(message: string) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
    this.name = "StrictJsonError";
  }
}

export class NonRegularFileError extends StrictJsonError {
  constructor(message: string) {
    super(message);
    Object.setPrototypeOf(this, new.target.prototype);
    this.name = "NonRegularFileError";
  }
}

export interface StoreDescriptorDict {
  format: "f2.0";
  store_id: string;
  engine: StoreEngine;
  durability: StoreDurability;
  blobs_mode: StoreBlobsMode;
  app_id: number;
  created_at: string;
}

export class StoreDescriptor {
  readonly format: "f2.0";
  readonly store_id: string;
  readonly engine: StoreEngine;
  readonly durability: StoreDurability;
  readonly blobs_mode: StoreBlobsMode;
  readonly app_id: number;
  readonly created_at: string;

  constructor(fields: StoreDescriptorDict) {
    this.format = fields.format;
    this.store_id = fields.store_id;
    this.engine = fields.engine;
    this.durability = fields.durability;
    this.blobs_mode = fields.blobs_mode;
    this.app_id = fields.app_id;
    this.created_at = fields.created_at;
    Object.freeze(this);
  }

  toDict(): StoreDescriptorDict {
    return {
      format: this.format,
      store_id: this.store_id,
      engine: this.engine,
      durability: this.durability,
      blobs_mode: this.blobs_mode,
      app_id: this.app_id,
      created_at: this.created_at,
    };
  }
}

export function isExactInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

export function isValidUuidv4(s: unknown): s is string {
  return typeof s === "string" && UUIDV4_RE.test(s);
}

export function isValidUuid(s: unknown): s is string {
  return typeof s === "string" && UUID_ANY_RE.test(s);
}

export function isValidRfc3339Utc(s: unknown): s is string {
  if (typeof s !== "string") {
    return false;
  }
  const m = RFC3339_UTC_RE.exec(s);
  if (!m) {
    return false;
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    return false;
  }

  const dt = new Date(0);
  dt.setUTCFullYear(year, month - 1, day);
  dt.setUTCHours(hour, minute, second, 0);
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day &&
    dt.getUTCHours() === hour &&
    dt.getUTCMinutes() === minute &&
    dt.getUTCSeconds() === second
  );
}

export function isValidSha256(s: unknown): s is string {
  return typeof s === "string" && SHA256_RE.test(s);
}

export function isSafeSingleSegment(name: unknown): name is string {
  return (
    typeof name === "string" &&
    name.length > 0 &&
    name !== "." &&
    name !== ".." &&
    !name.includes("/") &&
    !name.includes("\\") &&
    !name.includes("\x00")
  );
}

export function utcNowIso(): string {
  return new Date().toISOString();
}

export function newUuidv4(): string {
  return randomUUID().toLowerCase();
}

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function validateStringContent(value: string): string {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0) {
      throw new StrictJsonError("NUL byte is forbidden inside JSON string values.");
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
        continue;
      }
      throw new StrictJsonError(
        "Lone surrogate code point is forbidden inside JSON string values.",
      );
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      throw new StrictJsonError(
        "Lone surrogate code point is forbidden inside JSON string values.",
      );
    }
  }
  return value;
}

export interface ParseJsonStrictOptions {
  maxBytes?: number;
  schemaIntKeys?: ReadonlySet<string> | readonly string[];
  nullableSchemaIntKeys?: ReadonlySet<string> | readonly string[];
  validatePayloadNumbers?: boolean;
}

interface ParsedNode {
  value: unknown;
  isExactSchemaInt: boolean;
  topLevelExactIntKeys?: Set<string>;
}

function toKeySet(keys: ReadonlySet<string> | readonly string[] | undefined): ReadonlySet<string> {
  if (!keys) {
    return EMPTY_STRING_SET;
  }
  if (keys instanceof Set) {
    return keys;
  }
  return new Set(keys);
}

const EMPTY_STRING_SET: ReadonlySet<string> = new Set<string>();

function parseJsonStrictInternal(
  raw: Buffer | Uint8Array,
  options?: ParseJsonStrictOptions,
): ParsedNode {
  if (!(raw instanceof Uint8Array)) {
    throw new StrictJsonError("Strict JSON parser requires raw Buffer or Uint8Array bytes.");
  }

  const maxBytes = options?.maxBytes;
  if (maxBytes !== undefined && raw.byteLength > maxBytes) {
    throw new StrictJsonError(
      `JSON payload exceeds maximum size of ${maxBytes} bytes (got ${raw.byteLength}).`,
    );
  }

  if (raw.byteLength >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new StrictJsonError("UTF-8 BOM is forbidden in f2.0 JSON files.");
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new StrictJsonError(`Invalid UTF-8 in JSON payload: ${msg}`);
  }

  const schemaIntKeys = toKeySet(options?.schemaIntKeys);
  const nullableSchemaIntKeys = toKeySet(options?.nullableSchemaIntKeys);
  const validatePayloadNumbers = options?.validatePayloadNumbers ?? true;

  const len = text.length;
  let pos = 0;

  function skipWs(): void {
    while (pos < len) {
      const ch = text.charCodeAt(pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseHex4(): number {
    if (pos + 4 > len) {
      throw new StrictJsonError(`Truncated \\uXXXX escape at offset ${pos}.`);
    }
    let acc = 0;
    for (let i = 0; i < 4; i += 1) {
      const c = text.charCodeAt(pos + i);
      let nibble: number;
      if (c >= 0x30 && c <= 0x39) {
        nibble = c - 0x30;
      } else if (c >= 0x41 && c <= 0x46) {
        nibble = c - 0x41 + 10;
      } else if (c >= 0x61 && c <= 0x66) {
        nibble = c - 0x61 + 10;
      } else {
        throw new StrictJsonError(`Invalid hex digit in \\u escape at offset ${pos + i}.`);
      }
      acc = (acc << 4) | nibble;
    }
    pos += 4;
    return acc;
  }

  function parseString(): string {
    // Caller guarantees text.charCodeAt(pos) === 0x22 ('"')
    pos += 1;
    let out = "";
    let chunkStart = pos;

    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        // '"'
        out += text.slice(chunkStart, pos);
        pos += 1;
        return out;
      }
      if (c < 0x20) {
        if (c === 0x00) {
          throw new StrictJsonError("NUL byte is forbidden inside JSON string values.");
        }
        throw new StrictJsonError(
          `Unescaped control character 0x${c.toString(16).padStart(2, "0")} at offset ${pos}.`,
        );
      }
      if (c === 0x5c) {
        // '\\'
        out += text.slice(chunkStart, pos);
        pos += 1;
        if (pos >= len) {
          throw new StrictJsonError("Truncated escape sequence in JSON string.");
        }
        const esc = text.charCodeAt(pos);
        pos += 1;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const code = parseHex4();
            if (code === 0x0000) {
              throw new StrictJsonError("NUL byte is forbidden inside JSON string values.");
            }
            if (code >= 0xd800 && code <= 0xdbff) {
              // Must be immediately followed by a low surrogate \uDC00..\uDFFF.
              if (
                pos + 2 > len ||
                text.charCodeAt(pos) !== 0x5c ||
                text.charCodeAt(pos + 1) !== 0x75
              ) {
                throw new StrictJsonError(
                  "Lone surrogate code point is forbidden inside JSON string values.",
                );
              }
              pos += 2;
              const low = parseHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                throw new StrictJsonError(
                  "Lone surrogate code point is forbidden inside JSON string values.",
                );
              }
              out += String.fromCharCode(code, low);
            } else if (code >= 0xdc00 && code <= 0xdfff) {
              throw new StrictJsonError(
                "Lone surrogate code point is forbidden inside JSON string values.",
              );
            } else {
              out += String.fromCharCode(code);
            }
            break;
          }
          default:
            throw new StrictJsonError(
              `Invalid JSON escape sequence '\\${String.fromCharCode(esc)}' at offset ${pos - 1}.`,
            );
        }
        chunkStart = pos;
        continue;
      }
      pos += 1;
    }

    throw new StrictJsonError("Unterminated JSON string.");
  }

  function parseNumber(): ParsedNode {
    const start = pos;
    if (pos < len && text.charCodeAt(pos) === 0x2d) {
      // '-'
      pos += 1;
    }
    if (pos >= len) {
      throw new StrictJsonError(`Unexpected end of input in number at offset ${start}.`);
    }

    const firstDigit = text.charCodeAt(pos);
    if (firstDigit === 0x30) {
      // '0': must NOT be followed by another digit.
      pos += 1;
      if (pos < len) {
        const next = text.charCodeAt(pos);
        if (next >= 0x30 && next <= 0x39) {
          throw new StrictJsonError(
            `Leading zeros are forbidden in JSON numbers at offset ${start}.`,
          );
        }
      }
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      // '1'..'9'
      pos += 1;
      while (pos < len) {
        const d = text.charCodeAt(pos);
        if (d >= 0x30 && d <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
    } else {
      throw new StrictJsonError(`Invalid number token at offset ${start}.`);
    }

    let hasFrac = false;
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      // '.'
      hasFrac = true;
      pos += 1;
      const fracStart = pos;
      while (pos < len) {
        const d = text.charCodeAt(pos);
        if (d >= 0x30 && d <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
      if (pos === fracStart) {
        throw new StrictJsonError(`Missing fractional digits in JSON number at offset ${start}.`);
      }
    }

    let hasExp = false;
    if (pos < len) {
      const e = text.charCodeAt(pos);
      if (e === 0x65 || e === 0x45) {
        // 'e' | 'E'
        hasExp = true;
        pos += 1;
        if (pos < len) {
          const sign = text.charCodeAt(pos);
          if (sign === 0x2b || sign === 0x2d) {
            pos += 1;
          }
        }
        const expStart = pos;
        while (pos < len) {
          const d = text.charCodeAt(pos);
          if (d >= 0x30 && d <= 0x39) {
            pos += 1;
          } else {
            break;
          }
        }
        if (pos === expStart) {
          throw new StrictJsonError(`Missing exponent digits in JSON number at offset ${start}.`);
        }
      }
    }

    const token = text.slice(start, pos);

    if (!hasFrac && !hasExp) {
      const big = BigInt(token);
      const inSafeRange = big >= SAFE_INT_MIN_BIG && big <= SAFE_INT_MAX_BIG;
      if (validatePayloadNumbers && !inSafeRange) {
        throw new StrictJsonError(
          `JSON integer ${JSON.stringify(token)} is outside safe binary64 integer range [${SAFE_INT_MIN}, ${SAFE_INT_MAX}].`,
        );
      }
      const numVal = Number(token);
      if (!Number.isFinite(numVal)) {
        throw new StrictJsonError(
          `JSON number overflows finite IEEE-754 binary64: ${JSON.stringify(token)}`,
        );
      }
      const isExactSchemaInt = EXACT_INT_TOKEN_RE.test(token) && inSafeRange;
      const normalized = Object.is(numVal, -0) ? 0 : numVal;
      return { value: normalized, isExactSchemaInt };
    }

    // Fractional or exponent token: never satisfies exact schema integer fields.
    const numVal = Number(token);
    if (!Number.isFinite(numVal)) {
      throw new StrictJsonError(
        `JSON number overflows finite IEEE-754 binary64: ${JSON.stringify(token)}`,
      );
    }
    if (validatePayloadNumbers) {
      if (Number.isInteger(numVal) && (numVal < SAFE_INT_MIN || numVal > SAFE_INT_MAX)) {
        throw new StrictJsonError(
          `JSON number ${JSON.stringify(token)} rounds to an out-of-range integer outside [${SAFE_INT_MIN}, ${SAFE_INT_MAX}].`,
        );
      }
    }
    const normalized = Object.is(numVal, -0) ? 0 : numVal;
    return { value: normalized, isExactSchemaInt: false };
  }

  function parseArray(depth: number): ParsedNode {
    if (depth > MAX_JSON_DEPTH) {
      throw new StrictJsonError(`JSON nesting depth exceeds maximum (${MAX_JSON_DEPTH}).`);
    }
    pos += 1; // '['
    skipWs();
    const arr: unknown[] = [];
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos += 1;
      return { value: arr, isExactSchemaInt: false };
    }

    while (true) {
      skipWs();
      const item = parseValue(depth + 1);
      arr.push(item.value);
      skipWs();
      if (pos >= len) {
        throw new StrictJsonError("Unterminated JSON array.");
      }
      const next = text.charCodeAt(pos);
      if (next === 0x2c) {
        // ','
        pos += 1;
        continue;
      }
      if (next === 0x5d) {
        // ']'
        pos += 1;
        return { value: arr, isExactSchemaInt: false };
      }
      throw new StrictJsonError(`Expected ',' or ']' in JSON array at offset ${pos}.`);
    }
  }

  function parseObject(depth: number): ParsedNode {
    if (depth > MAX_JSON_DEPTH) {
      throw new StrictJsonError(`JSON nesting depth exceeds maximum (${MAX_JSON_DEPTH}).`);
    }
    pos += 1; // '{'
    skipWs();
    const obj: Record<string, unknown> = {};
    const seenKeys = new Set<string>();
    const exactIntKeys = depth === 0 ? new Set<string>() : undefined;

    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos += 1;
      return { value: obj, isExactSchemaInt: false, topLevelExactIntKeys: exactIntKeys };
    }

    while (true) {
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new StrictJsonError(`Expected string object key at offset ${pos}.`);
      }
      const key = parseString();
      if (seenKeys.has(key)) {
        throw new StrictJsonError(`Duplicate JSON object key: ${JSON.stringify(key)}`);
      }
      seenKeys.add(key);

      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new StrictJsonError(`Expected ':' after object key at offset ${pos}.`);
      }
      pos += 1;

      skipWs();
      const child = parseValue(depth + 1);

      if (schemaIntKeys.has(key)) {
        if (!child.isExactSchemaInt) {
          throw new StrictJsonError(
            `Schema integer field ${JSON.stringify(key)} requires an exact JSON integer token within [${SAFE_INT_MIN}, ${SAFE_INT_MAX}].`,
          );
        }
      } else if (nullableSchemaIntKeys.has(key) && child.value !== null) {
        if (!child.isExactSchemaInt) {
          throw new StrictJsonError(
            `Nullable schema integer field ${JSON.stringify(key)} requires an exact JSON integer token or null.`,
          );
        }
      }

      if (exactIntKeys !== undefined && child.isExactSchemaInt) {
        exactIntKeys.add(key);
      }

      // Use defineProperty so even a "__proto__" key creates an own data property safely.
      Object.defineProperty(obj, key, {
        value: child.value,
        writable: true,
        enumerable: true,
        configurable: true,
      });

      skipWs();
      if (pos >= len) {
        throw new StrictJsonError("Unterminated JSON object.");
      }
      const next = text.charCodeAt(pos);
      if (next === 0x2c) {
        // ','
        pos += 1;
        continue;
      }
      if (next === 0x7d) {
        // '}'
        pos += 1;
        return { value: obj, isExactSchemaInt: false, topLevelExactIntKeys: exactIntKeys };
      }
      throw new StrictJsonError(`Expected ',' or '}' in JSON object at offset ${pos}.`);
    }
  }

  function parseLiteral(literal: string, val: unknown): ParsedNode {
    if (text.startsWith(literal, pos)) {
      pos += literal.length;
      return { value: val, isExactSchemaInt: false };
    }
    throw new StrictJsonError(`Malformed JSON token at offset ${pos}.`);
  }

  function parseValue(depth: number): ParsedNode {
    if (pos >= len) {
      throw new StrictJsonError("Unexpected end of JSON input.");
    }
    const ch = text.charCodeAt(pos);
    switch (ch) {
      case 0x7b: // '{'
        return parseObject(depth);
      case 0x5b: // '['
        return parseArray(depth);
      case 0x22: // '"'
        return { value: parseString(), isExactSchemaInt: false };
      case 0x74: // 't'
        return parseLiteral("true", true);
      case 0x66: // 'f'
        return parseLiteral("false", false);
      case 0x6e: // 'n'
        return parseLiteral("null", null);
      default:
        if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
          return parseNumber();
        }
        throw new StrictJsonError(
          `Unexpected character ${JSON.stringify(text[pos] ?? "")} at offset ${pos}.`,
        );
    }
  }

  skipWs();
  const root = parseValue(0);
  skipWs();
  if (pos !== len) {
    throw new StrictJsonError(`Trailing characters after JSON value at offset ${pos}.`);
  }
  return root;
}

/**
 * Parse raw UTF-8 JSON bytes enforcing all f2.0 Strict JSON Acceptance Rules.
 */
export function parseJsonStrictBytes(
  raw: Buffer | Uint8Array,
  options?: ParseJsonStrictOptions,
): unknown {
  return parseJsonStrictInternal(raw, options).value;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Parse and validate `fsqlite.json` bytes in strict f2.0 classification order:
 * Step 3 (byte cap, UTF-8 without BOM, valid duplicate-free JSON object without
 * non-JSON constants) executes BEFORE Step 4 format dispatch (`format !== "f2.0"` ->
 * `UnsupportedFormatError`), followed by strict f2.0 field and cross-field checks
 * (`durability === "cache"` + `blobs_mode === "cas"` -> `InvalidDescriptorError`).
 */
export function parseDescriptorBytes(raw: Buffer | Uint8Array): StoreDescriptor {
  let rootNode: ParsedNode;
  try {
    rootNode = parseJsonStrictInternal(raw, {
      maxBytes: MAX_DESCRIPTOR_BYTES,
      validatePayloadNumbers: true,
    });
  } catch (err) {
    if (err instanceof StrictJsonError) {
      throw new InvalidDescriptorError(`Invalid fsqlite.json descriptor: ${err.message}`);
    }
    throw err;
  }

  const parsed = rootNode.value;
  if (!isPlainRecord(parsed)) {
    throw new InvalidDescriptorError("fsqlite.json root value must be a JSON object.");
  }

  // Step 4: Format dispatch BEFORE f2.0 key/field checks.
  const fmt = parsed["format"];
  if (typeof fmt !== "string") {
    throw new InvalidDescriptorError("fsqlite.json missing required string 'format' field.");
  }
  if (fmt !== FORMAT_VERSION) {
    throw new UnsupportedFormatError(
      `Unsupported fsqlite format version: ${JSON.stringify(fmt)}.`,
      { formatVersion: fmt },
    );
  }

  // Strict f2.0 key set check (missing or unknown keys -> InvalidDescriptorError).
  const keys = Object.keys(parsed);
  const unknownKeys = keys.filter((k) => !DESCRIPTOR_REQUIRED_KEYS.has(k)).sort();
  if (unknownKeys.length > 0) {
    throw new InvalidDescriptorError(
      `Unknown keys in f2.0 fsqlite.json: [${unknownKeys.join(", ")}].`,
    );
  }
  const keySet = new Set(keys);
  const missingKeys = Array.from(DESCRIPTOR_REQUIRED_KEYS)
    .filter((k) => !keySet.has(k))
    .sort();
  if (missingKeys.length > 0) {
    throw new InvalidDescriptorError(
      `Missing required keys in f2.0 fsqlite.json: [${missingKeys.join(", ")}].`,
    );
  }

  const storeId = parsed["store_id"];
  if (!isValidUuidv4(storeId)) {
    throw new InvalidDescriptorError(
      `Invalid store_id (expected lowercase UUIDv4): ${JSON.stringify(storeId)}.`,
    );
  }

  const engine = parsed["engine"];
  if (typeof engine !== "string" || !VALID_ENGINES.has(engine)) {
    throw new InvalidDescriptorError(
      `Invalid engine (expected 'wal' or 'snapshot'): ${JSON.stringify(engine)}.`,
    );
  }

  const durability = parsed["durability"];
  if (typeof durability !== "string" || !VALID_DURABILITIES.has(durability)) {
    throw new InvalidDescriptorError(
      `Invalid durability (expected 'authoritative' or 'cache'): ${JSON.stringify(durability)}.`,
    );
  }

  const blobsMode = parsed["blobs_mode"];
  if (typeof blobsMode !== "string" || !VALID_BLOBS_MODES.has(blobsMode)) {
    throw new InvalidDescriptorError(
      `Invalid blobs_mode (expected none/cache/cas/projection): ${JSON.stringify(blobsMode)}.`,
    );
  }

  // app_id must be the exact JSON integer token 1179865420 (not bool, float, exponent, or string).
  const appId = parsed["app_id"];
  const appIdWasExactInt = rootNode.topLevelExactIntKeys?.has("app_id") === true;
  if (!appIdWasExactInt || typeof appId !== "number" || appId !== APP_ID) {
    throw new InvalidDescriptorError(
      `Invalid app_id (expected exact JSON integer ${APP_ID}): ${JSON.stringify(appId)}.`,
    );
  }

  const createdAt = parsed["created_at"];
  if (!isValidRfc3339Utc(createdAt)) {
    throw new InvalidDescriptorError(
      `Invalid created_at (expected RFC 3339 UTC timestamp ending in Z): ${JSON.stringify(createdAt)}.`,
    );
  }

  // E12: Forbidden cross-field combination.
  if (durability === "cache" && blobsMode === "cas") {
    throw new InvalidDescriptorError(
      "Forbidden f2.0 descriptor combination: durability='cache' cannot be paired with blobs_mode='cas'.",
    );
  }

  return new StoreDescriptor({
    format: FORMAT_VERSION,
    store_id: storeId,
    engine: engine as StoreEngine,
    durability: durability as StoreDurability,
    blobs_mode: blobsMode as StoreBlobsMode,
    app_id: appId,
    created_at: createdAt,
  });
}

function serializeCanonicalJson(value: unknown, depth: number): string {
  if (depth > MAX_JSON_DEPTH) {
    throw new StrictJsonError(`JSON nesting depth exceeds maximum (${MAX_JSON_DEPTH}).`);
  }
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    const num = value as number;
    if (!Number.isFinite(num)) {
      throw new StrictJsonError(
        `Non-finite number cannot be serialized to strict JSON: ${String(num)}`,
      );
    }
    if (Number.isInteger(num) && (num < SAFE_INT_MIN || num > SAFE_INT_MAX)) {
      throw new StrictJsonError(
        `Number ${String(num)} outside Cross-Language JSON Numeric Profile range [${SAFE_INT_MIN}, ${SAFE_INT_MAX}].`,
      );
    }
    const normalized = Object.is(num, -0) ? 0 : num;
    return JSON.stringify(normalized);
  }
  if (t === "string") {
    validateStringContent(value as string);
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => serializeCanonicalJson(item, depth + 1));
    return `[${items.join(",")}]`;
  }
  if (t === "object") {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts: string[] = [];
    for (const k of keys) {
      validateStringContent(k);
      parts.push(`${JSON.stringify(k)}:${serializeCanonicalJson(rec[k], depth + 1)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new StrictJsonError(`Unsupported value type for canonical JSON: ${t}.`);
}

/**
 * Serialize `obj` to deterministic UTF-8 JSON bytes (sorted keys, compact, finite numbers only).
 */
export function canonicalJsonBytes(obj: unknown): Buffer {
  const text = serializeCanonicalJson(obj, 0);
  return Buffer.from(text, "utf8");
}

export interface BoundedRegularFileResult {
  bytes: Buffer;
  stat: fs.BigIntStats;
}

/**
 * Open `filePath` with `O_RDONLY | O_NOFOLLOW`, verify regular file and byte cap,
 * and return both the bounded bytes and `fstat` metadata.
 *
 * - Re-throws `ENOENT` unchanged so callers can distinguish absent files.
 * - Throws `NonRegularFileError` for symlinks (`ELOOP`), directories (`EISDIR`), or non-regular files.
 * - Throws `StrictJsonError` if file exceeds `maxBytes`.
 * - Throws `IoError` on OS permission or I/O errors (`EACCES`, `EPERM`, `EIO`, etc.).
 */
export function readBoundedRegularFileWithStat(
  filePath: string,
  maxBytes: number,
): BoundedRegularFileResult {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new RangeError(`maxBytes must be a non-negative safe integer, got ${String(maxBytes)}`);
  }

  const flags =
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);

  let fd: number;
  try {
    fd = fs.openSync(filePath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      throw err;
    }
    if (code === "ELOOP" || code === "EISDIR") {
      throw new NonRegularFileError(
        `Path is a symlink or directory, not a regular file: ${filePath}`,
      );
    }
    throw IoError.fromNodeError(err, `Failed to open ${filePath}`);
  }

  try {
    let st: fs.BigIntStats;
    try {
      st = fs.fstatSync(fd, { bigint: true });
    } catch (err) {
      throw IoError.fromNodeError(err, `Failed to fstat ${filePath}`);
    }

    if (!st.isFile()) {
      throw new NonRegularFileError(`Path is not a regular file: ${filePath}`);
    }

    const maxBytesBig = BigInt(maxBytes);
    if (st.size > maxBytesBig) {
      throw new StrictJsonError(
        `File ${filePath} exceeds maximum size of ${maxBytes} bytes (st_size=${st.size.toString()}).`,
      );
    }

    const chunks: Buffer[] = [];
    let total = 0;
    const limit = maxBytes + 1;
    while (total < limit) {
      const toRead = Math.min(65_536, limit - total);
      const buf = Buffer.allocUnsafe(toRead);
      let n: number;
      try {
        n = fs.readSync(fd, buf, 0, toRead, null);
      } catch (err) {
        throw IoError.fromNodeError(err, `Failed to read ${filePath}`);
      }
      if (n === 0) {
        break;
      }
      chunks.push(n === toRead ? buf : buf.subarray(0, n));
      total += n;
    }

    if (total > maxBytes) {
      throw new StrictJsonError(`File ${filePath} exceeds maximum size of ${maxBytes} bytes.`);
    }

    return {
      bytes: chunks.length === 1 ? (chunks[0] as Buffer) : Buffer.concat(chunks, total),
      stat: st,
    };
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // Suppress secondary close failure on read-only fd.
    }
  }
}

/**
 * Open `filePath` with `O_RDONLY | O_NOFOLLOW`, verify regular file and byte cap, and return bytes.
 */
export function readBoundedRegularFile(filePath: string, maxBytes: number): Buffer {
  return readBoundedRegularFileWithStat(filePath, maxBytes).bytes;
}
