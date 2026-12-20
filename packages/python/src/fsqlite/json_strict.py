"""Strict JSON acceptance rules, Cross-Language JSON Numeric Profile, and descriptor parsing.

Implements ``docs/format-spec.md#strict-json-acceptance-rules`` and
``docs/format-spec.md#fsqlitejson-schema``.
"""

from __future__ import annotations

import contextlib
import errno
import json
import math
import os
import re
import stat
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from fsqlite.errors import InvalidDescriptorError, IoError, UnsupportedFormatError

FORMAT_VERSION: str = "f2.0"
APP_ID: int = 0x4653514C  # 1179865420 ("FSQL")

MAX_DESCRIPTOR_BYTES: int = 65_536
MAX_MANIFEST_BYTES: int = 16_384
MAX_INTENT_BYTES: int = 16_384
MAX_OWNER_BYTES: int = 16_384
MAX_INBOX_BYTES: int = 1_048_576

SAFE_INT_MIN: int = -(2**53 - 1)  # -9007199254740991
SAFE_INT_MAX: int = 2**53 - 1  # 9007199254740991
INT32_MIN: int = -(2**31)
INT32_MAX: int = 2**31 - 1

UTF8_BOM: bytes = b"\xef\xbb\xbf"

UUIDV4_RE: re.Pattern[str] = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
UUID_ANY_RE: re.Pattern[str] = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
RFC3339_UTC_RE: re.Pattern[str] = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$"
)
SHA256_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
EXACT_INT_TOKEN_RE: re.Pattern[str] = re.compile(r"^(?:0|-?[1-9][0-9]*)$")

VALID_ENGINES: frozenset[str] = frozenset({"wal", "snapshot"})
VALID_DURABILITIES: frozenset[str] = frozenset({"authoritative", "cache"})
VALID_BLOBS_MODES: frozenset[str] = frozenset({"none", "cache", "cas", "projection"})
DESCRIPTOR_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "format",
        "store_id",
        "engine",
        "durability",
        "blobs_mode",
        "app_id",
        "created_at",
    }
)


class StrictJsonError(ValueError):
    """Raised when raw JSON bytes violate fsqlite f2.0 Strict JSON Acceptance Rules."""


class NonRegularFileError(StrictJsonError):
    """Raised when a bounded O_NOFOLLOW read encounters a symlink or non-regular file."""


class _NegZeroIntSentinel:
    """Internal marker for raw JSON integer token ``-0``."""


_NEG_ZERO_INT = _NegZeroIntSentinel()


@dataclass(frozen=True, slots=True)
class StoreDescriptor:
    """Validated fsqlite f2.0 ``fsqlite.json`` store descriptor."""

    format: Literal["f2.0"]
    store_id: str
    engine: Literal["wal", "snapshot"]
    durability: Literal["authoritative", "cache"]
    blobs_mode: Literal["none", "cache", "cas", "projection"]
    app_id: int
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "store_id": self.store_id,
            "engine": self.engine,
            "durability": self.durability,
            "blobs_mode": self.blobs_mode,
            "app_id": self.app_id,
            "created_at": self.created_at,
        }


def is_exact_int(value: Any) -> bool:
    """Return True iff *value* is a Python ``int`` and NOT a ``bool``."""
    return type(value) is int


def is_valid_uuidv4(s: str) -> bool:
    """Return True iff *s* is a canonical lowercase RFC 4122 UUIDv4 string."""
    return isinstance(s, str) and UUIDV4_RE.match(s) is not None


def is_valid_uuid(s: str) -> bool:
    """Return True iff *s* is a canonical lowercase hyphenated UUID string."""
    return isinstance(s, str) and UUID_ANY_RE.match(s) is not None


def is_valid_rfc3339_utc(s: str) -> bool:
    """Return True iff *s* is a valid RFC 3339 UTC timestamp ending in ``Z``."""
    if not isinstance(s, str) or RFC3339_UTC_RE.match(s) is None:
        return False
    try:
        datetime(
            int(s[0:4]),
            int(s[5:7]),
            int(s[8:10]),
            int(s[11:13]),
            int(s[14:16]),
            int(s[17:19]),
            tzinfo=UTC,
        )
    except ValueError:
        return False
    return True


def is_valid_sha256(s: str) -> bool:
    """Return True iff *s* is a lowercase 64-character hexadecimal SHA-256 string."""
    return isinstance(s, str) and SHA256_RE.match(s) is not None


def is_safe_single_segment(name: str) -> bool:
    """Return True iff *name* is a safe single path segment with no traversal or NUL."""
    return (
        isinstance(name, str)
        and len(name) > 0
        and name not in (".", "..")
        and "/" not in name
        and "\\" not in name
        and "\x00" not in name
    )


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted as strict RFC 3339 ending in ``Z``."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def new_uuidv4() -> str:
    """Generate a canonical lowercase RFC 4122 UUIDv4 string."""
    return str(uuid.uuid4()).lower()


def _validate_string(value: str) -> str:
    if "\x00" in value:
        raise StrictJsonError("NUL byte is forbidden inside JSON string values.")
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise StrictJsonError(
            "Lone surrogate code point is forbidden inside JSON string values."
        ) from exc
    return value


def _finalize_value(value: Any) -> Any:
    if value is _NEG_ZERO_INT:
        return 0
    if isinstance(value, str):
        return _validate_string(value)
    if isinstance(value, list):
        return [_finalize_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _finalize_value(v) for k, v in value.items()}
    return value


def parse_json_strict_bytes(
    raw: bytes,
    *,
    max_bytes: int | None = None,
    schema_int_keys: frozenset[str] = frozenset(),
    nullable_schema_int_keys: frozenset[str] = frozenset(),
    validate_payload_numbers: bool = True,
) -> Any:
    """Parse raw UTF-8 JSON bytes enforcing all f2.0 Strict JSON Acceptance Rules.

    Rules enforced:
    1. Optional byte limit checked BEFORE UTF-8 decoding.
    2. Strict UTF-8 without BOM (``0xEF 0xBB 0xBF``), no lone surrogates, no NUL in strings.
    3. Rejects ``NaN``, ``Infinity``, ``-Infinity``, and binary64-overflowing exponents.
    4. Rejects duplicate object keys at any nesting depth.
    5. Schema integer fields in ``schema_int_keys`` (or ``nullable_schema_int_keys`` when
       non-null) require an exact raw JSON integer token matching ``^(0|-?[1-9][0-9]*)$``
       within ``[-(2^53 - 1), +(2^53 - 1)]`` (rejecting ``-0``, ``.0``, exponents, strings,
       and booleans).
    6. When ``validate_payload_numbers=True`` (default), enforces the Cross-Language JSON
       Numeric Profile: finite binary64, safe integer range ``+-(2^53 - 1)`` both before and
       after binary64 rounding (rejecting e.g. ``9007199254740991.5``), and normalizes
       non-schema ``-0`` / ``-0.0`` to ``0`` / ``0.0``.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise StrictJsonError("Strict JSON parser requires raw bytes.")
    raw_bytes = bytes(raw)
    if max_bytes is not None and len(raw_bytes) > max_bytes:
        raise StrictJsonError(
            f"JSON payload exceeds maximum size of {max_bytes} bytes (got {len(raw_bytes)})."
        )
    if raw_bytes.startswith(UTF8_BOM):
        raise StrictJsonError("UTF-8 BOM is forbidden in f2.0 JSON files.")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise StrictJsonError(f"Invalid UTF-8 in JSON payload: {exc}") from exc

    def _reject_constant(token: str) -> Any:
        raise StrictJsonError(f"Non-JSON numeric constant is forbidden: {token!r}")

    def _parse_int(token: str) -> Any:
        val = int(token)
        if validate_payload_numbers and not (SAFE_INT_MIN <= val <= SAFE_INT_MAX):
            raise StrictJsonError(
                f"JSON integer {token!r} is outside safe binary64 integer range [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
            )
        if token == "-0":
            return _NEG_ZERO_INT
        return val

    def _parse_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise StrictJsonError(f"JSON number overflows finite IEEE-754 binary64: {token!r}")
        if validate_payload_numbers:
            if val.is_integer() and not (SAFE_INT_MIN <= val <= SAFE_INT_MAX):
                raise StrictJsonError(
                    f"JSON number {token!r} rounds to an out-of-range integer outside [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
                )
            if val == 0.0:
                val = 0.0
        return val

    def _object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            _validate_string(key)
            if key in obj:
                raise StrictJsonError(f"Duplicate JSON object key: {key!r}")
            if key in schema_int_keys:
                if val is _NEG_ZERO_INT or type(val) is not int:
                    raise StrictJsonError(
                        f"Schema integer field {key!r} requires an exact JSON integer token."
                    )
                if not (SAFE_INT_MIN <= val <= SAFE_INT_MAX):
                    raise StrictJsonError(
                        f"Schema integer field {key!r} value {val} is outside safe integer range."
                    )
            elif key in nullable_schema_int_keys and val is not None:
                if val is _NEG_ZERO_INT or type(val) is not int:
                    raise StrictJsonError(
                        f"Nullable schema integer field {key!r} requires an exact JSON integer token or null."
                    )
                if not (SAFE_INT_MIN <= val <= SAFE_INT_MAX):
                    raise StrictJsonError(
                        f"Schema integer field {key!r} value {val} is outside safe integer range."
                    )
            obj[key] = _finalize_value(val)
        return obj

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_object_pairs_hook,
            parse_constant=_reject_constant,
            parse_int=_parse_int,
            parse_float=_parse_float,
        )
    except StrictJsonError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise StrictJsonError(f"Malformed JSON syntax: {exc}") from exc

    return _finalize_value(parsed)


def parse_descriptor_bytes(raw: bytes) -> StoreDescriptor:
    """Parse and validate ``fsqlite.json`` bytes in strict f2.0 classification order.

    Step 3 (size <= 65536, UTF-8 without BOM, valid duplicate-free JSON object without
    non-JSON constants) executes BEFORE Step 4 format dispatch (``format != "f2.0"`` ->
    ``UnsupportedFormatError``), followed by strict f2.0 field and cross-field checks
    (``durability == "cache"`` + ``blobs_mode == "cas"`` -> ``InvalidDescriptorError``).
    """
    try:
        parsed = parse_json_strict_bytes(
            raw,
            max_bytes=MAX_DESCRIPTOR_BYTES,
            validate_payload_numbers=True,
        )
    except StrictJsonError as exc:
        raise InvalidDescriptorError(f"Invalid fsqlite.json descriptor: {exc}") from exc

    if not isinstance(parsed, dict):
        raise InvalidDescriptorError("fsqlite.json root value must be a JSON object.")

    # Step 4: Format dispatch BEFORE f2.0 key/field checks.
    fmt = parsed.get("format")
    if not isinstance(fmt, str):
        raise InvalidDescriptorError("fsqlite.json missing required string 'format' field.")
    if fmt != FORMAT_VERSION:
        raise UnsupportedFormatError(
            f"Unsupported fsqlite format version: {fmt!r}.",
            format_version=fmt,
        )

    # Strict f2.0 key set check (missing or unknown keys -> InvalidDescriptorError).
    keys = set(parsed.keys())
    unknown_keys = sorted(keys - DESCRIPTOR_REQUIRED_KEYS)
    if unknown_keys:
        raise InvalidDescriptorError(f"Unknown keys in f2.0 fsqlite.json: {unknown_keys}.")
    missing_keys = sorted(DESCRIPTOR_REQUIRED_KEYS - keys)
    if missing_keys:
        raise InvalidDescriptorError(f"Missing required keys in f2.0 fsqlite.json: {missing_keys}.")

    store_id = parsed["store_id"]
    if not isinstance(store_id, str) or not is_valid_uuidv4(store_id):
        raise InvalidDescriptorError(f"Invalid store_id (expected lowercase UUIDv4): {store_id!r}.")

    engine = parsed["engine"]
    if not isinstance(engine, str) or engine not in VALID_ENGINES:
        raise InvalidDescriptorError(f"Invalid engine (expected 'wal' or 'snapshot'): {engine!r}.")

    durability = parsed["durability"]
    if not isinstance(durability, str) or durability not in VALID_DURABILITIES:
        raise InvalidDescriptorError(
            f"Invalid durability (expected 'authoritative' or 'cache'): {durability!r}."
        )

    blobs_mode = parsed["blobs_mode"]
    if not isinstance(blobs_mode, str) or blobs_mode not in VALID_BLOBS_MODES:
        raise InvalidDescriptorError(
            f"Invalid blobs_mode (expected none/cache/cas/projection): {blobs_mode!r}."
        )

    # app_id must be the exact JSON integer 1179865420 (not bool, float, or str).
    app_id = parsed["app_id"]
    if type(app_id) is not int or app_id != APP_ID:
        raise InvalidDescriptorError(
            f"Invalid app_id (expected exact JSON integer {APP_ID}): {app_id!r}."
        )

    created_at = parsed["created_at"]
    if not isinstance(created_at, str) or not is_valid_rfc3339_utc(created_at):
        raise InvalidDescriptorError(
            f"Invalid created_at (expected RFC 3339 UTC timestamp ending in Z): {created_at!r}."
        )

    # E12: Forbidden cross-field combination.
    if durability == "cache" and blobs_mode == "cas":
        raise InvalidDescriptorError(
            "Forbidden f2.0 descriptor combination: durability='cache' cannot be paired with blobs_mode='cas'."
        )

    return StoreDescriptor(
        format="f2.0",
        store_id=store_id,
        engine=engine,  # type: ignore[arg-type]
        durability=durability,  # type: ignore[arg-type]
        blobs_mode=blobs_mode,  # type: ignore[arg-type]
        app_id=app_id,
        created_at=created_at,
    )


def _normalize_for_canonical_json(value: Any) -> Any:
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        if not (SAFE_INT_MIN <= value <= SAFE_INT_MAX):
            raise StrictJsonError(
                f"Integer {value} outside Cross-Language JSON Numeric Profile range [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
            )
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise StrictJsonError(
                f"Non-finite float cannot be serialized to strict JSON: {value!r}"
            )
        if value.is_integer() and not (SAFE_INT_MIN <= value <= SAFE_INT_MAX):
            raise StrictJsonError(
                f"Float {value!r} equals out-of-range integer outside [{SAFE_INT_MIN}, {SAFE_INT_MAX}]."
            )
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        return _validate_string(value)
    if isinstance(value, (list, tuple)):
        return [_normalize_for_canonical_json(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise StrictJsonError(f"JSON object keys must be strings, got {type(k).__name__}.")
            _validate_string(k)
            result[k] = _normalize_for_canonical_json(v)
        return result
    raise StrictJsonError(f"Unsupported value type for canonical JSON: {type(value).__name__}.")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic UTF-8 JSON bytes without BOM or NaN."""
    normalized = _normalize_for_canonical_json(obj)
    text = json.dumps(
        normalized,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return text.encode("utf-8", errors="strict")


def read_bounded_regular_file(
    path: Path | str,
    *,
    max_bytes: int,
) -> tuple[bytes, os.stat_result]:
    """Open *path* with ``O_NOFOLLOW``, verify regular file and byte cap, and read bounded bytes.

    - Re-raises ``FileNotFoundError`` if *path* does not exist.
    - Raises ``NonRegularFileError`` if *path* is a symlink (``ELOOP``), directory (``EISDIR``),
      or non-regular file (FIFO, socket, device).
    - Raises ``StrictJsonError`` if the file exceeds *max_bytes*.
    - Raises ``IoError`` on OS permission or I/O errors (``EACCES``, ``EPERM``, ``EIO``, etc.).
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise NonRegularFileError(
                f"Path is a symlink or directory, not a regular file: {path}"
            ) from exc
        raise IoError.from_os_error(exc, f"Failed to open {path}: {exc}") from exc

    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise IoError.from_os_error(exc, f"Failed to fstat {path}: {exc}") from exc

        if not stat.S_ISREG(st.st_mode):
            raise NonRegularFileError(f"Path is not a regular file: {path}")
        if st.st_size > max_bytes:
            raise StrictJsonError(
                f"File {path} exceeds maximum size of {max_bytes} bytes (st_size={st.st_size})."
            )

        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            try:
                chunk = os.read(fd, min(65_536, limit - total))
            except OSError as exc:
                raise IoError.from_os_error(exc, f"Failed to read {path}: {exc}") from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise StrictJsonError(f"File {path} exceeds maximum size of {max_bytes} bytes.")
        return b"".join(chunks), st
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


__all__ = [
    "APP_ID",
    "DESCRIPTOR_REQUIRED_KEYS",
    "EXACT_INT_TOKEN_RE",
    "FORMAT_VERSION",
    "INT32_MAX",
    "INT32_MIN",
    "MAX_DESCRIPTOR_BYTES",
    "MAX_INBOX_BYTES",
    "MAX_INTENT_BYTES",
    "MAX_MANIFEST_BYTES",
    "MAX_OWNER_BYTES",
    "RFC3339_UTC_RE",
    "SAFE_INT_MAX",
    "SAFE_INT_MIN",
    "SHA256_RE",
    "UTF8_BOM",
    "UUIDV4_RE",
    "UUID_ANY_RE",
    "VALID_BLOBS_MODES",
    "VALID_DURABILITIES",
    "VALID_ENGINES",
    "NonRegularFileError",
    "StoreDescriptor",
    "StrictJsonError",
    "canonical_json_bytes",
    "is_exact_int",
    "is_safe_single_segment",
    "is_valid_rfc3339_utc",
    "is_valid_sha256",
    "is_valid_uuid",
    "is_valid_uuidv4",
    "new_uuidv4",
    "parse_descriptor_bytes",
    "parse_json_strict_bytes",
    "read_bounded_regular_file",
    "utc_now_iso",
]
