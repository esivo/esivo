# SPDX-License-Identifier: Apache-2.0
"""Parse, validate, and rewrite the frozen handoff-document zone grammar.

This standalone module implements the zone layout of the handoff document:
an opaque body zone, exactly one authoritative snapshot block delimited by the
frozen ``<<<ESIVO-SNAPSHOT-V1>>>`` / ``<<<END-SNAPSHOT>>>`` markers, and an
append-only ``<<<ARCHIVE>>>`` zone of byte-length framed entry blocks. It
provides the strict snapshot field-block parser and canonical renderer, the
archive entry codec (payloads are located only by their declared byte length
and are never scanned for markers), and the five snapshot write renderers,
including the atomic single-transaction rotation that appends the old body to
the archive, writes the new body, and fully rewrites the snapshot.

It also retains the HTML-comment marker-zone grammar used by the backlog
document (begin/end marker pairs around a header line, a three-column table,
and a numbered decision list), together with its renderers and the
outside-zone byte-equality invariant.

Every renderer is pure: it takes the current document bytes and returns the
candidate document bytes plus a small report, after re-parsing the candidate
to confirm it still satisfies the grammar. Failures are reported through
``ZoneError`` with stable ASCII error codes. Some frozen wire-format literals
(the pointer line, the body entry prefix, and the backlog heading) contain
non-ASCII punctuation and words; they are spelled with ``\\u`` escapes so the
source stays ASCII while the bytes produced and accepted are unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Callable


class ZoneError(ValueError):
    """Zone grammar, validation, or invariant error with a stable machine-readable code.

    ``code`` is a stable ASCII identifier that callers and harnesses match on;
    ``detail`` holds optional human-facing context. ``data`` carries optional
    structured context (offsets, field names, lengths), and ``fenced_info`` is
    set only for lease-fencing rejections so callers can report the live lease.
    """

    code: str
    detail: str
    data: dict[str, Any]
    fenced_info: dict[str, Any] | None

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        data: dict[str, Any] | None = None,
        fenced_info: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.data = dict(data) if data else {}
        self.fenced_info = fenced_info
        super().__init__(f"{code}: {detail}" if detail else code)


# --- Frozen constants and patterns -----------------------------------------------------------

UTF8_BOM: bytes = b"\xef\xbb\xbf"
UNICODE_LINE_SEPS: tuple[str, ...] = ("\u0085", "\u2028", "\u2029")

# General terminal handle grammar shared with the sentinel consumer.
HANDLE_PATTERN: str = r"term_[A-Za-z0-9_-]+"
HANDLE_RE: re.Pattern[str] = re.compile(HANDLE_PATTERN)

# Frozen snapshot and archive zone markers.
SNAPSHOT_BEGIN: str = "<<<ESIVO-SNAPSHOT-V1>>>"
SNAPSHOT_END: str = "<<<END-SNAPSHOT>>>"
ARCHIVE_BEGIN: str = "<<<ARCHIVE>>>"
ARCHIVE_END: str = "<<<END-ARCHIVE>>>"
# Documentation alias for the archive entry header prefix (does not control live grammar).
ARCHIVE_ENTRY_BEGIN_PREFIX: str = "<<<ARCHIVE-ENTRY "
ARCHIVE_ENTRY_END: str = "<<<END-ARCHIVE-ENTRY>>>"
_ARCHIVE_ENTRY_HDR_RE: re.Pattern[str] = re.compile(
    r"^<<<ARCHIVE-ENTRY (?P<ts>[^ \r\n]+) bytes=(?P<n>[0-9]+)>>>$"
)

SNAPSHOT_FIELD_ORDER: tuple[str, ...] = (
    "FORMAT_VERSION",
    "ON_DUTY_AGENT",
    "LEASE_EPOCH",
    "LEDGER_PATH",
    "TERMINAL_HANDLE",
    "SESSION_REF",
    "IN_FLIGHT",
    "TODO",
    "CLEANUP",
    "RECOVERY_POINT",
    "PENDING_DECISIONS",
    "LAST_OPS_RECEIPT",
    "DEPLOY_RECEIPT",
    "LEASE_RECEIPT",
    "TAKEOVER_RENEW_RECEIPT",
    "PREV_ANCHOR_AUTOMATION_ID",
    "PREV_ANCHOR_DISABLE_RECEIPT",
    "CURRENT_ANCHOR_AUTOMATION_ID",
    "ANCHOR_VERSION_HASH",
    "OLD_ROUND_EXITS",
    "BACKGROUND_TASKS",
    "POINTER",
    "OBSERVATIONS",
    "READ_CONFIRMATION",
    "SOURCE",
    "REVISIONS",
)
SNAPSHOT_FIELD_INDEX: dict[str, int] = {k: i for i, k in enumerate(SNAPSHOT_FIELD_ORDER)}
SNAPSHOT_FIELD_SET: frozenset[str] = frozenset(SNAPSHOT_FIELD_ORDER)

REQUIRED_COMMON_FIELDS: tuple[str, ...] = (
    "FORMAT_VERSION",
    "ON_DUTY_AGENT",
    "LEASE_EPOCH",
    "LEDGER_PATH",
    "IN_FLIGHT",
    "TODO",
    "CLEANUP",
    "RECOVERY_POINT",
    "PENDING_DECISIONS",
    "LAST_OPS_RECEIPT",
    "DEPLOY_RECEIPT",
    "LEASE_RECEIPT",
    "TAKEOVER_RENEW_RECEIPT",
    "PREV_ANCHOR_AUTOMATION_ID",
    "PREV_ANCHOR_DISABLE_RECEIPT",
    "CURRENT_ANCHOR_AUTOMATION_ID",
    "ANCHOR_VERSION_HASH",
    "OLD_ROUND_EXITS",
    "BACKGROUND_TASKS",
)
REQUIRED_PTY_FIELDS: tuple[str, ...] = tuple(
    k for k in SNAPSHOT_FIELD_ORDER if k in REQUIRED_COMMON_FIELDS or k == "TERMINAL_HANDLE"
)
REQUIRED_CHAT_FIELDS: tuple[str, ...] = REQUIRED_COMMON_FIELDS
REQUIRED_EMPTY_ALLOWED: frozenset[str] = frozenset(
    ("TODO", "CLEANUP", "RECOVERY_POINT", "PENDING_DECISIONS")
)
REQUIRED_NONEMPTY_FIELDS: frozenset[str] = frozenset(
    k for k in REQUIRED_PTY_FIELDS if k not in REQUIRED_EMPTY_ALLOWED
)

# Documentation alias for allowed ON_DUTY_AGENT values (does not control live grammar).
ON_DUTY_AGENTS: tuple[str, ...] = ("zcode", "dsh")

SNAPSHOT_HANDLE_PATTERN: str = r"term_[0-9a-f-]{36}"
SNAPSHOT_HANDLE_RE: re.Pattern[str] = re.compile(r"^" + SNAPSHOT_HANDLE_PATTERN + r"$")
_EPOCH_RE: re.Pattern[str] = re.compile(r"^[1-9][0-9]*$")
_SESSION_REF_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_ANCHOR_HASH_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{8}$")
_MAX_TEXT_CODEPOINTS: int = 500
_TEXT_500_FIELDS: frozenset[str] = frozenset(
    (
        "IN_FLIGHT",
        "TODO",
        "CLEANUP",
        "RECOVERY_POINT",
        "PENDING_DECISIONS",
        "POINTER",
        "OBSERVATIONS",
        "READ_CONFIRMATION",
        "REVISIONS",
    )
)

# Frozen wire-format literals. Fullwidth punctuation and CJK words are escaped so the
# source stays ASCII; the produced and accepted bytes are unchanged.
_FW_LPAREN: str = "\uff08"  # FULLWIDTH LEFT PARENTHESIS
_FW_RPAREN: str = "\uff09"  # FULLWIDTH RIGHT PARENTHESIS
_FW_SEMI: str = "\uff1b"  # FULLWIDTH SEMICOLON
_FW_COMMA: str = "\uff0c"  # FULLWIDTH COMMA
_FW_COLON: str = "\uff1a"  # FULLWIDTH COLON
_FW_SLASH: str = "\uff0f"  # FULLWIDTH SOLIDUS
_PTR_TERMINAL: str = "\u7ec8\u7aef"  # word "terminal"
_PTR_NONE_PREFIX: str = "\u65e0"  # word "no"
_PTR_STATE: str = "\u6001"  # word "state"
_PTR_LEASE_TERM: str = "\u79df\u7ea6\u4efb\u671f"  # phrase "lease term"
_BACKLOG_TITLE: str = "\u73b0\u884c\u5165\u53e3"  # heading "current entry"
_BACKLOG_UPDATED: str = "\u66f4\u65b0"  # word "updated"
_BACKLOG_DEFAULT_NOTE: str = (
    # "active items and decisions pending the user are authoritative in this section"
    "\u6d3b\u52a8\u9879\u4e0e\u5f85\u7528\u6237\u88c1\u51b3"
    "\u4e8b\u9879\u4ee5\u672c\u8282\u4e3a\u51c6"
)

# Display prefix of the POINTER field value (byte-exact line text).
POINTER_PREFIX: str = f"- **{_PTR_TERMINAL} handle**{_FW_COLON}"
# Documentation alias for the required first-line prefix of a body zone
# (U+3010 LEFT BLACK LENTICULAR BRACKET; does not control live grammar).
BODY_ENTRY_PREFIX: str = "- \u3010"

# Marker-zone grammar (backlog document).
BEGIN_MARKER_RE: re.Pattern[str] = re.compile(
    r"^<!-- coord-kit:begin (?P<zone>[a-z][a-z0-9._-]*) -->$"
)
END_MARKER_RE: re.Pattern[str] = re.compile(r"^<!-- coord-kit:end (?P<zone>[a-z][a-z0-9._-]*) -->$")
SUSPECT_MARKER_RE: re.Pattern[str] = re.compile(r"<!--\s*coord-kit\s*:")

BACKLOG_ZONES: tuple[str, ...] = (
    "current-header",
    "active-lines",
    "pending-decisions",
)
_BLOCK_END: re.Pattern[str] = re.compile(r"^#{1,2}\s")
_BACKLOG_ENTRY_START: re.Pattern[str] = re.compile(r"^##\s+" + _BACKLOG_TITLE)
BACKLOG_HEADER_PREFIX: str = f"## {_BACKLOG_TITLE}{_FW_LPAREN}"
BACKLOG_HEADER_PLACEHOLDER: str = (
    f"{BACKLOG_HEADER_PREFIX}<YYYY-MM-DD HH:MM> {_BACKLOG_UPDATED}{_FW_SEMI}"
    f"{_BACKLOG_DEFAULT_NOTE}{_FW_RPAREN}"
)
PLACEHOLDER_ANGLE_RE: re.Pattern[str] = re.compile(r"<[^<>]+>")

_TS_RE: re.Pattern[str] = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")
_BACKLOG_HEADER_PROD_RE: re.Pattern[str] = re.compile(
    r"^## " + _BACKLOG_TITLE + _FW_LPAREN
    + r"(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}) " + _BACKLOG_UPDATED + _FW_SEMI
    + r"(?P<note>.+)" + _FW_RPAREN + r"$"
)
_GFM_SEP_RE: re.Pattern[str] = re.compile(
    r"^\|\s*:?-{1,}:?\s*\|\s*:?-{1,}:?\s*\|\s*:?-{1,}:?\s*\|$"
)
_DECISION_LINE_RE: re.Pattern[str] = re.compile(r"^(?P<num>\d+)\.\s+(?P<body>.+)$")


# --- Data structures -------------------------------------------------------------------------


@dataclass(frozen=True)
class PhysLine:
    """One physical line segmented strictly by explicit byte scan (CRLF > LF > CR)."""

    lineno: int
    start: int
    content_end: int
    end: int
    raw_content: bytes
    eol: bytes
    text: str


@dataclass(frozen=True)
class ZoneSpan:
    """A parsed marker pair and its exact content byte range [content_start, content_end)."""

    name: str
    begin_line: PhysLine
    end_line: PhysLine
    content_start: int
    content_end: int
    zone_eol: bytes


@dataclass(frozen=True)
class SnapshotParseResult:
    """Frozen snapshot parse result, field-for-field identical to the sentinel consumer's."""

    ok: bool
    mode: str | None = None
    fields: dict[str, str] | None = None
    error: str | None = None
    error_code: str | None = None
    block_start_line: int | None = None
    block_end_line: int | None = None


@dataclass(frozen=True)
class SentinelPointer:
    """Pointer view of the snapshot, equivalent to the sentinel consumer's pointer record."""

    ok: bool
    handle: str | None = None
    holder: str | None = None
    epoch: int | None = None
    reason: str | None = None
    delivery_decision: str | None = None

    def as_tuple(self) -> tuple[bool, str | None, str | None, int | None, str | None]:
        """Return the comparable ``(ok, handle, holder, epoch, reason)`` tuple."""
        return (self.ok, self.handle, self.holder, self.epoch, self.reason)

    def to_dict(self) -> dict[str, Any]:
        """Return all pointer attributes as a plain dict."""
        return {
            "ok": self.ok,
            "handle": self.handle,
            "holder": self.holder,
            "epoch": self.epoch,
            "reason": self.reason,
            "delivery_decision": self.delivery_decision,
        }


@dataclass(frozen=True)
class ParsedDocument:
    """Parsed physical lines, marker zones, and file-level state of a backlog document."""

    file_kind: str
    raw: bytes
    has_bom: bool
    lines: tuple[PhysLine, ...]
    zones: dict[str, ZoneSpan]
    state: str
    zone_states: dict[str, str]
    sentinel_scan: Any = None


# --- Low-level byte and input validation helpers ---------------------------------------------


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def is_handle(value: object) -> bool:
    """Return whether ``value`` matches the general terminal handle grammar."""
    return isinstance(value, str) and HANDLE_RE.fullmatch(value) is not None


def is_snapshot_handle(value: object) -> bool:
    """Return whether ``value`` matches the snapshot TERMINAL_HANDLE grammar."""
    return isinstance(value, str) and SNAPSHOT_HANDLE_RE.fullmatch(value) is not None


def check_source_control_chars(raw: bytes) -> None:
    """Reject NUL and non-whitespace C0/DEL control bytes in a source document."""
    for idx, b in enumerate(raw):
        if (
            b == 0x00
            or (0x01 <= b <= 0x08)
            or b in (0x0B, 0x0C)
            or (0x0E <= b <= 0x1F)
            or b == 0x7F
        ):
            raise ZoneError(
                "SOURCE_CONTROL_CHAR",
                f"forbidden control byte 0x{b:02x} at byte offset {idx}",
                data={"byte_offset": idx, "byte": b},
            )


def decode_source_bytes(raw: bytes) -> tuple[bool, str]:
    """Validate control bytes and strict UTF-8; return ``(has_bom, text_without_bom)``."""
    check_source_control_chars(raw)
    has_bom = raw.startswith(UTF8_BOM)
    payload = raw[3:] if has_bom else raw
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ZoneError(
            "ENCODING_INVALID",
            f"source file is not valid UTF-8: {exc}",
            data={"offset": exc.start},
        ) from exc
    return has_bom, text


def split_physical_lines(raw: bytes, *, strip_bom_line1: bool = True) -> tuple[PhysLine, ...]:
    """Split raw bytes into physical lines strictly by CRLF > LF > CR."""
    has_bom = raw.startswith(UTF8_BOM)
    n = len(raw)
    lines: list[PhysLine] = []
    pos = 0
    lineno = 1
    while pos < n:
        start = pos
        i = pos
        while i < n and raw[i] not in (0x0A, 0x0D):
            i += 1
        content_end = i
        if i < n:
            if raw[i] == 0x0D:
                if i + 1 < n and raw[i + 1] == 0x0A:
                    eol = b"\r\n"
                    pos = i + 2
                else:
                    eol = b"\r"
                    pos = i + 1
            else:
                eol = b"\n"
                pos = i + 1
        else:
            eol = b""
            pos = n
        raw_content = raw[start:content_end]
        strip = strip_bom_line1 and lineno == 1 and has_bom
        dec_bytes = raw_content[3:] if strip else raw_content
        try:
            text = dec_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ZoneError(
                "ENCODING_INVALID",
                f"invalid UTF-8 on line {lineno}: {exc}",
                data={"line": lineno},
            ) from exc
        lines.append(
            PhysLine(
                lineno=lineno,
                start=start,
                content_end=content_end,
                end=pos,
                raw_content=raw_content,
                eol=eol,
                text=text,
            )
        )
        lineno += 1
    return tuple(lines)


def _has_control_chars(s: str) -> bool:
    for ch in s:
        cp = ord(ch)
        if cp <= 0x1F or cp == 0x7F or (0x80 <= cp <= 0x9F) or ch in UNICODE_LINE_SEPS:
            return True
    return False


def _has_forbidden_single_line_chars(value: str) -> str | None:
    for ch in value:
        cp = ord(ch)
        if cp <= 0x1F or cp == 0x7F or (0x80 <= cp <= 0x9F) or ch in UNICODE_LINE_SEPS:
            return f"forbidden control/line-separator character U+{cp:04X}"
    if "<!--" in value or "-->" in value:
        return "comment delimiter '<!--' or '-->' is forbidden"
    return None


def _has_unescaped_pipe(value: str) -> bool:
    escaped = False
    for ch in value:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
        elif ch == "|":
            return True
    return False


def validate_timestamp(ts: str, *, field_name: str = "--at") -> str:
    """Validate a ``YYYY-MM-DD HH:MM`` calendar timestamp and return it unchanged."""
    if not isinstance(ts, str) or not _TS_RE.fullmatch(ts):
        raise ZoneError(
            "INVALID_TIMESTAMP",
            f"{field_name} must match YYYY-MM-DD HH:MM, got {ts!r}",
            data={"field": field_name, "value": ts},
        )
    try:
        datetime.strptime(ts, "%Y-%m-%d %H:%M")
    except ValueError as exc:
        raise ZoneError(
            "INVALID_TIMESTAMP",
            f"{field_name} is not a valid calendar timestamp: {ts!r} ({exc})",
            data={"field": field_name, "value": ts},
        ) from exc
    return ts


def validate_single_line_input(
    value: str,
    *,
    field_name: str,
    min_len: int = 1,
    max_len: int | None = None,
    forbid_term_epoch: bool = False,
    forbid_placeholder: bool = False,
    forbid_pipe: bool = False,
    error_code: str = "INVALID_INPUT",
) -> str:
    """Validate single-line input and return it stripped.

    Raw control characters are checked before stripping, so surrounding
    whitespace cannot hide a forbidden character.
    """
    if not isinstance(value, str):
        raise ZoneError(error_code, f"{field_name} must be a string")
    bad = _has_forbidden_single_line_chars(value)
    if bad is not None:
        raise ZoneError(error_code, f"{field_name} contains {bad}", data={"field": field_name})
    if forbid_term_epoch:
        if "term_" in value or "/epoch=" in value:
            raise ZoneError(
                error_code,
                f"{field_name} must not contain 'term_' or '/epoch='",
                data={"field": field_name},
            )
    if forbid_pipe and _has_unescaped_pipe(value):
        raise ZoneError(
            "INVALID_TABLE_CELL",
            f"{field_name} must not contain unescaped '|'",
            data={"field": field_name},
        )
    cleaned = value.strip()
    if len(cleaned) < min_len:
        raise ZoneError(
            error_code,
            f"{field_name} must be non-empty (min_len={min_len})",
            data={"field": field_name},
        )
    if max_len is not None and len(cleaned) > max_len:
        raise ZoneError(
            error_code,
            f"{field_name} exceeds maximum length {max_len} (got {len(cleaned)})",
            data={"field": field_name, "length": len(cleaned), "max_len": max_len},
        )
    if forbid_placeholder and PLACEHOLDER_ANGLE_RE.search(cleaned):
        raise ZoneError(
            error_code,
            f"{field_name} must not contain template placeholder angle brackets '<...>'",
            data={"field": field_name},
        )
    return cleaned


def validate_handle_input(handle: str) -> str:
    """Validate a terminal handle.

    Session identifiers (``sess_*``) are rejected with ``SESSION_ID_AS_HANDLE``;
    anything else outside the snapshot handle grammar with ``INVALID_HANDLE``.
    """
    if not isinstance(handle, str):
        raise ZoneError("INVALID_HANDLE", "handle must be a string")
    if handle.lower().startswith("sess_"):
        raise ZoneError(
            "SESSION_ID_AS_HANDLE",
            f"session ID {handle!r} cannot be used as terminal handle",
            data={"handle": handle},
        )
    if not is_snapshot_handle(handle):
        raise ZoneError(
            "INVALID_HANDLE",
            f"invalid terminal handle {handle!r}; expected {SNAPSHOT_HANDLE_PATTERN}",
            data={"handle": handle},
        )
    return handle


def _validate_session_ref_value(val: str) -> bool:
    # The frozen character set is the whole value grammar: no extra substring bans
    # ('term_', '/epoch=') apply, so e.g. 'preterm_example' is accepted.
    return isinstance(val, str) and bool(val) and _SESSION_REF_RE.fullmatch(val) is not None


def validate_session_ref_input(ref: str) -> str:
    """Validate a chat session reference against ``^[A-Za-z0-9._-]{1,128}$``."""
    if not _validate_session_ref_value(ref):
        raise ZoneError(
            "session_ref_invalid_format",
            f"invalid --session-ref {ref!r}: must match ^[A-Za-z0-9._-]{{1,128}}$",
            data={"session_ref": ref},
        )
    return ref


def validate_body_input(raw_body: str) -> list[str]:
    """Validate multi-line body text for revise and rotation; return its lines.

    CRLF is accepted and normalized, isolated CR and control characters are
    rejected, marker injection is rejected, one trailing newline is dropped,
    and the first line must start with the frozen ``- \\u3010`` prefix.
    """
    if not isinstance(raw_body, str) or not raw_body:
        raise ZoneError("INVALID_INPUT", "body text must be non-empty")

    i = 0
    n = len(raw_body)
    while i < n:
        ch = raw_body[i]
        cp = ord(ch)
        if ch == "\r":
            if i + 1 < n and raw_body[i + 1] == "\n":
                i += 2
                continue
            raise ZoneError(
                "INVALID_INPUT",
                f"body text contains isolated CR at index {i}",
                data={"index": i},
            )
        if (
            cp == 0x00
            or (0x01 <= cp <= 0x08)
            or cp in (0x0B, 0x0C)
            or (0x0E <= cp <= 0x1F)
            or cp == 0x7F
            or (0x80 <= cp <= 0x9F)
            or ch in UNICODE_LINE_SEPS
        ):
            raise ZoneError(
                "INVALID_INPUT",
                f"body text contains forbidden control character U+{cp:04X}",
                data={"index": i, "codepoint": cp},
            )
        i += 1

    if SUSPECT_MARKER_RE.search(raw_body):
        raise ZoneError(
            "INVALID_INPUT",
            "body text must not contain coord-kit marker injection ('<!-- coord-kit:')",
        )

    norm = raw_body.replace("\r\n", "\n")
    if norm.endswith("\n"):
        norm = norm[:-1]
    lines = norm.split("\n")
    if not lines or not lines[0].startswith("- \u3010"):
        raise ZoneError(
            "INVALID_INPUT",
            "body text must start with '- \u3010'",
        )
    return lines


# --- Frozen snapshot grammar parser and renderer ---------------------------------------------


def _validate_kv_list(val: str, *, allow_missing: bool) -> bool:
    """Validate a semicolon-separated list (no '|', no empty items).

    With ``allow_missing`` (BACKGROUND_TASKS) an item may be the bare word
    ``missing``. Without it (OLD_ROUND_EXITS) every item must be a
    ``<non-empty>:<non-empty>`` pair, because exit evidence is bound to a
    dispatch ID and a bare ``missing`` cannot be matched to a round.
    """
    if "|" in val or not val:
        return False
    for item in val.split(";"):
        if not item:
            return False
        if item == "missing":
            if allow_missing:
                continue
            return False
        left, sep, right = item.partition(":")
        if not sep or not left or not right:
            return False
    return True


def _validate_field_value(key: str, val: str) -> bool:
    if key in _TEXT_500_FIELDS and len(val) > _MAX_TEXT_CODEPOINTS:
        return False
    if key == "FORMAT_VERSION":
        return val == "1"
    if key == "ON_DUTY_AGENT":
        return val in ("zcode", "dsh")
    if key == "LEASE_EPOCH":
        return _EPOCH_RE.fullmatch(val) is not None
    if key == "TERMINAL_HANDLE":
        return SNAPSHOT_HANDLE_RE.fullmatch(val) is not None
    if key == "ANCHOR_VERSION_HASH":
        return _ANCHOR_HASH_RE.fullmatch(val) is not None
    if key == "PREV_ANCHOR_DISABLE_RECEIPT":
        if ";" in val or "|" in val:
            return False
        slots = val.split(":")
        return len(slots) == 4 and all(bool(s) for s in slots)
    if key == "OLD_ROUND_EXITS":
        return _validate_kv_list(val, allow_missing=False)
    if key == "BACKGROUND_TASKS":
        return _validate_kv_list(val, allow_missing=True)
    if key == "REVISIONS":
        if ";" in val:
            return False
        parts = val.split("|")
        return len(parts) == 3 and all(bool(p) for p in parts)
    if ";" in val or "|" in val:
        return False
    return True


def _fail_snap(error_code: str, error: str) -> SnapshotParseResult:
    return SnapshotParseResult(ok=False, error=error, error_code=error_code)


def _malformed(ln: str) -> tuple[str, str]:
    return ("unknown_or_malformed_field", f"unknown_or_malformed_field:{ln[:24]}")


def parse_snapshot(text: str, *, require_chat: bool = False) -> SnapshotParseResult:
    """Parse the authoritative snapshot block of a handoff document.

    Only lines before the first ``<<<ARCHIVE>>>`` line are scanned. The last
    complete begin/end pair is authoritative; an unclosed begin marker yields
    ``unclosed_block`` and no complete pair yields ``missing_block``. With
    ``require_chat`` the chat-only pre-check (no TERMINAL_HANDLE) runs before
    the general field parse. Field errors are reported in fixed precedence:
    duplicate, malformed/unknown/out-of-order, bad session ref, missing
    required, empty required.
    """
    raw_lines = text.split("\n")
    if text.endswith("\n"):
        raw_lines = raw_lines[:-1]

    arch_idx = next((i for i, ln in enumerate(raw_lines) if ln == ARCHIVE_BEGIN), None)
    scan_lines = raw_lines[:arch_idx] if arch_idx is not None else raw_lines

    open_start: int | None = None
    complete_blocks: list[tuple[int, int]] = []
    for idx, ln in enumerate(scan_lines):
        if ln == SNAPSHOT_BEGIN:
            if open_start is None:
                open_start = idx
        elif ln == SNAPSHOT_END:
            if open_start is not None:
                complete_blocks.append((open_start, idx))
                open_start = None

    if open_start is not None:
        return _fail_snap("unclosed_block", "unclosed_block")
    if not complete_blocks:
        return _fail_snap("missing_block", "missing_block")

    start_idx, end_idx = complete_blocks[-1]
    block_lines = scan_lines[start_idx + 1 : end_idx]

    present_known_keys: set[str] = set()
    for ln in block_lines:
        if "=" in ln:
            k = ln.split("=", 1)[0]
            if k in SNAPSHOT_FIELD_SET:
                present_known_keys.add(k)

    # The chat-only pre-check runs strictly before the general parse.
    if require_chat and "TERMINAL_HANDLE" in present_known_keys:
        return _fail_snap("pty_only_field_in_chat", "pty_only_field_in_chat")

    if "TERMINAL_HANDLE" in present_known_keys and "SESSION_REF" in present_known_keys:
        return _fail_snap("pty_session_ref_conflict", "pty_session_ref_conflict")

    first_dup: tuple[str, str] | None = None
    first_malformed: tuple[str, str] | None = None
    first_bad_sref: tuple[str, str] | None = None
    first_empty_req: tuple[str, str] | None = None

    seen_keys: dict[str, str] = {}
    max_seen_idx = -1

    for ln in block_lines:
        if not ln or ln != ln.strip() or _has_control_chars(ln) or "=" not in ln:
            if first_malformed is None:
                first_malformed = _malformed(ln)
            continue
        key, val = ln.split("=", 1)
        if key not in SNAPSHOT_FIELD_SET:
            if first_malformed is None:
                first_malformed = _malformed(ln)
            continue
        if key in seen_keys:
            if first_dup is None:
                first_dup = ("duplicate_field", f"duplicate_field:{key}")
            continue

        fidx = SNAPSHOT_FIELD_INDEX[key]
        if fidx < max_seen_idx:
            if first_malformed is None:
                first_malformed = _malformed(ln)
        else:
            max_seen_idx = fidx

        seen_keys[key] = val

        if key == "SESSION_REF":
            if not _validate_session_ref_value(val):
                if first_bad_sref is None:
                    first_bad_sref = ("session_ref_invalid_format", "session_ref_invalid_format")
        elif val == "":
            if key in REQUIRED_NONEMPTY_FIELDS:
                if first_empty_req is None:
                    first_empty_req = ("empty_required", f"empty_required:{key}")
        else:
            if not _validate_field_value(key, val):
                if first_malformed is None:
                    first_malformed = _malformed(ln)

    if first_dup is not None:
        return _fail_snap(*first_dup)
    if first_malformed is not None:
        return _fail_snap(*first_malformed)
    if first_bad_sref is not None:
        return _fail_snap(*first_bad_sref)

    mode = "pty" if "TERMINAL_HANDLE" in seen_keys else "chat"
    req_fields = REQUIRED_PTY_FIELDS if mode == "pty" else REQUIRED_CHAT_FIELDS
    for req_k in req_fields:
        if req_k not in seen_keys:
            return _fail_snap("missing_field", f"missing_field:{req_k}")

    if first_empty_req is not None:
        return _fail_snap(*first_empty_req)

    ordered_fields = {k: seen_keys[k] for k in SNAPSHOT_FIELD_ORDER if k in seen_keys}
    return SnapshotParseResult(
        ok=True,
        mode=mode,
        fields=ordered_fields,
        error=None,
        error_code=None,
        block_start_line=start_idx,
        block_end_line=end_idx,
    )


def render_snapshot_block(fields: dict[str, str]) -> str:
    """Render the canonical snapshot block with fields in ``SNAPSHOT_FIELD_ORDER``."""
    lines = [SNAPSHOT_BEGIN]
    for key in SNAPSHOT_FIELD_ORDER:
        if key in fields:
            lines.append(f"{key}={fields[key]}")
    lines.append(SNAPSHOT_END)
    return "\n".join(lines) + "\n"


def template_roundtrip_parse(text: str, *, require_chat: bool = False) -> SnapshotParseResult:
    """Parse, re-render canonically, and parse again (template-renderer parity endpoint)."""
    first = parse_snapshot(text, require_chat=require_chat)
    if not first.ok or first.fields is None:
        return first
    rendered = render_snapshot_block(first.fields)
    second = parse_snapshot(rendered, require_chat=require_chat)
    return second


def parse_pointer_equiv(text: str) -> SentinelPointer:
    """Derive the pointer record exactly as the sentinel consumer does."""
    res = parse_snapshot(text)
    if not res.ok or res.fields is None:
        err = res.error or "missing_block"
        return SentinelPointer(False, reason=err, delivery_decision=f"suppressed:{err}")
    if res.mode == "chat":
        return SentinelPointer(
            False,
            reason="handle_line_missing",
            delivery_decision="chat_suppressed:chat_form",
        )
    return SentinelPointer(
        True,
        handle=res.fields["TERMINAL_HANDLE"],
        holder=res.fields["ON_DUTY_AGENT"],
        epoch=int(res.fields["LEASE_EPOCH"]),
        reason=None,
        delivery_decision="deliver:pty_form",
    )


def _raise_snapshot_error(res: SnapshotParseResult) -> None:
    code = res.error_code or "missing_block"
    msg = res.error or code
    raise ZoneError(code, msg, data={"reason": msg})


# --- Archive byte-length framing -------------------------------------------------------------


def parse_archive_entries(archive_bytes: bytes) -> list[tuple[str, bytes]]:
    """Parse the append-only archive zone strictly by byte-length entry headers.

    Each entry is ``<<<ARCHIVE-ENTRY <ts> bytes=<n>>>>``, LF, exactly ``n``
    payload bytes, LF, ``<<<END-ARCHIVE-ENTRY>>>``. Payload bytes are never
    scanned for markers. Empty or whitespace-only input yields no entries.
    """
    if not archive_bytes or not archive_bytes.strip():
        return []
    begin_prefix = (ARCHIVE_BEGIN + "\n").encode("utf-8")
    if not archive_bytes.startswith(begin_prefix):
        raise ZoneError(
            "unknown_or_malformed_field",
            "malformed archive header: expected <<<ARCHIVE>>>",
        )
    pos = len(begin_prefix)
    n = len(archive_bytes)
    entries: list[tuple[str, bytes]] = []
    end_marker = ARCHIVE_END.encode("utf-8")
    entry_end_seq = ("\n" + ARCHIVE_ENTRY_END + "\n").encode("utf-8")
    entry_end_eof = ("\n" + ARCHIVE_ENTRY_END).encode("utf-8")

    while pos < n:
        if archive_bytes[pos:] == end_marker or archive_bytes[pos:] == end_marker + b"\n":
            return entries
        nl = archive_bytes.find(b"\n", pos)
        if nl == -1:
            raise ZoneError("unknown_or_malformed_field", "unterminated archive entry header")
        hdr_line = archive_bytes[pos:nl].decode("utf-8", errors="strict")
        m = _ARCHIVE_ENTRY_HDR_RE.fullmatch(hdr_line)
        if not m:
            raise ZoneError(
                "unknown_or_malformed_field",
                f"malformed archive entry header: {hdr_line[:24]}",
            )
        ts = m.group("ts")
        byte_len = int(m.group("n"))
        payload_start = nl + 1
        payload_end = payload_start + byte_len
        if payload_end > n:
            raise ZoneError("unknown_or_malformed_field", "archive entry payload truncated")
        payload = archive_bytes[payload_start:payload_end]
        if archive_bytes[payload_end : payload_end + len(entry_end_seq)] == entry_end_seq:
            pos = payload_end + len(entry_end_seq)
        elif archive_bytes[payload_end:] == entry_end_eof:
            pos = n
        else:
            raise ZoneError(
                "unknown_or_malformed_field",
                "missing <<<END-ARCHIVE-ENTRY>>> after payload",
            )
        entries.append((ts, payload))

    raise ZoneError("unknown_or_malformed_field", "missing <<<END-ARCHIVE>>> terminator")


def render_archive_section(entries: list[tuple[str, bytes]]) -> bytes:
    """Render the append-only archive zone with exact byte-length frames.

    Validates each ``(ts, payload)`` entry against the frozen archive entry
    header grammar so the renderer never emits frames its own parser rejects.
    """
    if not entries:
        return b""
    parts: list[bytes] = [(ARCHIVE_BEGIN + "\n").encode("utf-8")]
    has_entry = False
    for entry in entries:
        has_entry = True
        if isinstance(entry, (str, bytes, bytearray)):
            raise ZoneError(
                "unknown_or_malformed_field",
                "malformed archive entry: expected (ts, payload) pair",
            )
        try:
            ts, payload = entry
        except (TypeError, ValueError) as exc:
            raise ZoneError(
                "unknown_or_malformed_field",
                "malformed archive entry: expected (ts, payload) pair",
            ) from exc
        if not isinstance(ts, str):
            raise ZoneError(
                "unknown_or_malformed_field",
                f"malformed archive entry timestamp: expected str, got {type(ts).__name__}",
            )
        if type(payload) is bytes:
            payload_bytes = payload
        else:
            try:
                payload_bytes = b"".join((payload,))
            except (TypeError, ValueError, BufferError) as exc:
                raise ZoneError(
                    "unknown_or_malformed_field",
                    "malformed archive entry payload: "
                    f"expected bytes-like, got {type(payload).__name__}",
                ) from exc
        hdr_line = f"<<<ARCHIVE-ENTRY {ts} bytes={len(payload_bytes)}>>>"
        m = _ARCHIVE_ENTRY_HDR_RE.fullmatch(hdr_line)
        if m is None or m.group("ts") != ts:
            raise ZoneError(
                "unknown_or_malformed_field",
                f"malformed archive entry header: timestamp {ts!r} violates frozen header pattern",
            )
        try:
            hdr = (hdr_line + "\n").encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ZoneError(
                "unknown_or_malformed_field",
                f"malformed archive entry header: invalid UTF-8 ({exc})",
            ) from exc
        parts.append(hdr)
        parts.append(payload_bytes)
        parts.append(("\n" + ARCHIVE_ENTRY_END + "\n").encode("utf-8"))
    if not has_entry:
        return b""
    parts.append((ARCHIVE_END + "\n").encode("utf-8"))
    return b"".join(parts)


def split_handoff_document(raw: bytes) -> tuple[bytes, SnapshotParseResult, bytes]:
    """Split handoff document bytes into ``(body_bytes, parsed_snapshot, suffix_bytes)``.

    ``body_bytes`` is everything before the authoritative snapshot block and
    ``suffix_bytes`` everything after it (including the archive zone). Raises
    ``ZoneError`` with the snapshot error code when the snapshot is invalid.
    """
    _has_bom, text = decode_source_bytes(raw)
    snap = parse_snapshot(text)
    if (
        not snap.ok
        or snap.fields is None
        or snap.block_start_line is None
        or snap.block_end_line is None
    ):
        _raise_snapshot_error(snap)

    # Exact byte offsets of each LF-delimited line in the raw bytes.
    raw_lines = raw.split(b"\n")
    has_trailing_nl = raw.endswith(b"\n")
    if has_trailing_nl:
        raw_lines = raw_lines[:-1]

    offsets: list[tuple[int, int]] = []
    cur = 0
    for idx, line_bytes in enumerate(raw_lines):
        end = cur + len(line_bytes)
        if idx < len(raw_lines) - 1 or has_trailing_nl:
            end += 1  # include the LF
        offsets.append((cur, end))
        cur = end

    snap_start_byte = offsets[snap.block_start_line][0]
    snap_end_byte = offsets[snap.block_end_line][1]
    return raw[:snap_start_byte], snap, raw[snap_end_byte:]


# --- Handoff snapshot write renderers --------------------------------------------------------


def validate_snapshot_matches_lease(
    snap_fields: dict[str, str],
    *,
    lease_holder: str | None,
    lease_epoch: int | None,
) -> None:
    """Require the snapshot being committed to carry the gate-checked lease term.

    ON_DUTY_AGENT must equal the lease holder (else ``LEASE_HELD_BY_OTHER``)
    and LEASE_EPOCH must equal the lease epoch (else ``LEASE_EPOCH_MISMATCH``),
    so a write can never pass on a stale snapshot term. No check is made when
    either lease value is ``None``.
    """
    if lease_holder is None or lease_epoch is None:
        return
    if snap_fields["ON_DUTY_AGENT"] != lease_holder:
        raise ZoneError(
            "LEASE_HELD_BY_OTHER",
            f"snapshot ON_DUTY_AGENT={snap_fields['ON_DUTY_AGENT']!r} "
            f"!= current lease holder {lease_holder!r}",
            data={
                "submitted_on_duty_agent": snap_fields["ON_DUTY_AGENT"],
                "holder": lease_holder,
                "epoch": lease_epoch,
            },
            fenced_info={"reason": "held_by_other", "holder": lease_holder, "epoch": lease_epoch},
        )
    if int(snap_fields["LEASE_EPOCH"]) != lease_epoch:
        raise ZoneError(
            "LEASE_EPOCH_MISMATCH",
            f"snapshot LEASE_EPOCH={snap_fields['LEASE_EPOCH']!r} "
            f"!= current lease epoch {lease_epoch!r}",
            data={
                "submitted_lease_epoch": snap_fields["LEASE_EPOCH"],
                "holder": lease_holder,
                "epoch": lease_epoch,
            },
            fenced_info={"reason": "epoch_mismatch", "holder": lease_holder, "epoch": lease_epoch},
        )


def format_pointer_line(
    *,
    holder: str,
    epoch: int,
    handle: str | None = None,
    no_pty: bool = False,
    session_ref: str | None = None,
) -> str:
    """Serialize the canonical POINTER line text (byte-exact frozen format).

    The terminal form names the handle; the no-terminal (chat) form names
    ``none`` and optionally the session reference. Both end with the lease
    term ``lease=<holder>/epoch=<epoch>`` in fullwidth parentheses.
    """
    lease = f"{_PTR_LEASE_TERM} lease={holder}/epoch={epoch}{_FW_RPAREN}"
    chat_state = f"{_PTR_NONE_PREFIX} PTY{_FW_SLASH}Chat {_PTR_STATE}"
    if no_pty:
        if session_ref is not None:
            return (
                f"{POINTER_PREFIX}none{_FW_LPAREN}{chat_state}{_FW_COMMA}"
                f"session_ref={session_ref}{_FW_SEMI}{lease}"
            )
        return f"{POINTER_PREFIX}none{_FW_LPAREN}{chat_state}{_FW_SEMI}{lease}"
    assert handle is not None
    return f"{POINTER_PREFIX}{handle}{_FW_LPAREN}{lease}"


def render_seen(
    raw: bytes,
    *,
    at: str,
    source: str,
    lease_holder: str | None = None,
    lease_epoch: int | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Overwrite READ_CONFIRMATION with ``<at>/<source>`` and emit the chat form."""
    at_ok = validate_timestamp(at, field_name="--at")
    src_ok = validate_single_line_input(
        source,
        field_name="--source",
        min_len=1,
        max_len=120,
        forbid_term_epoch=True,
        forbid_placeholder=True,
    )
    if ";" in src_ok or "|" in src_ok:
        raise ZoneError(
            "INVALID_INPUT", "--source must not contain ';' or '|'", data={"field": "--source"}
        )
    read_conf = f"{at_ok}/{src_ok}"
    if len(read_conf) > _MAX_TEXT_CODEPOINTS:
        raise ZoneError("INVALID_INPUT", "READ_CONFIRMATION exceeds 500 codepoints")

    body_bytes, snap, suffix_bytes = split_handoff_document(raw)
    assert snap.fields is not None
    validate_snapshot_matches_lease(snap.fields, lease_holder=lease_holder, lease_epoch=lease_epoch)
    new_fields = dict(snap.fields)
    # seen, revise, and observe emit the chat form but keep SESSION_REF.
    new_fields.pop("TERMINAL_HANDLE", None)
    new_fields["READ_CONFIRMATION"] = read_conf

    new_snap_bytes = render_snapshot_block(new_fields).encode("utf-8")
    dst = body_bytes + new_snap_bytes + suffix_bytes

    cand = parse_snapshot(dst.decode("utf-8"), require_chat=True)
    if not cand.ok:
        _raise_snapshot_error(cand)
    return dst, {
        "zones_modified": ["READ_CONFIRMATION"],
        "detail": {"read_confirmation": read_conf, "mode": "chat"},
    }


def render_pointer(
    raw: bytes,
    *,
    holder: str,
    epoch: int,
    handle: str | None = None,
    no_pty: bool = False,
    session_ref: str | None = None,
    lease_holder: str | None = None,
    lease_epoch: int | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Rewrite POINTER and SOURCE in one of three modes.

    Modes are terminal (``handle``), chat with a session reference
    (``no_pty`` + ``session_ref``), and chat without one (``no_pty``). The
    candidate is checked by re-deriving the pointer record and comparing it to
    the expected one (``POINTER_SELFCHECK_FAILED`` on mismatch).
    """
    if handle is not None and no_pty:
        raise ZoneError("USAGE_ERROR", "--handle and --no-pty are mutually exclusive")
    if handle is None and not no_pty:
        raise ZoneError("USAGE_ERROR", "either --handle or --no-pty is required")
    if session_ref is not None and not no_pty:
        raise ZoneError(
            "pty_session_ref_conflict",
            "--handle and --session-ref cannot be used together",
        )
    if holder not in ("zcode", "dsh") or type(epoch) is not int or epoch < 1:
        raise ZoneError("USAGE_ERROR", f"invalid lease holder/epoch: {holder!r}/{epoch!r}")

    handle_ok: str | None
    ref_ok: str | None
    if no_pty:
        ref_ok = validate_session_ref_input(session_ref) if session_ref is not None else None
        handle_ok = None
    else:
        assert handle is not None
        handle_ok = validate_handle_input(handle)
        ref_ok = None

    body_bytes, snap, suffix_bytes = split_handoff_document(raw)
    assert snap.fields is not None
    # The gate-checked lease constrains both the pointer line and the snapshot being
    # written: a snapshot carrying a stale term is rejected rather than silently kept
    # alongside the new pointer text.
    gated_holder = lease_holder if lease_holder is not None else holder
    gated_epoch = lease_epoch if lease_epoch is not None else epoch
    validate_snapshot_matches_lease(snap.fields, lease_holder=gated_holder, lease_epoch=gated_epoch)
    new_fields = dict(snap.fields)

    line_text = format_pointer_line(
        holder=holder,
        epoch=epoch,
        handle=handle_ok,
        no_pty=no_pty,
        session_ref=ref_ok,
    )
    new_fields["POINTER"] = line_text

    expected_tuple: tuple[bool, str | None, str | None, int | None, str | None]
    if no_pty:
        new_fields.pop("TERMINAL_HANDLE", None)
        if ref_ok is not None:
            new_fields["SESSION_REF"] = ref_ok
            new_fields["SOURCE"] = "session_ref"
        else:
            new_fields.pop("SESSION_REF", None)
            new_fields["SOURCE"] = "chat"
        expected_tuple = (False, None, None, None, "handle_line_missing")
    else:
        assert handle_ok is not None
        new_fields["TERMINAL_HANDLE"] = handle_ok
        new_fields.pop("SESSION_REF", None)
        new_fields["SOURCE"] = "pty"
        expected_tuple = (True, handle_ok, gated_holder, gated_epoch, None)

    new_snap_bytes = render_snapshot_block(new_fields).encode("utf-8")
    dst = body_bytes + new_snap_bytes + suffix_bytes

    cand_text = dst.decode("utf-8")
    cand = parse_snapshot(cand_text)
    if not cand.ok:
        _raise_snapshot_error(cand)
    ptr_check = parse_pointer_equiv(cand_text)
    if ptr_check.as_tuple() != expected_tuple:
        raise ZoneError(
            "POINTER_SELFCHECK_FAILED",
            f"candidate pointer self-check mismatch: got {ptr_check.as_tuple()}, "
            f"expected {expected_tuple}",
            data={"actual": ptr_check.to_dict(), "expected": expected_tuple},
        )
    return dst, {
        "zones_modified": ["POINTER", "SOURCE"],
        "detail": {
            "mode": "no_pty" if no_pty else "pty",
            "handle": handle_ok,
            "pointer_line": line_text,
            "sentinel_parse": ptr_check.to_dict(),
        },
    }


def validate_revise_args(
    *, at: str, what: str, why: str, body_text: str
) -> tuple[str, str, str, list[str], str]:
    """Validate revise inputs in pinned order; return the cleaned parts and summary.

    The body is validated before the ``|`` delimiter check on ``what``/``why``.
    """
    at_ok = validate_timestamp(at, field_name="--at")
    what_ok = validate_single_line_input(what, field_name="--what", min_len=1)
    why_ok = validate_single_line_input(why, field_name="--why", min_len=1)
    new_texts = validate_body_input(body_text)
    if "|" in what_ok or "|" in why_ok:
        raise ZoneError(
            "revision_delimiter_conflict",
            "--what and --why must not contain U+007C '|'",
            data={"what": what_ok, "why": why_ok},
        )
    if ";" in what_ok or ";" in why_ok:
        raise ZoneError(
            "INVALID_INPUT",
            "--what and --why must not contain ';'",
            data={"what": what_ok, "why": why_ok},
        )
    summary = f"{at_ok}|{what_ok}|{why_ok}"
    if len(summary) > _MAX_TEXT_CODEPOINTS:
        raise ZoneError(
            "revision_summary_too_long",
            f"REVISIONS summary exceeds {_MAX_TEXT_CODEPOINTS} codepoints (got {len(summary)})",
            data={"length": len(summary), "max_len": _MAX_TEXT_CODEPOINTS},
        )
    return at_ok, what_ok, why_ok, new_texts, summary


def render_revise(
    raw: bytes,
    *,
    body_text: str,
    at: str,
    what: str,
    why: str,
    lease_holder: str | None = None,
    lease_epoch: int | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Replace the opaque body and overwrite REVISIONS (no accumulation); emit chat form."""
    _at_ok, _what_ok, _why_ok, new_texts, summary = validate_revise_args(
        at=at, what=what, why=why, body_text=body_text
    )

    _old_body, snap, suffix_bytes = split_handoff_document(raw)
    assert snap.fields is not None
    validate_snapshot_matches_lease(snap.fields, lease_holder=lease_holder, lease_epoch=lease_epoch)
    new_fields = dict(snap.fields)
    new_fields.pop("TERMINAL_HANDLE", None)  # chat form; SESSION_REF is preserved
    new_fields["REVISIONS"] = summary

    new_body_bytes = ("\n".join(new_texts) + "\n").encode("utf-8")
    new_snap_bytes = render_snapshot_block(new_fields).encode("utf-8")
    dst = new_body_bytes + new_snap_bytes + suffix_bytes

    cand = parse_snapshot(dst.decode("utf-8"), require_chat=True)
    if not cand.ok:
        _raise_snapshot_error(cand)
    return dst, {
        "zones_modified": ["body", "REVISIONS"],
        "detail": {"revisions": summary, "mode": "chat"},
    }


def validate_observe_args(*, at: str, source: str, text: str) -> tuple[str, str, str, str]:
    """Validate observe inputs.

    ``;`` yields ``observation_delimiter_conflict``; a value over 500
    codepoints yields ``observation_too_long``.
    """
    at_ok = validate_timestamp(at, field_name="--at")
    src_ok = validate_single_line_input(source, field_name="--source", min_len=1, max_len=60)
    txt_ok = validate_single_line_input(text, field_name="--text", min_len=1)
    if ";" in txt_ok or ";" in src_ok:
        raise ZoneError(
            "observation_delimiter_conflict",
            "--text and --source must not contain ';'",
            data={"source": src_ok},
        )
    if "|" in txt_ok or "|" in src_ok:
        raise ZoneError(
            "INVALID_INPUT",
            "--text and --source must not contain '|'",
            data={"source": src_ok},
        )
    obs_val = f"{at_ok}/{src_ok}/{txt_ok}"
    if len(obs_val) > _MAX_TEXT_CODEPOINTS:
        raise ZoneError(
            "observation_too_long",
            f"OBSERVATIONS value exceeds {_MAX_TEXT_CODEPOINTS} codepoints (got {len(obs_val)})",
            data={"length": len(obs_val), "max_len": _MAX_TEXT_CODEPOINTS},
        )
    return at_ok, src_ok, txt_ok, obs_val


def render_observe(
    raw: bytes,
    *,
    at: str,
    source: str,
    text: str,
    lease_holder: str | None = None,
    lease_epoch: int | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Overwrite OBSERVATIONS (single value, no accumulation) and emit the chat form."""
    _at_ok, _src_ok, _txt_ok, obs_val = validate_observe_args(at=at, source=source, text=text)

    body_bytes, snap, suffix_bytes = split_handoff_document(raw)
    assert snap.fields is not None
    validate_snapshot_matches_lease(snap.fields, lease_holder=lease_holder, lease_epoch=lease_epoch)
    new_fields = dict(snap.fields)
    new_fields.pop("TERMINAL_HANDLE", None)  # chat form; SESSION_REF is preserved
    new_fields["OBSERVATIONS"] = obs_val

    new_snap_bytes = render_snapshot_block(new_fields).encode("utf-8")
    dst = body_bytes + new_snap_bytes + suffix_bytes

    cand = parse_snapshot(dst.decode("utf-8"), require_chat=True)
    if not cand.ok:
        _raise_snapshot_error(cand)
    return dst, {
        "zones_modified": ["OBSERVATIONS"],
        "detail": {"observations": obs_val, "mode": "chat"},
    }


def validate_rotate_snapshot(snapshot_text: str) -> SnapshotParseResult:
    """Run the rotation chat-only pre-check and full grammar parse on a submitted snapshot."""
    res = parse_snapshot(snapshot_text, require_chat=True)
    if not res.ok or res.fields is None:
        _raise_snapshot_error(res)
    return res


def render_rotate_entry(
    raw: bytes,
    *,
    body_text: str,
    snapshot_text: str,
    lease_holder: str | None = None,
    lease_epoch: int | None = None,
    lease_expires_at: str | None = None,
    archive_ts: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Rotate the handoff document in one atomic transaction.

    The old opaque body is appended (chronologically, never prepended) to the
    archive zone, the new body is written, and the snapshot is fully replaced
    by the submitted one. Check order is pinned: the submitted snapshot's
    chat-only pre-check and grammar run before body validation, then the lease
    holder and epoch are checked. ``archive_ts`` defaults to the current UTC
    time in ISO-8601 seconds with a ``Z`` suffix.
    """
    new_snap = validate_rotate_snapshot(snapshot_text)
    assert new_snap.fields is not None
    new_texts = validate_body_input(body_text)

    # The submitted snapshot must match the live lease holder and epoch; a snapshot
    # with a stale term (for example after succession) is rejected, not committed.
    if lease_holder is not None and new_snap.fields["ON_DUTY_AGENT"] != lease_holder:
        raise ZoneError(
            "LEASE_HELD_BY_OTHER",
            f"submitted snapshot ON_DUTY_AGENT={new_snap.fields['ON_DUTY_AGENT']!r} "
            f"!= current lease holder {lease_holder!r}",
            data={
                "submitted_on_duty_agent": new_snap.fields["ON_DUTY_AGENT"],
                "holder": lease_holder,
                "epoch": lease_epoch,
            },
            fenced_info={
                "reason": "held_by_other",
                "holder": lease_holder,
                "epoch": lease_epoch,
                "expires_at": lease_expires_at,
                "actor": new_snap.fields["ON_DUTY_AGENT"],
                "as_epoch": lease_epoch,
            },
        )
    if lease_epoch is not None and int(new_snap.fields["LEASE_EPOCH"]) != lease_epoch:
        raise ZoneError(
            "LEASE_EPOCH_MISMATCH",
            f"submitted snapshot LEASE_EPOCH={new_snap.fields['LEASE_EPOCH']!r} "
            f"!= current lease epoch {lease_epoch!r}",
            data={
                "submitted_lease_epoch": new_snap.fields["LEASE_EPOCH"],
                "holder": lease_holder,
                "epoch": lease_epoch,
            },
            fenced_info={
                "reason": "epoch_mismatch",
                "holder": lease_holder,
                "epoch": lease_epoch,
                "expires_at": lease_expires_at,
                "actor": new_snap.fields["ON_DUTY_AGENT"],
                "as_epoch": lease_epoch,
            },
        )

    old_body_bytes, _old_snap, suffix_bytes = split_handoff_document(raw)
    existing_entries = parse_archive_entries(suffix_bytes)

    ts = archive_ts or (
        datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    )
    new_entries = list(existing_entries) + [(ts, old_body_bytes)]
    new_archive_bytes = render_archive_section(new_entries)

    new_body_bytes = ("\n".join(new_texts) + "\n").encode("utf-8")
    new_snap_bytes = render_snapshot_block(new_snap.fields).encode("utf-8")
    dst = new_body_bytes + new_snap_bytes + new_archive_bytes

    cand = parse_snapshot(dst.decode("utf-8"), require_chat=True)
    if not cand.ok or cand.fields != new_snap.fields:
        _raise_snapshot_error(cand)
    roundtrip_entries = parse_archive_entries(new_archive_bytes)
    if len(roundtrip_entries) != len(new_entries) or roundtrip_entries[-1][1] != old_body_bytes:
        raise ZoneError(
            "OUTSIDE_ZONE_INVARIANT_FAILED",
            "rotate-entry archive byte-frame roundtrip invariant failed",
        )

    return dst, {
        "zones_modified": ["body", "snapshot", "archive"],
        "detail": {
            "archived_old_entry_sha256": sha256_bytes(old_body_bytes),
            "archived_old_entry_bytes": len(old_body_bytes),
            "archive_entry_count": len(new_entries),
            "mode": "chat",
        },
    }


# --- Backlog marker parsing, validation, and renderers ---------------------------------------


def parse_markers(
    lines: tuple[PhysLine, ...],
    file_kind: str,
    *,
    for_migrate: bool = False,
) -> tuple[list[ZoneSpan], bool]:
    """Parse begin/end marker pairs of a backlog document.

    Returns ``(zones, is_unmigrated)``. With ``for_migrate`` every structural
    marker error is reported as ``PARTIAL_OR_CORRUPT_MARKERS`` and a document
    without markers yields ``([], True)`` instead of ``UNMIGRATED_FILE``.
    """
    if file_kind != "backlog":
        raise ZoneError(
            "USAGE_ERROR", f"marker parsing is only supported for backlog, got {file_kind!r}"
        )
    required = BACKLOG_ZONES
    allowed_set = set(required)

    def _err(code: str, msg: str, **detail: Any) -> None:
        effective = "PARTIAL_OR_CORRUPT_MARKERS" if for_migrate else code
        raise ZoneError(effective, msg, data=detail)

    open_zone: tuple[str, PhysLine] | None = None
    seen: set[str] = set()
    zones_out: list[ZoneSpan] = []

    for ln in lines:
        mb = BEGIN_MARKER_RE.match(ln.text)
        if mb is not None:
            if ln.eol not in (b"\r\n", b"\n"):
                _err(
                    "MARKER_MALFORMED",
                    f"begin marker on line {ln.lineno} has invalid EOL {ln.eol!r}",
                    line=ln.lineno,
                )
            zname = mb.group("zone")
            if zname not in allowed_set:
                _err(
                    "MARKER_UNKNOWN_ZONE",
                    f"unknown coord-kit zone {zname!r} on line {ln.lineno}",
                    line=ln.lineno,
                    zone=zname,
                )
            if open_zone is not None:
                _err(
                    "MARKER_NESTED",
                    f"nested begin {zname!r} on line {ln.lineno} "
                    f"inside open zone {open_zone[0]!r}",
                    line=ln.lineno,
                    zone=zname,
                    open_zone=open_zone[0],
                )
            if zname in seen:
                _err(
                    "MARKER_DUPLICATE",
                    f"duplicate coord-kit zone {zname!r} on line {ln.lineno}",
                    line=ln.lineno,
                    zone=zname,
                )
            open_zone = (zname, ln)
            continue

        me = END_MARKER_RE.match(ln.text)
        if me is not None:
            if ln.eol == b"\r":
                _err(
                    "MARKER_MALFORMED",
                    f"end marker on line {ln.lineno} has isolated CR EOL",
                    line=ln.lineno,
                )
            zname = me.group("zone")
            if zname not in allowed_set:
                _err(
                    "MARKER_UNKNOWN_ZONE",
                    f"unknown coord-kit zone {zname!r} on line {ln.lineno}",
                    line=ln.lineno,
                    zone=zname,
                )
            if open_zone is None:
                _err(
                    "MARKER_UNPAIRED",
                    f"unpaired end marker {zname!r} on line {ln.lineno}",
                    line=ln.lineno,
                    zone=zname,
                )
            if open_zone[0] != zname:
                _err(
                    "MARKER_OVERLAP",
                    f"overlapping end marker {zname!r} on line {ln.lineno} "
                    f"while {open_zone[0]!r} is open",
                    line=ln.lineno,
                    zone=zname,
                    open_zone=open_zone[0],
                )
            bline = open_zone[1]
            zones_out.append(
                ZoneSpan(
                    name=zname,
                    begin_line=bline,
                    end_line=ln,
                    content_start=bline.end,
                    content_end=ln.start,
                    zone_eol=bline.eol,
                )
            )
            seen.add(zname)
            open_zone = None
            continue

        if SUSPECT_MARKER_RE.search(ln.text):
            _err(
                "MARKER_MALFORMED",
                f"malformed coord-kit marker syntax on line {ln.lineno}",
                line=ln.lineno,
            )

    if open_zone is not None:
        _err(
            "MARKER_UNPAIRED",
            f"unclosed begin marker {open_zone[0]!r} from line {open_zone[1].lineno}",
            line=open_zone[1].lineno,
            zone=open_zone[0],
        )

    if not zones_out:
        if for_migrate:
            return [], True
        raise ZoneError(
            "UNMIGRATED_FILE",
            f"{file_kind} file has no coord-kit markers; run 'coord.py migrate' first",
            data={"file_kind": file_kind},
        )

    missing = [z for z in required if z not in seen]
    if missing:
        _err(
            "MARKER_MISSING",
            f"{file_kind} file is missing required zones: {', '.join(missing)}",
            missing_zones=missing,
        )

    return zones_out, False


def find_physical_section(
    lines: tuple[PhysLine, ...],
    header_re: re.Pattern[str],
) -> list[tuple[int, int]]:
    """Return ``(header_idx, end_idx)`` for every section whose heading matches ``header_re``."""
    found: list[tuple[int, int]] = []
    n = len(lines)
    for i, ln in enumerate(lines):
        if header_re.match(ln.text):
            j = i + 1
            while j < n and not _BLOCK_END.match(lines[j].text):
                j += 1
            found.append((i, j))
    return found


def _validate_zone_topology_backlog(
    lines: tuple[PhysLine, ...],
    zones_list: list[ZoneSpan],
) -> tuple[int, int]:
    if tuple(z.name for z in zones_list) != BACKLOG_ZONES:
        raise ZoneError(
            "ZONE_ORDER_INVALID",
            f"backlog zones out of topological order: {[z.name for z in zones_list]}",
            data={"zones": [z.name for z in zones_list]},
        )

    entry_secs = find_physical_section(lines, _BACKLOG_ENTRY_START)
    if len(entry_secs) != 1:
        raise ZoneError(
            "ZONE_ORDER_INVALID",
            f"expected exactly 1 '## {_BACKLOG_TITLE}' section, found {len(entry_secs)}",
        )
    sec_start, sec_end = entry_secs[0]
    zmap = {z.name: z for z in zones_list}

    ch = zmap["current-header"]
    ch_b_idx = ch.begin_line.lineno - 1
    ch_e_idx = ch.end_line.lineno - 1
    if ch_b_idx != sec_start - 1 or ch_e_idx != sec_start + 1:
        raise ZoneError(
            "ZONE_ORDER_INVALID",
            "current-header markers must immediately wrap the single "
            f"'## {_BACKLOG_TITLE}' heading line",
            data={
                "begin_line": ch.begin_line.lineno,
                "heading_line": sec_start + 1,
                "end_line": ch.end_line.lineno,
            },
        )

    for zname in ("active-lines", "pending-decisions"):
        z = zmap[zname]
        b_idx = z.begin_line.lineno - 1
        e_idx = z.end_line.lineno - 1
        if not (ch_e_idx < b_idx < e_idx < sec_end):
            raise ZoneError(
                "ZONE_ORDER_INVALID",
                f"zone {zname!r} must lie strictly inside '## {_BACKLOG_TITLE}' "
                "section after current-header",
                data={"zone": zname},
            )

    return sec_start, sec_end


def _extract_single_zone_line(raw: bytes, zone: ZoneSpan, expected_prefix: str) -> PhysLine:
    content = raw[zone.content_start : zone.content_end]
    zlines = split_physical_lines(content, strip_bom_line1=False)
    if len(zlines) != 1:
        raise ZoneError(
            "ZONE_SHAPE_INVALID",
            f"single-line zone {zone.name!r} must contain exactly 1 line, found {len(zlines)}",
            data={
                "zone": zone.name,
                "line_count": len(zlines),
                "begin_line": zone.begin_line.lineno,
            },
        )
    line = zlines[0]
    if not line.text.startswith(expected_prefix):
        raise ZoneError(
            "ZONE_SHAPE_INVALID",
            f"zone {zone.name!r} line prefix mismatch on line {zone.begin_line.lineno + 1}",
            data={
                "zone": zone.name,
                "line": zone.begin_line.lineno + 1,
                "expected_prefix": expected_prefix,
            },
        )
    return line


def classify_backlog_header_line(text: str) -> str:
    """Classify a backlog header line as ``placeholder``, ``production``, or ``corrupt_value``."""
    if text == BACKLOG_HEADER_PLACEHOLDER:
        return "placeholder"
    m = _BACKLOG_HEADER_PROD_RE.fullmatch(text)
    if not m:
        return "corrupt_value"
    ts, note = m.group("ts"), m.group("note")
    try:
        validate_timestamp(ts, field_name="current-header")
        validate_single_line_input(
            note,
            field_name="current-header.note",
            min_len=1,
            forbid_placeholder=True,
        )
    except ZoneError:
        return "corrupt_value"
    return "production"


def split_gfm_row(text: str) -> list[str] | None:
    """Split a three-column GFM table row into raw cells, or return ``None``.

    Backslash escapes are kept in the cell text; an escaped closing pipe makes
    the row invalid.
    """
    s = text.strip()
    if not (s.startswith("|") and s.endswith("|")):
        return None
    backslashes = 0
    k = len(s) - 2
    while k >= 0 and s[k] == "\\":
        backslashes += 1
        k -= 1
    if backslashes % 2 == 1:
        return None

    cells: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in s[1:-1]:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == "|":
            cells.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    cells.append("".join(buf))
    if len(cells) != 3:
        return None
    return cells


def normalize_line_key(cell: str) -> str:
    """Strip whitespace and any number of enclosing ``**`` bold markers from a key cell."""
    s = cell.strip()
    while len(s) >= 4 and s.startswith("**") and s.endswith("**"):
        s = s[2:-2].strip()
    return s


def validate_active_lines_zone(
    raw: bytes, zone: ZoneSpan
) -> tuple[list[PhysLine], list[tuple[int, str, PhysLine]]]:
    """Validate the active-lines table zone; return its lines and ``(idx, key, line)`` rows."""
    content = raw[zone.content_start : zone.content_end]
    zlines = split_physical_lines(content, strip_bom_line1=False)
    if len(zlines) < 2:
        raise ZoneError(
            "ZONE_SHAPE_INVALID",
            "active-lines zone must contain a 3-column GFM table header and separator",
            data={"zone": "active-lines"},
        )
    hdr_cells = split_gfm_row(zlines[0].text)
    if hdr_cells is None:
        raise ZoneError(
            "ZONE_SHAPE_INVALID",
            "active-lines header row is not a valid 3-column GFM table row",
            data={"zone": "active-lines", "line": zone.begin_line.lineno + 1},
        )
    if not _GFM_SEP_RE.fullmatch(zlines[1].text.strip()):
        raise ZoneError(
            "ZONE_SHAPE_INVALID",
            "active-lines separator row is not a valid 3-column GFM separator",
            data={"zone": "active-lines", "line": zone.begin_line.lineno + 2},
        )

    seen_keys: dict[str, int] = {}
    data_rows: list[tuple[int, str, PhysLine]] = []
    for idx in range(2, len(zlines)):
        ln = zlines[idx]
        lineno = zone.begin_line.lineno + idx + 1
        cells = split_gfm_row(ln.text)
        if cells is None:
            raise ZoneError(
                "ZONE_SHAPE_INVALID",
                f"invalid 3-column GFM row in active-lines on line {lineno}",
                data={"zone": "active-lines", "line": lineno},
            )
        key = normalize_line_key(cells[0])
        if not key:
            raise ZoneError(
                "ZONE_SHAPE_INVALID",
                f"empty line key in active-lines on line {lineno}",
                data={"zone": "active-lines", "line": lineno},
            )
        if key in seen_keys:
            raise ZoneError(
                "DUPLICATE_LINE_KEY",
                f"duplicate backlog line key {key!r} in active-lines",
                data={"key": key, "first_index": seen_keys[key], "dup_index": idx},
            )
        seen_keys[key] = idx
        data_rows.append((idx, key, ln))
    return list(zlines), data_rows


def validate_pending_decisions_zone(raw: bytes, zone: ZoneSpan) -> tuple[list[PhysLine], int]:
    """Validate the numbered pending-decisions zone; return its lines and the highest number."""
    content = raw[zone.content_start : zone.content_end]
    zlines = split_physical_lines(content, strip_bom_line1=False)
    max_num = 0
    for idx, ln in enumerate(zlines):
        if ln.text.strip() == "":
            continue
        m = _DECISION_LINE_RE.match(ln.text)
        if not m:
            lineno = zone.begin_line.lineno + idx + 1
            raise ZoneError(
                "ZONE_SHAPE_INVALID",
                f"non-numbered line in pending-decisions on line {lineno}",
                data={"zone": "pending-decisions", "line": lineno},
            )
        num = int(m.group("num"))
        if num > max_num:
            max_num = num
    return list(zlines), max_num


def parse_and_validate_document(
    raw: bytes,
    file_kind: str,
    *,
    for_migrate: bool = False,
) -> ParsedDocument | None:
    """Validate a backlog marker document and classify its state.

    Marker-document parsing is retired for the handoff document, which uses the
    frozen snapshot grammar instead (``MIGRATION_RETIRED_HANDOFF``). Returns
    ``None`` for an unmigrated document when ``for_migrate`` is set.
    """
    if file_kind != "backlog":
        raise ZoneError(
            "MIGRATION_RETIRED_HANDOFF" if file_kind == "handoff" else "USAGE_ERROR",
            f"marker document parsing retired for {file_kind!r}; "
            "handoff uses frozen snapshot grammar",
        )
    has_bom, _ = decode_source_bytes(raw)
    lines = split_physical_lines(raw, strip_bom_line1=True)
    zones_list, is_unmigrated = parse_markers(lines, "backlog", for_migrate=for_migrate)
    if is_unmigrated:
        return None

    zmap = {z.name: z for z in zones_list}
    _validate_zone_topology_backlog(lines, zones_list)
    ch_line = _extract_single_zone_line(raw, zmap["current-header"], BACKLOG_HEADER_PREFIX)
    validate_active_lines_zone(raw, zmap["active-lines"])
    validate_pending_decisions_zone(raw, zmap["pending-decisions"])
    ch_state = classify_backlog_header_line(ch_line.text)
    if ch_state == "placeholder":
        file_state = "B_skel"
    elif ch_state == "production":
        file_state = "B_prod"
    else:
        file_state = "B_corrupt_value"
    return ParsedDocument(
        file_kind="backlog",
        raw=raw,
        has_bom=has_bom,
        lines=lines,
        zones=zmap,
        state=file_state,
        zone_states={"current-header": ch_state},
        sentinel_scan=None,
    )


def check_action_allowed_on_source(doc: ParsedDocument, action: str) -> None:
    """Reject actions that the backlog document state does not allow.

    A skeleton document (``B_skel``) and a corrupt header only allow
    ``backlog-header``; a production document allows every action.
    """
    if doc.file_kind == "backlog":
        if doc.state == "B_skel":
            if action != "backlog-header":
                raise ZoneError(
                    "ZONE_SHAPE_INVALID",
                    "backlog is in template skeleton state (B_skel); "
                    "run 'register backlog-header' first",
                    data={"state": doc.state, "action": action},
                )
            return
        if doc.state == "B_prod":
            return
        if action == "backlog-header":
            return
        raise ZoneError(
            "ZONE_SHAPE_INVALID",
            "backlog current-header has corrupt value; "
            "run 'register backlog-header' to rebuild it first",
            data={"state": doc.state, "corrupt_zones": ["current-header"], "action": action},
        )


# Test fault-injection hook (None in production): called as mutator(dst_bytes) -> bytes.
_TEST_POST_RENDER_MUTATOR: Callable[[bytes], bytes] | None = None


def splice_zones_and_verify(
    src_bytes: bytes,
    zones: dict[str, ZoneSpan],
    replacements: dict[str, bytes],
) -> bytes:
    """Replace zone contents and verify every byte outside the zones is unchanged.

    Raises ``OUTSIDE_ZONE_INVARIANT_FAILED`` when the outside-zone bytes of the
    candidate differ from those of the source.
    """
    ordered = sorted(
        (
            (zones[name].content_start, zones[name].content_end, name, replacements[name])
            for name in replacements
        ),
        key=lambda item: item[0],
    )

    dst_parts: list[bytes] = []
    outside_src_parts: list[bytes] = []
    new_spans: list[tuple[int, int]] = []

    cursor = 0
    dst_cursor = 0
    for c_start, c_end, _name, new_content in ordered:
        prefix_chunk = src_bytes[cursor:c_start]
        outside_src_parts.append(prefix_chunk)
        dst_parts.append(prefix_chunk)
        dst_cursor += len(prefix_chunk)

        new_start = dst_cursor
        dst_parts.append(new_content)
        dst_cursor += len(new_content)
        new_spans.append((new_start, dst_cursor))
        cursor = c_end

    tail_chunk = src_bytes[cursor:]
    outside_src_parts.append(tail_chunk)
    dst_parts.append(tail_chunk)

    dst_bytes = b"".join(dst_parts)
    if _TEST_POST_RENDER_MUTATOR is not None:
        dst_bytes = _TEST_POST_RENDER_MUTATOR(dst_bytes)

    outside_dst_parts: list[bytes] = []
    d_cur = 0
    for ns, ne in new_spans:
        outside_dst_parts.append(dst_bytes[d_cur:ns])
        d_cur = ne
    outside_dst_parts.append(dst_bytes[d_cur:])

    outside_src = b"".join(outside_src_parts)
    outside_dst = b"".join(outside_dst_parts)
    if outside_src != outside_dst or sha256_bytes(outside_src) != sha256_bytes(outside_dst):
        raise ZoneError(
            "OUTSIDE_ZONE_INVARIANT_FAILED",
            "outside-zone byte equality invariant failed before write",
            data={
                "outside_src_sha256": sha256_bytes(outside_src),
                "outside_dst_sha256": sha256_bytes(outside_dst),
            },
        )
    return dst_bytes


def write_revisions_directly(*_args: Any, **_kwargs: Any) -> None:
    """Always raise: REVISIONS may only be written through the revise renderer."""
    raise ZoneError(
        "DIRECT_REVISION_FORBIDDEN",
        "direct writes to REVISIONS are forbidden; use 'register revise'",
    )


def render_backlog_header(
    raw: bytes,
    *,
    updated_at: str,
    note: str = _BACKLOG_DEFAULT_NOTE,
) -> tuple[bytes, dict[str, Any]]:
    """Rewrite the backlog current-header line with a new timestamp and note."""
    ts_ok = validate_timestamp(updated_at, field_name="--updated-at")
    note_ok = validate_single_line_input(
        note,
        field_name="--note",
        min_len=1,
        forbid_placeholder=True,
    )

    doc = parse_and_validate_document(raw, "backlog")
    assert doc is not None
    check_action_allowed_on_source(doc, "backlog-header")

    ch_zone = doc.zones["current-header"]
    header = (
        f"## {_BACKLOG_TITLE}{_FW_LPAREN}"
        f"{ts_ok} {_BACKLOG_UPDATED}{_FW_SEMI}{note_ok}{_FW_RPAREN}"
    )
    new_line = header.encode("utf-8") + ch_zone.zone_eol
    dst = splice_zones_and_verify(raw, doc.zones, {"current-header": new_line})

    cand = parse_and_validate_document(dst, "backlog")
    assert cand is not None
    if cand.state != "B_prod":
        raise ZoneError(
            "ZONE_SHAPE_INVALID", f"candidate backlog state is {cand.state}, expected B_prod"
        )
    return dst, {"zones_modified": ["current-header"], "detail": {}}


def render_backlog_line(
    raw: bytes,
    *,
    line: str,
    status: str,
    next_step: str,
    mode: str = "upsert",
) -> tuple[bytes, dict[str, Any]]:
    """Update or append one row of the active-lines table (``upsert|update|append``)."""
    if mode not in ("upsert", "update", "append"):
        raise ZoneError("USAGE_ERROR", f"invalid --mode {mode!r}; expected upsert|update|append")
    line_ok = validate_single_line_input(line, field_name="--line", min_len=1, forbid_pipe=True)
    status_ok = validate_single_line_input(
        status, field_name="--status", min_len=1, forbid_pipe=True
    )
    next_ok = validate_single_line_input(
        next_step, field_name="--next-step", min_len=1, forbid_pipe=True
    )
    target_key = normalize_line_key(line_ok)
    if not target_key:
        raise ZoneError("INVALID_INPUT", "--line normalized key cannot be empty")

    doc = parse_and_validate_document(raw, "backlog")
    assert doc is not None
    check_action_allowed_on_source(doc, "backlog-line")

    al_zone = doc.zones["active-lines"]
    zlines, data_rows = validate_active_lines_zone(raw, al_zone)
    match_idx = next((idx for idx, key, _ln in data_rows if key == target_key), None)

    if mode == "update" and match_idx is None:
        raise ZoneError(
            "LINE_NOT_FOUND",
            f"backlog line {target_key!r} not found for --mode update",
            data={"line": target_key},
        )
    if mode == "append" and match_idx is not None:
        raise ZoneError(
            "LINE_ALREADY_EXISTS",
            f"backlog line {target_key!r} already exists for --mode append",
            data={"line": target_key},
        )

    new_row_bytes = f"| {line_ok} | {status_ok} | {next_ok} |".encode("utf-8") + al_zone.zone_eol
    out_parts: list[bytes] = []
    for idx, ln in enumerate(zlines):
        if idx == match_idx:
            out_parts.append(new_row_bytes)
        else:
            out_parts.append(ln.raw_content + ln.eol)
    if match_idx is None:
        out_parts.append(new_row_bytes)

    dst = splice_zones_and_verify(raw, doc.zones, {"active-lines": b"".join(out_parts)})

    cand = parse_and_validate_document(dst, "backlog")
    assert cand is not None
    if cand.state != "B_prod":
        raise ZoneError(
            "ZONE_SHAPE_INVALID", f"candidate backlog state is {cand.state}, expected B_prod"
        )
    return dst, {
        "zones_modified": ["active-lines"],
        "detail": {
            "line_key": target_key,
            "action": "updated" if match_idx is not None else "appended",
        },
    }


def render_backlog_decision(
    raw: bytes,
    *,
    text: str,
    source: str,
) -> tuple[bytes, dict[str, Any]]:
    """Append the next numbered entry to the pending-decisions zone."""
    txt_ok = validate_single_line_input(text, field_name="--text", min_len=1)
    src_ok = validate_single_line_input(source, field_name="--source", min_len=1)

    doc = parse_and_validate_document(raw, "backlog")
    assert doc is not None
    check_action_allowed_on_source(doc, "backlog-decision")

    pd_zone = doc.zones["pending-decisions"]
    _zlines, max_num = validate_pending_decisions_zone(raw, pd_zone)
    next_num = max_num + 1
    new_line_text = f"{next_num}. {txt_ok}{_FW_LPAREN}{src_ok}{_FW_RPAREN}"
    old_content = raw[pd_zone.content_start : pd_zone.content_end]
    new_content = old_content + new_line_text.encode("utf-8") + pd_zone.zone_eol

    dst = splice_zones_and_verify(raw, doc.zones, {"pending-decisions": new_content})

    cand = parse_and_validate_document(dst, "backlog")
    assert cand is not None
    if cand.state != "B_prod":
        raise ZoneError(
            "ZONE_SHAPE_INVALID", f"candidate backlog state is {cand.state}, expected B_prod"
        )
    return dst, {
        "zones_modified": ["pending-decisions"],
        "detail": {"decision_number": next_num, "decision_line": new_line_text},
    }
