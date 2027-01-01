# SPDX-License-Identifier: Apache-2.0
"""Pure declaration-layer functions for governance evidence extraction.

Defines protocol constants, observation points, semantic roles, field groups,
and lossless artifact structures, together with the two primary entry points
``extract(source, payload) -> Observation`` and
``collect(observations) -> Evidence``. A single extraction interface handles
JSON payloads, argv token sequences, marker streams, database rows, and live
probe readings.

Declaration preservation (the highest-priority invariant of this module):
- Every occurrence from a source is retained: duplicate JSON keys are numbered
  by occurrence, marker streams are preserved line by line, and envelope
  objects are scanned layer by layer. There is no preferred-key selector and
  no collapsing via ``dict.update``, ``or``, first-non-empty, or ``set``
  deduplication.
- Bad bytes and truncation remain distinguishable and are never silently
  coalesced: raw bytes are decoded with ``utf-8`` and ``surrogateescape`` so
  that each invalid byte maps to its own lone surrogate in U+DC80..U+DCFF
  (for example, 0xFF and 0xFE never collapse into one replacement character).
  Bad byte positions, truncation, size limits, duplicate keys, and trailing
  content are all explicitly recorded as ``ParseIssue`` entries.
- Decoded stand-ins (``Mapping`` / ``Sequence`` / ``str``) can only attest to
  the structure they supply and cannot claim to have observed raw duplicate
  keys; they are explicitly recorded with ``decoded_standin``.

Pure-function discipline: frozen module-level constants, pure functions, and
frozen dataclasses and tuples; Python standard library only; no ``sqlite3``,
no Markdown parsing, and no C extensions. This module never chooses a primary
value, filters by target, or decides actions. Role and field-group usage tiers
(positive, compare-only, association, metadata, or undetermined) are frozen in
``ROLE_REGISTRY``; actual eligibility as positive evidence remains subject to
downstream action-permission rules.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import re
from typing import Any

__all__ = [
    "PROTOCOL_JSON", "PROTOCOL_ARGV", "PROTOCOL_MARKER_STREAM", "PROTOCOL_DB_ROW",
    "PROTOCOL_LIVE_READ",
    "PROTOCOLS",
    "POINT_PLAN", "POINT_CONSTRUCTED", "POINT_CONFIRMED_NOT_EXECUTED",
    "POINT_ATTEMPTED_UNKNOWN",
    "POINT_RESPONSE", "POINT_DERIVED_COPY", "POINT_LIVE", "POINTS",
    "COMPLETENESS_COMPLETE", "COMPLETENESS_TRUNCATED", "COMPLETENESS_OVER_LIMIT",
    "TIER_POSITIVE", "TIER_COMPARE_ONLY", "TIER_ASSOCIATION", "TIER_METADATA",
    "TIER_UNDETERMINED",
    "MUTABILITY_STABLE", "MUTABILITY_MUTABLE",
    "Source", "Declaration", "ParseIssue", "CoverageEntry", "EmptyRecord",
    "Observation", "Evidence",
    "RoleSpec", "ROLE_REGISTRY",
    "GROUP_RUN_ID", "GROUP_TASK_ID", "GROUP_DISPATCH_ID", "GROUP_DOMAIN",
    "GROUP_TERMINAL_HANDLE",
    "GROUP_COMMAND_CONCLUSION", "GROUP_MARKER", "GROUP_ARGV", "GROUP_DB_IDENTITY",
    "GROUP_LIVE",
    "MARKER_CHECK", "MARKER_PREPARED", "MARKER_LAUNCHED", "MARKER_CORRUPT",
    "MARKER_REMOTE", "LOG_LINE",
    "ROLE_UNCLASSIFIED",
    "EVIDENCE_V1_SLOT_STATES", "EVIDENCE_V1_LOCAL_COMMANDS",
    "EVIDENCE_V1_REMOTE_CHECK_COMMANDS",
    "EVIDENCE_V1_REMOTE_BASIC_SCP_COUNT",
    "evidence_v1_call_command", "evidence_v1_required_commands",
    "validate_evidence_v1_graph",
    "extract", "collect",
]

# -- Protocols, observation points, and completeness (frozen constants) ------

PROTOCOL_JSON = "json"
PROTOCOL_ARGV = "argv"
PROTOCOL_MARKER_STREAM = "marker_stream"
PROTOCOL_DB_ROW = "db_row"
PROTOCOL_LIVE_READ = "live_read"
PROTOCOLS = (
    PROTOCOL_JSON, PROTOCOL_ARGV, PROTOCOL_MARKER_STREAM, PROTOCOL_DB_ROW,
    PROTOCOL_LIVE_READ,
)

#: Observation points within a single attempt: plan, constructed,
#: confirmed-not-executed, attempted-unknown, response, derived copy, and live
#: observation are tracked separately as registered Source fields rather than
#: merged by most-recent timestamp.
POINT_PLAN = "plan"
POINT_CONSTRUCTED = "constructed"
POINT_CONFIRMED_NOT_EXECUTED = "confirmed_not_executed"
POINT_ATTEMPTED_UNKNOWN = "attempted_unknown"
POINT_RESPONSE = "response"
POINT_DERIVED_COPY = "derived_copy"
POINT_LIVE = "live"
POINTS = (
    POINT_PLAN, POINT_CONSTRUCTED, POINT_CONFIRMED_NOT_EXECUTED,
    POINT_ATTEMPTED_UNKNOWN,
    POINT_RESPONSE, POINT_DERIVED_COPY, POINT_LIVE,
)

COMPLETENESS_COMPLETE = "complete"
COMPLETENESS_TRUNCATED = "truncated"
COMPLETENESS_OVER_LIMIT = "over_limit"

# -- Usage tiers and mutability ----------------------------------------------

TIER_POSITIVE = "positive"          # Positive-evidence candidate (gated by action rules)
TIER_COMPARE_ONLY = "compare_only"  # Compare / veto only; never supplies positive evidence
TIER_ASSOCIATION = "association"    # Association link
TIER_METADATA = "metadata"          # Ordinary metadata
TIER_UNDETERMINED = "undetermined"  # Undetermined (routed to gap tracking)

MUTABILITY_STABLE = "stable"        # Stable identity comparable across observation points
MUTABILITY_MUTABLE = "mutable"      # Mutable state; comparable only within one point

# -- Semantic groups (comparison axes) and role registry ---------------------

GROUP_RUN_ID = "run_id"
GROUP_TASK_ID = "task_id"
GROUP_DISPATCH_ID = "dispatch_id"
GROUP_DOMAIN = "domain"
GROUP_TERMINAL_HANDLE = "terminal_handle"
GROUP_COMMAND_CONCLUSION = "command_conclusion"
GROUP_MARKER = "marker"
GROUP_ARGV = "argv"
GROUP_DB_IDENTITY = "db_identity"
GROUP_DB_ACTIVITY = "db_activity"
GROUP_DB_RESOURCE = "db_resource"
GROUP_DB_RELEASE = "db_release"
GROUP_DB_TAKEOVER = "db_takeover"
GROUP_LIVE = "live"

MARKER_CHECK = "marker_check"
MARKER_PREPARED = "marker_prepared"
MARKER_LAUNCHED = "marker_launched"
MARKER_CORRUPT = "marker_corrupt"
MARKER_REMOTE = "marker_remote"
LOG_LINE = "log_line"
ROLE_UNCLASSIFIED = "unclassified"


@dataclass(frozen=True)
class RoleSpec:
    """Frozen specification for one semantic role (object role x field group x alias slot)."""

    role: str        # Role name including slot suffix, e.g. "run_id.snake"
    group: str       # Synonymous comparison group (axis)
    slot: str        # Alias slot within the group: snake/camel/short/object/argv flag/column...
    tier: str        # Usage tier
    mutability: str  # "stable" | "mutable"


def _rs(
    role: str,
    group: str,
    slot: str,
    tier: str,
    mutability: str = MUTABILITY_STABLE,
) -> RoleSpec:
    return RoleSpec(role=role, group=group, slot=slot, tier=tier, mutability=mutability)


#: Alias slots for the R/D/T identity triple: snake_case, camelCase, short
#: string name, and object repetition (.id). String short names and object .id
#: fields occupy distinct slots.
_TRIPLE_SLOTS = (
    ("snake", "{sn}", "{sn}"),
    ("camel", "{ca}", "{ca}"),
    ("short", "{sh}", "{sh}"),
    ("object", "{sh}", "id"),
)

_ROLE_SPECS: list[RoleSpec] = []
# Three R/D/T identity groups x four alias slots. Registered as TIER_POSITIVE;
# actual positive-evidence eligibility is gated by downstream action rules.
for _grp, _sn, _ca, _sh in (
    (GROUP_RUN_ID, "run_id", "runId", "run"),
    (GROUP_TASK_ID, "task_id", "taskId", "task"),
    (GROUP_DISPATCH_ID, "dispatch_id", "dispatchId", "dispatch"),
):
    for _slot, _key, _inner in _TRIPLE_SLOTS:
        _role_specs_role = f"{_grp}.{_slot}"
        _ROLE_SPECS.append(_rs(_role_specs_role, _grp, _slot, TIER_POSITIVE))

# Domain group: environment/host/hostScope (kind and hostId are paired within
# the same hostScope object by the scanner).
_ROLE_SPECS += [
    _rs("domain.environment", GROUP_DOMAIN, "environment", TIER_COMPARE_ONLY),
    _rs("domain.host", GROUP_DOMAIN, "host", TIER_COMPARE_ONLY),
    _rs("domain.host_scope_host_id", GROUP_DOMAIN, "hostScope.hostId", TIER_COMPARE_ONLY),
    _rs("domain.host_scope_kind", GROUP_DOMAIN, "hostScope.kind", TIER_COMPARE_ONLY),
    _rs("argv.environment", GROUP_DOMAIN, "argv:--environment", TIER_POSITIVE),
    _rs("argv.terminal_environment", GROUP_DOMAIN, "argv:--environment", TIER_POSITIVE),
]

# Terminal-handle alias group: root-level keys may serve as positive evidence;
# nested result-layer occurrences are scanned separately for verification only.
for _slot in ("handle", "terminal", "terminal_handle", "terminalHandle"):
    _ROLE_SPECS.append(
        _rs(f"terminal_handle.{_slot}", GROUP_TERMINAL_HANDLE, _slot, TIER_POSITIVE)
    )

# Command conclusion group (dispatch settlement status is kept on a separate
# axis rather than conflated with command execution status).
_ROLE_SPECS += [
    _rs("command.ok", GROUP_COMMAND_CONCLUSION, "ok", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs("command.error", GROUP_COMMAND_CONCLUSION, "error", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs("command.state", GROUP_COMMAND_CONCLUSION, "state", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs(
        "command.status", GROUP_COMMAND_CONCLUSION, "status",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "command.outcome", GROUP_COMMAND_CONCLUSION, "outcome",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "command.disposition", GROUP_COMMAND_CONCLUSION, "disposition",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "command.effects", GROUP_COMMAND_CONCLUSION, "effects",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "command.residual_camel", GROUP_COMMAND_CONCLUSION, "residualResources",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "command.residual_snake", GROUP_COMMAND_CONCLUSION, "residual_resources",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs("command.tree_id", GROUP_COMMAND_CONCLUSION, "tree_id", TIER_COMPARE_ONLY),
    _rs("command.tree_id_camel", GROUP_COMMAND_CONCLUSION, "treeId", TIER_COMPARE_ONLY),
    _rs("command.worktree_id", GROUP_COMMAND_CONCLUSION, "worktreeId", TIER_COMPARE_ONLY),
    # Separate comparison axes: observation.status, dispatch.status, launch
    # command status, worker state, projection state, and resource state each
    # belong to their own axis.
    _rs(
        "command.dispatch_status", "dispatch_settlement", "status",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "command.observation_status", "observation_liveness", "status",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs("command.worker_state", "worker_task", "state", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs(
        "command.projection_state", "projection_state", "state",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "command.resource_state", "resource_state", "state",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
]

# Marker stream group: preserved line by line so corrupt lines can never be
# erased by valid lines; ordinary log lines are metadata only.
_ROLE_SPECS += [
    _rs(MARKER_CHECK, GROUP_MARKER, "check", TIER_POSITIVE),
    _rs(MARKER_PREPARED, GROUP_MARKER, "prepared", TIER_POSITIVE),
    _rs(MARKER_LAUNCHED, GROUP_MARKER, "launched", TIER_POSITIVE),
    _rs("marker.session", GROUP_MARKER, "session", TIER_POSITIVE),
    _rs("marker.pid", GROUP_MARKER, "pid", TIER_POSITIVE),
    _rs("marker.mode", GROUP_MARKER, "mode", TIER_POSITIVE),
    _rs(MARKER_CORRUPT, GROUP_MARKER, "corrupt", TIER_METADATA),
    _rs(MARKER_REMOTE, GROUP_MARKER, "remote", TIER_METADATA),
    _rs(LOG_LINE, GROUP_MARKER, "log", TIER_METADATA),
]

# argv group: frozen before runner invocation, preserving every option's
# position, repetitions, and missing values.
_ROLE_SPECS += [
    _rs("argv.agent", GROUP_ARGV, "--agent", TIER_POSITIVE),
    _rs("argv.worktree", GROUP_ARGV, "--worktree", TIER_POSITIVE),
    _rs("argv.spec_file", GROUP_ARGV, "--spec-file", TIER_POSITIVE),
    _rs("argv.title", GROUP_ARGV, "--title", TIER_POSITIVE),
    _rs("argv.command", GROUP_ARGV, "--command", TIER_POSITIVE),
    _rs("argv.flag", GROUP_ARGV, "flag", TIER_METADATA),
    _rs("argv.unknown_flag", GROUP_ARGV, "unknown_flag", TIER_UNDETERMINED),
    _rs("argv.positional", GROUP_ARGV, "positional", TIER_METADATA),
    _rs("argv.option_value", GROUP_ARGV, "option_value", TIER_METADATA),
]

# Five database-row groups: identity, activity, resource, release, and
# takeover (plus domain and terminal_handle where applicable).
_ROLE_SPECS += [
    _rs("db.id", GROUP_DB_IDENTITY, "id", TIER_ASSOCIATION),
    _rs("db.op_id", GROUP_DB_IDENTITY, "op_id", TIER_ASSOCIATION),
    _rs("db.line_id", GROUP_DB_IDENTITY, "line_id", TIER_ASSOCIATION),
    _rs("db.round_no", GROUP_DB_IDENTITY, "round_no", TIER_ASSOCIATION),
    _rs("db.attempt", GROUP_DB_IDENTITY, "attempt", TIER_ASSOCIATION),
    _rs("db.dispatch_id", GROUP_DB_IDENTITY, "dispatch_id", TIER_ASSOCIATION),
    _rs("db.run_id", GROUP_DB_IDENTITY, "run_id", TIER_ASSOCIATION),
    _rs("db.task_id", GROUP_DB_IDENTITY, "task_id", TIER_ASSOCIATION),
    _rs("db.path_raw", GROUP_DB_RESOURCE, "path_raw", TIER_ASSOCIATION),
    _rs("db.path_norm", GROUP_DB_RESOURCE, "path_norm", TIER_ASSOCIATION),
    _rs("db.host", GROUP_DB_RESOURCE, "host", TIER_ASSOCIATION),
    _rs("db.environment", GROUP_DOMAIN, "environment", TIER_COMPARE_ONLY),
    _rs("db.worktree", GROUP_DB_RESOURCE, "worktree", TIER_ASSOCIATION),
    _rs("db.cwd", GROUP_DB_RESOURCE, "cwd", TIER_ASSOCIATION),
    _rs("db.handle", GROUP_TERMINAL_HANDLE, "handle", TIER_COMPARE_ONLY),
    _rs("db.session", GROUP_DB_TAKEOVER, "session", TIER_ASSOCIATION),
    _rs("db.pid", GROUP_DB_TAKEOVER, "pid", TIER_ASSOCIATION),
    _rs("db.generation", GROUP_DB_TAKEOVER, "generation", TIER_ASSOCIATION),
    _rs("db.state", GROUP_DB_ACTIVITY, "state", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs("db.status", GROUP_DB_ACTIVITY, "status", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs("db.liveness", GROUP_DB_ACTIVITY, "liveness", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs("db.removed_at", GROUP_DB_RELEASE, "removed_at", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs(
        "db.release_state", GROUP_DB_RELEASE, "release_state",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
    _rs(
        "db.terminal_state", GROUP_DB_ACTIVITY, "terminal_state",
        TIER_COMPARE_ONLY, MUTABILITY_MUTABLE,
    ),
]

# Live probe reading group (liveness / revocation probes).
_ROLE_SPECS += [
    _rs("live.session_name", GROUP_LIVE, "session_name", TIER_COMPARE_ONLY),
    _rs("live.pane_start", GROUP_LIVE, "pane_start", TIER_COMPARE_ONLY),
    _rs("live.pid_alive", GROUP_LIVE, "pid_alive", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs("live.terminal_state", GROUP_LIVE, "terminal_state", TIER_COMPARE_ONLY, MUTABILITY_MUTABLE),
    _rs("live.line", GROUP_LIVE, "line", TIER_METADATA),
]

ROLE_REGISTRY: Mapping[str, RoleSpec] = {spec.role: spec for spec in tuple(_ROLE_SPECS)}

#: Unregistered roles fall into TIER_UNDETERMINED so unrecognized declarations
#: are routed into gap tracking during reconciliation rather than dropped.
_UNCLASSIFIED_SPEC = _rs(ROLE_UNCLASSIFIED, "unclassified", "member", TIER_UNDETERMINED)

# -- Lossless raw artifact tree ----------------------------------------------

_SCALAR_NULL = "null"
_SCALAR_TRUE = "true"
_SCALAR_FALSE = "false"
_SCALAR_NUMBER = "number"
_SCALAR_STRING = "string"


@dataclass(frozen=True)
class JScalar:
    kind: str        # "null" | "true" | "false" | "number" | "string"
    raw: str         # Raw source slice (strings preserve escapes verbatim)
    value: Any       # None|bool|int|float|str (bad bytes kept in U+DC80..U+DCFF)
    bad_bytes: tuple[bytes, ...] = ()  # Per-byte bad-byte record (keeps 0xFF vs 0xFE distinct)


@dataclass(frozen=True)
class JObject:
    # Order-preserving member tuple; retains duplicate keys verbatim.
    members: tuple[tuple[str, JScalar | "JObject" | "JArray"], ...]


@dataclass(frozen=True)
class JArray:
    items: tuple[JScalar | JObject | "JArray", ...]


JValue = JScalar | JObject | JArray

# -- Coordinates and declaration types (typed path segments) -----------------


@dataclass(frozen=True)
class Source:
    """Registered coordinates of one process, query, file read, or DB snapshot.

    Each observation is numbered independently rather than merged by timestamp.
    """

    producer: str        # Producer identifier (writer tag, or query/terminal/host/git)
    protocol: str        # One of PROTOCOLS
    invocation: str      # Command or query identity (e.g. worker-start, ssh-launch, worker-show)
    attempt_ref: str     # Attempt anchor (attempt key or op:attempt)
    generation: str      # Object generation fingerprint (tree/session/PID); "unknown" if unknown
    phase: str           # One of POINTS
    observed_at: str     # Observation timestamp (opaque token)
    site: str            # Observation site (registered environment/alias; never guessed host)
    artifact_or_row: str # Artifact identifier or database row key
    ordinal: int         # Observation sequence number within this execution
    transport_rc: int | None = None
    completeness: str = COMPLETENESS_COMPLETE

    def key(self) -> tuple:
        return (self.producer, self.protocol, self.invocation, self.attempt_ref, self.ordinal)


@dataclass(frozen=True)
class ParseIssue:
    code: str             # duplicate_key|bad_byte|truncated|over_limit|syntax|...
    path: tuple[Any, ...] # Typed path-segment coordinates
    position: int         # Character offset in decoded text (-1 if not applicable)
    detail: str = ""


@dataclass(frozen=True)
class Declaration:
    """One extracted declaration: role x slot x occurrence x raw value with source coordinates."""

    source: Source
    object_ref: tuple[Any, ...]  # Enclosing container coordinates (parent object path)
    # Typed path segments: str = member name; int = array index, line index, or
    # argv index; leading "argv" or "line" tags the protocol coordinate space.
    path: tuple[Any, ...]
    role: str
    slot: str
    group: str
    tier: str
    mutability: str
    occurrence: int              # Zero-based occurrence within (source, role, slot, parent)
    raw_type: str                # str|int|float|bool|null|object|array|empty|missing
    raw_value: Any               # Raw value (bad-byte strings preserved verbatim)
    span: tuple[int, int] | None # Character offsets in decoded text (None for stand-ins)
    issues: tuple[str, ...] = () # Defect codes carried by this declaration

    def ref(self) -> tuple:
        """Return witness coordinates back to source, path, and occurrence."""
        return (self.source.key(), self.path, self.occurrence)


@dataclass(frozen=True)
class CoverageEntry:
    group: str
    slot: str
    count: int


@dataclass(frozen=True)
class EmptyRecord:
    path: tuple[Any, ...]
    kind: str  # "empty_object" | "empty_array" | "zero_hit" | "empty_stream"


@dataclass(frozen=True)
class Observation:
    source: Source
    tree: JValue | None
    raw_bytes: bytes | None
    raw_digest: str | None
    node_count: int
    declarations: tuple[Declaration, ...]
    parse_issues: tuple[ParseIssue, ...]
    coverage: tuple[CoverageEntry | EmptyRecord, ...]


@dataclass(frozen=True)
class Evidence:
    observations: tuple[Observation, ...]
    declarations: tuple[Declaration, ...]
    by_source: Mapping[tuple, tuple[Observation, ...]] = field(default_factory=dict)
    by_role_slot: Mapping[tuple, tuple[Declaration, ...]] = field(default_factory=dict)
    by_subject_hint: Mapping[str, tuple[Declaration, ...]] = field(default_factory=dict)


# -- Lossless JSON parser (order, duplicates, spans, bad bytes, truncation) --

_NUMBER_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_STRING_ESCAPE_MAP = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


class _SyntaxDefect(Exception):
    def __init__(self, pos: int, code: str, detail: str = ""):
        super().__init__(f"{code}@{pos}: {detail}")
        self.pos = pos
        self.code = code
        self.detail = detail


def _decode_payload(
    payload: bytes | bytearray | str | Any,
) -> tuple[str | None, bytes | None, list[ParseIssue]]:
    """Decode raw bytes with UTF-8 surrogateescape; flag stand-in payloads.

    Raw ``bytes`` / ``bytearray`` payloads are decoded using ``surrogateescape``
    so every invalid byte stays distinct in U+DC80..U+DCFF and is recorded as a
    ``bad_byte`` issue. Decoded stand-ins (``str`` or parsed objects) receive a
    ``decoded_standin`` issue with ``raw=None`` because they cannot attest to
    raw byte fidelity or duplicate keys.
    """
    issues: list[ParseIssue] = []
    if isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
        text = raw.decode("utf-8", errors="surrogateescape")
        if raw.startswith(b"\xef\xbb\xbf"):
            issues.append(ParseIssue("bom", (), 0, "utf-8 BOM present"))
        for i, ch in enumerate(text):
            if "\udc80" <= ch <= "\udcff":
                issues.append(ParseIssue("bad_byte", (), i, f"0x{ord(ch) & 0xFF:02X}"))
        return text, raw, issues
    if isinstance(payload, str):
        issues.append(
            ParseIssue("decoded_standin", (), -1, "str payload: structure only, no raw bytes")
        )
        return payload, None, issues
    issues.append(
        ParseIssue("decoded_standin", (), -1, "decoded object payload: structure only")
    )
    return "", None, issues


def _parse_json(text: str, completeness: str) -> tuple[JValue | None, list[ParseIssue]]:
    """Recursive-descent lossless JSON parser.

    Enforces strict JSON grammar across the document while recording per-value
    parse defects and skipping to sibling entries so readable branches remain
    extractable.
    """
    issues: list[ParseIssue] = []
    n = len(text)
    pos = 0

    def skip_ws(p: int) -> int:
        while p < n and text[p] in " \t\r\n":
            p += 1
        return p

    def parse_string(p: int) -> tuple[str, int]:
        # text[p] == '"'
        p += 1
        out: list[str] = []
        while p < n:
            ch = text[p]
            if ch == '"':
                return "".join(out), p + 1
            if ch == "\\":
                if p + 1 >= n:
                    raise _SyntaxDefect(p, "truncated", "escape at end")
                esc = text[p + 1]
                if esc in _STRING_ESCAPE_MAP:
                    out.append(_STRING_ESCAPE_MAP[esc])
                    p += 2
                elif esc == "u":
                    if p + 6 > n:
                        raise _SyntaxDefect(p, "truncated", "unicode escape at end")
                    hex4 = text[p + 2:p + 6]
                    if len(hex4) != 4 or any(c not in "0123456789abcdefABCDEF" for c in hex4):
                        raise _SyntaxDefect(p, "syntax", f"bad unicode escape {hex4!r}")
                    out.append(chr(int(hex4, 16)))
                    p += 6
                else:
                    raise _SyntaxDefect(p, "syntax", f"bad escape \\{esc}")
            else:
                out.append(ch)
                p += 1
        raise _SyntaxDefect(n, "truncated", "unterminated string")

    def skip_to_sibling(p: int) -> int:
        """Advance past a malformed value to the next sibling ',' or closing bracket."""
        depth = 0
        while p < n:
            ch = text[p]
            if ch == '"':
                try:
                    _, p = parse_string(p)
                    continue
                except _SyntaxDefect:
                    return n
            if ch in "{[":
                depth += 1
            elif ch in "}]":
                if depth == 0:
                    return p
                depth -= 1
            elif ch == "," and depth == 0:
                return p
            p += 1
        return n

    def parse_value(p: int, path: tuple[Any, ...]) -> tuple[JValue, int]:
        p = skip_ws(p)
        if p >= n:
            raise _SyntaxDefect(p, "truncated", "end of input")
        ch = text[p]
        if ch == "{":
            p = skip_ws(p + 1)
            if p < n and text[p] == "}":
                return JObject(()), p + 1
            members: list[tuple[str, JValue]] = []
            while True:
                p = skip_ws(p)
                if p >= n:
                    raise _SyntaxDefect(p, "truncated", "unterminated object")
                if text[p] != '"':
                    raise _SyntaxDefect(p, "syntax", "object key must be string")
                key, p2 = parse_string(p)
                p2 = skip_ws(p2)
                if p2 >= n or text[p2] != ":":
                    raise _SyntaxDefect(p2, "syntax", "expected ':'")
                try:
                    val, p3 = parse_value(p2 + 1, path + (key,))
                except _SyntaxDefect as exc:
                    issues.append(ParseIssue(exc.code, path + (key,), exc.pos, exc.detail))
                    p3 = skip_to_sibling(exc.pos)
                    members.append((key, JScalar(_SCALAR_NULL, "", None)))
                else:
                    members.append((key, val))
                p = skip_ws(p3)
                if p < n and text[p] == ",":
                    p += 1
                    continue
                if p < n and text[p] == "}":
                    return JObject(tuple(members)), p + 1
                raise _SyntaxDefect(p, "syntax", "expected ',' or '}'")
        if ch == "[":
            p = skip_ws(p + 1)
            if p < n and text[p] == "]":
                return JArray(()), p + 1
            items: list[JValue] = []
            idx = 0
            while True:
                try:
                    val, p = parse_value(p, path + (idx,))
                except _SyntaxDefect as exc:
                    issues.append(ParseIssue(exc.code, path + (idx,), exc.pos, exc.detail))
                    p = skip_to_sibling(exc.pos)
                    val = JScalar(_SCALAR_NULL, "", None)
                items.append(val)
                p = skip_ws(p)
                if p < n and text[p] == ",":
                    p += 1
                    idx += 1
                    continue
                if p < n and text[p] == "]":
                    return JArray(tuple(items)), p + 1
                raise _SyntaxDefect(p, "syntax", "expected ',' or ']'")
        if ch == '"':
            start = p
            s, p2 = parse_string(p)
            return JScalar(_SCALAR_STRING, text[start:p2], s), p2
        if text.startswith("true", p):
            return JScalar(_SCALAR_TRUE, "true", True), p + 4
        if text.startswith("false", p):
            return JScalar(_SCALAR_FALSE, "false", False), p + 5
        if text.startswith("null", p):
            return JScalar(_SCALAR_NULL, "null", None), p + 4
        m = _NUMBER_RE.match(text, p)
        if m and m.group(0):
            raw = m.group(0)
            value: int | float = float(raw) if any(c in raw for c in ".eE") else int(raw)
            return JScalar(_SCALAR_NUMBER, raw, value), m.end()
        raise _SyntaxDefect(p, "syntax", f"unexpected char {ch!r}")

    if completeness == COMPLETENESS_OVER_LIMIT:
        issues.append(ParseIssue("over_limit", (), 0, "payload exceeds registered limit"))
    p = skip_ws(0)
    if p >= n:
        code = "truncated" if completeness == COMPLETENESS_TRUNCATED else "syntax"
        issues.append(ParseIssue(code, (), p, "empty json payload"))
        return None, issues
    try:
        node, end = parse_value(p, ())
    except _SyntaxDefect as exc:
        code = "truncated" if completeness == COMPLETENESS_TRUNCATED else exc.code
        issues.append(ParseIssue(code, (), exc.pos, exc.detail))
        return None, issues
    end = skip_ws(end)
    if end != n:
        issues.append(ParseIssue("trailing_content", (), end, f"{n - end} chars after top value"))
    return node, issues


def _tree_from_decoded(obj: Any) -> JValue:
    """Build a lossless tree from a decoded stand-in (structure only, no source spans)."""
    if isinstance(obj, dict):
        return JObject(tuple((str(k), _tree_from_decoded(v)) for k, v in obj.items()))
    if isinstance(obj, (list, tuple)):
        return JArray(tuple(_tree_from_decoded(v) for v in obj))
    if obj is None:
        return JScalar(_SCALAR_NULL, "", None)
    if isinstance(obj, bool):
        return JScalar(_SCALAR_TRUE if obj else _SCALAR_FALSE, "", obj)
    if isinstance(obj, (int, float)):
        return JScalar(_SCALAR_NUMBER, "", obj)
    return JScalar(_SCALAR_STRING, "", str(obj))


def _count_nodes(node: JValue) -> int:
    if isinstance(node, JObject):
        return 1 + sum(_count_nodes(v) for _, v in node.members)
    if isinstance(node, JArray):
        return 1 + sum(_count_nodes(v) for v in node.items)
    return 1


# -- JSON semantic scanner (layered role expansion, occurrence preservation) -

#: Envelope layer names traversed layer by layer and sibling by sibling.
_ENVELOPE_LAYER_NAMES = (
    "result", "dispatch", "error", "data", "observation", "worker",
    "projection", "resource", "terminalResource",
)
#: Envelope layer name -> status/state comparison axis (keeps
#: observation.status, dispatch.status, worker state, projection state,
#: resource state, and launch-command status on distinct axes).
_STATUS_AXIS_BY_LAYER = {
    "dispatch": "dispatch_status",
    "observation": "observation_status",
    "worker": "worker_state",
    "projection": "projection_state",
    "resource": "resource_state",
    "terminalResource": "resource_state",
}

_TRIPLE_KEYS = {
    GROUP_RUN_ID: (("snake", "run_id"), ("camel", "runId"), ("short", "run")),
    GROUP_TASK_ID: (("snake", "task_id"), ("camel", "taskId"), ("short", "task")),
    GROUP_DISPATCH_ID: (("snake", "dispatch_id"), ("camel", "dispatchId"), ("short", "dispatch")),
}
_HANDLE_KEYS = ("handle", "terminal", "terminal_handle", "terminalHandle")
_COMMAND_KEYS = (
    "ok", "error", "state", "status", "outcome", "disposition",
    "effects", "residualResources", "residual_resources",
)


def _raw_type_of(node: JValue) -> str:
    if isinstance(node, JScalar):
        return {
            _SCALAR_STRING: "str",
            _SCALAR_NUMBER: "number",
            _SCALAR_TRUE: "bool",
            _SCALAR_FALSE: "bool",
            _SCALAR_NULL: "null",
        }[node.kind]
    if isinstance(node, JObject):
        return "object" if node.members else "empty"
    return "array" if node.items else "empty"


class _DeclBuilder:
    """Collect declarations preserving every occurrence.

    Occurrence numbers increment per ``(role, slot, parent container)`` so
    duplicate keys, repeated marker lines, and nested envelope layers each
    receive distinct sequence numbers.
    """

    def __init__(self, source: Source):
        self.source = source
        self.decls: list[Declaration] = []
        self._occ: dict[tuple[Any, ...], int] = {}

    def add(
        self,
        *,
        object_ref: tuple[Any, ...],
        path: tuple[Any, ...],
        role: str,
        raw_type: str,
        raw_value: Any,
        span: tuple[int, int] | None,
        issues: tuple[str, ...] = (),
    ) -> None:
        spec = ROLE_REGISTRY.get(role, _UNCLASSIFIED_SPEC)
        occ_key = (role, spec.slot, object_ref)
        occ = self._occ.get(occ_key, 0)
        self._occ[occ_key] = occ + 1
        self.decls.append(
            Declaration(
                source=self.source,
                object_ref=object_ref,
                path=path,
                role=role,
                slot=spec.slot,
                group=spec.group,
                tier=spec.tier,
                mutability=spec.mutability,
                occurrence=occ,
                raw_type=raw_type,
                raw_value=raw_value,
                span=span,
                issues=issues,
            )
        )


def _scan_json(
    source: Source,
    root: JValue,
    issues: list[ParseIssue],
) -> tuple[list[Declaration], list[CoverageEntry | EmptyRecord]]:
    b = _DeclBuilder(source)
    empties: list[EmptyRecord] = []

    def collect_layers() -> dict[tuple[Any, ...], JObject]:
        layers: dict[tuple[Any, ...], JObject] = {(): root} if isinstance(root, JObject) else {}
        stack = [((), root)]
        while stack:
            path, node = stack.pop()
            if not isinstance(node, JObject):
                continue
            for key, val in node.members:
                if isinstance(val, JObject) and key in _ENVELOPE_LAYER_NAMES:
                    layers[path + (key,)] = val
                stack.append((path + (key,), val))
        return layers

    def find_members(obj: JObject, key: str) -> list[tuple[int, JValue]]:
        out: list[tuple[int, JValue]] = []
        seen = 0
        for k, v in obj.members:
            if k == key:
                out.append((seen, v))
                seen += 1
        return out

    layers = collect_layers()
    for layer_path, layer in layers.items():
        layer_name = layer_path[-1] if layer_path else ""
        # R/D/T identity triple: snake/camel/short scalar leaves plus object .id repetition.
        for group, keys in _TRIPLE_KEYS.items():
            for slot, key in keys:
                multi = len(find_members(layer, key)) > 1
                for occ, val in find_members(layer, key):
                    path = layer_path + (key,)
                    if isinstance(val, JScalar):
                        if val.kind == _SCALAR_STRING:
                            b.add(
                                object_ref=layer_path,
                                path=path,
                                role=f"{group}.{slot}",
                                raw_type="str",
                                raw_value=val.value,
                                span=None,
                                issues=("duplicate_key",) if multi else (),
                            )
                        else:
                            b.add(
                                object_ref=layer_path,
                                path=path,
                                role=f"{group}.{slot}",
                                raw_type=_raw_type_of(val),
                                raw_value=val.value,
                                span=None,
                                issues=("wrong_type",),
                            )
                    elif slot != "short":
                        # When the short-name slot holds an object, the object-repetition
                        # slot captures its .id (string "dispatch" and "dispatch.id" stay separate).
                        b.add(
                            object_ref=layer_path,
                            path=path,
                            role=f"{group}.{slot}",
                            raw_type=_raw_type_of(val),
                            raw_value=None,
                            span=None,
                            issues=("wrong_type",),
                        )
            # Object repetition: short-name member is an object -> inspect its "id" member.
            _, short_key = keys[2]
            for occ, val in find_members(layer, short_key):
                if isinstance(val, JObject):
                    for id_occ, idv in find_members(val, "id"):
                        path = layer_path + (short_key, "id")
                        if isinstance(idv, JScalar) and idv.kind == _SCALAR_STRING:
                            b.add(
                                object_ref=layer_path + (short_key,),
                                path=path,
                                role=f"{group}.object",
                                raw_type="str",
                                raw_value=idv.value,
                                span=None,
                            )
                        else:
                            b.add(
                                object_ref=layer_path + (short_key,),
                                path=path,
                                role=f"{group}.object",
                                raw_type=_raw_type_of(idv),
                                raw_value=idv.value if isinstance(idv, JScalar) else None,
                                span=None,
                                issues=("wrong_type",),
                            )
        # Domain group: environment/host/hostScope (kind and hostId paired on hostScope).
        for dkey, drole in (("environment", "domain.environment"), ("host", "domain.host")):
            for occ, val in find_members(layer, dkey):
                path = layer_path + (dkey,)
                if isinstance(val, JScalar):
                    b.add(
                        object_ref=layer_path,
                        path=path,
                        role=drole,
                        raw_type=_raw_type_of(val),
                        raw_value=val.value,
                        span=None,
                    )
                else:
                    b.add(
                        object_ref=layer_path,
                        path=path,
                        role=drole,
                        raw_type=_raw_type_of(val),
                        raw_value=None,
                        span=None,
                        issues=("wrong_type",),
                    )
        for occ, val in find_members(layer, "hostScope"):
            path = layer_path + ("hostScope",)
            if isinstance(val, JObject):
                for skey, srole in (
                    ("hostId", "domain.host_scope_host_id"),
                    ("kind", "domain.host_scope_kind"),
                ):
                    for s_occ, sv in find_members(val, skey):
                        spath = path + (skey,)
                        if isinstance(sv, JScalar):
                            b.add(
                                object_ref=path,
                                path=spath,
                                role=srole,
                                raw_type=_raw_type_of(sv),
                                raw_value=sv.value,
                                span=None,
                            )
                        else:
                            b.add(
                                object_ref=path,
                                path=spath,
                                role=srole,
                                raw_type=_raw_type_of(sv),
                                raw_value=None,
                                span=None,
                                issues=("wrong_type",),
                            )
            else:
                b.add(
                    object_ref=layer_path,
                    path=path,
                    role="domain.host_scope_host_id",
                    raw_type=_raw_type_of(val),
                    raw_value=None,
                    span=None,
                    issues=("wrong_type",),
                )
        # Command conclusion group (status/state axes dispatched by enclosing layer).
        for ckey in _COMMAND_KEYS:
            if ckey not in ("residualResources", "residual_resources"):
                role = f"command.{ckey}"
            elif ckey == "residualResources":
                role = "command.residual_camel"
            else:
                role = "command.residual_snake"
            if ckey in ("status", "state") and layer_name in _STATUS_AXIS_BY_LAYER:
                role = f"command.{_STATUS_AXIS_BY_LAYER[layer_name]}"
            for occ, val in find_members(layer, ckey):
                path = layer_path + (ckey,)
                raw_type = _raw_type_of(val)
                raw_value: Any = None
                carries: tuple[str, ...] = ()
                if isinstance(val, JScalar):
                    raw_value = val.value
                    if ckey == "ok" and val.kind not in (_SCALAR_TRUE, _SCALAR_FALSE):
                        carries = ("wrong_type",)
                    if (
                        ckey in ("state", "status", "outcome", "disposition")
                        and val.kind != _SCALAR_STRING
                        and val.kind != _SCALAR_NULL
                    ):
                        carries = ("wrong_type",)
                elif isinstance(val, JArray) and ckey in (
                    "effects", "residualResources", "residual_resources"
                ):
                    raw_value = tuple(
                        (v.value if isinstance(v, JScalar) else None) for v in val.items
                    )
                b.add(
                    object_ref=layer_path,
                    path=path,
                    role=role,
                    raw_type=raw_type,
                    raw_value=raw_value,
                    span=None,
                    issues=carries,
                )
        # Worktree / tree identifiers (tree_id / treeId / worktreeId).
        for tkey, trole in (
            ("tree_id", "command.tree_id"),
            ("treeId", "command.tree_id_camel"),
            ("worktreeId", "command.worktree_id"),
        ):
            for occ, val in find_members(layer, tkey):
                path = layer_path + (tkey,)
                if isinstance(val, JScalar):
                    b.add(
                        object_ref=layer_path,
                        path=path,
                        role=trole,
                        raw_type=_raw_type_of(val),
                        raw_value=val.value,
                        span=None,
                    )
                else:
                    b.add(
                        object_ref=layer_path,
                        path=path,
                        role=trole,
                        raw_type=_raw_type_of(val),
                        raw_value=None,
                        span=None,
                        issues=("wrong_type",),
                    )

    # Four terminal-handle keys: root level may supply positive evidence; the
    # result layer and nested objects are scanned separately for verification.
    def scan_handles(
        container: JObject,
        container_path: tuple[Any, ...],
        positive: bool,
    ) -> None:
        for key in _HANDLE_KEYS:
            for occ, val in find_members(container, key):
                path = container_path + (key,)
                role = f"terminal_handle.{key}"
                if isinstance(val, JScalar) and val.kind == _SCALAR_STRING:
                    b.add(
                        object_ref=container_path,
                        path=path,
                        role=role,
                        raw_type="str",
                        raw_value=val.value,
                        span=None,
                    )
                elif isinstance(val, JObject):
                    b.add(
                        object_ref=container_path,
                        path=path,
                        role=role,
                        raw_type="object",
                        raw_value=None,
                        span=None,
                        issues=("wrong_type",),
                    )
                    scan_handles(val, path, False)
                else:
                    b.add(
                        object_ref=container_path,
                        path=path,
                        role=role,
                        raw_type=_raw_type_of(val),
                        raw_value=val.value if isinstance(val, JScalar) else None,
                        span=None,
                        issues=("wrong_type",),
                    )

    if isinstance(root, JObject):
        scan_handles(root, (), True)
        res_mems = find_members(root, "result")
        for occ, rval in res_mems:
            if isinstance(rval, JObject):
                scan_handles(rval, ("result",), False)

    # Full-tree walk: record empty objects/arrays and emit unclassified leaf
    # declarations so unrecognized members surface as governance gaps.
    covered = {d.path for d in b.decls}

    def walk(node: JValue, path: tuple[Any, ...]) -> None:
        if isinstance(node, JObject):
            if not node.members:
                empties.append(EmptyRecord(path, "empty_object"))
                return
            for key, val in node.members:
                walk(val, path + (key,))
        elif isinstance(node, JArray):
            if not node.items:
                empties.append(EmptyRecord(path, "empty_array"))
                return
            for i, val in enumerate(node.items):
                walk(val, path + (i,))
        else:
            if path not in covered:
                carries: tuple[str, ...] = ()
                if node.kind == _SCALAR_STRING and node.bad_bytes:
                    carries = tuple(
                        f"bad_byte:0x{x[0]:02X}" if x else "bad_byte"
                        for x in node.bad_bytes
                    )
                b.add(
                    object_ref=path[:-1],
                    path=path,
                    role=ROLE_UNCLASSIFIED,
                    raw_type=_raw_type_of(node),
                    raw_value=node.value if node.kind != _SCALAR_NULL else None,
                    span=None,
                    issues=carries,
                )

    if root is not None:
        walk(root, ())

    coverage: list[CoverageEntry | EmptyRecord] = list(empties)
    counted: dict[tuple[str, str], int] = {}
    for d in b.decls:
        counted[(d.group, d.slot)] = counted.get((d.group, d.slot), 0) + 1
    for (group, slot), cnt in sorted(counted.items()):
        coverage.append(CoverageEntry(group, slot, cnt))
    for group in (GROUP_RUN_ID, GROUP_TASK_ID, GROUP_DISPATCH_ID, GROUP_DOMAIN):
        slots = {s for (g, s) in counted if g == group}
        if not slots:
            coverage.append(EmptyRecord((), "zero_hit"))
            break
    return b.decls, coverage


# -- argv extraction (position, repetition, missing option values) -----------


@dataclass(frozen=True)
class _ArgvFlagSpec:
    takes_value: bool
    role: str


_ARGV_COMMANDS: tuple[tuple[tuple[str, ...], str, Mapping[str, _ArgvFlagSpec]], ...] = (
    (("orchestration", "worker-start"), "worker-start", {
        "--environment": _ArgvFlagSpec(True, "argv.environment"),
        "--agent": _ArgvFlagSpec(True, "argv.agent"),
        "--worktree": _ArgvFlagSpec(True, "argv.worktree"),
        "--spec-file": _ArgvFlagSpec(True, "argv.spec_file"),
        "--json": _ArgvFlagSpec(False, "argv.flag"),
    }),
    (("terminal", "create"), "terminal-create", {
        "--environment": _ArgvFlagSpec(True, "argv.terminal_environment"),
        "--worktree": _ArgvFlagSpec(True, "argv.worktree"),
        "--title": _ArgvFlagSpec(True, "argv.title"),
        "--command": _ArgvFlagSpec(True, "argv.command"),
        "--json": _ArgvFlagSpec(False, "argv.flag"),
    }),
    (("worktree", "rm"), "worktree-rm", {
        "--environment": _ArgvFlagSpec(True, "argv.environment"),
        "--worktree": _ArgvFlagSpec(True, "argv.worktree"),
        "--json": _ArgvFlagSpec(False, "argv.flag"),
    }),
    (("worktree", "add"), "git-worktree-add", {
        "--detach": _ArgvFlagSpec(False, "argv.flag"),
        "--no-optional-locks": _ArgvFlagSpec(False, "argv.flag"),
        "-C": _ArgvFlagSpec(True, "argv.option_value"),
    }),
)
#: scp/ssh only record token shapes (option value internals are not interpreted).
_SSH_SCP_FLAGS = {
    "-q": _ArgvFlagSpec(False, "argv.flag"),
    "-o": _ArgvFlagSpec(True, "argv.option_value"),
}


def _match_argv_command(
    tokens: list[str],
) -> tuple[str, Mapping[str, _ArgvFlagSpec], int] | None:
    """Identify a registered command from its argv head.

    Returns ``(command_name, flag_specs, arg_start_index)``, or ``None`` if the
    command is unregistered.
    """
    if not tokens:
        return None
    base = tokens[0].replace("\\", "/").rsplit("/", 1)[-1]
    rest = [t.lower() for t in tokens[1:]]
    if base in ("git", "git.exe"):
        for i, t in enumerate(rest):
            if t == "worktree" and i + 1 < len(rest) and rest[i + 1] in ("add", "rm"):
                for head, name, flags in _ARGV_COMMANDS:
                    if head == ("worktree", rest[i + 1]):
                        return name, flags, i + 2
        return None
    if base in ("scp", "scp.exe"):
        return "scp", _SSH_SCP_FLAGS, 1
    if base in ("ssh", "ssh.exe"):
        return "ssh", _SSH_SCP_FLAGS, 1
    for head, name, flags in _ARGV_COMMANDS:
        if (
            name in ("worker-start", "terminal-create", "worktree-rm")
            and rest[:len(head)] == list(head)
        ):
            return name, flags, len(head)
    return None


def _extract_argv(
    source: Source,
    payload: Sequence[str],
) -> tuple[list[Declaration], list[ParseIssue], list[CoverageEntry | EmptyRecord]]:
    tokens = [str(t) for t in payload]
    b = _DeclBuilder(source)
    issues: list[ParseIssue] = []
    matched = _match_argv_command(tokens)
    if matched is None:
        for i, tok in enumerate(tokens):
            role = "argv.unknown_flag" if tok.startswith("-") else "argv.positional"
            b.add(
                object_ref=("argv",),
                path=("argv", i),
                role=role,
                raw_type="str",
                raw_value=tok,
                span=None,
            )
        coverage: list[CoverageEntry | EmptyRecord] = (
            [EmptyRecord(("argv",), "zero_hit")] if not tokens else []
        )
        return b.decls, issues, coverage
    command, flags, start = matched
    b.add(
        object_ref=("argv",),
        path=("argv", "command"),
        role="argv.flag",
        raw_type="str",
        raw_value=command,
        span=None,
    )
    i = start
    positional_idx = 0
    while i < len(tokens):
        tok = tokens[i]
        path = ("argv", i)
        if tok in flags:
            spec = flags[tok]
            # Declare flag token and option value separately: the value carries
            # the semantic role (for domain/worktree/session comparison) while
            # the flag name records only its syntactic position.
            b.add(
                object_ref=("argv",),
                path=path,
                role="argv.flag",
                raw_type="str",
                raw_value=tok,
                span=None,
            )
            if spec.takes_value:
                if i + 1 < len(tokens):
                    b.add(
                        object_ref=("argv",),
                        path=("argv", i + 1),
                        role=spec.role,
                        raw_type="str",
                        raw_value=tokens[i + 1],
                        span=None,
                    )
                    i += 1
                else:
                    issues.append(
                        ParseIssue("missing_option_value", path, i, f"{tok} without value")
                    )
                    b.add(
                        object_ref=("argv",),
                        path=("argv", i + 1),
                        role=spec.role,
                        raw_type="missing",
                        raw_value=None,
                        span=None,
                        issues=("missing_option_value",),
                    )
        elif tok.startswith("-"):
            b.add(
                object_ref=("argv",),
                path=path,
                role="argv.unknown_flag",
                raw_type="str",
                raw_value=tok,
                span=None,
            )
        else:
            b.add(
                object_ref=("argv",),
                path=path,
                role="argv.positional",
                raw_type="str",
                raw_value=tok,
                span=None,
            )
            positional_idx += 1
        i += 1
    coverage = [CoverageEntry(GROUP_ARGV, s, 1) for s in ("flag",)]
    return b.decls, issues, coverage


# -- evidence_v1 controlled artifact stage graph -----------------------------

EVIDENCE_V1_SLOT_STATES = ("called", "confirmed_not_executed", "not_reached")
#: Required command sequence for the local chain (managed_worker): after local
#: ``git worktree add`` succeeds, ``worker-start`` must be attempted or have a
#: provable construction failure. Both stages enter the plan; early stops are
#: recorded as ``not_reached`` with a gap reason.
EVIDENCE_V1_LOCAL_COMMANDS = ("git-worktree-add", "worker-start")
#: Remote check-phase required commands: two scp transfers (launcher script and
#: check params) followed by ``ssh-check``.
EVIDENCE_V1_REMOTE_CHECK_COMMANDS = ("scp", "scp", "ssh-check")
#: Remote launch-phase base scp count (script, params, prompt) before attachments.
EVIDENCE_V1_REMOTE_BASIC_SCP_COUNT = 3
#: Launcher action tokens following ``/bin/bash <script> <action>`` -> command label.
_EVIDENCE_V1_SSH_ACTIONS = {
    "check": "ssh-check",
    "launch": "ssh-launch",
    "prepare": "ssh-prepare",
}


def evidence_v1_call_command(argv: Any) -> str | None:
    """Derive a planned command label from an emitted call's raw argv.

    Maps argv tokens via command grammar to ``git-worktree-add``,
    ``worker-start``, ``terminal-create``, ``scp``, ``ssh-check``,
    ``ssh-launch``, or ``ssh-prepare`` without trusting self-reported command
    names in ``evidence_v1``. For ``ssh``, the action token following
    ``/bin/bash <script>`` distinguishes check, launch, and prepare. Returns
    ``None`` for unregistered commands.
    """
    tokens = [str(t) for t in argv] if isinstance(argv, (list, tuple)) else []
    matched = _match_argv_command(tokens)
    if matched is None:
        return None
    if matched[0] != "ssh":
        return matched[0]
    if "/bin/bash" in tokens:
        pos = tokens.index("/bin/bash")
        action = tokens[pos + 2] if pos + 2 < len(tokens) else None
        return _EVIDENCE_V1_SSH_ACTIONS.get(action)
    return None


def evidence_v1_required_commands(
    mode: str,
    *,
    launch_outcome: Any = None,
    scp_argvs: Any = None,
    orca_terminal_argv: Any = None,
    attachments: Any = None,
) -> tuple[str, ...] | None:
    """Independently derive the required command sequence from verified mode and registration data.

    Never reads self-reported ``plan`` or ``calls`` from ``evidence_v1``:
    - ``managed_worker`` (local chain): ``git-worktree-add`` -> ``worker-start``.
    - Remote modes (``remote_tmux``, ``remote_nohup``, ``orca_terminal``):
      always require the check sequence (two ``scp`` transfers + ``ssh-check``).
      When the launch phase was built (``scp_argvs`` recorded in launch detail,
      or verified ``launch_outcome == "launched"`` because a successful remote
      launch must pass through the launch phase), also require
      ``3 + len(attachments)`` ``scp`` calls, followed by ``ssh-prepare`` (for
      ``orca_terminal``) or ``ssh-launch``, plus ``terminal-create`` when
      ``orca_terminal_argv`` was constructed. When launch preparation stopped
      early before constructing launch argv, only the check sequence applies.

    Attachment count comes from the top-level registration ``attachments`` list,
    not from self-reported counts inside ``evidence_v1`` or ``launch_detail``.
    Returns ``None`` for unregistered modes so callers reject on missing proof.
    """
    if mode == "managed_worker":
        return EVIDENCE_V1_LOCAL_COMMANDS
    if mode in ("remote_tmux", "remote_nohup", "orca_terminal"):
        n_att = len(attachments) if isinstance(attachments, (list, tuple)) else 0
        required = list(EVIDENCE_V1_REMOTE_CHECK_COMMANDS)
        remote_built = (
            (isinstance(scp_argvs, (list, tuple)) and len(scp_argvs) > 0)
            or launch_outcome == "launched"
        )
        if remote_built:
            required += ["scp"] * (EVIDENCE_V1_REMOTE_BASIC_SCP_COUNT + n_att)
            required.append("ssh-prepare" if mode == "orca_terminal" else "ssh-launch")
            if (
                mode == "orca_terminal"
                and isinstance(orca_terminal_argv, (list, tuple))
                and len(orca_terminal_argv) > 0
            ):
                required.append("terminal-create")
        return tuple(required)
    return None


def _evidence_v1_call_succeeded(call: Mapping) -> bool:
    """Stage success predicate: real exit code 0, transport=='returned', and complete is True.

    Booleans are excluded so ``False`` is never accepted as exit code 0.
    """
    rc = call.get("rc")
    return (
        rc is not None
        and not isinstance(rc, bool)
        and rc == 0
        and call.get("transport") == "returned"
        and call.get("complete") is True
    )


def validate_evidence_v1_graph(
    ev1: Any,
    mode: str,
    launch_detail: Any,
    *,
    launch_outcome: Any = None,
    attachments: Any = None,
) -> list[str]:
    """Validate the ``evidence_v1`` stage graph against independently derived expectations.

    Derives the required command sequence from the verified receipt ``mode``
    (not self-reported ``ev1["mode"]``) and registration-layer inputs
    (``launch_detail``, ``launch_outcome``, ``attachments``), then verifies:
    - Structural scalar gate before any set construction: non-dict entries,
      non-string/empty IDs, unrecognized slot states, and non-list call argvs
      return controlled defect codes instead of raising unhandled exceptions.
    - Plan alignment: planned command labels match the required sequence in
      exact length and order.
    - Call grammar alignment: each call's command derived from its raw argv
      forms a contiguous prefix of the required sequence.
    - Joint stage alignment: for every present stage ``i``, ``calls[i]["id"]``
      matches ``plan[i]["id"]`` (preventing swapped IDs across stages), and the
      planned argv matches the emitted call argv token-for-token.
    - ``stdout_ref`` ordering: non-None integer blob references strictly
      increase with call order (``None`` marks an explicit missing-bytes gap).
    - Slot-to-call binding: ``not_reached`` slots carry no ``call_ref``; active
      slots bind an in-range, unique ``call_ref`` whose call ID and stage index
      match the slot; every call is bound by exactly one slot; a slot cannot
      claim ``confirmed_not_executed`` when its call returned completely.
    - Stage progression: remaining stages may be ``not_reached`` only after the
      first provable failure or block; no call may follow an earlier failure.
    - Launched tail completion: when ``launch_outcome == "launched"``, the
      final required stage must have a call that succeeded.

    Returns an empty list when valid, or a list of stable ASCII defect codes.
    """
    issues: list[str] = []
    if not isinstance(ev1, dict):
        return ["evidence_not_object"]
    plan, slots, calls = ev1.get("plan"), ev1.get("slots"), ev1.get("calls")
    for seq, name in ((plan, "plan"), (slots, "slots"), (calls, "calls")):
        if not isinstance(seq, list):
            issues.append(f"{name}_not_list")
    if issues:
        return issues
    # Scalar gate: reject malformed entries, non-string IDs, unknown slot
    # states, or non-list call argvs up front without partial derivation.
    for p in plan:
        if not isinstance(p, dict):
            issues.append("plan_entry_not_object")
        elif not (isinstance(p.get("id"), str) and p["id"]):
            issues.append("plan_id_not_scalar")
    for s in slots:
        if not isinstance(s, dict):
            issues.append("slot_entry_not_object")
        elif not (isinstance(s.get("id"), str) and s["id"]):
            issues.append("slot_id_not_scalar")
        elif s.get("state") not in EVIDENCE_V1_SLOT_STATES:
            issues.append("slot_state_unrecognized")
    for c in calls:
        if not isinstance(c, dict):
            issues.append("call_entry_not_object")
        else:
            if not (isinstance(c.get("id"), str) and c["id"]):
                issues.append("call_id_not_scalar")
            if not isinstance(c.get("argv"), list):
                issues.append("call_argv_not_list")
    if issues:
        return issues
    detail = launch_detail if isinstance(launch_detail, Mapping) else {}
    required = evidence_v1_required_commands(
        mode,
        launch_outcome=launch_outcome,
        scp_argvs=detail.get("scp_argvs"),
        orca_terminal_argv=detail.get("orca_terminal_argv"),
        attachments=attachments,
    )
    if required is None:
        return ["evidence_mode_unregistered"]
    if ev1.get("mode") != mode:
        issues.append("evidence_mode_mismatch")
    # Plan check: planned commands must match the required sequence in length and order.
    if [str(p.get("command")) for p in plan] != list(required):
        issues.append("stage_graph_plan_mismatch")
    # Call grammar check: emitted calls must form a contiguous prefix of required commands.
    for i, c in enumerate(calls):
        cmd = evidence_v1_call_command(c.get("argv"))
        if i >= len(required) or cmd != required[i]:
            issues.append("stage_graph_call_mismatch")
            break
    # Joint stage alignment: verify calls[i].id == plan[i].id (preventing swapped
    # IDs from masking mismatched artifacts) and token-for-token argv equality.
    for i in range(min(len(calls), len(plan))):
        if calls[i].get("id") != plan[i].get("id"):
            issues.append("stage_graph_call_id_mismatch")
        p_argv = plan[i].get("argv")
        if (
            not isinstance(p_argv, list)
            or [str(t) for t in p_argv] != [str(t) for t in calls[i].get("argv")]
        ):
            issues.append("stage_graph_plan_argv_mismatch")
    # stdout_ref ordering: blobs are attached in call order, so non-None integer
    # references must strictly increase (None marks an explicit missing-bytes gap).
    last_ref = -1
    for c in calls:
        ref = c.get("stdout_ref")
        if isinstance(ref, int) and not isinstance(ref, bool):
            if ref <= last_ref:
                issues.append("call_stdout_ref_out_of_order")
                break
            last_ref = ref
    # Slot-to-call binding: check bounds, target identity, position, and
    # uniqueness; unreached slots must not carry a call_ref.
    slot_by_id = {s["id"]: s for s in slots}
    stage_pos = {p["id"]: i for i, p in enumerate(plan)}
    refs: set[int] = set()
    orphans = set(range(len(calls)))
    for s in slots:
        call_ref = s.get("call_ref")
        if s["state"] == "not_reached":
            if call_ref is not None:
                issues.append("slot_call_ref_present")
            continue
        if not isinstance(call_ref, int) or isinstance(call_ref, bool):
            # Non-integer call_ref defects are rejected by the base validator's
            # slot_call_ref_missing check.
            continue
        if not 0 <= call_ref < len(calls):
            issues.append("call_ref_out_of_range")
            continue
        if call_ref in refs:
            issues.append("call_ref_not_unique")
            continue
        refs.add(call_ref)
        orphans.discard(call_ref)
        if calls[call_ref].get("id") != s["id"]:
            issues.append("call_ref_identity_mismatch")
        # Each slot must bind the call at its own derived stage index so swapped
        # IDs cannot disguise out-of-position references.
        if stage_pos.get(s["id"]) != call_ref:
            issues.append("call_ref_position_mismatch")
        # Cross-check slot state against call transport/complete: a call that
        # returned completely cannot simultaneously claim confirmed_not_executed.
        if (
            s["state"] == "confirmed_not_executed"
            and calls[call_ref].get("transport") == "returned"
            and calls[call_ref].get("complete") is True
        ):
            issues.append("slot_state_call_contradiction")
    if orphans:
        issues.append("call_not_slot_bound")
    # Stage progression: remaining stages may be not_reached only after the
    # first provable failure or block; no call may appear after an earlier failure.
    blocked = False
    for i in range(len(required)):
        slot = slot_by_id.get(plan[i]["id"]) if i < len(plan) else None
        call = calls[i] if i < len(calls) else None
        if call is None:
            if slot is not None and slot["state"] != "not_reached":
                issues.append("stage_graph_call_missing")
            blocked = True
            continue
        if blocked:
            issues.append("stage_graph_succession_violation")
            continue
        if slot is not None and slot["state"] == "not_reached":
            issues.append("stage_graph_slot_not_reached_with_call")
        if not _evidence_v1_call_succeeded(call):
            blocked = True
    # A launched receipt must show a succeeded call for the final required stage.
    if launch_outcome == "launched" and required:
        tail = calls[len(required) - 1] if len(required) - 1 < len(calls) else None
        if tail is None or not _evidence_v1_call_succeeded(tail):
            issues.append("stage_graph_launched_tail_missing")
    return issues


# -- Marker stream extraction (full-line grammar; corrupt lines preserved) ---

_MARKER_SESSION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_MARKER_PID_RE = re.compile(r"[0-9]+")
_MARKER_CHECK_LINE = "COORDKIT_CHECK clear"
_MARKER_PREPARED_LINE = "COORDKIT_PREPARED mode=orca_terminal"
_MARKER_LAUNCHED_PREFIX = "COORDKIT_LAUNCHED "


def _classify_marker_line(line_text: str) -> tuple[list[tuple[str, str, Any, str]], list[str]]:
    """Classify one marker-stream line under full-line grammar.

    Returns ``([(role, slot_detail, value, raw_type), ...], [issue_code, ...])``.
    """
    out: list[tuple[str, str, Any, str]] = []
    issues: list[str] = []
    stripped = line_text
    if stripped.startswith("COORDKIT_REMOTE"):
        return [("marker_remote", "remote", stripped, "str")], []
    if stripped == _MARKER_CHECK_LINE:
        return [(MARKER_CHECK, "action=clear", "clear", "str")], []
    if stripped == _MARKER_PREPARED_LINE:
        return [(MARKER_PREPARED, "mode=orca_terminal", "orca_terminal", "str")], []
    if stripped.startswith("COORDKIT_CHECK") or stripped.startswith("COORDKIT_PREPARED"):
        return [(MARKER_CORRUPT, "prefix_mismatch", stripped, "str")], ["marker_corrupt"]
    if stripped.startswith("COORDKIT_LAUNCHED"):
        if not stripped.startswith(_MARKER_LAUNCHED_PREFIX):
            # Glued prefix (e.g. COORDKIT_LAUNCHEDmode=...): malformed marker, never truncate.
            return [(MARKER_CORRUPT, "glued_prefix", stripped, "str")], ["marker_corrupt"]
        if stripped != "COORDKIT_LAUNCHED":
            fields = stripped[len("COORDKIT_LAUNCHED"):].strip("\x00").split(" ")
        else:
            fields = []
        fields = [f for f in fields if f != ""]
        # Grammar: mode=<tok> [session=<tok>] or mode=<tok> [pid=<digits>];
        # extra, glued, or missing fields classify as marker_corrupt.
        if len(fields) not in (1, 2) or not fields or not fields[0].startswith("mode="):
            return [(MARKER_CORRUPT, "grammar", stripped, "str")], ["marker_corrupt"]
        mode = fields[0][len("mode="):]
        if not mode:
            return [(MARKER_CORRUPT, "grammar", stripped, "str")], ["marker_corrupt"]
        out.append(("marker.mode", f"mode={mode}", mode, "str"))
        session_val: Any = None
        pid_val: Any = None
        if len(fields) == 2:
            f2 = fields[1]
            if f2.startswith("session="):
                session_val = f2[len("session="):]
                if not _MARKER_SESSION_RE.fullmatch(session_val):
                    return [(MARKER_CORRUPT, "session_grammar", stripped, "str")], [
                        "marker_corrupt"
                    ]
                out.append(("marker.session", f"session={session_val}", session_val, "str"))
            elif f2.startswith("pid="):
                pid_txt = f2[len("pid="):]
                if not _MARKER_PID_RE.fullmatch(pid_txt) or (
                    pid_txt and pid_txt[0] == "0" and len(pid_txt) > 1 and pid_txt != "0"
                ):
                    # Accept only complete positive decimal PIDs; reject trailing
                    # junk, decimals, negative values, or glued tokens without truncation.
                    return [(MARKER_CORRUPT, "pid_grammar", stripped, "str")], ["marker_corrupt"]
                pid_val = pid_txt
                out.append(("marker.pid", f"pid={pid_txt}", pid_txt, "str"))
            else:
                return [(MARKER_CORRUPT, "grammar", stripped, "str")], ["marker_corrupt"]
        if mode == "remote_tmux" and pid_val is not None:
            return [(MARKER_CORRUPT, "mode_field_mismatch", stripped, "str")], ["marker_corrupt"]
        if mode == "remote_nohup" and session_val is not None:
            return [(MARKER_CORRUPT, "mode_field_mismatch", stripped, "str")], ["marker_corrupt"]
        if mode not in ("remote_tmux", "remote_nohup"):
            return [(MARKER_CORRUPT, "mode_unknown", stripped, "str")], ["marker_corrupt"]
        out.insert(0, (MARKER_LAUNCHED, "launched", mode, "str"))
        return out, issues
    return [(LOG_LINE, "log", stripped, "str")], []


def _extract_marker_stream(
    source: Source,
    payload: bytes | str,
) -> tuple[list[Declaration], list[ParseIssue], list[CoverageEntry | EmptyRecord]]:
    if isinstance(payload, str):
        raw = payload.encode("utf-8", errors="surrogateescape")
        text = payload
    else:
        raw = payload
        text = raw.decode("utf-8", errors="surrogateescape")
    b = _DeclBuilder(source)
    issues: list[ParseIssue] = []
    lines: list[tuple[str, bool]] = []
    start = 0
    while start <= len(text):
        nl = text.find("\n", start)
        if nl == -1:
            if start < len(text):
                lines.append((text[start:], False))
            break
        lines.append((text[start:nl], True))
        start = nl + 1
    if not lines and not text:
        issues.append(ParseIssue("empty_stream", ("line", 0), 0, "zero bytes"))
    offset = 0
    for idx, (line_text, terminated) in enumerate(lines):
        carries: tuple[str, ...] = ()
        if not terminated:
            issues.append(ParseIssue("unterminated_tail", ("line", idx), offset, "no trailing LF"))
            carries = ("unterminated_tail",)
        decls, line_issues = _classify_marker_line(line_text)
        for role, slot_detail, value, raw_type in decls:
            b.add(
                object_ref=("line",),
                path=("line", idx),
                role=role,
                raw_type=raw_type,
                raw_value=value,
                span=(offset, offset + len(line_text)),
                issues=carries + tuple(line_issues),
            )
        for code in line_issues:
            if code == "marker_corrupt":
                issues.append(ParseIssue("marker_corrupt", ("line", idx), offset, line_text[:120]))
        offset += len(line_text) + (1 if terminated else 0)
    counts: dict[str, int] = {}
    for d in b.decls:
        counts[d.role] = counts.get(d.role, 0) + 1
    coverage: list[CoverageEntry | EmptyRecord] = [
        CoverageEntry(GROUP_MARKER, role, cnt) for role, cnt in sorted(counts.items())
    ]
    if not b.decls and not lines:
        coverage.append(EmptyRecord(("line",), "empty_stream"))
    return b.decls, issues, coverage


# -- Database row and live probe reading extraction --------------------------

_DB_COLUMN_ROLES: Mapping[str, str] = {
    "id": "db.id", "op_id": "db.op_id", "line_id": "db.line_id", "round_no": "db.round_no",
    "attempt": "db.attempt", "dispatch_id": "db.dispatch_id", "run_id": "db.run_id",
    "task_id": "db.task_id", "path_raw": "db.path_raw", "path_norm": "db.path_norm",
    "host": "db.host", "environment": "db.environment", "worktree": "db.worktree",
    "cwd": "db.cwd", "handle": "db.handle", "session": "db.session", "pid": "db.pid",
    "generation": "db.generation", "state": "db.state", "status": "db.status",
    "liveness": "db.liveness", "removed_at": "db.removed_at", "release_state": "db.release_state",
    "terminal_state": "db.terminal_state",
}


def _extract_row(
    source: Source,
    payload: Mapping[str, Any],
) -> tuple[list[Declaration], list[ParseIssue], list[CoverageEntry | EmptyRecord]]:
    b = _DeclBuilder(source)
    issues: list[ParseIssue] = []
    for key in payload:
        role = _DB_COLUMN_ROLES.get(str(key))
        val = payload[key]
        path = ("row", str(key))
        if role is None:
            b.add(
                object_ref=("row",),
                path=path,
                role=ROLE_UNCLASSIFIED,
                raw_type=type(val).__name__,
                raw_value=val,
                span=None,
            )
            continue
        raw_type = "null" if val is None else type(val).__name__
        carries: tuple[str, ...] = ()
        if isinstance(val, (dict, list)):
            carries = ("wrong_type",)
        b.add(
            object_ref=("row",),
            path=path,
            role=role,
            raw_type=raw_type,
            raw_value=val,
            span=None,
            issues=carries,
        )
    if not payload:
        issues.append(ParseIssue("zero_hit", ("row",), -1, "empty row mapping"))
    coverage: list[CoverageEntry | EmptyRecord] = [
        CoverageEntry(spec.group, spec.slot, 1)
        for spec in (
            ROLE_REGISTRY.get(_DB_COLUMN_ROLES[k]) for k in payload if k in _DB_COLUMN_ROLES
        )
        if spec
    ]
    return b.decls, issues, coverage


_LIVE_COLUMN_ROLES: Mapping[str, str] = {
    "session_name": "live.session_name",
    "pane_start_command": "live.pane_start",
    "pid_alive": "live.pid_alive",
    "terminal_state": "live.terminal_state",
}


def _extract_live(
    source: Source,
    payload: Any,
) -> tuple[list[Declaration], list[ParseIssue], list[CoverageEntry | EmptyRecord]]:
    if isinstance(payload, Mapping):
        b = _DeclBuilder(source)
        for key in payload:
            role = _LIVE_COLUMN_ROLES.get(str(key), ROLE_UNCLASSIFIED)
            val = payload[key]
            b.add(
                object_ref=("live",),
                path=("live", str(key)),
                role=role,
                raw_type="null" if val is None else type(val).__name__,
                raw_value=val,
                span=None,
            )
        coverage: list[CoverageEntry | EmptyRecord] = [
            CoverageEntry(GROUP_LIVE, s, 1)
            for (g, s) in {
                (ROLE_REGISTRY[r].group, ROLE_REGISTRY[r].slot)
                for r in (_LIVE_COLUMN_ROLES[k] for k in payload if k in _LIVE_COLUMN_ROLES)
            }
        ]
        return b.decls, [], coverage
    return _extract_marker_stream(source, payload)


# -- Public pure entry points (extract / collect) ----------------------------


def extract(source: Source, payload: Any) -> Observation:
    """Extract a declaration-preserving Observation from any of the five protocols.

    Never chooses a primary value, filters by target, or decides governance actions.
    """
    if source.protocol not in PROTOCOLS:
        raise ValueError(f"unregistered protocol: {source.protocol!r}")
    declarations: list[Declaration] = []
    issues: list[ParseIssue] = []
    coverage: list[CoverageEntry | EmptyRecord] = []
    tree: JValue | None = None
    raw_bytes: bytes | None = None
    digest: str | None = None
    node_count = 0

    if source.protocol == PROTOCOL_JSON:
        text, raw, dec_issues = _decode_payload(payload)
        issues.extend(dec_issues)
        parse_issues: list[ParseIssue] = []
        if raw is not None:
            raw_bytes = raw
            digest = hashlib.sha256(raw).hexdigest()
            tree, parse_issues = _parse_json(text, source.completeness)
        elif isinstance(payload, (Mapping, list, tuple)):
            tree = _tree_from_decoded(payload)
        else:
            tree = None
            parse_issues.append(ParseIssue("syntax", (), 0, "decoded stand-in of scalar"))
        if isinstance(payload, (bytes, bytearray)) and tree is not None:
            # Duplicate-key detection (same parent, same key > 1 occurrence): only
            # raw byte payloads can attest to duplicate keys; stand-ins cannot.
            def dup_scan(node: JValue, path: tuple[Any, ...]) -> None:
                if isinstance(node, JObject):
                    seen: dict[str, int] = {}
                    for k, _ in node.members:
                        seen[k] = seen.get(k, 0) + 1
                    for k, cnt in seen.items():
                        if cnt > 1:
                            parse_issues.append(
                                ParseIssue("duplicate_key", path + (k,), -1, f"{cnt} occurrences")
                            )
                    for k, v in node.members:
                        dup_scan(v, path + (k,))
                elif isinstance(node, JArray):
                    for i, v in enumerate(node.items):
                        dup_scan(v, path + (i,))

            dup_scan(tree, ())
        if tree is not None:
            node_count = _count_nodes(tree)
            scan_decls, scan_cov = _scan_json(source, tree, parse_issues)
            declarations.extend(scan_decls)
            coverage.extend(scan_cov)
        issues.extend(parse_issues)
        if (
            source.completeness == COMPLETENESS_TRUNCATED
            and not any(i.code == "truncated" for i in issues)
        ):
            issues.append(ParseIssue("truncated", (), -1, "source flagged truncated"))
    elif source.protocol == PROTOCOL_ARGV:
        if isinstance(payload, (bytes, bytearray, str)):
            raise TypeError("argv payload must be a sequence of option strings")
        declarations, argv_issues, coverage = _extract_argv(source, payload)
        issues.extend(argv_issues)
    elif source.protocol == PROTOCOL_MARKER_STREAM:
        if not isinstance(payload, (bytes, bytearray, str)):
            raise TypeError("marker_stream payload must be bytes or str")
        raw_bytes = (
            payload
            if isinstance(payload, bytes)
            else payload.encode("utf-8", errors="surrogateescape")
        )
        digest = hashlib.sha256(raw_bytes).hexdigest()
        declarations, stream_issues, coverage = _extract_marker_stream(source, payload)
        issues.extend(stream_issues)
        if source.completeness == COMPLETENESS_TRUNCATED:
            issues.append(ParseIssue("truncated", (), -1, "source flagged truncated"))
    elif source.protocol == PROTOCOL_DB_ROW:
        if not isinstance(payload, Mapping):
            raise TypeError("db_row payload must be a Mapping")
        declarations, row_issues, coverage = _extract_row(source, payload)
        issues.extend(row_issues)
    else:  # PROTOCOL_LIVE_READ
        declarations, live_issues, coverage = _extract_live(source, payload)
        issues.extend(live_issues)

    return Observation(
        source=source,
        tree=tree,
        raw_bytes=raw_bytes,
        raw_digest=digest,
        node_count=node_count,
        declarations=tuple(declarations),
        parse_issues=tuple(issues),
        coverage=tuple(coverage),
    )


def collect(observations: Sequence[Observation]) -> Evidence:
    """Aggregate Observations into an Evidence index using multi-value tuples.

    Never collapses declarations via ``dict.update``, ``or``, first-non-empty,
    or ``set`` deduplication.
    """
    obs_tuple = tuple(observations)
    decls: tuple[Declaration, ...] = tuple(d for o in obs_tuple for d in o.declarations)
    by_source: dict[tuple, list[Observation]] = {}
    by_role_slot: dict[tuple, list[Declaration]] = {}
    by_subject_hint: dict[str, list[Declaration]] = {}
    for o in obs_tuple:
        by_source.setdefault(o.source.key(), []).append(o)
    for d in decls:
        by_role_slot.setdefault((d.group, d.role, d.slot), []).append(d)
        by_subject_hint.setdefault(d.group, []).append(d)
    return Evidence(
        observations=obs_tuple,
        declarations=decls,
        by_source={k: tuple(v) for k, v in by_source.items()},
        by_role_slot={k: tuple(v) for k, v in by_role_slot.items()},
        by_subject_hint={k: tuple(v) for k, v in by_subject_hint.items()},
    )
