# SPDX-License-Identifier: Apache-2.0
"""Line lifecycle: open, list, set-status, close (v1 manual runtime).

Behavior extracted (semantics, not text) from the mature private
engine's line management and adapted to the esivo v1 scope:

* ``open_line``: one controlled creation path for a line row. The
  line id is a lowercase slug (``^[a-z0-9][a-z0-9-]*$``), the kind is
  a closed set (impl | spec | review | migration | plan), duplicate
  ids refuse with ``E-LINE-EXISTS``, an optional baseline SHA must be
  40 lowercase hex. New lines start in ``prep`` with ``cr_count`` 0
  and an audit event row.
* ``set_line_status``: the single legal prep -> in_flight move;
  every other transition refuses with its own code.
* ``close_line``: in_flight -> closed with evidence - the verdict
  original document is verified byte-for-byte (shared logic with the
  gate precheck) and the reviewed SHA must be an ancestor of the
  default branch HEAD in this repository (``git merge-base
  --is-ancestor``, local read-only probe, GIT_TERMINAL_PROMPT=0).
  On success the row pins ``closed_at`` and the SHA-256 digest of
  the verdict file bytes.

Dropped from the reference for v1 (private-only concepts): the
multi-step closure playbook (checklist triggers), review rounds and
harvest gating, PR/merge pinning columns, parent lines, branch-name
policy validation, and lease-gated writes. The status set narrows to
prep | in_flight | closed; the reference's review/merged/closing/
abandoned states have no v1 writer. The full deferral list is
recorded in the delivery commit message.

Ledger-local behavior: refusals write nothing; success paths write
the line row/state plus an audit event. All git usage is local
metadata reads; no network operation is reachable from here.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from esivo.errors import EsivoError
from esivo.gates.precheck import (
    GateWriteDomainError,
    check_write_domain,
    parse_original_document_bytes,
)
from esivo.workspace.binding import Binding, is_safe_branch_name
from esivo.workspace.identity import (
    is_ancestor,
    local_object_map,
    resolve_checkout,
    resolve_local_branch,
    resolve_origin,
)

LINE_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]*$")
LINE_KINDS = ("impl", "spec", "review", "migration", "plan")
LINE_STATUSES = ("prep", "in_flight", "closed")
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_EVENT_ACTOR = "esivo-cli"


class LineError(EsivoError):
    """Base for line lifecycle failures; concrete errors carry codes."""


class LineExistsError(LineError):
    """A line with this id already exists (E-LINE-EXISTS)."""

    code = "E-LINE-EXISTS"


class LineNotFoundError(LineError):
    """No line row for this id (E-LINE-NOT-FOUND)."""

    code = "E-LINE-NOT-FOUND"


class LineAlreadyClosedError(LineError):
    """The line is already closed; no further transitions
    (E-LINE-ALREADY-CLOSED)."""

    code = "E-LINE-ALREADY-CLOSED"


class LineNotInFlightError(LineError):
    """Close attempted on a line still in prep (E-LINE-NOT-IN-FLIGHT).

    The legal path to closed runs through in_flight
    (``esivo line set-status``).
    """

    code = "E-LINE-NOT-IN-FLIGHT"


class LineStateError(LineError):
    """The requested transition does not apply to the current state
    (E-LINE-STATE), e.g. moving in_flight -> in_flight."""

    code = "E-LINE-STATE"


class LineInvalidIdError(LineError):
    """Line id violates the slug grammar (E-LINE-INVALID-ID)."""

    code = "E-LINE-INVALID-ID"


class LineInvalidShaError(LineError):
    """Baseline SHA is not 40 lowercase hex characters
    (E-LINE-INVALID-SHA)."""

    code = "E-LINE-INVALID-SHA"


class LineMergeEvidenceError(LineError):
    """The verdict's reviewed SHA is not an ancestor of the default
    branch HEAD in this repository (E-LINE-MERGE-EVIDENCE)."""

    code = "E-LINE-MERGE-EVIDENCE"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime(_TIME_FORMAT)


def _fetch_line(conn: sqlite3.Connection, line_id: str) -> Optional[dict]:
    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    row = cursor.execute(
        "SELECT * FROM lines WHERE name = ?", (line_id,)).fetchone()
    if row is None:
        return None
    return {key: row[key] for key in row.keys()}


def _record_event(
    conn: sqlite3.Connection,
    now: str,
    kind: str,
    line_id: str,
    detail: dict,
) -> None:
    conn.execute(
        "INSERT INTO events (ts, actor, kind, severity, subject, "
        "detail_json) VALUES (?, ?, ?, 'info', ?, ?)",
        (now, _EVENT_ACTOR, kind, line_id,
         json.dumps(detail, sort_keys=True)),
    )


def open_line(
    conn: sqlite3.Connection,
    *,
    line_id: str,
    kind: str,
    title: Optional[str] = None,
    branch: Optional[str] = None,
    baseline_sha: Optional[str] = None,
) -> dict:
    """Create the line row; refuse duplicates and malformed facts.

    Validations (adapted from the reference engine): id slug grammar
    (``E-LINE-INVALID-ID``), baseline SHA 40 lowercase hex
    (``E-LINE-INVALID-SHA``), duplicate id (``E-LINE-EXISTS``). The
    kind closed set is enforced by the schema CHECK and by the CLI
    choices. New lines start in ``prep`` with ``cr_count`` 0.
    """
    line_id = (line_id or "").strip()
    if not LINE_ID_PATTERN.fullmatch(line_id):
        raise LineInvalidIdError(
            f"line id must match {LINE_ID_PATTERN.pattern!r}: "
            f"{line_id!r}")
    if kind not in LINE_KINDS:
        raise LineError(
            f"kind must be one of {LINE_KINDS}: {kind!r}")
    if baseline_sha is not None:
        baseline_sha = baseline_sha.strip()
        if not re.fullmatch(r"[0-9a-f]{40}", baseline_sha):
            raise LineInvalidShaError(
                f"baseline SHA must be 40 lowercase hex characters: "
                f"{baseline_sha!r}")
    clean_title = title.strip() if title else None
    if clean_title is not None and not clean_title:
        clean_title = None
    now = _utc_now()
    conn.execute("BEGIN IMMEDIATE")
    try:
        if _fetch_line(conn, line_id) is not None:
            conn.commit()
            raise LineExistsError(
                f"line already exists: {line_id!r}")
        conn.execute(
            "INSERT INTO lines (name, kind, status, branch, "
            "baseline_sha, title, cr_count, opened_at) "
            "VALUES (?, ?, 'prep', ?, ?, ?, 0, ?)",
            (line_id, kind, branch, baseline_sha, clean_title, now),
        )
        _record_event(conn, now, "line_opened", line_id, {
            "line_id": line_id,
            "kind": kind,
            "status": "prep",
            "title": clean_title,
            "branch": branch,
            "baseline_sha": baseline_sha,
            "opened_at": now,
        })
        conn.commit()
    except sqlite3.IntegrityError as exc:
        # UNIQUE(name) backs the duplicate refusal under concurrency.
        conn.rollback()
        raise LineExistsError(
            f"line already exists: {line_id!r}") from exc
    except BaseException:
        conn.rollback()
        raise
    row = _fetch_line(conn, line_id)
    assert row is not None  # noqa: S101 - inserted in this transaction
    return row


def get_line(conn: sqlite3.Connection, line_id: str) -> dict:
    """Return the line row; raise ``E-LINE-NOT-FOUND`` when absent."""
    row = _fetch_line(conn, line_id)
    if row is None:
        raise LineNotFoundError(f"no such line: {line_id!r}")
    return row


def list_lines(
    conn: sqlite3.Connection,
    status: Optional[str] = None,
) -> list[dict]:
    """Return line rows (oldest first), optionally by status."""
    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    if status is not None:
        if status not in LINE_STATUSES:
            raise LineError(
                f"status filter must be one of {LINE_STATUSES}: "
                f"{status!r}")
        rows = cursor.execute(
            "SELECT * FROM lines WHERE status = ? ORDER BY id",
            (status,)).fetchall()
    else:
        rows = cursor.execute(
            "SELECT * FROM lines ORDER BY id").fetchall()
    return [{key: row[key] for key in row.keys()} for row in rows]


def set_line_status(
    conn: sqlite3.Connection,
    line_id: str,
    new_status: str = "in_flight",
) -> dict:
    """Apply the one legal prep -> in_flight transition.

    Refusals: unknown line (``E-LINE-NOT-FOUND``), closed line
    (``E-LINE-ALREADY-CLOSED``), in_flight -> in_flight
    (``E-LINE-STATE``), and any non-legal target status at the entry
    guard: ``prep`` (a line never goes back to prep) and ``closed``
    (closing requires the verdict + merge evidence path via
    ``close_line``, not set-status) both refuse ``E-LINE-STATE``
    before any ledger access.
    """
    if new_status == "prep":
        raise LineStateError(
            "lines never return to prep; set-status target must be "
            "'in_flight'")
    if new_status == "closed":
        raise LineStateError(
            "set-status cannot close a line; use 'esivo line close' "
            "(verdict + merge evidence)")
    if new_status not in LINE_STATUSES:
        raise LineError(
            f"set-status target must be one of "
            f"{tuple(s for s in LINE_STATUSES if s != 'prep')}: "
            f"{new_status!r}")
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _fetch_line(conn, line_id)
        if row is None:
            conn.commit()
            raise LineNotFoundError(f"no such line: {line_id!r}")
        current = row["status"]
        if current == "closed":
            conn.commit()
            raise LineAlreadyClosedError(
                f"line {line_id!r} is closed; no further transitions")
        if current == new_status:
            conn.commit()
            raise LineStateError(
                f"line {line_id!r} is already in_flight")
        now = _utc_now()
        conn.execute(
            "UPDATE lines SET status = ? WHERE name = ?",
            (new_status, line_id),
        )
        _record_event(conn, now, "line_status_set", line_id, {
            "line_id": line_id,
            "from": current,
            "to": new_status,
            "set_at": now,
        })
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return _fetch_line(conn, line_id)


def close_line(
    conn: sqlite3.Connection,
    *,
    line_id: str,
    verdict_path: os.PathLike | str,
    binding: Binding,
    work_dir: os.PathLike | str,
) -> dict:
    """Close an in_flight line with verdict + merge evidence.

    Check order (deterministic refusal codes):
    1. unknown line                -> ``E-LINE-NOT-FOUND``
    2. already closed              -> ``E-LINE-ALREADY-CLOSED``
    3. still in prep               -> ``E-LINE-NOT-IN-FLIGHT``
    4. verdict original document   -> ``E-VERDICT-MISMATCH``
       (byte-for-byte, shared with the gate precheck). An unreadable
       verdict file deliberately maps to the generic ``E-ESIVO``
       here - an intentional divergence from the gate precheck,
       which maps unreadable evidence to ``E-VERDICT-MISMATCH``:
       for a line close, missing evidence is an operational failure
       (nothing was reviewed), while the precheck treats it as a
       failed evidence check.
    5. write domain                -> ``E-GATE-WRITEDOMAIN``
       (the close is scoped to the bound project checkout; the
       ancestry probe must run in the repository the binding names,
       reusing the precheck's ``check_write_domain``)
    6. merge evidence              -> ``E-LINE-MERGE-EVIDENCE``, fully
       hardened against the four spoofing vectors (probe order below
       mirrors the implementation exactly):
       a. the binding's branch value must pass the strict branch
          literal grammar (no ``@``/braces - reflog expressions like
          ``main@{1}`` cannot enter);
       b. ONE enumeration of the LOCAL object store
          (``cat-file --batch-all-objects --batch-check``) is taken
          FIRST (zero fetch machinery, before any git call that
          could trigger a lazy fetch); the reviewed SHA AND the
          branch head are both looked up in this single enumeration;
          a partial clone missing either object refuses HERE without
          any fetch and without any pack/promisor side files (plain
          ``cat-file -e``/-t would be useless here: in a promisor
          repo it claims a promised-but-missing object "exists", and
          its lazy-fetch attempt writes partialclonefilter into the
          repo config);
       c. the reviewed SHA's object type must be ``commit`` in that
          enumeration (annotated tag objects refuse);
       d. the branch is then resolved through a SINGLE ``git
          for-each-ref`` capture of ``refs/heads/<branch>`` (exact
          namespace and exact-case refname: tags cannot shadow it,
          symbolic refs refuse, a missing branch refuses instead of
          falling back to another namespace; the captured object id
          is the only handle used afterwards - no re-resolution by
          name), and the captured head's type is verified against
          the same enumeration (must be ``commit``);
       e. the ancestry itself runs with fixed object ids under
          ``--no-replace-objects`` (git replacement grafts cannot
          rewrite what the probe observes).

    On success the row pins ``closed_at`` and ``verdict_digest``
    (SHA-256 of the verdict file bytes) and a ``line_closed`` audit
    event is written; the receipt dict is returned.
    """
    # Validation phase: pure reads (the write phase below re-checks
    # the state inside its transaction, so there is no TOCTOU hole).
    row = _fetch_line(conn, line_id)
    if row is None:
        raise LineNotFoundError(f"no such line: {line_id!r}")
    if row["status"] == "closed":
        raise LineAlreadyClosedError(
            f"line {line_id!r} is already closed")
    if row["status"] != "in_flight":
        raise LineNotInFlightError(
            f"line {line_id!r} is {row['status']!r}; only in_flight "
            "lines can close (set-status in_flight first)")

    verdict_file = Path(verdict_path)
    try:
        verdict_bytes = verdict_file.read_bytes()
    except OSError as exc:
        raise EsivoError(
            f"verdict file unreadable: {verdict_file} ({exc})") from exc
    # Single read: the digest and the original-document parse share
    # these exact bytes (no double-read TOCTOU window).
    verdict_digest = hashlib.sha256(verdict_bytes).hexdigest()
    parsed = parse_original_document_bytes(verdict_bytes, str(verdict_file))
    reviewed_sha = parsed["reviewed_sha"]

    # --- merge evidence (spoof-proof chain) ----------------------------
    # Ordering rule (B2): the ZERO-fetch enumeration of the local
    # object store runs FIRST; every later call either only looks up
    # this map or runs with GIT_NO_LAZY_FETCH=1 (and grafts/
    # replacements neutralized), so no probe on the refusal path can
    # trigger a lazy fetch or write side files.
    default_branch = binding.default_branch
    checkout = resolve_checkout(work_dir)
    origin = resolve_origin(work_dir)
    domain_conflict, domain_evidence = check_write_domain(
        binding, checkout, origin)
    if domain_conflict:
        raise GateWriteDomainError(
            "line close is scoped to the bound project checkout: "
            f"identity_ok={domain_evidence['identity_ok']} "
            f"slug_ok={domain_evidence['slug_ok']}")
    if not is_safe_branch_name(default_branch):
        raise LineMergeEvidenceError(
            f"binding default branch {default_branch!r} is not a safe "
            "branch literal; refusing to resolve it")
    obj_map = local_object_map(work_dir)
    # Existence + type in one fetch-free enumeration: a missing
    # object (fabricated SHA, or a partial clone that never received
    # it) yields None and refuses HERE - no lazy fetch, no writes.
    reviewed_type = obj_map.get(reviewed_sha)
    if reviewed_type is None:
        raise LineMergeEvidenceError(
            f"reviewed SHA {reviewed_sha} does not exist (or is "
            "unreadable) in this repository; refusing without any "
            "lazy fetch")
    if reviewed_type != "commit":
        raise LineMergeEvidenceError(
            f"reviewed SHA {reviewed_sha} is a "
            f"{reviewed_type} object, not a commit; merge evidence "
            "must reference a commit")
    branch_sha = resolve_local_branch(work_dir, default_branch)
    if branch_sha is None:
        raise LineMergeEvidenceError(
            f"local branch {default_branch!r} does not exist as a "
            "direct ref under refs/heads in this repository; merge "
            "evidence cannot be verified (no fallback to tags, "
            "symbolic refs, or other namespaces)")
    branch_type = obj_map.get(branch_sha)
    if branch_type is None:
        raise LineMergeEvidenceError(
            f"branch head {branch_sha} does not exist (or is "
            "unreadable) in this repository; refusing without any "
            "lazy fetch")
    if branch_type != "commit":
        raise LineMergeEvidenceError(
            f"branch head {branch_sha} is a {branch_type} object, "
            "not a commit")
    if not is_ancestor(work_dir, reviewed_sha, branch_sha):
        raise LineMergeEvidenceError(
            f"reviewed SHA {reviewed_sha} is not an ancestor of "
            f"refs/heads/{default_branch} HEAD in this repository; "
            "merge evidence missing")

    now = _utc_now()
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _fetch_line(conn, line_id)
        if row is None:
            conn.commit()
            raise LineNotFoundError(f"no such line: {line_id!r}")
        if row["status"] == "closed":
            conn.commit()
            raise LineAlreadyClosedError(
                f"line {line_id!r} is already closed")
        if row["status"] != "in_flight":
            conn.commit()
            raise LineNotInFlightError(
                f"line {line_id!r} is {row['status']!r}; only in_flight "
                "lines can close")
        conn.execute(
            "UPDATE lines SET status = 'closed', closed_at = ?, "
            "verdict_digest = ? WHERE name = ?",
            (now, verdict_digest, line_id),
        )
        _record_event(conn, now, "line_closed", line_id, {
            "line_id": line_id,
            "closed_at": now,
            "verdict_digest": verdict_digest,
            "reviewed_sha": reviewed_sha,
            "default_branch": default_branch,
        })
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return {
        "line": line_id,
        "status": "closed",
        "closed_at": now,
        "verdict_digest": verdict_digest,
        "reviewed_sha": reviewed_sha,
        "default_branch": default_branch,
        "merge_evidence": f"ancestor-of-{default_branch}-HEAD",
        "kind": row["kind"],
    }
