# SPDX-License-Identifier: Apache-2.0
"""Controlled PR precheck (spec S4): the gate that pushes nothing.

The precheck validates one candidate change against the trusted
project binding and the engine lease, then ends at precheck-OK with a
receipt dict. It performs NO network operation and NO push of any
kind: there is no socket usage anywhere in this module or in anything
it calls (the only subprocesses are local git metadata reads through
:mod:`esivo.workspace.identity`, and no fetch/push/ls-remote is ever
invoked). The ``--remote`` refusal path exists precisely so that a
real-network push/PR request is refused *before any outbound attempt
could even be imagined*; the refusal is decided from in-memory state.

Checks, in evaluation order (spec S4.1/S4.2):
1. binding present        -> ``E-NOT-BOUND`` when the store is empty
2. simulated guard        -> ``E-SIMULATED-REQUIRED`` (S4.3 a/b below)
3. verdict-file-original-document -> ``E-VERDICT-MISMATCH``
4. branch/base sane       -> ``E-GATE-BRANCH`` (exists, not default)
5. write-domain           -> ``E-GATE-WRITEDOMAIN`` (repo == binding)
6. lease valid            -> ``E-LEASE-EXPIRED`` / ``E-LEASE-HELD``

Unreadable verdict files map to ``E-VERDICT-MISMATCH`` here; ``esivo
line close`` deliberately maps them to the generic ``E-ESIVO``
instead (for a line close, missing evidence is an operational
failure, not a failed evidence check). The divergence is intentional
and documented on both sides.

Original-document mapping: the verdict file IS the original document
of this gate. It is verified byte-for-byte as received - the first
physical line must be exactly ``REVIEWED_SHA: <sha>`` (no leading or
trailing whitespace on the line) and the last physical line exactly
``VERDICT: APPROVED``; only CR/LF newline handling is tolerated. The
reviewed SHA must equal the candidate ``--sha`` character for
character. The receipt names this check
``verdict-file-original-document`` so reviewers can map it to the
original-document verification requirement.

Real-network refusal (S4.3): when ``--remote`` names a real-network
URL, the engine must run in simulated mode or refuse:
(a) a real-network target with *no trusted binding* -> refuse;
(b) a trusted binding *without the simulated flag* -> refuse.
In both sub-cases the run is labeled simulated and refused before any
outbound attempt (see the no-socket note above). A local target
(plain path / ``file://`` / loopback host) is simulated by nature and
needs no flag.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from esivo.errors import EsivoError
from esivo.gates import lease as lease_mod
from esivo.ledger import db as ledger_db
from esivo.workspace.binding import Binding, NotBoundError, load_binding
from esivo.workspace.identity import (
    CheckoutIdentity,
    OriginIdentity,
    branch_exists,
    classify_origin,
    git_object_type,
    is_ancestor,
    resolve_checkout,
    resolve_local_branch,
    resolve_origin,
    repo_slug,
)

VERDICT_SHA_PREFIX = "REVIEWED_SHA: "
VERDICT_LINE_APPROVED = "VERDICT: APPROVED"


class VerdictMismatchError(EsivoError):
    """The verdict file does not match the candidate (E-VERDICT-MISMATCH).

    Covers: missing/unreadable verdict file, first line not
    ``REVIEWED_SHA: <sha>``, reviewed SHA differing from ``--sha``,
    last line not ``VERDICT: APPROVED``, and (P05 + R10-01) a
    reviewed SHA that is not a commit object in this repository or
    is not the CURRENT tip of the precheck branch (ancestry or a
    stale tip is not sufficient evidence).
    """

    code = "E-VERDICT-MISMATCH"


class GateBranchError(EsivoError):
    """Branch/base sanity failure (E-GATE-BRANCH).

    Covers: malformed branch name, branch does not exist locally, or
    the branch IS the default branch (a controlled PR line never
    targets the default branch directly).
    """

    code = "E-GATE-BRANCH"


class GateWriteDomainError(EsivoError):
    """Write-domain mismatch (E-GATE-WRITEDOMAIN).

    The configured repo (resolved checkout identity + origin slug) is
    not the bound project, so this checkout may not run the gate.
    """

    code = "E-GATE-WRITEDOMAIN"


class SimulatedRequiredError(EsivoError):
    """Real-network action refused; simulated mode required.

    Spec S4.3 sub-cases: (a) real-network target with no trusted
    binding, (b) trusted binding without the simulated flag. The
    message names the sub-case; the code is identical by design.
    """

    code = "E-SIMULATED-REQUIRED"


def is_real_network_target(url: str) -> bool:
    """True when *url* names a network host outside this machine.

    Plain paths, ``file://`` URLs, and loopback hosts (localhost,
    127.0.0.0/8, ::1, *.localhost) are local/simulated targets.
    """
    kind, _ = classify_origin(url)
    if kind != "network":
        return False
    if "://" in url:
        host = (urlsplit(url).hostname or "").lower().strip("[]")
        if (
            host in ("localhost", "::1")
            or host.startswith("127.")
            or host.endswith(".localhost")
        ):
            return False
    return True


def check_write_domain(
    binding: Binding,
    checkout: CheckoutIdentity,
    origin: OriginIdentity,
) -> tuple[bool, dict]:
    """S4 write-domain check: configured repo == bound project.

    Two agreements are required: the resolving checkout's canonical
    identity equals the binding identity, and the origin's repository
    slug equals the bound HTTPS identity's slug.
    """
    identity_ok = checkout.common_dir == binding.canonical_identity
    slug_ok = repo_slug(binding.https_url) == origin.slug
    return (not (identity_ok and slug_ok)), {
        "identity_ok": identity_ok,
        "slug_ok": slug_ok,
        "bound_identity": binding.canonical_identity,
        "resolved_identity": checkout.common_dir,
        "bound_slug": repo_slug(binding.https_url),
        "origin_slug": origin.slug,
    }


def _parse_original_document_text(text: str, source: str) -> dict:
    """Apply the original-document rules to verdict text.

    Strict physical-line rules (spec S4.1 / section 7): the FIRST
    physical line must be exactly ``REVIEWED_SHA: <40-hex>`` and the
    LAST physical line exactly ``VERDICT: APPROVED``. Line handling
    is literal CR/LF only, and CR tolerance applies ONLY to lines
    actually terminated by an LF: the text splits on ``\\n``; every
    segment except the final one was LF-terminated and may carry one
    trailing ``\\r`` (CRLF); the FINAL segment has no LF terminator
    and participates VERBATIM - so ``APPROVED\\r``,
    ``APPROVED\\n\\r`` and ``APPROVED\\r\\n\\r`` all reject. Exactly
    one trailing LF at EOF is tolerated (the final empty segment a
    single newline creates). Consequences, all deliberate: blank or
    whitespace lines BEFORE the first line or AFTER the last line
    reject; whitespace-only lines are never "blank" (they are content
    and fail the exact match); empty physical lines in the MIDDLE are
    permitted (documented here); Python's ``splitlines()`` is
    deliberately NOT used (it would also treat ``\\v``, ``\\f``,
    ``\\x1c``-``\\x1e``, ``\\x85``, ``\\u2028``, ``\\u2029`` as line
    boundaries).
    """
    segments = text.split("\n")
    physical = [seg[:-1] if seg.endswith("\r") else seg
                for seg in segments[:-1]]
    physical.append(segments[-1])  # final segment: no LF, verbatim
    # Tolerate exactly one trailing LF at EOF (the final "" segment a
    # single LF creates - taken verbatim, so only a true LF counts);
    # any further trailing line rejects.
    if physical and physical[-1] == "":
        physical.pop()
    if not physical or not any(line for line in physical):
        raise VerdictMismatchError(f"verdict file is empty: {source}")
    first = physical[0]
    if not first.startswith(VERDICT_SHA_PREFIX):
        raise VerdictMismatchError(
            f"verdict file first line must be exactly "
            f"{VERDICT_SHA_PREFIX!r}<sha> (original document, "
            f"byte-for-byte): {source}")
    reviewed_sha = first[len(VERDICT_SHA_PREFIX):]
    if not re.fullmatch(r"[0-9a-f]{40}", reviewed_sha):
        raise VerdictMismatchError(
            f"verdict REVIEWED_SHA must be 40 lowercase hex characters, "
            f"found {reviewed_sha!r} (original document, "
            f"byte-for-byte)")
    last = physical[-1]
    if last != VERDICT_LINE_APPROVED:
        raise VerdictMismatchError(
            f"verdict file last line must be exactly "
            f"{VERDICT_LINE_APPROVED!r} (original document, "
            f"byte-for-byte), found {last!r}: {source}")
    return {"reviewed_sha": reviewed_sha, "verdict": last}


def parse_original_document(path: os.PathLike | str) -> dict:
    """Verify a verdict file as the byte-for-byte original document.

    Rules (spec S4.1 / section 7): the first physical line must be
    exactly ``REVIEWED_SHA: <40-hex>`` and the last physical line
    exactly ``VERDICT: APPROVED`` - only CR/LF newline handling is
    tolerated (CRLF within a line, one trailing LF at EOF; blank or
    whitespace lines at either end reject; see
    :func:`_parse_original_document_text` for the full literal
    rules). Returns
    ``{"reviewed_sha", "verdict"}``; any deviation raises
    :class:`VerdictMismatchError` (``E-VERDICT-MISMATCH``). This is
    the shared original-document check reused by the line-close
    evidence verification (``esivo line close``, via the bytes entry
    point below so the digest and the parse share one read).

    Reads bytes and delegates to :func:`parse_original_document_bytes`
    so a non-UTF-8 (e.g. binary) verdict file surfaces as a clean
    ``E-VERDICT-MISMATCH`` instead of an escaping
    ``UnicodeDecodeError`` (which is a ValueError, not an OSError, and
    would otherwise break the exit-code/error-code contracts).
    """
    file_path = Path(path)
    try:
        data = file_path.read_bytes()
    except OSError as exc:
        raise VerdictMismatchError(
            f"verdict file unreadable: {file_path} ({exc})") from exc
    return parse_original_document_bytes(data, str(file_path))


def parse_original_document_bytes(
    data: bytes,
    source: str = "<verdict bytes>",
) -> dict:
    """Same rules as :func:`parse_original_document`, over bytes.

    The single-read entry point: callers that need the raw bytes for
    a digest (line close pins the verdict file SHA-256) pass the same
    bytes here, so the digest and the parse cannot disagree (no
    double-read TOCTOU window). UTF-8 decode failures are
    ``E-VERDICT-MISMATCH``.
    """
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerdictMismatchError(
            f"verdict file is not valid UTF-8: {source} ({exc})") from exc
    return _parse_original_document_text(text, source)


def parse_verdict(path: os.PathLike | str, sha: str) -> dict:
    """Validate the verdict file (the original document) for *sha*.

    Byte-for-byte original-document verification via
    :func:`parse_original_document`, plus the candidate comparison:
    the reviewed SHA must match *sha* character for character.
    """
    parsed = parse_original_document(path)
    if parsed["reviewed_sha"] != sha:
        raise VerdictMismatchError(
            f"verdict REVIEWED_SHA {parsed['reviewed_sha']!r} does not "
            f"match candidate {sha!r} (original document, "
            f"byte-for-byte)")
    return parsed


def run_precheck(
    *,
    db_path: os.PathLike | str,
    store_path: os.PathLike | str,
    work_dir: os.PathLike | str,
    branch: str,
    sha: str,
    verdict_file: os.PathLike | str,
    holder: str = "esivo-precheck",
    remote: Optional[str] = None,
    simulated: bool = False,
) -> dict:
    """Run the full S4 precheck; return the receipt dict on PASS.

    Raises an :class:`~esivo.errors.EsivoError` subclass (stable code
    printed by the CLI) on the first failed check. Never touches the
    network and never pushes anything - see the module docstring for
    the no-socket / no-push guarantees.
    """
    receipt: dict = {
        "result": "PASS",
        "branch": branch,
        "sha": sha,
        "verdict_file": str(verdict_file),
        "holder": holder,
        "remote": remote,
        "simulated": bool(simulated),
        "network": "none",
        "push_attempted": False,
        "pushed": False,
        "checks": [],
    }

    # --- 1. binding present -------------------------------------------
    binding = load_binding(store_path)
    if binding is None:
        if remote is not None and is_real_network_target(remote):
            # S4.3 sub-case (a): real-network target, no trusted
            # binding. Refusal decided purely in memory (no socket).
            raise SimulatedRequiredError(
                "real-network target with no trusted binding; refusing "
                "any outbound action (run labeled simulated)")
        raise NotBoundError(
            "no trusted project binding in store; run 'esivo project "
            "bind' first")
    receipt["checks"].append("binding-present")
    receipt["binding"] = {
        "https_url": binding.https_url,
        "default_branch": binding.default_branch,
        "canonical_identity": binding.canonical_identity,
    }

    # --- 2. simulated guard for real-network targets ------------------
    run_labeled_simulated = bool(simulated)
    if remote is not None and is_real_network_target(remote):
        if not simulated:
            # S4.3 sub-case (b): binding exists, simulated flag absent.
            raise SimulatedRequiredError(
                "real-network target requires explicit simulated mode "
                "(--simulated); refusing any outbound action (run "
                "labeled simulated)")
        run_labeled_simulated = True
    receipt["simulated"] = run_labeled_simulated
    receipt["checks"].append("simulated-guard")

    # --- 3. verdict file = original document (byte-for-byte) ----------
    verdict = parse_verdict(verdict_file, sha)
    receipt["verdict"] = verdict
    receipt["checks"].append("verdict-file-original-document")

    # --- 4. branch/base sanity ----------------------------------------
    # No silent normalization (S1): the branch value is used verbatim;
    # padded or malformed spellings refuse (E-GATE-BRANCH), matching
    # the library grammar and the case-exact branch resolution (D3).
    name = branch
    if (
        not name
        or name.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in name)
    ):
        raise GateBranchError(f"malformed branch name: {branch!r}")
    if not branch_exists(work_dir, name):
        raise GateBranchError(f"branch does not exist locally: {name!r}")
    if name == binding.default_branch:
        raise GateBranchError(
            f"branch {name!r} is the default branch; precheck lines must "
            "work on a feature branch")
    receipt["checks"].append("branch-sane")

    # --- 4b. candidate commit evidence (P05 + R10-01) ------------------
    # The reviewed SHA is not merely a string compared against the
    # verdict: it must BE the current tip of the precheck branch.
    # (a) existence + type: the LOCAL object store enumeration (no
    #     fetch semantics, promisor-safe - a promised-but-missing
    #     object is absent, not "exists") must classify the SHA as a
    #     commit; a tag/tree/blob or missing object refuses.
    # (b) EXACT tip match (R10-01): the branch head is captured ONCE
    #     via the exact-case, non-symbolic for-each-ref probe
    #     (D2/D3) and the candidate must equal that captured oid
    #     character for character. Ancestry is NOT sufficient: a
    #     default-branch ancestor, or an old tip the branch has
    #     since advanced past, describes history the branch has
    #     moved beyond - the verdict must evidence the branch's
    #     CURRENT head or the precheck is not about this change.
    # (c) ancestry cross-check: with the exact match satisfied this
    #     is trivially true; it stays as an additional hardened
    #     probe (fixed oids, --no-replace-objects) on the pass path
    #     but is never a substitute for (b).
    reviewed_type = git_object_type(work_dir, sha)
    if reviewed_type != "commit":
        raise VerdictMismatchError(
            f"candidate SHA {sha!r} is not a commit object in this "
            f"repository (found {reviewed_type!r}); the verdict "
            "cannot reference evidence that does not exist locally")
    branch_head = resolve_local_branch(work_dir, name)
    if branch_head is None:
        # branch_exists just returned True; a None here means the
        # ref vanished or is not a direct commit ref (race or
        # anomaly) - refuse rather than proceed.
        raise GateBranchError(
            f"branch {name!r} no longer resolves to a direct commit "
            "ref; refusing precheck")
    if branch_head != sha:
        raise VerdictMismatchError(
            f"candidate SHA {sha[:12]} is not the current tip of "
            f"branch {name!r} (tip {branch_head[:12]}); the reviewed "
            "SHA must equal the branch head EXACTLY - an ancestor, "
            "a stale tip, or an unrelated SHA cannot substitute")
    if not is_ancestor(work_dir, sha, branch_head):
        raise VerdictMismatchError(
            f"candidate SHA {sha[:12]} failed the ancestry "
            f"cross-check against branch {name!r} head")
    receipt["checks"].append("candidate-commit-evidence")

    # --- 5. write-domain ----------------------------------------------
    checkout = resolve_checkout(work_dir)
    origin = resolve_origin(work_dir)
    domain_conflict, evidence = check_write_domain(binding, checkout, origin)
    if domain_conflict:
        raise GateWriteDomainError(
            "configured repo is not the bound project: "
            f"identity_ok={evidence['identity_ok']} "
            f"slug_ok={evidence['slug_ok']}")
    receipt["checkout"] = {
        "common_dir": checkout.common_dir,
        "is_linked_worktree": checkout.is_linked_worktree,
    }
    receipt["origin"] = {
        "raw_url": origin.raw_url,
        "kind": origin.kind,
        "slug": origin.slug,
    }
    receipt["checks"].append("write-domain")

    # --- 6. lease valid ------------------------------------------------
    conn = ledger_db.open_ledger(db_path)
    try:
        lease_state = lease_mod.validate(conn, holder=holder)
    finally:
        conn.close()
    receipt["lease"] = {
        "name": lease_state["name"],
        "holder": lease_state["holder"],
        "epoch": lease_state["epoch"],
        "expires_at": lease_state["expires_at"],
    }
    receipt["checks"].append("lease-valid")

    return receipt
