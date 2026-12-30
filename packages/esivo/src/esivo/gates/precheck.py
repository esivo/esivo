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

Original-document mapping: the verdict file IS the original document
of this gate. It is verified byte-for-byte as received - the first
non-blank line must be exactly ``REVIEWED_SHA: <sha>`` (no leading or
trailing whitespace on the line) and the last non-blank line exactly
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
    resolve_checkout,
    resolve_origin,
    repo_slug,
)

VERDICT_SHA_PREFIX = "REVIEWED_SHA: "
VERDICT_LINE_APPROVED = "VERDICT: APPROVED"


class VerdictMismatchError(EsivoError):
    """The verdict file does not match the candidate (E-VERDICT-MISMATCH).

    Covers: missing/unreadable verdict file, first line not
    ``REVIEWED_SHA: <sha>``, reviewed SHA differing from ``--sha``,
    and last line not ``VERDICT: APPROVED``.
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


def parse_verdict(path: os.PathLike | str, sha: str) -> dict:
    """Validate the verdict file (the original document) for *sha*.

    Byte-for-byte original-document verification (spec S4.1 / section
    7): the first non-blank line must be exactly ``REVIEWED_SHA:
    <sha>`` - no leading/trailing whitespace, candidate SHA compared
    character for character - and the last non-blank line must be
    exactly ``VERDICT: APPROVED``. Only CR/LF newline handling is
    tolerated (CRLF files are accepted; nothing else is normalized).
    Any deviation raises :class:`VerdictMismatchError`
    (``E-VERDICT-MISMATCH``).
    """
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VerdictMismatchError(
            f"verdict file unreadable: {file_path} ({exc})") from exc
    # Byte-for-byte: only a trailing CR (CRLF files) is tolerated;
    # leading/trailing whitespace or padding would fail the compare.
    lines = [line.rstrip("\r") for line in text.splitlines()]
    non_blank = [line for line in lines if line.strip()]
    if not non_blank:
        raise VerdictMismatchError(f"verdict file is empty: {file_path}")
    first = non_blank[0]
    if not first.startswith(VERDICT_SHA_PREFIX):
        raise VerdictMismatchError(
            f"verdict file first line must be exactly "
            f"{VERDICT_SHA_PREFIX!r}<sha> (original document, "
            f"byte-for-byte): {file_path}")
    reviewed_sha = first[len(VERDICT_SHA_PREFIX):]
    if reviewed_sha != sha:
        raise VerdictMismatchError(
            f"verdict REVIEWED_SHA {reviewed_sha!r} does not match "
            f"candidate {sha!r} (original document, byte-for-byte)")
    last = non_blank[-1]
    if last != VERDICT_LINE_APPROVED:
        raise VerdictMismatchError(
            f"verdict file last line must be exactly "
            f"{VERDICT_LINE_APPROVED!r} (original document, "
            f"byte-for-byte), found {last!r}: {file_path}")
    return {"reviewed_sha": reviewed_sha, "verdict": last}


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
    name = branch.strip()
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
