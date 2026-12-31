# SPDX-License-Identifier: Apache-2.0
"""Command line interface for the esivo engine.

Commands:

    esivo --help                      print usage, exit 0
    esivo db init --db PATH           create a fresh v8 ledger
    esivo status [--db PATH] [--json] read-only ledger + project status
    esivo project bind                bind the current repo (S2) or
                                      print `--status` resolution
    esivo gate lease ...              acquire/renew/release/status the
                                      engine lease (S4)
    esivo gate precheck ...           controlled PR precheck that
                                      pushes nothing (S4)
    esivo line open|list|set-status|close
                                      line lifecycle over the v8
                                      ledger (prep -> in_flight ->
                                      closed; close requires the
                                      verdict original document and
                                      merge evidence)

Exit codes: 0 on success; 2 on operational error (a stable ``E-...``
code is printed to stderr). Argparse usage errors also exit 2, which
keeps the contract simple.

The ledger path defaults to ``$ESIVO_DB`` when set, else
``<user-data dir>/ledger.db``. The binding store always lives in the
user-data directory (``%LOCALAPPDATA%/esivo`` on Windows,
``$XDG_DATA_HOME/esivo`` else) and is isolated in acceptance runs by
pointing those variables at a scratch directory.

No command in this CLI ever touches the network: git is invoked only
for local metadata reads, and the precheck pushes nothing (spec S4.2).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Optional, Sequence

from esivo.errors import EsivoError
from esivo.gates import lease as lease_mod
from esivo.gates import precheck as precheck_mod
from esivo.ledger import db as ledger_db
from esivo.lines import lifecycle as line_mod
from esivo.workspace.binding import (
    BindingIdentityConflictError,
    BindingNotSameRepoError,
    BindingOriginMismatchError,
    BindingOriginMovedError,
    BindingUrlFormError,
    NotBoundError,
    default_store_path,
    load_binding,
    update_origin_facts,
    user_data_dir,
    bind,
    normalize_https_url,
)
from esivo.workspace.identity import (
    check_identity_conflict,
    check_not_same_repo,
    check_origin_mismatch,
    check_origin_moved,
    check_url_form,
    load_project_config,
    resolve_checkout,
    resolve_origin,
)

DEFAULT_LEDGER_FILENAME = "ledger.db"

_STATUS_TABLE_ORDER = ("lines", "ops", "events", "lease", "review_channels")


def default_db_path() -> Path:
    """Return the default ledger path ($ESIVO_DB, else user-data dir)."""
    env_value = os.environ.get("ESIVO_DB")
    if env_value:
        return Path(env_value)
    return user_data_dir() / DEFAULT_LEDGER_FILENAME


def _resolve_db_path(requested: Optional[str]) -> Path:
    return Path(requested) if requested else default_db_path()


def build_parser() -> argparse.ArgumentParser:
    """Build the esivo argument parser (db/status/project/gate)."""
    parser = argparse.ArgumentParser(
        prog="esivo",
        description="Esivo engine core (standard library only).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    db_parser = subparsers.add_parser(
        "db", help="ledger database operations")
    db_subparsers = db_parser.add_subparsers(dest="db_command", required=True)

    init_parser = db_subparsers.add_parser(
        "init", help="create a fresh v8 ledger from the packaged schema")
    init_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger database path (default: $ESIVO_DB, else "
             "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
    )
    init_parser.set_defaults(func=_cmd_db_init)

    status_parser = subparsers.add_parser(
        "status", help="show ledger status (read-only)")
    status_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger database path (default: $ESIVO_DB, else "
             "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
    )
    status_parser.add_argument(
        "--json", action="store_true",
        help="emit a machine-readable JSON object",
    )
    status_parser.set_defaults(func=_cmd_status)

    project_parser = subparsers.add_parser(
        "project", help="project binding operations (S2/S3)")
    project_subparsers = project_parser.add_subparsers(
        dest="project_command", required=True)
    bind_parser = project_subparsers.add_parser(
        "bind", help="bind the current repo as the trusted project")
    bind_parser.add_argument(
        "--declared-url", metavar="URL", default=None,
        help="canonical HTTPS identity URL (default: esivo.toml "
             "[project] url when omitted)",
    )
    bind_parser.add_argument(
        "--default-branch", metavar="BRANCH", default=None,
        help="the project's default branch (e.g. main)",
    )
    bind_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger path (accepted for interface consistency; the "
             "binding lives in the per-user store, not the ledger)",
    )
    bind_parser.add_argument(
        "--reconfirm", action="store_true",
        help="accept an origin access-path move that resolves to the "
             "same repository (S3/R3 recovery)",
    )
    bind_parser.add_argument(
        "--status", action="store_true",
        help="print the binding and identity resolution; no mutation",
    )
    bind_parser.add_argument(
        "--json", action="store_true",
        help="emit machine-readable JSON (with --status or on success)",
    )
    bind_parser.set_defaults(func=_cmd_project_bind, _parser=bind_parser)

    gate_parser = subparsers.add_parser(
        "gate", help="gate operations (lease, precheck; S4)")
    gate_subparsers = gate_parser.add_subparsers(
        dest="gate_command", required=True)

    lease_parser = gate_subparsers.add_parser(
        "lease", help="engine lease (single-holder, v8 ledger)")
    lease_subparsers = lease_parser.add_subparsers(
        dest="lease_command", required=True)
    for action, helper in (
        ("acquire", "acquire the lease (takes over expired leases)"),
        ("renew", "extend the lease for the current holder"),
        ("release", "mark the lease released"),
        ("status", "print the stored lease row"),
    ):
        action_parser = lease_subparsers.add_parser(action, help=helper)
        if action in ("acquire", "renew", "release"):
            action_parser.add_argument(
                "--holder", metavar="NAME", required=True,
                help="holder identity for this operation",
            )
        if action in ("acquire", "renew"):
            action_parser.add_argument(
                "--ttl-seconds", type=int,
                default=lease_mod.LEASE_TTL_SECONDS,
                help="lease TTL in seconds (default: %d)"
                     % lease_mod.LEASE_TTL_SECONDS,
            )
        action_parser.add_argument(
            "--db", metavar="PATH", default=None,
            help="ledger database path (default: $ESIVO_DB, else "
                 "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
        )
        action_parser.set_defaults(
            func=_cmd_gate_lease, _parser=action_parser, _action=action)

    precheck_parser = gate_subparsers.add_parser(
        "precheck",
        help="controlled PR precheck; performs no network and no push",
    )
    precheck_parser.add_argument(
        "--branch", metavar="BRANCH", required=True,
        help="candidate feature branch (must exist, must not be the "
             "default branch)",
    )
    precheck_parser.add_argument(
        "--sha", metavar="SHA", required=True,
        help="candidate commit SHA",
    )
    precheck_parser.add_argument(
        "--verdict-file", metavar="PATH", required=True,
        help="verdict file: first line 'REVIEWED_SHA: <sha>', last "
             "line 'VERDICT: APPROVED'",
    )
    precheck_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger database path (default: $ESIVO_DB, else "
             "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
    )
    precheck_parser.add_argument(
        "--holder", metavar="NAME", default="esivo-precheck",
        help="lease holder the precheck validates (default: "
             "esivo-precheck)",
    )
    precheck_parser.add_argument(
        "--remote", metavar="URL", default=None,
        help="declare the push/PR target; a real-network target "
             "requires a binding and --simulated (S4.3)",
    )
    precheck_parser.add_argument(
        "--simulated", action="store_true",
        help="acknowledge simulated mode for a real-network target",
    )
    precheck_parser.set_defaults(func=_cmd_gate_precheck)

    line_parser = subparsers.add_parser(
        "line", help="line lifecycle (prep -> in_flight -> closed)")
    line_subparsers = line_parser.add_subparsers(
        dest="line_command", required=True)

    line_open_parser = line_subparsers.add_parser(
        "open", help="create a line row (status prep)")
    line_open_parser.add_argument(
        "--line", metavar="ID", required=True,
        help="line id slug (lowercase alnum + dashes)",
    )
    line_open_parser.add_argument(
        "--kind", metavar="KIND", required=True,
        choices=line_mod.LINE_KINDS,
        help="line kind (%s)" % "|".join(line_mod.LINE_KINDS),
    )
    line_open_parser.add_argument(
        "--name", metavar="NAME", default=None,
        help="optional display title; surrounding whitespace is "
             "stripped and an empty result stays unset (the row "
             "stores the stripped text, list shows '-' when unset; "
             "the line id is NOT used as a fallback)",
    )
    line_open_parser.add_argument(
        "--branch", metavar="BRANCH", default=None,
        help="optional feature branch name",
    )
    line_open_parser.add_argument(
        "--baseline-sha", metavar="SHA", default=None,
        help="optional baseline commit SHA (40 lowercase hex)",
    )
    line_open_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger database path (default: $ESIVO_DB, else "
             "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
    )
    line_open_parser.set_defaults(func=_cmd_line_open)

    line_list_parser = line_subparsers.add_parser(
        "list", help="list line rows")
    line_list_parser.add_argument(
        "--status", metavar="STATUS", default=None,
        choices=line_mod.LINE_STATUSES,
        help="filter by status (%s)" % "|".join(line_mod.LINE_STATUSES),
    )
    line_list_parser.add_argument(
        "--json", action="store_true",
        help="emit machine-readable JSON rows",
    )
    line_list_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger database path (default: $ESIVO_DB, else "
             "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
    )
    line_list_parser.set_defaults(func=_cmd_line_list)

    line_set_status_parser = line_subparsers.add_parser(
        "set-status",
        help="prep -> in_flight (the one legal transition)")
    line_set_status_parser.add_argument(
        "--line", metavar="ID", required=True,
        help="line id slug",
    )
    line_set_status_parser.add_argument(
        "--status", metavar="STATUS", default="in_flight",
        choices=("in_flight", "closed"),
        help="target status; only in_flight is legal from prep - "
             "'closed' is refused by the state machine (use 'esivo "
             "line close' with verdict + merge evidence)",
    )
    line_set_status_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger database path (default: $ESIVO_DB, else "
             "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
    )
    line_set_status_parser.set_defaults(func=_cmd_line_set_status)

    line_close_parser = line_subparsers.add_parser(
        "close",
        help="close an in_flight line with verdict + merge evidence")
    line_close_parser.add_argument(
        "--line", metavar="ID", required=True,
        help="line id slug",
    )
    line_close_parser.add_argument(
        "--verdict-file", metavar="PATH", required=True,
        help="verdict original document: first line "
             "'REVIEWED_SHA: <40-hex>', last line 'VERDICT: APPROVED'",
    )
    line_close_parser.add_argument(
        "--db", metavar="PATH", default=None,
        help="ledger database path (default: $ESIVO_DB, else "
             "<user-data dir>/%s)" % DEFAULT_LEDGER_FILENAME,
    )
    line_close_parser.set_defaults(func=_cmd_line_close)

    return parser


def _cmd_db_init(args: argparse.Namespace) -> int:
    path = _resolve_db_path(args.db)
    ledger_db.initialize(path)
    print(f"initialized ledger: {path}")
    return 0


def _resolve_project_facts(work_dir: str) -> dict:
    """Best-effort binding + identity resolution for status surfaces.

    Never raises for git-resolution problems: an unresolvable identity
    is reported, not fatal (``esivo status`` must keep working outside
    repositories). Binding-store errors still propagate (a corrupt
    store is a real operational error).
    """
    binding = load_binding(default_store_path())
    facts: dict = {
        "binding_state": "unbound" if binding is None else "bound",
        "store_path": str(default_store_path()),
    }
    if binding is not None:
        facts.update({
            "project_url": binding.https_url,
            "default_branch": binding.default_branch,
            "bound_at": binding.bound_at,
            "canonical_identity": binding.canonical_identity,
            "project_id": binding.project_id or None,
        })
    checkout = None
    origin = None
    try:
        checkout = resolve_checkout(work_dir)
        origin = resolve_origin(work_dir)
    except EsivoError as exc:
        facts["identity_error"] = exc.message
    if checkout is not None:
        facts.update({
            "resolved_common_dir": checkout.common_dir,
            "is_linked_worktree": checkout.is_linked_worktree,
            "toml_project_id": checkout.config.project_id,
        })
    if origin is not None:
        facts.update({
            "resolved_origin_url": origin.raw_url,
            "resolved_origin_kind": origin.kind,
            "resolved_origin_slug": origin.slug,
        })
    if binding is not None and checkout is not None:
        conflict, evidence = check_identity_conflict(binding, checkout)
        facts["identity_match"] = not conflict
        facts["identity_conflict_evidence"] = evidence
    if binding is not None and origin is not None:
        moved, _ = check_origin_moved(binding, origin)
        mismatch, _ = check_origin_mismatch(binding, origin)
        facts["origin_state"] = (
            "moved" if moved else ("mismatch" if mismatch else "ok"))
    return facts


def _cmd_status(args: argparse.Namespace) -> int:
    path = _resolve_db_path(args.db)
    conn = ledger_db.open_ledger(path)
    try:
        payload = {
            "database": str(path),
            "schema_version": ledger_db.schema_version(conn),
            "tables": ledger_db.counts(conn),
            "unfinished_intents": ledger_db.unfinished_intents(conn),
        }
    finally:
        conn.close()
    payload["project"] = _resolve_project_facts(os.getcwd())
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"database: {payload['database']}")
        print(f"schema_version: {payload['schema_version']}")
        for table in _STATUS_TABLE_ORDER:
            print(f"{table}: {payload['tables'][table]}")
        print(f"unfinished_intents: {payload['unfinished_intents']}")
        project = payload["project"]
        print(f"binding: {project['binding_state']}")
        if project.get("project_url"):
            print(f"project_url: {project['project_url']}")
            print(f"default_branch: {project['default_branch']}")
        if project.get("resolved_common_dir"):
            print(f"project_identity: {project['resolved_common_dir']}"
                  + (" (linked worktree)"
                     if project.get("is_linked_worktree") else ""))
        if project.get("identity_match") is not None:
            print(f"identity_match: {str(project['identity_match']).lower()}")
        if project.get("origin_state"):
            print(f"origin_state: {project['origin_state']}")
        if project.get("identity_error"):
            print(f"identity_error: {project['identity_error']}")
    return 0


def _cmd_project_bind(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._parser
    work_dir = os.getcwd()
    store_path = default_store_path()

    if args.status:
        payload = _resolve_project_facts(work_dir)
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print(f"binding_state: {payload['binding_state']}")
            for key in ("project_url", "default_branch", "bound_at",
                        "canonical_identity", "project_id",
                        "resolved_common_dir", "is_linked_worktree",
                        "toml_project_id", "resolved_origin_url",
                        "resolved_origin_kind", "resolved_origin_slug",
                        "identity_match", "origin_state",
                        "identity_error"):
                value = payload.get(key)
                if value is not None:
                    shown = str(value).lower() if isinstance(value, bool) else value
                    print(f"{key}: {shown}")
        return 0

    declared_url = args.declared_url
    if not declared_url:
        # S2.2: the declared identity may come from esivo.toml.
        declared_url = load_project_config(work_dir).declared_url
    if not declared_url:
        parser.error(
            "--declared-url is required for bind (or declare [project] "
            "url in esivo.toml)")
    branch = args.default_branch
    # No silent normalization (S1): the value is passed to the
    # library verbatim; padded spellings are rejected there
    # (E-BIND-BRANCH-FORM) rather than trimmed into a different name.
    if not branch:
        parser.error("--default-branch is required for bind")

    # --- S3/R4: declared URL form rule --------------------------------
    form_bad, form_evidence = check_url_form(declared_url)
    if form_bad:
        raise BindingUrlFormError(form_evidence["reason"])
    normalized_url = normalize_https_url(declared_url)

    # --- physical identity (worktree-aware) ---------------------------
    checkout = resolve_checkout(work_dir)
    origin = resolve_origin(work_dir)  # raises E-BIND-NO-ORIGIN if absent

    binding = load_binding(store_path)
    if binding is not None:
        # --- S3/R5: conflicting identity ------------------------------
        conflict, evidence = check_identity_conflict(binding, checkout)
        if conflict:
            raise BindingIdentityConflictError(
                "resolved project identity conflicts with the recorded "
                f"binding (recorded={binding.canonical_identity}, "
                f"resolved={checkout.common_dir}, "
                f"project_id_recorded={binding.project_id or None}, "
                f"project_id_resolved={checkout.config.project_id}, "
                f"evidence={json.dumps(evidence, sort_keys=True)})")
        # --- S3/R3: origin moved (same canonical identity) ------------
        moved, _moved_evidence = check_origin_moved(binding, origin)
        # --- S3/R1: origin retargeted to a different repo -------------
        mismatch, mismatch_evidence = check_origin_mismatch(binding, origin)
        if mismatch:
            raise BindingOriginMismatchError(
                "origin resolves to a different repository than the "
                f"recorded binding (recorded="
                f"{binding.origin_identity or 'unrecorded'}, resolved="
                f"{origin.canonical_identity}, "
                f"origin_url={origin.raw_url}, evidence="
                f"{json.dumps(mismatch_evidence, sort_keys=True)})")
        if moved and not args.reconfirm:
            raise BindingOriginMovedError(
                "origin URL changed but resolves to the same repository "
                f"(stale access path {origin.raw_url!r}); re-run bind "
                "with --reconfirm to accept the move")
        if moved and args.reconfirm:
            if (
                normalized_url == binding.https_url
                and branch == binding.default_branch
            ):
                record = update_origin_facts(
                    store_path,
                    origin_url=origin.raw_url,
                    origin_identity=origin.canonical_identity,
                )
                _print_bind_result(record, args.json, reconfirmed=True)
                return 0
            # Different declared facts alongside the move: fall through
            # to bind(), which refuses conflicting facts explicitly.

    # --- S3/R2 (unbound only): fork guard -----------------------------
    if binding is None:
        same_repo_bad, same_repo_evidence = check_not_same_repo(
            normalized_url, origin)
        if same_repo_bad:
            raise BindingNotSameRepoError(
                "declared URL names a different repository than the "
                "physical origin (fork guard; evidence="
                f"{json.dumps(same_repo_evidence, sort_keys=True)})")

    # --- record the binding (idempotent on identical facts) -----------
    record = bind(
        store_path,
        declared_https_url=normalized_url,
        canonical_identity=checkout.common_dir,
        default_branch=branch,
        origin_url=origin.raw_url,
        origin_identity=origin.canonical_identity,
        project_id=checkout.config.project_id or "",
    )
    _print_bind_result(record, args.json)
    return 0


def _print_bind_result(
    record, args_json: bool, reconfirmed: bool = False) -> None:
    payload = {
        "binding_state": "bound",
        "https_url": record.https_url,
        "default_branch": record.default_branch,
        "canonical_identity": record.canonical_identity,
        "origin_url": record.origin_url,
        "origin_identity": record.origin_identity,
        "project_id": record.project_id or None,
        "bound_at": record.bound_at,
        "reconfirmed": reconfirmed,
        "store": str(default_store_path()),
    }
    if args_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"binding recorded: {record.https_url}")
        print(f"default_branch: {record.default_branch}")
        print(f"canonical_identity: {record.canonical_identity}")
        print(f"origin: {record.origin_url}")
        print(f"project_id: {record.project_id or '(none)'}")
        if reconfirmed:
            print("origin access path reconfirmed")


def _cmd_gate_lease(args: argparse.Namespace) -> int:
    path = _resolve_db_path(args.db)
    conn = ledger_db.open_ledger(path)
    action: str = args._action
    try:
        if action == "acquire":
            state = lease_mod.acquire(
                conn, args.holder, ttl_seconds=args.ttl_seconds)
        elif action == "renew":
            state = lease_mod.renew(
                conn, args.holder, ttl_seconds=args.ttl_seconds)
        elif action == "release":
            state = lease_mod.release(conn, args.holder)
        else:
            state = lease_mod.inspect(conn)
    finally:
        conn.close()
    print(json.dumps(state, indent=2, sort_keys=True))
    return 0


def _cmd_gate_precheck(args: argparse.Namespace) -> int:
    receipt = precheck_mod.run_precheck(
        db_path=_resolve_db_path(args.db),
        store_path=default_store_path(),
        work_dir=os.getcwd(),
        branch=args.branch,
        sha=args.sha,
        verdict_file=args.verdict_file,
        holder=args.holder,
        remote=args.remote,
        simulated=args.simulated,
    )
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


def _line_arg(value: str) -> str:
    """Normalize the --line argument (S03 strip alignment).

    The line id is stripped EXACTLY the same way on every line
    subcommand: ``open`` strips at the library layer, so close and
    set-status strip too - otherwise ``--line 'foo '`` opens as
    ``foo`` but later commands would refuse it as unknown. No other
    normalization happens (the slug grammar still rejects anything
    beyond surrounding whitespace).
    """
    return (value or "").strip()


def _cmd_line_open(args: argparse.Namespace) -> int:
    conn = ledger_db.open_ledger(_resolve_db_path(args.db))
    try:
        row = line_mod.open_line(
            conn,
            line_id=_line_arg(args.line),
            kind=args.kind,
            title=args.name,
            branch=args.branch,
            baseline_sha=args.baseline_sha,
        )
    finally:
        conn.close()
    print(json.dumps({
        "outcome": "opened",
        "line": row["name"],
        "kind": row["kind"],
        "status": row["status"],
        "title": row["title"],
        "branch": row["branch"],
        "baseline_sha": row["baseline_sha"],
        "opened_at": row["opened_at"],
        "cr_count": row["cr_count"],
    }, indent=2, sort_keys=True))
    return 0


def _cmd_line_list(args: argparse.Namespace) -> int:
    conn = ledger_db.open_ledger(_resolve_db_path(args.db))
    try:
        rows = line_mod.list_lines(conn, status=args.status)
    finally:
        conn.close()
    if args.json:
        print(json.dumps(rows, indent=2, sort_keys=True))
        return 0
    if not rows:
        print("(no lines)")
        return 0
    for row in rows:
        print(
            f"line: {row['name']} kind: {row['kind']} "
            f"status: {row['status']}")
        print(
            f"  branch: {row['branch'] or '-'} "
            f"baseline: {row['baseline_sha'] or '-'} "
            f"title: {row['title'] or '-'}")
        print(
            f"  opened: {row['opened_at']} "
            f"closed: {row['closed_at'] or '-'} "
            f"cr_count: {row['cr_count']} "
            f"verdict_digest: {row['verdict_digest'] or '-'}")
    return 0


def _cmd_line_set_status(args: argparse.Namespace) -> int:
    conn = ledger_db.open_ledger(_resolve_db_path(args.db))
    try:
        row = line_mod.set_line_status(conn, _line_arg(args.line),
                                       args.status)
    finally:
        conn.close()
    print(json.dumps({
        "line": row["name"],
        "status": row["status"],
    }, indent=2, sort_keys=True))
    return 0


def _cmd_line_close(args: argparse.Namespace) -> int:
    binding = load_binding(default_store_path())
    if binding is None:
        raise NotBoundError(
            "line close requires a trusted project binding to resolve "
            "the default branch; run 'esivo project bind' first")
    conn = ledger_db.open_ledger(_resolve_db_path(args.db))
    try:
        receipt = line_mod.close_line(
            conn,
            line_id=_line_arg(args.line),
            verdict_path=args.verdict_file,
            binding=binding,
            work_dir=os.getcwd(),
        )
    finally:
        conn.close()
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point; returns the process exit code (0 or 2)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except EsivoError as error:
        print(f"esivo: error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
