# SPDX-License-Identifier: Apache-2.0
"""Launch execution, evidence capture, and read-only recovery probes.

Approved launch and transport contracts:

- Local ``managed_worker`` channels:
  ``orca orchestration worker-start ... --agent <agent> --spec-file <material>``
  as one argv list (zero shell string, zero model injection; ``<agent>`` comes
  from ``[channels.<id>].worker_agent``).
- Remote channels prefer the Orca managed terminal (``orca_terminal``): the
  reviewed fixed ``/bin/bash`` launcher runs ``prepare`` over ssh (remote-side
  detection, detached checkout, zero-overwrite placement), then
  ``orca terminal create --environment <remote> --worktree path:<tree>
  --command "/bin/bash <launcher> run ..."`` using the command template from
  ``[channels.<id>].launch_command``.
  Only when the remote Orca runtime is unavailable (read-only
  ``orca terminal list`` probe) may ``remote_tmux`` run the same launcher
  inside tmux; ``remote_nohup`` additionally requires tmux to be absent
  remote-side. Allowed launch and fallback modes are configured per channel in
  ``coord-hosts.toml`` (``[channels.<id>]``); unconfigured channels and absent
  ``[hosts.remote]`` are disabled. Every fallback carries a reason registered
  in the ledger hold.
- Transport: ``scp`` transfers the launcher, a JSON params file, the review
  material, and attachments to safe ``/tmp`` names; every remote argument is a
  validated safe token; all free-form values travel inside the JSON params file
  (zero quote nesting). A read-only ``check`` action runs before any hold.

Failure exit codes are fixed (``REMOTE_RC_*``) and mapped to
``LaunchOutcome.status``; nothing here raises on a launch failure - the caller
lands the receipt first and then turns the outcome into an error. Recovery
probes are read-only and prove ownership (request-key-bound staging prefix,
dispatch identity, terminal worktree).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Callable, Mapping, Sequence

from . import checkout, hosts
from . import evidence as _ev
from . import evidence_links as _evlinks  # Reverse-lookup closure assembly member.
from . import evidence_rules as _evr
from .errors import CoordKitError

__all__ = [
    "CLI_EXIT_RECEIPT_LOST",
    "EVIDENCE_SLOT_STATES",
    "EVIDENCE_TRANSPORTS",
    "EVIDENCE_V1_VERSION",
    "LAUNCH_TIMEOUT_S",
    "LaunchOutcome",
    "PROBE_TIMEOUT_S",
    "ProcRunner",
    "REMOTE_FALLBACK_MODES",
    "REMOTE_LAUNCH_MODES",
    "REMOTE_RC_CHECKOUT_FAILED",
    "REMOTE_RC_COLLISION",
    "REMOTE_RC_COMMIT_MISSING",
    "REMOTE_RC_FORM_UNAVAILABLE",
    "REMOTE_RC_LAUNCH_FAILED",
    "REMOTE_RC_MEANING",
    "REMOTE_RC_OK",
    "REMOTE_RC_USAGE",
    "SSH_CONNECT_TIMEOUT_S",
    "SSH_RC_TRANSPORT",
    "TRANSFER_TIMEOUT_S",
    "build_local_managed_argv",
    "build_remote_launch_script",
    "default_proc_runner",
    "default_tmux_session",
    "encode_blob",
    "enforce_remote_mode_order",
    "execute_local_managed",
    "execute_remote_check",
    "execute_remote_plan",
    "is_safe_session_name",
    "make_call",
    "normalize_scp_local_path",
    "prepare_remote_check_plan",
    "prepare_remote_transfer_plan",
    "probe_local_managed",
    "probe_orca_terminal",
    "probe_remote_orca_runtime",
    "probe_remote_pid",
    "probe_remote_session",
    "remote_staging_prefix",
    "resolve_channel_executor",
    "validate_evidence_v1",
    "validate_remote_path",
    "verify_executor_available",
]

LAUNCH_TIMEOUT_S = 180.0
TRANSFER_TIMEOUT_S = 120.0
PROBE_TIMEOUT_S = 60.0
SSH_CONNECT_TIMEOUT_S = 25

#: Orca / remote CLI "receipt lost" exit code.
CLI_EXIT_RECEIPT_LOST = 49
#: OpenSSH client transport failure exit code.
SSH_RC_TRANSPORT = 255

# -- Fixed remote launcher exit codes ----------------------------------------
REMOTE_RC_OK = 0
REMOTE_RC_USAGE = 64
REMOTE_RC_COLLISION = 65
REMOTE_RC_COMMIT_MISSING = 66
REMOTE_RC_CHECKOUT_FAILED = 67
REMOTE_RC_FORM_UNAVAILABLE = 68
REMOTE_RC_LAUNCH_FAILED = 69

REMOTE_RC_MEANING: dict[int, str] = {
    REMOTE_RC_OK: "launched",
    REMOTE_RC_USAGE: "params_or_usage_invalid",
    REMOTE_RC_COLLISION: "remote_collision",
    REMOTE_RC_COMMIT_MISSING: "candidate_commit_missing_on_remote",
    REMOTE_RC_CHECKOUT_FAILED: "detached_checkout_failed",
    REMOTE_RC_FORM_UNAVAILABLE: "launch_form_unavailable",
    REMOTE_RC_LAUNCH_FAILED: "launch_start_failed",
}

#: Known remote-family launch modes (each channel enables its own subset in
#: ``coord-hosts.toml`` under ``[channels.<id>].launch_modes``).
REMOTE_LAUNCH_MODES = ("orca_terminal", "remote_tmux", "remote_nohup")
#: Known remote fallback forms (allowed only when declared in the channel's
#: ``[channels.<id>].fallback_modes`` and after the remote Orca runtime is
#: proven unavailable; the fallback reason is registered in the ledger).
REMOTE_FALLBACK_MODES = ("remote_tmux", "remote_nohup")

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_SAFE_REMOTE_EXEC_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,255}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

ProcRunner = Callable[..., Any]


def _call_checkout(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Invoke a checkout helper and map CheckoutError to CoordKitError."""
    checkout_err = getattr(checkout, "CheckoutError", None)
    if checkout_err is None:
        return fn(*args, **kwargs)
    try:
        return fn(*args, **kwargs)
    except checkout_err as exc:
        raise CoordKitError(
            exc.code,
            exc.message,
            detail=exc.detail,
            cause_exit_code=exc.cause_exit_code,
        ) from exc


def default_proc_runner(
    argv: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run one external process from an argv list (never a shell string)."""
    return subprocess.run(argv, capture_output=True, timeout=timeout, env=env, shell=False)


def _orca_env() -> dict[str, str]:
    """Build Orca CLI env disabling Git-Bash MSYS rewriting of remote paths."""
    env = dict(os.environ)
    env["MSYS_NO_PATHCONV"] = "1"
    env["MSYS2_ARG_CONV_EXCL"] = "*"
    return env


@dataclass
class LaunchOutcome:
    """Result of executing one launch plan (never raised; caller lands receipt first).

    ``captures`` records raw runner-boundary byte samples as entries of
    ``{id, argv, rc, stdout, transport, complete}``: ``stdout`` stores raw
    undecoded bytes (timeout fragments are retained with ``complete=False``;
    spawn failures set ``stdout=None`` with an explicit ``transport``).
    ``captures`` is excluded from step logs (which record coordinates and
    summaries only) and is reserved for lossless ``evidence_v1`` encoding.
    """

    status: str  # launched | rejected | transport_failed | collision | outcome_unknown
    rc: int | None
    handle: dict[str, Any] | None = None
    managed_receipt: dict[str, Any] | None = None
    detail: dict[str, Any] = field(default_factory=dict)
    steps: list[dict[str, Any]] = field(default_factory=list)
    captures: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "rc": self.rc,
            "handle": self.handle,
            "managed_receipt": self.managed_receipt,
            "detail": self.detail,
            "steps": self.steps,
        }


# -- evidence_v1 byte-level persistence (lossless encoding & validation) -----

EVIDENCE_V1_VERSION = 1
#: Closed set of slot states (one slot per planned stage).
EVIDENCE_SLOT_STATES = ("called", "confirmed_not_executed", "not_reached")
#: Closed set of call transport outcomes.
EVIDENCE_TRANSPORTS = ("returned", "spawn_failed", "timeout", "lost")


def encode_blob(raw: bytes | bytearray | str | None) -> dict[str, Any] | None:
    """Encode raw bytes into ``{n, sha256, b64}`` using canonical padded Base64.

    Never decodes-then-reencodes raw bytes. Returns ``None`` when no bytes were
    captured so callers record an explicit gap via ``Call.transport`` and
    ``complete=False``.
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="surrogateescape")
    return {
        "n": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "b64": base64.b64encode(bytes(raw)).decode("ascii"),
    }


def make_call(
    seq: int,
    call_id: str,
    point: str,
    argv,
    transport: str,
    rc,
    complete: bool,
    stdout: bytes | bytearray | str | None,
    blobs: list,
) -> dict[str, Any]:
    """Build one ``evidence_v1`` call entry and append any captured stdout blob.

    Normal returns (``complete=True``) always attach a blob (including empty
    output); timeout fragments keep their blob alongside ``complete=False``;
    when no bytes are available (such as spawn failure), ``stdout_ref`` is
    ``None`` paired with an explicit ``transport`` and ``complete=False``.
    """
    blob = encode_blob(stdout)
    if blob is not None:
        stdout_ref = len(blobs)
        blobs.append(blob)
    else:
        stdout_ref = None
    return {
        "seq": seq,
        "id": call_id,
        "point": point,
        "argv": [str(t) for t in (argv or [])],
        "transport": transport,
        "rc": rc,
        "complete": bool(complete),
        "stdout_ref": stdout_ref,
    }


def validate_evidence_v1(doc: object) -> list[str]:
    """Independently validate an ``evidence_v1`` artifact for lossless replay.

    Verifies top-level structure, reference bounds, cardinality, canonical
    Base64 encoding, SHA-256 digests, and slot-to-call correspondence. Returns
    a list of defect codes (empty means valid); checks extractability only and
    never recomputes downstream verdicts.
    """
    issues: list[str] = []
    if not isinstance(doc, dict):
        return ["evidence_not_object"]
    if doc.get("version") != EVIDENCE_V1_VERSION:
        issues.append("version_not_v1")
    plan, slots, calls, blobs = (
        doc.get("plan"),
        doc.get("slots"),
        doc.get("calls"),
        doc.get("blobs"),
    )
    for name, seq in (("plan", plan), ("slots", slots), ("calls", calls), ("blobs", blobs)):
        if not isinstance(seq, list):
            issues.append(f"{name}_not_list")
    if issues:
        return issues
    if doc.get("count") != len(calls):
        issues.append("count_mismatch")
    plan_ids = [p.get("id") for p in plan if isinstance(p, dict)]
    if len(plan_ids) != len(plan) or len(set(plan_ids)) != len(plan_ids):
        issues.append("plan_id_not_unique")
    for p in plan:
        if not isinstance(p, dict):
            issues.append("plan_entry_not_object")
        elif p.get("argv") is not None and not isinstance(p.get("argv"), list):
            issues.append("plan_argv_not_list_or_null")
    slot_ids = [s.get("id") for s in slots if isinstance(s, dict)]
    if len(slot_ids) != len(slots) or len(set(slot_ids)) != len(slots):
        issues.append("slot_id_not_unique")
    if set(plan_ids) != set(slot_ids):
        issues.append("slots_plan_mismatch")
    for s in slots:
        if not isinstance(s, dict) or s.get("state") not in EVIDENCE_SLOT_STATES:
            issues.append("slot_state_invalid")
            continue
        if s.get("state") == "not_reached" and not (
            isinstance(s.get("reason"), str) and s["reason"]
        ):
            issues.append("slot_not_reached_lacks_reason")
        if s.get("state") != "not_reached" and not isinstance(s.get("call_ref"), int):
            issues.append("slot_call_ref_missing")
    seen_call_refs: set[int] = set()
    for i, c in enumerate(calls):
        if not isinstance(c, dict):
            issues.append(f"call_{i}_not_object")
            continue
        if c.get("seq") != i:
            issues.append("call_seq_not_contiguous")
        if c.get("transport") not in EVIDENCE_TRANSPORTS:
            issues.append("call_transport_invalid")
        if c.get("complete") is True and c.get("transport") != "returned":
            issues.append("call_complete_without_return")
        ref = c.get("stdout_ref")
        if ref is None:
            if c.get("complete") is True:
                issues.append("call_complete_lacks_blob")
            continue
        if not isinstance(ref, int) or ref < 0 or ref >= len(blobs) or ref in seen_call_refs:
            issues.append("call_stdout_ref_invalid")
            continue
        seen_call_refs.add(ref)
        b = blobs[ref]
        if not isinstance(b, dict):
            issues.append("blob_not_object")
            continue
        try:
            raw = base64.b64decode(b.get("b64"), validate=True)
        except (ValueError, TypeError):
            issues.append("blob_b64_not_canonical")
            continue
        if base64.b64encode(raw).decode("ascii") != b.get("b64"):
            issues.append("blob_b64_not_canonical")
        if b.get("n") != len(raw):
            issues.append("blob_length_mismatch")
        if hashlib.sha256(raw).hexdigest() != b.get("sha256"):
            issues.append("blob_sha256_mismatch")
    orphan = [i for i, b in enumerate(blobs) if i not in seen_call_refs]
    if orphan:
        issues.append("blob_orphaned")
    return issues


# -- Executor binding checks (refuse missing or mismatched executors) --------


def _binary_stem(binary_path: str) -> str:
    base = os.path.basename(binary_path.strip().replace("\\", "/")).lower()
    for suf in (".exe", ".cmd", ".bat", ".com"):
        if base.endswith(suf):
            return base[: -len(suf)]
    return base


def _single_executor(hosts_cfg: hosts.HostsConfig, kind: str) -> hosts.ExecutorBinding:
    matches = [e for e in hosts_cfg.executors.values() if e.kind == kind]
    if len(matches) != 1:
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            (
                f"coord-hosts.toml must bind exactly one executor of kind {kind!r} "
                f"(found {len(matches)})"
            ),
            detail={"kind": kind, "found": [e.name for e in matches]},
        )
    return matches[0]

def resolve_channel_executor(
    hosts_cfg: hosts.HostsConfig,
    *,
    channel: str,
    mode: str,
) -> dict[str, Any]:
    """Bind the executor matching this channel and launch mode; refuse anything else."""
    ch_cfg = hosts_cfg.channels.get(channel)
    if ch_cfg is None or not ch_cfg.launch_modes:
        raise CoordKitError(
            "USAGE_ERROR",
            f"channel {channel!r} is not configured in coord-hosts.toml",
            detail={"channel": channel, "reason": "channel_not_configured"},
        )
    allowed = ch_cfg.launch_modes
    if mode not in allowed:
        reason = (
            "remote_managed_worker_forbidden"
            if mode == "managed_worker"
            else "mode_not_approved_for_channel"
        )
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            (
                f"launch mode {mode!r} has no approved launch/transport contract "
                f"for channel {channel!r} (allowed {list(allowed)})"
            ),
            detail={
                "channel": channel,
                "mode": mode,
                "allowed_modes": list(allowed),
                "reason": reason,
            },
        )
    if mode == "managed_worker":
        orca = _single_executor(hosts_cfg, "orca_agent")
        if _binary_stem(orca.binary_path) != "orca":
            raise CoordKitError(
                "EXECUTOR_MISMATCH",
                f"orca_agent executor binary does not identify as orca: {orca.binary_path!r}",
                detail={"channel": channel, "binary_path": orca.binary_path},
            )
        if not ch_cfg.worker_agent or not _SAFE_TOKEN_RE.fullmatch(ch_cfg.worker_agent):
            raise CoordKitError(
                "USAGE_ERROR",
                (
                    f"managed_worker channel {channel!r} requires "
                    f"[channels.{channel}].worker_agent in coord-hosts.toml"
                ),
                detail={
                    "channel": channel,
                    "mode": mode,
                    "reason": "worker_agent_not_configured",
                },
            )
        return {
            "channel": channel,
            "mode": mode,
            "host": "local",
            "orca_binary": orca.binary_path,
            "worker_agent": ch_cfg.worker_agent,
            "allowed_modes": allowed,
            "fallback_modes": ch_cfg.fallback_modes,
        }
    if mode not in REMOTE_LAUNCH_MODES:
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            f"launch mode {mode!r} has no supported transport contract",
            detail={"channel": channel, "mode": mode, "reason": "mode_not_supported"},
        )

    remote_host = hosts_cfg.hosts.get("remote")
    if remote_host is None or not remote_host.ssh_alias:
        raise CoordKitError(
            "USAGE_ERROR",
            (
                f"remote launch mode {mode!r} for channel {channel!r} is disabled: "
                "remote host not configured ([hosts.remote] absent)"
            ),
            detail={
                "channel": channel,
                "mode": mode,
                "reason": "remote_host_not_configured",
            },
        )
    orca_remote = _single_executor(hosts_cfg, "orca_agent")
    if _binary_stem(orca_remote.binary_path) != "orca":
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            f"orca_agent executor binary does not identify as orca: {orca_remote.binary_path!r}",
            detail={"channel": channel, "binary_path": orca_remote.binary_path},
        )
    ssh_exec = _single_executor(hosts_cfg, "remote_ssh")
    if _binary_stem(ssh_exec.binary_path) != "ssh":
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            f"remote_ssh executor binary does not identify as ssh: {ssh_exec.binary_path!r}",
            detail={"channel": channel, "binary_path": ssh_exec.binary_path},
        )
    local_host = hosts_cfg.hosts.get("local")
    if local_host is None or not local_host.scp_path or _binary_stem(local_host.scp_path) != "scp":
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            "remote launch requires [hosts.local].scp_path naming scp",
            detail={"channel": channel},
        )
    if not remote_host.python_path or not _SAFE_REMOTE_EXEC_PATH_RE.fullmatch(
        remote_host.python_path
    ):
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            (
                "remote launch requires a safe absolute [hosts.remote].python_path "
                "(it is passed on the remote command line)"
            ),
            detail={"channel": channel, "python_path": remote_host.python_path},
        )
    launch_command = _validate_launch_command(ch_cfg.launch_command, channel=channel)
    return {
        "channel": channel,
        "mode": mode,
        "host": "remote",
        "ssh_binary": ssh_exec.binary_path,
        "scp_binary": local_host.scp_path,
        "ssh_alias": remote_host.ssh_alias,
        "remote_python": remote_host.python_path,
        "orca_binary": orca_remote.binary_path,
        "launch_command": launch_command,
        "allowed_modes": allowed,
        "fallback_modes": ch_cfg.fallback_modes,
    }


def _binary_available(binary_path: str) -> tuple[bool, str]:
    """Return True iff binary_path resolves to an existing executable regular file."""
    raw = (binary_path or "").strip()
    if not raw:
        return False, "binary_path_empty"
    if "/" in raw or "\\" in raw or re.match(r"^[A-Za-z]:", raw):
        p = Path(raw)
        if not p.is_file():
            return False, "binary_not_found"
        if not os.access(str(p), os.X_OK):
            return False, "binary_not_executable"
        return True, str(p)
    found = shutil.which(raw)
    return (True, found) if found else (False, "binary_not_on_path")


def verify_executor_available(executor: Mapping[str, Any]) -> dict[str, Any]:
    """Verify every local binary required by the current channel/mode exists now."""
    checked: dict[str, str] = {}
    for key in ("orca_binary", "ssh_binary", "scp_binary"):
        if key not in executor:
            continue
        ok, info = _binary_available(str(executor[key]))
        if not ok:
            raise CoordKitError(
                "EXECUTOR_UNAVAILABLE",
                (
                    f"executor verification refused: {key} {executor[key]!r} for channel "
                    f"{executor.get('channel')!r} is unavailable ({info})"
                ),
                detail={
                    "channel": executor.get("channel"),
                    "mode": executor.get("mode"),
                    "executor_key": key,
                    "binary_path": executor[key],
                    "reason": info,
                },
            )
        checked[key] = info
    return checked


def probe_remote_orca_runtime(
    *,
    executor: Mapping[str, Any],
    environment: str,
    runner: ProcRunner | None = None,
) -> dict[str, Any]:
    """Read-only remote Orca probe: ``orca terminal list --environment <remote> --json``."""
    argv = [
        str(executor["orca_binary"]),
        "terminal",
        "list",
        "--environment",
        environment,
        "--json",
    ]
    run_fn = runner if runner is not None else default_proc_runner
    try:
        proc = run_fn(argv, timeout=PROBE_TIMEOUT_S, env=_orca_env())
    except subprocess.TimeoutExpired:
        return {"available": False, "reason": "orca_terminal_list_timeout", "argv": argv}
    except OSError as exc:
        return {"available": False, "reason": f"orca_not_executable: {exc}", "argv": argv}
    out = _decode(proc.stdout)
    if proc.returncode == 0:
        try:
            doc = json.loads(out)
        except ValueError:
            doc = None
        if isinstance(doc, (dict, list)):
            return {"available": True, "rc": 0, "argv": argv}
        return {
            "available": False,
            "reason": "orca_terminal_list_unparseable",
            "rc": 0,
            "argv": argv,
        }
    return {
        "available": False,
        "reason": f"orca_terminal_list_rc_{proc.returncode}",
        "rc": proc.returncode,
        "stderr_tail": _decode(proc.stderr)[-300:],
        "argv": argv,
    }


def enforce_remote_mode_order(
    *,
    channel: str,
    mode: str,
    orca_probe: Mapping[str, Any],
    nohup_reason: str | None,
    fallback_modes: Sequence[str] = (),
) -> str | None:
    """Enforce remote mode precedence: Orca terminal first, fallback only when unavailable.

    Returns the fallback reason to register in the ledger hold (``None`` for
    ``orca_terminal``). Eligible fallback modes must be declared per channel in
    ``coord-hosts.toml`` (``fallback_modes``).
    """
    available = bool(orca_probe.get("available"))
    if mode == "orca_terminal":
        if not available:
            raise CoordKitError(
                "EXECUTOR_UNAVAILABLE",
                (
                    f"remote Orca runtime unavailable for {channel} "
                    f"({orca_probe.get('reason')}); choose a registered fallback "
                    "form explicitly (no silent fallback)"
                ),
                detail={"channel": channel, "mode": mode, "orca_probe": dict(orca_probe)},
            )
        return None
    if mode not in REMOTE_FALLBACK_MODES or mode not in fallback_modes:
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            f"mode {mode!r} is not a configured remote fallback form for {channel!r}",
            detail={
                "channel": channel,
                "mode": mode,
                "fallback_modes": list(fallback_modes),
            },
        )
    if available:
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            (
                f"remote mode order violation: remote Orca runtime is available, "
                f"fallback {mode!r} is forbidden for {channel}"
            ),
            detail={
                "channel": channel,
                "mode": mode,
                "reason": "orca_available_fallback_forbidden",
            },
        )
    reason = f"orca_terminal_unavailable:{orca_probe.get('reason')}"
    if mode == "remote_nohup":
        if not nohup_reason or not nohup_reason.strip():
            raise CoordKitError(
                "REMOTE_FALLBACK_CONTRACT_VIOLATION",
                (
                    "remote_nohup fallback requires a non-empty --nohup-reason "
                    "registered in ledger"
                ),
                detail={"channel": channel, "mode": mode},
            )
        reason += f"; tmux_unavailable_nohup:{nohup_reason.strip()}"
    return reason


# -- Fixed remote launcher (reviewed script text) ----------------------------

_REMOTE_PARAMS_LOADER = "\n".join(
    [
        'PARAMS_SH="$("$PY" - "$PARAMS_FILE" <<\'PY\'',
        "import json, shlex, sys",
        "d = json.load(open(sys.argv[1], encoding='utf-8'))",
        "keys = ('CHANNEL', 'MODE', 'REMOTE_REPO', 'REVIEW_TREE', 'CANDIDATE_SHA', 'OUTBOX_DIR',",
        "        'SESSION', 'NOHUP_REASON', 'SELF_PATH', 'PARAMS_PATH', 'PROMPT_STAGED')",
        "for k in keys:",
        "    v = d[k]",
        "    if not isinstance(v, str) or any(ord(c) < 0x20 for c in v):",
        "        raise SystemExit(2)",
        "    print(f'{k}={shlex.quote(v)}')",
        "staged, names = d['ATT_STAGED'], d['ATT_NAMES']",
        "if not (isinstance(staged, list) and isinstance(names, list)"
        " and len(staged) == len(names)):",
        "    raise SystemExit(2)",
        "for n in names:",
        "    if not isinstance(n, str) or not n or '/' in n or n in ('.', '..')"
        " or any(ord(c) < 0x20 for c in n):",
        "        raise SystemExit(2)",
        "print('ATT_STAGED=(' + ' '.join(shlex.quote(str(a)) for a in staged) + ')')",
        "print('ATT_NAMES=(' + ' '.join(shlex.quote(n) for n in names) + ')')",
        "PY",
        ')" || { echo "COORDKIT_REMOTE params_invalid" >&2; exit 64; }',
        'eval "$PARAMS_SH"',
    ]
)

def _validate_launch_command(launch_command: Any, *, channel: str) -> str:
    """Validate a user-configured single-line ASCII remote launcher command template."""
    if (
        not isinstance(launch_command, str)
        or not launch_command.strip()
        or not launch_command.isascii()
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in launch_command)
    ):
        raise CoordKitError(
            "USAGE_ERROR",
            (
                f"remote channel {channel!r} requires a non-empty single-line ASCII "
                f"[channels.{channel}].launch_command in coord-hosts.toml"
            ),
            detail={"channel": channel, "reason": "launch_command_not_configured"},
        )
    return launch_command.strip()


def _render_remote_run_block(launch_command: str, *, channel: str) -> str:
    """Render the remote ``run`` arm from a validated user-configured command template.

    Supports optional ``{prompt_file}``, ``{outbox_dir}``, and ``{review_tree}``
    placeholders alongside direct ``$OUTBOX_DIR`` / ``$REVIEW_TREE`` shell
    references, and writes the process exit code exclusively to
    ``$OUTBOX_DIR/run.rc`` (single line ``RC=<n>``).
    """
    cmd = _validate_launch_command(launch_command, channel=channel)
    rendered = (
        cmd.replace("{prompt_file}", "$OUTBOX_DIR/prompt.txt")
        .replace("{outbox_dir}", "$OUTBOX_DIR")
        .replace("{review_tree}", "$REVIEW_TREE")
    )
    return "\n".join(
        [
            f'  ( {rendered} ) </dev/null 2>&1 | tee "$OUTBOX_DIR/run.log"',
            "  RUN_RC=${PIPESTATUS[0]}",
            '  echo "RC=$RUN_RC" >> "$OUTBOX_DIR/run.log"',
            '  ( set -o noclobber; echo "RC=$RUN_RC" > "$OUTBOX_DIR/run.rc" ) 2>/dev/null',
        ]
    )


def build_remote_launch_script(
    channel: str,
    *,
    allowed_modes: Sequence[str],
    launch_command: str,
) -> str:
    """Build the reviewed fixed ``/bin/bash`` launcher for one configured remote channel.

    Actions: ``check`` (read-only detection) | ``launch`` (prepare +
    tmux/nohup start) | ``prepare`` (prepare only; the Orca managed terminal
    then runs ``run``) | ``run`` (the configured remote command itself).
    """
    if (
        not isinstance(channel, str)
        or not channel.isascii()
        or not _SAFE_TOKEN_RE.fullmatch(channel)
    ):
        raise CoordKitError(
            "USAGE_ERROR",
            f"invalid remote channel identifier {channel!r}",
            detail={"channel": channel, "reason": "invalid_channel"},
        )
    modes = tuple(allowed_modes)
    if not modes:
        raise CoordKitError(
            "USAGE_ERROR",
            f"channel {channel!r} has no configured launch modes",
            detail={"channel": channel, "reason": "channel_not_configured"},
        )
    if not any(m in REMOTE_LAUNCH_MODES for m in modes):
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            f"channel {channel!r} has no configured remote launch modes",
            detail={
                "channel": channel,
                "allowed_modes": list(modes),
                "reason": "no_remote_launch_modes",
            },
        )
    run_block = _render_remote_run_block(launch_command, channel=channel)
    mode_case = "\n".join(
        ["check_form() {", '  case "$MODE" in']
        + (["    orca_terminal) : ;;"] if "orca_terminal" in modes else [])
        + (
            [
                '    remote_tmux) [ "$HAVE_TMUX" -eq 1 ]'
                ' || { echo "COORDKIT_REMOTE form tmux_unavailable" >&2; exit 68; } ;;',
            ]
            if "remote_tmux" in modes
            else []
        )
        + (
            [
                '    remote_nohup) [ "$HAVE_TMUX" -eq 0 ]'
                ' || { echo "COORDKIT_REMOTE form tmux_available_nohup_forbidden"'
                ' >&2; exit 68; }',
                '                  [ -n "$NOHUP_REASON" ]'
                ' || { echo "COORDKIT_REMOTE form nohup_reason_missing" >&2; exit 68; } ;;',
            ]
            if "remote_nohup" in modes
            else []
        )
        + ['    *) echo "COORDKIT_REMOTE mode_not_approved" >&2; exit 64 ;;', "  esac", "}"]
    )
    start_branches: list[str] = []
    if "remote_tmux" in modes:
        kw = "if" if not start_branches else "elif"
        start_branches += [
            f'  {kw} [ "$MODE" = "remote_tmux" ]; then',
            '    tmux new-session -d -s "$SESSION" -c "$REVIEW_TREE"'
            ' /bin/bash "$SELF_PATH" run "$PARAMS_PATH" "$PY" \\',
            '      || { echo "COORDKIT_REMOTE launch_failed tmux_new_session" >&2; exit 69; }',
            '    echo "COORDKIT_LAUNCHED mode=remote_tmux session=$SESSION"',
        ]
    if "remote_nohup" in modes:
        kw = "if" if not start_branches else "elif"
        start_branches += [
            f'  {kw} [ "$MODE" = "remote_nohup" ]; then',
            '    nohup /bin/bash "$SELF_PATH" run "$PARAMS_PATH" "$PY" >/dev/null 2>&1 &',
            '    echo "COORDKIT_LAUNCHED mode=remote_nohup pid=$!"',
        ]
    if start_branches:
        start_cmd = "\n".join(
            start_branches
            + [
                "  else",
                '    echo "COORDKIT_REMOTE launch_action_not_for_mode" >&2; exit 64',
                "  fi",
            ]
        )
    else:
        start_cmd = '  echo "COORDKIT_REMOTE launch_action_not_for_mode" >&2; exit 64'
    lines = [
        "#!/bin/bash",
        f"# coord-kit reviewed fixed remote launcher - channel={channel}.",
        "# Exit codes: 0 ok | 64 usage | 65 collision | 66 commit missing"
        " | 67 checkout | 68 form | 69 launch.",
        "set -uo pipefail",
        'ACTION="${1:-}"',
        'PARAMS_FILE="${2:-}"',
        'PY="${3:-}"',
        'if [ -z "$ACTION" ] || [ -z "$PARAMS_FILE" ] || [ -z "$PY" ]'
        ' || [ ! -f "$PARAMS_FILE" ]; then',
        '  echo "COORDKIT_REMOTE usage" >&2; exit 64',
        "fi",
        _REMOTE_PARAMS_LOADER,
        f'[ "$CHANNEL" = "{channel}" ]'
        ' || { echo "COORDKIT_REMOTE channel_mismatch" >&2; exit 64; }',
        "HAVE_TMUX=0",
        "if command -v tmux >/dev/null 2>&1; then HAVE_TMUX=1; fi",
        "# remote-side detection: zero overwrite, zero pre-kill"
        " (existing inbox attachments included)",
        "detect() {",
        '  if [ "${#CANDIDATE_SHA}" -ne 40 ] || [ -n "${CANDIDATE_SHA//[0-9a-f]/}" ]; then'
        ' echo "COORDKIT_REMOTE bad_sha" >&2; exit 64; fi',
        '  if [ -e "$REVIEW_TREE" ] || [ -L "$REVIEW_TREE" ]; then'
        ' echo "COORDKIT_REMOTE collision review_tree_exists" >&2; exit 65; fi',
        '  if [ -L "$OUTBOX_DIR" ] || { [ -e "$OUTBOX_DIR" ] && [ ! -d "$OUTBOX_DIR" ]; }; then'
        ' echo "COORDKIT_REMOTE collision outbox_not_dir" >&2; exit 65; fi',
        '  for f in "$OUTBOX_DIR"/run.log "$OUTBOX_DIR"/run.rc "$OUTBOX_DIR"/VERDICT*'
        ' "$OUTBOX_DIR"/REVIEW* "$OUTBOX_DIR"/prompt.txt "$OUTBOX_DIR"/inbox'
        ' "$OUTBOX_DIR"/.launch-reservation; do',
        '    if [ -e "$f" ] || [ -L "$f" ]; then'
        ' echo "COORDKIT_REMOTE collision outbox_artifacts_exist" >&2; exit 65; fi',
        "  done",
        '  if [ "$HAVE_TMUX" -eq 1 ] && tmux has-session -t "=$SESSION" 2>/dev/null; then',
        '    echo "COORDKIT_REMOTE collision session_exists" >&2; exit 65',
        "  fi",
        "}",
        mode_case,
        "place_new() {  # exclusive create: never overwrites an existing file",
        '  ( set -o noclobber; cat -- "$1" > "$2" ) 2>/dev/null'
        ' || { echo "COORDKIT_REMOTE collision placement_exists $2" >&2; exit 65; }',
        '  rm -f -- "$1"',
        "}",
        "prepare() {",
        "  detect",
        "  check_form",
        '  git -C "$REMOTE_REPO" cat-file -e "${CANDIDATE_SHA}^{commit}" 2>/dev/null'
        ' || { echo "COORDKIT_REMOTE commit_missing" >&2; exit 66; }',
        '  mkdir -p -- "$OUTBOX_DIR"'
        ' || { echo "COORDKIT_REMOTE outbox_prepare_failed" >&2; exit 69; }',
        '  ( set -o noclobber; : > "$OUTBOX_DIR/.launch-reservation" ) 2>/dev/null \\',
        '    || { echo "COORDKIT_REMOTE collision reservation_race" >&2; exit 65; }',
        '  git -C "$REMOTE_REPO" worktree add --detach "$REVIEW_TREE" "$CANDIDATE_SHA"'
        " >/dev/null 2>&1 \\",
        '    || { echo "COORDKIT_REMOTE checkout_failed" >&2; exit 67; }',
        '  HEAD_NOW="$(git -C "$REVIEW_TREE" rev-parse HEAD 2>/dev/null)"',
        '  [ "$HEAD_NOW" = "$CANDIDATE_SHA" ]'
        ' || { echo "COORDKIT_REMOTE checkout_head_mismatch" >&2; exit 67; }',
        '  place_new "$PROMPT_STAGED" "$OUTBOX_DIR/prompt.txt"',
        '  if [ "${#ATT_STAGED[@]}" -gt 0 ]; then',
        '    mkdir -- "$OUTBOX_DIR/inbox" 2>/dev/null'
        ' || { echo "COORDKIT_REMOTE collision inbox_exists" >&2; exit 65; }',
        '    for i in "${!ATT_STAGED[@]}"; do'
        ' place_new "${ATT_STAGED[$i]}" "$OUTBOX_DIR/inbox/${ATT_NAMES[$i]}"; done',
        "  fi",
    ]
    lines += [
        "}",
        'case "$ACTION" in',
        "check)",
        "  detect",
        "  check_form",
        '  echo "COORDKIT_CHECK clear"',
        "  exit 0 ;;",
        "prepare)",
        '  [ "$MODE" = "orca_terminal" ]'
        ' || { echo "COORDKIT_REMOTE prepare_action_not_for_mode" >&2; exit 64; }',
        "  prepare",
        '  echo "COORDKIT_PREPARED mode=orca_terminal"',
        "  exit 0 ;;",
        "launch)",
        "  prepare",
        start_cmd,
        "  exit 0 ;;",
        "run)",
        '  cd "$REVIEW_TREE" || exit 69',
        run_block,
        " ;;",
        "*)",
        '  echo "COORDKIT_REMOTE usage" >&2; exit 64 ;;',
        "esac",
        "",
    ]
    return "\n".join(lines)


def normalize_scp_local_path(local_path: Path | str) -> str:
    """Normalize a Windows/MSYS mixed local path for scp argv without shell quoting."""
    raw = str(local_path).strip()
    m_msys = re.match(r"^/([A-Za-z])/(.*)$", raw)
    if m_msys:
        return f"{m_msys.group(1).upper()}:/{m_msys.group(2)}"
    return raw.replace("\\", "/")


def remote_staging_prefix(request_key: str) -> str:
    """Derive a safe, unique ``/tmp`` staging prefix from the request key."""
    return "/tmp/coordkit-" + hashlib.sha256(request_key.encode("utf-8")).hexdigest()[:20]


def validate_remote_path(value: str, *, label: str) -> str:
    """Validate that a remote path is an absolute single-line POSIX path."""
    if (
        not isinstance(value, str)
        or not value.startswith("/")
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)
    ):
        raise CoordKitError(
            "INVALID_INPUT",
            f"{label} must be an absolute POSIX remote path without control chars: {value!r}",
        )
    if "/../" in value + "/" or value.rstrip("/") == "":
        raise CoordKitError(
            "INVALID_INPUT",
            f"{label} must not contain '..' or be the root: {value!r}",
        )
    return value.rstrip("/")


def is_safe_session_name(session: str) -> bool:
    return bool(_SAFE_SESSION_RE.fullmatch(session or ""))


def default_tmux_session(request_key: str) -> str:
    return "ckrv-" + hashlib.sha256(request_key.encode("utf-8")).hexdigest()[:16]


def _remote_params(
    *,
    channel: str,
    mode: str,
    remote_repo: str,
    review_tree: str,
    remote_outbox_dir: str,
    session: str,
    nohup_reason: str | None,
    candidate_sha: str,
    remote_script: str,
    remote_params: str,
    remote_prompt: str,
    remote_atts: Sequence[str],
    att_names: Sequence[str],
) -> dict[str, Any]:
    return {
        "CHANNEL": channel,
        "MODE": mode,
        "REMOTE_REPO": validate_remote_path(remote_repo, label="--remote-repo"),
        "REVIEW_TREE": validate_remote_path(review_tree, label="--review-tree"),
        "CANDIDATE_SHA": candidate_sha,
        "OUTBOX_DIR": validate_remote_path(remote_outbox_dir, label="--remote-outbox-dir"),
        "SESSION": session,
        "NOHUP_REASON": nohup_reason or "",
        "SELF_PATH": remote_script,
        "PARAMS_PATH": remote_params,
        "PROMPT_STAGED": remote_prompt,
        "ATT_STAGED": list(remote_atts),
        "ATT_NAMES": list(att_names),
    }


def _validate_remote_basics(
    executor: Mapping[str, Any],
    candidate_sha: str,
    session: str,
    mode: str,
    channel: str,
    *,
    allowed_modes: Sequence[str] | None = None,
    hosts_cfg: hosts.HostsConfig | None = None,
) -> tuple[str, tuple[str, ...], str]:
    if not _HEX40_RE.fullmatch(candidate_sha):
        raise CoordKitError(
            "INVALID_GIT_REF",
            f"candidate_sha must be full 40-hex: {candidate_sha!r}",
        )
    if not _SAFE_SESSION_RE.fullmatch(session):
        raise CoordKitError(
            "INVALID_INPUT",
            f"tmux session name must match {_SAFE_SESSION_RE.pattern}: {session!r}",
        )
    if (
        not isinstance(channel, str)
        or not channel.isascii()
        or not _SAFE_TOKEN_RE.fullmatch(channel)
    ):
        raise CoordKitError(
            "USAGE_ERROR",
            f"invalid remote channel identifier {channel!r}",
            detail={"channel": channel, "reason": "invalid_channel"},
        )
    exec_channel = executor.get("channel")
    if not isinstance(exec_channel, str) or exec_channel != channel:
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            (
                f"executor bound to channel {exec_channel!r} cannot plan for "
                f"channel {channel!r}"
            ),
            detail={
                "channel": channel,
                "executor_channel": exec_channel,
                "reason": "executor_channel_mismatch",
            },
        )
    exec_host = executor.get("host")
    if exec_host is not None and exec_host != "remote":
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            f"remote planner requires a remote executor, got host={exec_host!r}",
            detail={
                "channel": channel,
                "host": exec_host,
                "reason": "executor_host_mismatch",
            },
        )
    exec_mode = executor.get("mode")
    if exec_mode is not None and exec_mode not in REMOTE_LAUNCH_MODES:
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            f"executor mode {exec_mode!r} is not a remote launch mode",
            detail={
                "channel": channel,
                "mode": mode,
                "executor_mode": exec_mode,
                "reason": "executor_mode_not_remote",
            },
        )
    raw_exec_modes = executor.get("allowed_modes")
    if isinstance(raw_exec_modes, (str, bytes)) or not isinstance(raw_exec_modes, Sequence):
        configured_modes: tuple[str, ...] = ()
    else:
        configured_modes = tuple(raw_exec_modes)

    if hosts_cfg is not None:
        ch_cfg = hosts_cfg.channels.get(channel)
        if ch_cfg is None or not ch_cfg.launch_modes:
            raise CoordKitError(
                "USAGE_ERROR",
                f"channel {channel!r} is not configured in coord-hosts.toml",
                detail={"channel": channel, "reason": "channel_not_configured"},
            )
        if not hosts_cfg.has_remote_host():
            raise CoordKitError(
                "USAGE_ERROR",
                (
                    f"remote launch mode {mode!r} for channel {channel!r} is disabled: "
                    "remote host not configured ([hosts.remote] absent)"
                ),
                detail={
                    "channel": channel,
                    "mode": mode,
                    "reason": "remote_host_not_configured",
                },
            )
        if configured_modes != ch_cfg.launch_modes:
            raise CoordKitError(
                "EXECUTOR_MISMATCH",
                (
                    f"executor allowed_modes {list(configured_modes)} does not match "
                    f"configured launch_modes {list(ch_cfg.launch_modes)} for {channel!r}"
                ),
                detail={
                    "channel": channel,
                    "executor_modes": list(configured_modes),
                    "configured_modes": list(ch_cfg.launch_modes),
                    "reason": "executor_modes_mismatch",
                },
            )
        configured_modes = ch_cfg.launch_modes
        cfg_cmd = _validate_launch_command(ch_cfg.launch_command, channel=channel)
        exec_cmd = _validate_launch_command(executor.get("launch_command"), channel=channel)
        if exec_cmd != cfg_cmd:
            raise CoordKitError(
                "EXECUTOR_MISMATCH",
                f"executor launch_command does not match config for channel {channel!r}",
                detail={"channel": channel, "reason": "executor_launch_command_mismatch"},
            )
        launch_command = cfg_cmd
    else:
        launch_command = _validate_launch_command(executor.get("launch_command"), channel=channel)

    if not configured_modes:
        raise CoordKitError(
            "USAGE_ERROR",
            f"channel {channel!r} is not configured in coord-hosts.toml",
            detail={"channel": channel, "reason": "channel_not_configured"},
        )
    if allowed_modes is not None:
        if isinstance(allowed_modes, (str, bytes)) or not isinstance(allowed_modes, Sequence):
            raise CoordKitError(
                "INVALID_INPUT",
                "allowed_modes must be a sequence of mode tokens",
                detail={"channel": channel},
            )
        requested_modes = tuple(allowed_modes)
        if requested_modes != configured_modes:
            raise CoordKitError(
                "CHANNEL_MODE_FORBIDDEN",
                (
                    f"allowed_modes override is forbidden for channel {channel!r} "
                    f"(configured {list(configured_modes)}, got {list(requested_modes)})"
                ),
                detail={
                    "channel": channel,
                    "mode": mode,
                    "allowed_modes": list(configured_modes),
                    "override_modes": list(requested_modes),
                    "reason": "allowed_modes_override_forbidden",
                },
            )
    if mode not in configured_modes or mode not in REMOTE_LAUNCH_MODES:
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            f"mode {mode!r} not approved for {channel!r}",
            detail={"channel": channel, "mode": mode, "allowed_modes": list(configured_modes)},
        )
    alias = executor.get("ssh_alias")
    if not isinstance(alias, str) or not _SAFE_TOKEN_RE.fullmatch(alias):
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            f"ssh alias is not a safe token: {alias!r}",
        )
    return alias, configured_modes, launch_command


def _ssh_launcher_argv(
    executor: Mapping[str, Any],
    alias: str,
    remote_script: str,
    action: str,
    remote_params: str,
) -> list[str]:
    argv = [
        str(executor["ssh_binary"]),
        "-o",
        f"ConnectTimeout={SSH_CONNECT_TIMEOUT_S}",
        "-o",
        "BatchMode=yes",
        alias,
        "/bin/bash",
        remote_script,
        action,
        remote_params,
        str(executor["remote_python"]),
    ]
    for tok in argv[5:]:
        if not (_SAFE_TOKEN_RE.fullmatch(tok) or _SAFE_REMOTE_EXEC_PATH_RE.fullmatch(tok)):
            raise CoordKitError(
                "INVALID_INPUT",
                f"remote command token is not a safe identifier/path: {tok!r}",
            )
    return argv


def _scp_argv(executor: Mapping[str, Any], alias: str, src: str, dst: str) -> list[str]:
    scp_opts = ["-q", "-o", f"ConnectTimeout={SSH_CONNECT_TIMEOUT_S}", "-o", "BatchMode=yes"]
    return [str(executor["scp_binary"]), *scp_opts, normalize_scp_local_path(src), f"{alias}:{dst}"]


def prepare_remote_check_plan(
    *,
    executor: Mapping[str, Any],
    local_staging_dir: Path,
    request_key: str,
    channel: str,
    mode: str,
    remote_repo: str,
    review_tree: str,
    remote_outbox_dir: str,
    session: str,
    nohup_reason: str | None,
    candidate_sha: str,
    allowed_modes: Sequence[str] | None = None,
    hosts_cfg: hosts.HostsConfig | None = None,
) -> dict[str, Any]:
    """Prepare read-only remote detection before any reservation or ledger hold.

    Transfers only the reviewed launcher and a check params file; the remote
    ``check`` action creates nothing.
    """
    alias, modes, launch_command = _validate_remote_basics(
        executor,
        candidate_sha,
        session,
        mode,
        channel,
        allowed_modes=allowed_modes,
        hosts_cfg=hosts_cfg,
    )
    prefix = remote_staging_prefix(request_key)
    remote_script, remote_check = f"{prefix}-launch.sh", f"{prefix}-check.json"
    script_text = build_remote_launch_script(
        channel,
        allowed_modes=modes,
        launch_command=launch_command,
    )
    params = _remote_params(
        channel=channel,
        mode=mode,
        remote_repo=remote_repo,
        review_tree=review_tree,
        remote_outbox_dir=remote_outbox_dir,
        session=session,
        nohup_reason=nohup_reason,
        candidate_sha=candidate_sha,
        remote_script=remote_script,
        remote_params=remote_check,
        remote_prompt=f"{prefix}-prompt.txt",
        remote_atts=[],
        att_names=[],
    )
    staging = _call_checkout(checkout.check_no_links_in_path, local_staging_dir, must_exist=False)
    staging.mkdir(parents=True, exist_ok=True)
    local_script, local_check = staging / "launch.sh", staging / "check.json"
    local_script.write_bytes(script_text.encode("utf-8"))
    local_check.write_bytes(json.dumps(params, ensure_ascii=False, indent=2).encode("utf-8"))
    return {
        "script_sha256": hashlib.sha256(script_text.encode("utf-8")).hexdigest(),
        "scp_argvs": [
            _scp_argv(executor, alias, str(local_script), remote_script),
            _scp_argv(executor, alias, str(local_check), remote_check),
        ],
        "ssh_check_argv": _ssh_launcher_argv(executor, alias, remote_script, "check", remote_check),
        "session": session,
        "ssh_alias": alias,
    }


def execute_remote_check(
    plan: Mapping[str, Any],
    *,
    runner: ProcRunner | None = None,
) -> dict[str, Any]:
    """Run read-only remote detection.

    Returns ``{status: clear|collision|rejected|transport_failed|unknown, ...}``
    with ``captures`` holding raw runner-boundary byte samples for each check
    stage call (two ``scp`` transfers plus ``ssh check``) for lossless
    ``evidence_v1`` encoding.
    """
    run_fn = runner if runner is not None else default_proc_runner
    steps: list[dict[str, Any]] = []
    captures: list[dict[str, Any]] = []
    for idx, argv in enumerate(plan["scp_argvs"]):
        cid = f"4.{idx}"
        try:
            proc = run_fn(list(argv), timeout=TRANSFER_TIMEOUT_S, env=None)
        except subprocess.TimeoutExpired as exc:
            captures.append(
                {
                    "id": cid,
                    "argv": list(argv),
                    "rc": None,
                    "stdout": getattr(exc, "output", None),
                    "transport": "timeout",
                    "complete": False,
                }
            )
            return {
                "status": "transport_failed",
                "reason": f"scp_failed: {exc}",
                "steps": steps,
                "captures": captures,
            }
        except OSError as exc:
            captures.append(
                {
                    "id": cid,
                    "argv": list(argv),
                    "rc": None,
                    "stdout": None,
                    "transport": "spawn_failed",
                    "complete": False,
                }
            )
            return {
                "status": "transport_failed",
                "reason": f"scp_failed: {exc}",
                "steps": steps,
                "captures": captures,
            }
        captures.append(
            {
                "id": cid,
                "argv": list(argv),
                "rc": proc.returncode,
                "stdout": proc.stdout,
                "transport": "returned",
                "complete": True,
            }
        )
        steps.append({"argv": list(argv), "rc": proc.returncode})
        if proc.returncode != 0:
            return {
                "status": "transport_failed",
                "reason": "scp_failed",
                "stderr": _decode(proc.stderr)[-400:],
                "steps": steps,
                "captures": captures,
            }
    argv = list(plan["ssh_check_argv"])
    try:
        proc = run_fn(argv, timeout=PROBE_TIMEOUT_S, env=None)
    except subprocess.TimeoutExpired as exc:
        check_id = f"4.{len(plan['scp_argvs'])}"
        captures.append(
            {
                "id": check_id,
                "argv": argv,
                "rc": None,
                "stdout": getattr(exc, "output", None),
                "transport": "timeout",
                "complete": False,
            }
        )
        return {
            "status": "unknown",
            "reason": "ssh_check_timeout",
            "steps": steps,
            "captures": captures,
        }
    except OSError as exc:
        check_id = f"4.{len(plan['scp_argvs'])}"
        captures.append(
            {
                "id": check_id,
                "argv": argv,
                "rc": None,
                "stdout": None,
                "transport": "spawn_failed",
                "complete": False,
            }
        )
        return {
            "status": "transport_failed",
            "reason": f"ssh_not_executable: {exc}",
            "steps": steps,
            "captures": captures,
        }
    check_id = f"4.{len(plan['scp_argvs'])}"
    captures.append(
        {
            "id": check_id,
            "argv": argv,
            "rc": proc.returncode,
            "stdout": proc.stdout,
            "transport": "returned",
            "complete": True,
        }
    )
    steps.append({"argv": argv, "rc": proc.returncode})
    err = _decode(proc.stderr)[-400:]
    findings, obs = _marker_findings(proc.stdout, invocation="ssh-check", rc=proc.returncode)
    roles = {d.role for d in obs.declarations}
    if proc.returncode == REMOTE_RC_OK:
        # Full-stdout check verdict: stdout must contain exclusively the CHECK
        # marker; other action markers, corrupt lines, COORDKIT_REMOTE lines,
        # or stray log noise never clear.
        if roles == {_ev.MARKER_CHECK}:
            return {"status": "clear", "steps": steps, "captures": captures}
        if _ev.MARKER_CHECK not in roles:
            reason = "check_marker_missing"
        elif roles & {
            _ev.MARKER_PREPARED,
            _ev.MARKER_LAUNCHED,
            _ev.MARKER_CORRUPT,
            _ev.MARKER_REMOTE,
        }:
            reason = "check_marker_not_exclusive"
        else:
            reason = "check_marker_noise"
        return {
            "status": "unknown",
            "rc": proc.returncode,
            "reason": reason,
            "stdout_tail": _decode(proc.stdout)[-400:],
            "stderr": err,
            "steps": steps,
            "captures": captures,
        }
    if proc.returncode == REMOTE_RC_COLLISION:
        return {"status": "collision", "stderr": err, "steps": steps, "captures": captures}
    if proc.returncode in (REMOTE_RC_USAGE, REMOTE_RC_FORM_UNAVAILABLE):
        return {
            "status": "rejected",
            "rc": proc.returncode,
            "remote_rc_meaning": REMOTE_RC_MEANING[proc.returncode],
            "stderr": err,
            "steps": steps,
            "captures": captures,
        }
    return {
        "status": "unknown",
        "rc": proc.returncode,
        "stderr": err,
        "steps": steps,
        "captures": captures,
    }


def prepare_remote_transfer_plan(
    *,
    executor: Mapping[str, Any],
    local_staging_dir: Path,
    request_key: str,
    channel: str,
    mode: str,
    remote_repo: str,
    review_tree: str,
    remote_outbox_dir: str,
    session: str,
    nohup_reason: str | None,
    candidate_sha: str,
    material_bytes: bytes,
    attachments: Sequence[Mapping[str, Any]],
    remote_environment: str | None = None,
    allowed_modes: Sequence[str] | None = None,
    hosts_cfg: hosts.HostsConfig | None = None,
) -> dict[str, Any]:
    """Stage the fixed script, params, material, and attachments; emit strict argv lists."""
    alias, modes, launch_command = _validate_remote_basics(
        executor,
        candidate_sha,
        session,
        mode,
        channel,
        allowed_modes=allowed_modes,
        hosts_cfg=hosts_cfg,
    )
    prefix = remote_staging_prefix(request_key)
    remote_script = f"{prefix}-launch.sh"
    remote_params = f"{prefix}-params.json"
    remote_prompt = f"{prefix}-prompt.txt"
    remote_atts = [f"{prefix}-att{i}.bin" for i in range(len(attachments))]

    script_text = build_remote_launch_script(
        channel,
        allowed_modes=modes,
        launch_command=launch_command,
    )
    params = _remote_params(
        channel=channel,
        mode=mode,
        remote_repo=remote_repo,
        review_tree=review_tree,
        remote_outbox_dir=remote_outbox_dir,
        session=session,
        nohup_reason=nohup_reason,
        candidate_sha=candidate_sha,
        remote_script=remote_script,
        remote_params=remote_params,
        remote_prompt=remote_prompt,
        remote_atts=remote_atts,
        att_names=[str(a["name"]) for a in attachments],
    )

    staging = _call_checkout(checkout.check_no_links_in_path, local_staging_dir, must_exist=False)
    staging.mkdir(parents=True, exist_ok=True)
    local_script = staging / "launch.sh"
    local_params = staging / "params.json"
    local_prompt = staging / "prompt.txt"
    local_script.write_bytes(script_text.encode("utf-8"))
    local_params.write_bytes(json.dumps(params, ensure_ascii=False, indent=2).encode("utf-8"))
    local_prompt.write_bytes(material_bytes)

    transfers: list[tuple[str, str]] = [
        (str(local_script), remote_script),
        (str(local_params), remote_params),
        (str(local_prompt), remote_prompt),
    ]
    for att, remote in zip(attachments, remote_atts):
        transfers.append((str(att["path"]), remote))
    scp_argvs = [_scp_argv(executor, alias, src, dst) for src, dst in transfers]
    action = "prepare" if mode == "orca_terminal" else "launch"
    ssh_exec_argv = _ssh_launcher_argv(executor, alias, remote_script, action, remote_params)
    orca_terminal_argv: list[str] | None = None
    if mode == "orca_terminal":
        if not remote_environment or not _SAFE_TOKEN_RE.fullmatch(remote_environment):
            raise CoordKitError(
                "EXECUTOR_MISMATCH",
                f"orca_terminal requires a safe remote environment name: {remote_environment!r}",
            )
        orca_terminal_argv = [
            str(executor["orca_binary"]),
            "terminal",
            "create",
            "--environment",
            remote_environment,
            "--worktree",
            f"path:{params['REVIEW_TREE']}",
            "--title",
            session,
            "--command",
            " ".join(
                [
                    "/bin/bash",
                    remote_script,
                    "run",
                    remote_params,
                    str(executor["remote_python"]),
                ]
            ),
            "--json",
        ]
    return {
        "script_sha256": hashlib.sha256(script_text.encode("utf-8")).hexdigest(),
        "params": params,
        "local_script": str(local_script),
        "local_params": str(local_params),
        "remote_script": remote_script,
        "remote_params": remote_params,
        "scp_argvs": scp_argvs,
        "ssh_exec_argv": ssh_exec_argv,
        "orca_terminal_argv": orca_terminal_argv,
        "remote_environment": remote_environment,
        "mode": mode,
        "session": session,
        "ssh_alias": alias,
    }


def build_local_managed_argv(
    *,
    executor: Mapping[str, Any],
    review_tree: Path,
    material_file: Path,
) -> list[str]:
    """Build strict argv list (zero shell string, zero model injection) for managed_worker."""
    exec_host = executor.get("host")
    if exec_host is not None and exec_host != "local":
        raise CoordKitError(
            "EXECUTOR_MISMATCH",
            f"managed_worker requires a local executor, got host={exec_host!r}",
            detail={"channel": executor.get("channel"), "host": exec_host},
        )
    exec_mode = executor.get("mode")
    if exec_mode is not None and exec_mode != "managed_worker":
        raise CoordKitError(
            "CHANNEL_MODE_FORBIDDEN",
            f"managed_worker argv requires mode='managed_worker', got {exec_mode!r}",
            detail={"channel": executor.get("channel"), "mode": exec_mode},
        )
    agent = executor.get("worker_agent")
    if (
        not isinstance(agent, str)
        or not agent.isascii()
        or not _SAFE_TOKEN_RE.fullmatch(agent)
    ):
        raise CoordKitError(
            "USAGE_ERROR",
            (
                "local managed_worker executor requires a valid configured "
                "worker_agent token"
            ),
            detail={
                "channel": executor.get("channel"),
                "reason": "worker_agent_not_configured",
            },
        )
    return [
        str(executor["orca_binary"]),
        "orchestration",
        "worker-start",
        "--environment",
        "local",
        "--agent",
        agent,
        "--worktree",
        f"path:{review_tree}",
        "--spec-file",
        str(material_file),
        "--json",
    ]


# -- Execution & evidence-chain reconciliation -------------------------------


def _decode(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _evidence_summary(findings: "_evr.Findings") -> dict[str, Any]:
    """Return reconciliation summary (classification, vetoes, conflicts, parse issues)."""
    return {
        "classification": findings.classification,
        "command_vetoes": [v[0] for v in findings.command_vetoes],
        "conflicts": [
            {
                "group": c.group,
                "axis": c.axis,
                "note": c.note,
                "endpoints": [str(e[0]) for e in c.endpoints],
            }
            for c in findings.conflicts
        ],
        "parse_issues": sorted({i.code for i in findings.invalid}),
    }


def _launch_findings(
    argv: Sequence[str] | None,
    rc: int | None,
    stdout: bytes | str | None,
    *,
    invocation: str,
    attempt_ref: str = "",
    site: str = "local",
) -> "_evr.Findings":
    """Reconcile one launch command's argv (constructed) and response (with transport_rc)."""
    obs: list[_ev.Observation] = []
    if argv is not None:
        obs.append(
            _ev.extract(
                _ev.Source(
                    producer="Y07",
                    protocol=_ev.PROTOCOL_ARGV,
                    invocation=invocation,
                    attempt_ref=attempt_ref,
                    generation="unknown",
                    phase=_ev.POINT_CONSTRUCTED,
                    observed_at="",
                    site=site,
                    artifact_or_row="argv",
                    ordinal=0,
                ),
                [str(t) for t in argv],
            )
        )
    if stdout is not None:
        payload = bytes(stdout) if isinstance(stdout, (bytes, bytearray)) else stdout
        obs.append(
            _ev.extract(
                _ev.Source(
                    producer="Y07",
                    protocol=_ev.PROTOCOL_JSON,
                    invocation=invocation,
                    attempt_ref=attempt_ref,
                    generation="unknown",
                    phase=_ev.POINT_RESPONSE,
                    observed_at="",
                    site=site,
                    artifact_or_row="stdout",
                    ordinal=1,
                    transport_rc=rc,
                ),
                payload,
            )
        )
    return _evr.reconcile(_ev.collect(obs), _evr.Subject(), _ev.ROLE_REGISTRY)


def _marker_findings(
    stdout: bytes | str | None,
    *,
    invocation: str,
    rc: int | None,
    attempt_ref: str = "",
    site: str = "remote",
) -> tuple["_evr.Findings", _ev.Observation]:
    """Reconcile a full-stdout SSH marker stream (mixed/conflicting/corrupt lines)."""
    payload = stdout if stdout is not None else ""
    obs = _ev.extract(
        _ev.Source(
            producer="Y08",
            protocol=_ev.PROTOCOL_MARKER_STREAM,
            invocation=invocation,
            attempt_ref=attempt_ref,
            generation="unknown",
            phase=_ev.POINT_RESPONSE,
            observed_at="",
            site=site,
            artifact_or_row="stdout",
            ordinal=0,
            transport_rc=rc,
        ),
        payload,
    )
    findings = _evr.reconcile(_ev.collect([obs]), _evr.Subject(), _ev.ROLE_REGISTRY)
    return findings, obs


def _receipt_triple(findings: "_evr.Findings") -> dict[str, str | None]:
    """Extract the root-level managed identity triple (run_id, task_id, dispatch_id).

    Envelope layers cannot backfill root members (``len(c.ref[1]) == 1``);
    conflicting values in the same group become ``Conflict`` entries and are
    excluded here while preserving any partial root values.
    """
    receipt: dict[str, str | None] = {}
    for key, group in (
        ("run_id", _ev.GROUP_RUN_ID),
        ("task_id", _ev.GROUP_TASK_ID),
        ("dispatch_id", _ev.GROUP_DISPATCH_ID),
    ):
        vals = [
            c.value
            for c in findings.candidates
            if c.group == group
            and isinstance(c.value, str)
            and c.value
            and len(c.ref[1]) == 1
        ]
        receipt[key] = vals[0] if vals else None
    return receipt


#: Structural defect codes (evidence_rules.STRUCTURAL_INVALID_CODES is single authority).
_STRUCTURAL_CODES = _evr.STRUCTURAL_INVALID_CODES


def _structural_invalids(
    findings: "_evr.Findings",
    *,
    ignore_handle_typing: bool = False,
) -> list:
    """Filter structural parse defects.

    Recursive handle scanning in terminal-create/terminal-show legitimately
    marks nested container objects (such as ``{"terminal": {"handle": ...}}``)
    with ``wrong_type``; that annotation is exempted when
    ``ignore_handle_typing=True``.
    """
    out = []
    for i in findings.invalid:
        if (
            i.code == "wrong_type"
            and ignore_handle_typing
            and i.detail.startswith("role=terminal_handle.")
        ):
            continue
        if i.code in _STRUCTURAL_CODES:
            out.append(i)
    return out


def execute_local_managed(
    argv: list[str],
    *,
    runner: ProcRunner | None = None,
    timeout: float = LAUNCH_TIMEOUT_S,
) -> LaunchOutcome:
    """Run ``orca orchestration worker-start`` once and classify via the evidence chain.

    ``launched`` requires ``rc == 0`` and a complete same-domain managed receipt
    (run / task / dispatch) with no command counter-evidence. A complete receipt
    carrying a foreign domain stays ``launched`` as bare command fact
    (``handle`` / ``managed_receipt`` are ``None`` so downstream binding rebuilds
    the conflict and refuses with exit 2); ``rc == 0`` partial receipts,
    structural defects, vetoes without an unsent proof, and ``rc == 49`` stay
    ``outcome_unknown`` (recovery path); a confirmed-unsent or failed-zero-object
    response is ``rejected``.
    """
    run_fn = runner if runner is not None else default_proc_runner
    captures: list[dict[str, Any]] = []
    try:
        proc = run_fn(argv, timeout=timeout, env=_orca_env())
    except subprocess.TimeoutExpired as exc:
        captures.append(
            {
                "id": "8.w",
                "argv": list(argv),
                "rc": None,
                "stdout": getattr(exc, "output", None),
                "transport": "timeout",
                "complete": False,
            }
        )
        return LaunchOutcome(
            "outcome_unknown",
            None,
            detail={"reason": "worker_start_timeout", "argv": argv},
            captures=captures,
        )
    except OSError as exc:
        captures.append(
            {
                "id": "8.w",
                "argv": list(argv),
                "rc": None,
                "stdout": None,
                "transport": "spawn_failed",
                "complete": False,
            }
        )
        return LaunchOutcome(
            "rejected",
            None,
            detail={
                "reason": "worker_start_not_executable",
                "error": str(exc),
                "argv": argv,
            },
            captures=captures,
        )
    rc = proc.returncode
    out_bytes = (
        proc.stdout
        if isinstance(proc.stdout, (bytes, bytearray))
        else _decode(proc.stdout).encode("utf-8", "replace")
    )
    captures.append(
        {
            "id": "8.w",
            "argv": list(argv),
            "rc": rc,
            "stdout": out_bytes,
            "transport": "returned",
            "complete": True,
        }
    )
    out_txt = out_bytes.decode("utf-8", errors="replace")
    try:
        doc = json.loads(out_txt)
        if not isinstance(doc, dict):
            doc = None
    except ValueError:
        doc = None
    if rc == CLI_EXIT_RECEIPT_LOST:
        return LaunchOutcome(
            "outcome_unknown",
            rc,
            detail={"reason": "cli_exit_49_receipt_lost", "argv": argv},
            captures=captures,
        )
    findings = _launch_findings(argv, rc, out_bytes, invocation="worker-start")
    summary = _evidence_summary(findings)
    structural = [i for i in findings.invalid if i.code in _STRUCTURAL_CODES]
    classification = findings.classification
    if structural:
        return LaunchOutcome(
            "outcome_unknown",
            rc,
            detail={
                "reason": "worker_start_receipt_structurally_invalid",
                "argv": argv,
                "response_text": out_txt,
                "stdout_tail": out_txt[-400:],
                **summary,
            },
            captures=captures,
        )
    if classification == "complete_success_same_domain":
        receipt = _receipt_triple(findings)
        return LaunchOutcome(
            "launched",
            rc,
            handle={"kind": "orca_managed", **receipt},
            managed_receipt=receipt,
            detail={"receipt_complete": True, "argv": argv, "response": doc, **summary},
            captures=captures,
        )
    if classification == "complete_success_domain_conflict":
        # Preserve bare command fact (rc=0 + complete triple) while leaving
        # handle/managed_receipt None so binding independently rejects with rc=2.
        return LaunchOutcome(
            "launched",
            rc,
            handle=None,
            managed_receipt=None,
            detail={
                "reason": "complete_success_domain_conflict",
                "argv": argv,
                "response": doc,
                **summary,
            },
            captures=captures,
        )
    if classification == "foreign_domain_missing_group":
        return LaunchOutcome(
            "outcome_unknown",
            rc,
            detail={
                "reason": "foreign_domain_missing_group",
                "argv": argv,
                "response": doc,
                **summary,
            },
            captures=captures,
        )
    if classification == "command_counter_evidence":
        if findings.failed_zero_object:
            return LaunchOutcome(
                "rejected",
                rc,
                detail={
                    "reason": "worker_start_failed_zero_object",
                    "argv": argv,
                    "response": doc,
                    **summary,
                },
                captures=captures,
            )
        if findings.confirmed_unsent:
            return LaunchOutcome(
                "rejected",
                rc,
                detail={
                    "reason": "worker_start_confirmed_unsent",
                    "argv": argv,
                    "response": doc,
                    **summary,
                },
                captures=captures,
            )
        reason = (
            "worker_start_failed_or_unknown_effects"
            if rc == 1 and doc is not None
            else "worker_start_unparseable_or_unexpected_rc"
        )
        detail: dict[str, Any] = {"reason": reason, "argv": argv, **summary}
        if doc is not None:
            detail["response"] = doc
        else:
            detail["response_text"] = out_txt
            detail["stdout_tail"] = out_txt[-400:]
        return LaunchOutcome("outcome_unknown", rc, detail=detail, captures=captures)
    # same_domain_missing_group (or no JSON observation): rc=0 with missing
    # groups is legal outcome_unknown; non-zero keeps the original rc.
    if rc == 0:
        receipt = _receipt_triple(findings)
        partial = receipt if any(receipt.values()) else None
        return LaunchOutcome(
            "outcome_unknown",
            rc,
            handle={"kind": "orca_managed", **receipt} if partial else None,
            detail={
                "reason": "worker_start_rc0_receipt_incomplete",
                "partial_receipt": {k: v for k, v in receipt.items() if v} or None,
                "argv": argv,
                "response": doc,
                **summary,
            },
            captures=captures,
        )
    reason = (
        "worker_start_failed_or_unknown_effects"
        if rc == 1 and doc is not None
        else "worker_start_unparseable_or_unexpected_rc"
    )
    detail = {"reason": reason, "argv": argv, **summary}
    if doc is not None:
        detail["response"] = doc
    else:
        detail["response_text"] = out_txt
        detail["stdout_tail"] = out_txt[-400:]
    return LaunchOutcome("outcome_unknown", rc, detail=detail, captures=captures)


def _run_orca_terminal_create(
    plan: Mapping[str, Any],
    run_fn: ProcRunner,
    steps: list[dict[str, Any]],
    captures: list[dict[str, Any]] | None = None,
) -> LaunchOutcome:
    argv = list(plan["orca_terminal_argv"])
    cap_id = f"8.{len(plan.get('scp_argvs') or []) + 1}"
    try:
        proc = run_fn(argv, timeout=LAUNCH_TIMEOUT_S, env=_orca_env())
    except subprocess.TimeoutExpired as exc:
        if captures is not None:
            captures.append(
                {
                    "id": cap_id,
                    "argv": argv,
                    "rc": None,
                    "stdout": getattr(exc, "output", None),
                    "transport": "timeout",
                    "complete": False,
                }
            )
        steps.append({"argv": argv, "error": "timeout"})
        return LaunchOutcome(
            "outcome_unknown",
            None,
            detail={"reason": "orca_terminal_create_timeout"},
            steps=steps,
            captures=captures or [],
        )
    except OSError as exc:
        if captures is not None:
            captures.append(
                {
                    "id": cap_id,
                    "argv": argv,
                    "rc": None,
                    "stdout": None,
                    "transport": "spawn_failed",
                    "complete": False,
                }
            )
        steps.append({"argv": argv, "error": str(exc)})
        return LaunchOutcome(
            "outcome_unknown",
            None,
            detail={"reason": "orca_not_executable_after_prepare", "error": str(exc)},
            steps=steps,
            captures=captures or [],
        )
    rc = proc.returncode
    if captures is not None:
        captures.append(
            {
                "id": cap_id,
                "argv": argv,
                "rc": rc,
                "stdout": proc.stdout,
                "transport": "returned",
                "complete": True,
            }
        )
    steps.append({"argv": argv, "rc": rc})
    out_bytes = (
        proc.stdout
        if isinstance(proc.stdout, (bytes, bytearray))
        else _decode(proc.stdout).encode("utf-8", "replace")
    )
    out_txt = out_bytes.decode("utf-8", errors="replace")
    findings = _launch_findings(
        argv,
        rc,
        out_bytes,
        invocation="terminal-create",
        site=str(plan.get("remote_environment") or "remote"),
    )
    summary = _evidence_summary(findings)
    structural = _structural_invalids(findings, ignore_handle_typing=True)
    handle_conflict = any(c.group == _ev.GROUP_TERMINAL_HANDLE for c in findings.conflicts)
    handle_vals = [
        d
        for d in findings.candidates
        if d.group == _ev.GROUP_TERMINAL_HANDLE and isinstance(d.value, str) and d.value
    ]
    if rc == 0 and not structural and not findings.command_vetoes:
        if handle_conflict:
            # Conflicting terminal-handle alias keys: preserve bare command fact
            # (rc=0, handle=None) so downstream binding independently rejects.
            return LaunchOutcome(
                "launched",
                rc,
                handle=None,
                detail={
                    "reason": "terminal_handle_conflict",
                    "response_text": out_txt,
                    **summary,
                },
                steps=steps,
                captures=captures or [],
            )
        if handle_vals:
            handle = handle_vals[0].value
            return LaunchOutcome(
                "launched",
                rc,
                handle={
                    "kind": "orca_terminal",
                    "terminal": handle,
                    "environment": plan["remote_environment"],
                    "session": plan["session"],
                },
                detail={
                    "remote_rc_meaning": "launched",
                    "response": _json_or_none(out_txt),
                    **summary,
                },
                steps=steps,
                captures=captures or [],
            )
        reason = "orca_terminal_handle_missing"
        return LaunchOutcome(
            "outcome_unknown",
            rc,
            detail={
                "reason": reason,
                "response": _json_or_none(out_txt),
                **summary,
            },
            steps=steps,
            captures=captures or [],
        )
    if rc == 0 and findings.command_vetoes:
        # rc=0 with explicit command counter-evidence (root ok=false or explicit
        # error): cannot succeed even if a handle is present, and rc=0 never
        # proves confirmed-unsent, so classify as outcome_unknown.
        return LaunchOutcome(
            "outcome_unknown",
            rc,
            detail={
                "reason": "orca_terminal_create_command_counter_evidence",
                "response": _json_or_none(out_txt),
                **summary,
            },
            steps=steps,
            captures=captures or [],
        )
    reason = (
        "cli_exit_49_receipt_lost"
        if rc == CLI_EXIT_RECEIPT_LOST
        else (
            "orca_terminal_receipt_structurally_invalid"
            if structural and rc == 0
            else "orca_terminal_create_failed_after_prepare"
        )
    )
    return LaunchOutcome(
        "outcome_unknown",
        rc,
        detail={
            "reason": reason,
            "stdout_tail": out_txt[-400:],
            "stderr": _decode(proc.stderr)[-400:],
            **summary,
        },
        steps=steps,
        captures=captures or [],
    )


def _json_or_none(text: str) -> dict[str, Any] | None:
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _terminal_handle_of(doc: Any) -> str | None:
    """Extract a unanimous terminal handle across all four alias keys."""
    if not isinstance(doc, Mapping):
        return None
    findings = _launch_findings(None, None, doc, invocation="terminal-show")
    if any(c.group == _ev.GROUP_TERMINAL_HANDLE for c in findings.conflicts):
        return None
    vals = [
        d
        for d in findings.candidates
        if d.group == _ev.GROUP_TERMINAL_HANDLE and isinstance(d.value, str) and d.value
    ]
    return vals[0].value if vals else None


def execute_remote_plan(
    plan: Mapping[str, Any], *, runner: ProcRunner | None = None
) -> LaunchOutcome:
    """Transfer staged files with scp, run the fixed launcher over ssh once,
    then (for ``orca_terminal``) open the Orca managed terminal once.

    ``LaunchOutcome.captures`` records raw runner-boundary byte samples for each
    stage call (``8.0..`` for scp transfers, followed by ssh, followed by
    terminal-create).
    """
    run_fn = runner if runner is not None else default_proc_runner
    steps: list[dict[str, Any]] = []
    captures: list[dict[str, Any]] = []
    for idx, argv in enumerate(plan["scp_argvs"]):
        cid = f"8.{idx}"
        try:
            proc = run_fn(list(argv), timeout=TRANSFER_TIMEOUT_S, env=None)
        except subprocess.TimeoutExpired as exc:
            captures.append(
                {
                    "id": cid,
                    "argv": list(argv),
                    "rc": None,
                    "stdout": getattr(exc, "output", None),
                    "transport": "timeout",
                    "complete": False,
                }
            )
            steps.append({"argv": list(argv), "error": str(exc)})
            return LaunchOutcome(
                "transport_failed",
                None,
                detail={"reason": "scp_failed", "error": str(exc)},
                steps=steps,
                captures=captures,
            )
        except OSError as exc:
            captures.append(
                {
                    "id": cid,
                    "argv": list(argv),
                    "rc": None,
                    "stdout": None,
                    "transport": "spawn_failed",
                    "complete": False,
                }
            )
            steps.append({"argv": list(argv), "error": str(exc)})
            return LaunchOutcome(
                "transport_failed",
                None,
                detail={"reason": "scp_failed", "error": str(exc)},
                steps=steps,
                captures=captures,
            )
        captures.append(
            {
                "id": cid,
                "argv": list(argv),
                "rc": proc.returncode,
                "stdout": proc.stdout,
                "transport": "returned",
                "complete": True,
            }
        )
        steps.append({"argv": list(argv), "rc": proc.returncode})
        if proc.returncode != 0:
            return LaunchOutcome(
                "transport_failed",
                proc.returncode,
                detail={"reason": "scp_failed", "stderr": _decode(proc.stderr)[-400:]},
                steps=steps,
                captures=captures,
            )
    ssh_argv = list(plan["ssh_exec_argv"])
    ssh_id = f"8.{len(plan['scp_argvs'])}"
    try:
        proc = run_fn(ssh_argv, timeout=LAUNCH_TIMEOUT_S, env=None)
    except subprocess.TimeoutExpired as exc:
        captures.append(
            {
                "id": ssh_id,
                "argv": ssh_argv,
                "rc": None,
                "stdout": getattr(exc, "output", None),
                "transport": "timeout",
                "complete": False,
            }
        )
        steps.append({"argv": ssh_argv, "error": "timeout"})
        return LaunchOutcome(
            "outcome_unknown",
            None,
            detail={"reason": "ssh_exec_timeout"},
            steps=steps,
            captures=captures,
        )
    except OSError as exc:
        captures.append(
            {
                "id": ssh_id,
                "argv": ssh_argv,
                "rc": None,
                "stdout": None,
                "transport": "spawn_failed",
                "complete": False,
            }
        )
        steps.append({"argv": ssh_argv, "error": str(exc)})
        return LaunchOutcome(
            "transport_failed",
            None,
            detail={"reason": "ssh_not_executable", "error": str(exc)},
            steps=steps,
            captures=captures,
        )
    rc = proc.returncode
    captures.append(
        {
            "id": ssh_id,
            "argv": ssh_argv,
            "rc": rc,
            "stdout": proc.stdout,
            "transport": "returned",
            "complete": True,
        }
    )
    steps.append({"argv": ssh_argv, "rc": rc})
    out_txt = _decode(proc.stdout)
    err_txt = _decode(proc.stderr)
    meaning = REMOTE_RC_MEANING.get(rc)
    if rc == REMOTE_RC_OK:
        findings, obs = _marker_findings(proc.stdout, invocation="ssh-launch", rc=rc)
        summary = _evidence_summary(findings)
        roles = {d.role for d in obs.declarations}
        if plan.get("mode") == "orca_terminal":
            # Prepare step: PREPARED must be present without other action or corrupt markers.
            if _ev.MARKER_PREPARED not in roles or roles & {
                _ev.MARKER_CHECK,
                _ev.MARKER_LAUNCHED,
                _ev.MARKER_CORRUPT,
            }:
                return LaunchOutcome(
                    "outcome_unknown",
                    rc,
                    detail={
                        "reason": (
                            "check_marker_not_exclusive"
                            if roles
                            & {_ev.MARKER_CHECK, _ev.MARKER_LAUNCHED, _ev.MARKER_CORRUPT}
                            else "prepare_marker_missing"
                        ),
                        "stdout_tail": out_txt[-400:],
                        **summary,
                    },
                    steps=steps,
                    captures=captures,
                )
            return _run_orca_terminal_create(plan, run_fn, steps, captures)
        if _ev.MARKER_CORRUPT in roles:
            # Corrupt marker lines are never truncated or masked by valid lines.
            return LaunchOutcome(
                "outcome_unknown",
                rc,
                detail={"reason": "launch_marker_corrupt", "launch_stdout": out_txt, **summary},
                steps=steps,
                captures=captures,
            )
        if _ev.MARKER_LAUNCHED not in roles:
            return LaunchOutcome(
                "outcome_unknown",
                rc,
                detail={
                    "reason": "launch_marker_missing",
                    "stdout_tail": out_txt[-400:],
                    **summary,
                },
                steps=steps,
                captures=captures,
            )
        sessions = [d for d in obs.declarations if d.role == "marker.session"]
        pids = [d for d in obs.declarations if d.role == "marker.pid"]
        modes = [d for d in obs.declarations if d.role == "marker.mode"]
        if any(c.group == _ev.GROUP_MARKER for c in findings.conflicts):
            # Conflicting LAUNCHED lines in one call: preserve bare command fact
            # (rc=0, handle=None, full stdout) so downstream binding rejects with rc=2.
            return LaunchOutcome(
                "launched",
                rc,
                handle=None,
                detail={
                    "reason": "ssh_mutual_exclusion",
                    "remote_rc_meaning": meaning,
                    "launch_stdout": out_txt,
                    **summary,
                },
                steps=steps,
                captures=captures,
            )
        mode = modes[0].raw_value if modes else None
        handle = {
            "kind": mode,
            "ssh_alias": plan["ssh_alias"],
            "session": sessions[0].raw_value if sessions else None,
            "pid": pids[0].raw_value if pids else None,
        }
        return LaunchOutcome(
            "launched",
            rc,
            handle=handle,
            detail={"remote_rc_meaning": meaning, "launch_stdout": out_txt, **summary},
            steps=steps,
            captures=captures,
        )
    if rc == REMOTE_RC_COLLISION:
        return LaunchOutcome(
            "collision",
            rc,
            detail={"remote_rc_meaning": meaning, "stderr": err_txt[-400:]},
            steps=steps,
            captures=captures,
        )
    if rc in (
        REMOTE_RC_USAGE,
        REMOTE_RC_COMMIT_MISSING,
        REMOTE_RC_CHECKOUT_FAILED,
        REMOTE_RC_FORM_UNAVAILABLE,
        REMOTE_RC_LAUNCH_FAILED,
    ):
        return LaunchOutcome(
            "rejected",
            rc,
            detail={"remote_rc_meaning": meaning, "stderr": err_txt[-400:]},
            steps=steps,
            captures=captures,
        )
    reason = (
        "ssh_transport_or_disconnect"
        if rc == SSH_RC_TRANSPORT
        else ("cli_exit_49_receipt_lost" if rc == CLI_EXIT_RECEIPT_LOST else "unexpected_rc")
    )
    return LaunchOutcome(
        "outcome_unknown",
        rc,
        detail={"reason": reason, "stderr": err_txt[-400:]},
        steps=steps,
        captures=captures,
    )


# -- Read-only recovery probes (prove liveness and ownership) ----------------


def _run_probe(
    argv: list[str],
    runner: ProcRunner | None,
    *,
    env: dict[str, str] | None = None,
) -> tuple[Any | None, dict[str, Any] | None]:
    run_fn = runner if runner is not None else default_proc_runner
    try:
        return run_fn(argv, timeout=PROBE_TIMEOUT_S, env=env), None
    except subprocess.TimeoutExpired:
        return None, {"state": "incomplete", "reason": "probe_timeout", "argv": argv}
    except OSError as exc:
        return None, {"state": "incomplete", "reason": f"probe_not_executable: {exc}", "argv": argv}


def _ssh_probe_state(rc: int, argv: list[str]) -> dict[str, Any] | None:
    if rc == SSH_RC_TRANSPORT:
        return {"state": "ssh_disconnected", "argv": argv}
    if rc == CLI_EXIT_RECEIPT_LOST:
        return {"state": "exit_49", "argv": argv}
    return None


#: Fixed tmux format (constant literal; quoted for remote shell, never built from input).
_TMUX_OWNERSHIP_FORMAT = "'#{session_name}|#{pane_start_command}'"


def probe_remote_session(
    *,
    executor: Mapping[str, Any],
    session: str,
    request_key: str,
    runner: ProcRunner | None = None,
) -> dict[str, Any]:
    """Read-only tmux probe proving both liveness and request-key ownership.

    The live session's ``pane_start_command`` must carry the request-key-bound
    staging prefix; a same-named foreign session reports ``foreign_session``,
    never ``running``.
    """
    if not _SAFE_SESSION_RE.fullmatch(session or ""):
        return {"state": "incomplete", "reason": "session_name_invalid"}
    argv = [
        str(executor["ssh_binary"]),
        "-o",
        f"ConnectTimeout={SSH_CONNECT_TIMEOUT_S}",
        "-o",
        "BatchMode=yes",
        str(executor["ssh_alias"]),
        "tmux",
        "display-message",
        "-p",
        "-t",
        f"={session}",
        _TMUX_OWNERSHIP_FORMAT,
    ]
    proc, err = _run_probe(argv, runner)
    if err is not None:
        return err
    special = _ssh_probe_state(proc.returncode, argv)
    if special is not None:
        return special
    if proc.returncode != 0:
        return {"state": "absent", "rc": proc.returncode, "argv": argv}
    line = _decode(proc.stdout).strip().splitlines()
    name, _sep, start_cmd = (line[0] if line else "").partition("|")
    expected_cmd = (
        f"{remote_staging_prefix(request_key)}-launch.sh run "
        f"{remote_staging_prefix(request_key)}-params.json"
    )
    if name != session or expected_cmd not in start_cmd:
        return {
            "state": "foreign_session",
            "observed": {"session": name, "start_command": start_cmd[-300:]},
            "argv": argv,
        }
    return {
        "state": "running",
        "handle": {"session": session, "ssh_alias": executor["ssh_alias"]},
        "argv": argv,
    }


def probe_remote_pid(
    *,
    executor: Mapping[str, Any],
    pid: str,
    request_key: str,
    runner: ProcRunner | None = None,
) -> dict[str, Any]:
    """Read-only nohup probe: ``ps -o args= -p <pid>`` must match this request's launcher."""
    if not isinstance(pid, str) or not pid.isdigit():
        return {"state": "incomplete", "reason": "pid_invalid"}
    argv = [
        str(executor["ssh_binary"]),
        "-o",
        f"ConnectTimeout={SSH_CONNECT_TIMEOUT_S}",
        "-o",
        "BatchMode=yes",
        str(executor["ssh_alias"]),
        "ps",
        "-o",
        "args=",
        "-p",
        pid,
    ]
    proc, err = _run_probe(argv, runner)
    if err is not None:
        return err
    special = _ssh_probe_state(proc.returncode, argv)
    if special is not None:
        return special
    if proc.returncode != 0:
        return {"state": "absent", "rc": proc.returncode, "argv": argv}
    args_text = _decode(proc.stdout).strip()
    expected = f"{remote_staging_prefix(request_key)}-launch.sh run "
    if expected not in args_text:
        return {"state": "foreign_process", "observed": args_text[-300:], "argv": argv}
    return {
        "state": "running",
        "handle": {"pid": pid, "ssh_alias": executor["ssh_alias"]},
        "argv": argv,
    }


def _first_str(doc: Mapping[str, Any], names: Sequence[str]) -> str | None:
    for n in names:
        v = doc.get(n)
        if isinstance(v, (str, int)) and str(v).strip():
            return str(v).strip()
    return None


_TERMINAL_DONE_STATES = frozenset(
    ("exited", "closed", "dead", "terminated", "failed", "completed", "released", "stopped")
)


def probe_orca_terminal(
    *,
    executor: Mapping[str, Any],
    environment: str,
    terminal: str,
    review_tree: str,
    runner: ProcRunner | None = None,
) -> dict[str, Any]:
    """Read-only ``orca terminal show`` probe: live and bound to this review tree."""
    if (
        not _SAFE_TOKEN_RE.fullmatch(environment or "")
        or not isinstance(terminal, str)
        or not terminal.strip()
    ):
        return {"state": "incomplete", "reason": "terminal_handle_or_environment_invalid"}
    argv = [
        str(executor["orca_binary"]),
        "terminal",
        "show",
        "--terminal",
        terminal,
        "--environment",
        environment,
        "--json",
    ]
    proc, err = _run_probe(argv, runner, env=_orca_env())
    if err is not None:
        return err
    if proc.returncode == CLI_EXIT_RECEIPT_LOST:
        return {"state": "exit_49", "argv": argv}
    if proc.returncode != 0:
        return {"state": "absent", "rc": proc.returncode, "argv": argv}
    try:
        doc = json.loads(_decode(proc.stdout))
    except ValueError:
        return {"state": "incomplete", "reason": "terminal_show_unparseable", "argv": argv}
    body = (
        doc.get("terminal")
        if isinstance(doc, Mapping) and isinstance(doc.get("terminal"), Mapping)
        else doc
    )
    if not isinstance(body, Mapping):
        return {"state": "incomplete", "reason": "terminal_show_not_object", "argv": argv}
    handle = _terminal_handle_of(body) or _first_str(body, ("id",))
    tree = _first_str(body, ("worktree", "worktreePath", "worktree_path", "cwd", "path"))
    status = (_first_str(body, ("state", "status")) or "").lower()
    if handle != terminal:
        return {"state": "foreign_terminal", "observed": {"handle": handle}, "argv": argv}
    if tree is None:
        return {"state": "incomplete", "reason": "terminal_worktree_unverifiable", "argv": argv}
    if tree.removeprefix("path:").rstrip("/") != review_tree.rstrip("/"):
        return {"state": "foreign_terminal", "observed": {"worktree": tree}, "argv": argv}
    if status in _TERMINAL_DONE_STATES:
        return {"state": "absent", "observed": {"status": status}, "argv": argv}
    return {
        "state": "running",
        "handle": {"terminal": terminal, "environment": environment},
        "argv": argv,
    }


_DISPATCH_DONE_STATES = frozenset(
    ("completed", "failed", "released", "stopped", "cancelled", "canceled", "settled", "exited")
)


def probe_local_managed(
    *,
    executor: Mapping[str, Any],
    managed_receipt: Mapping[str, Any] | None,
    review_tree: str,
    runner: ProcRunner | None = None,
) -> dict[str, Any]:
    """Read-only ``orca orchestration worker-show`` probe proving identity and worktree binding."""
    if not isinstance(managed_receipt, Mapping) or any(
        not str(managed_receipt.get(k) or "").strip()
        for k in ("run_id", "task_id", "dispatch_id")
    ):
        return {"state": "incomplete", "reason": "managed_receipt_incomplete"}
    dispatch = str(managed_receipt["dispatch_id"])
    argv = [
        str(executor["orca_binary"]),
        "orchestration",
        "worker-show",
        "--dispatch",
        dispatch,
        "--json",
    ]
    proc, err = _run_probe(argv, runner, env=_orca_env())
    if err is not None:
        return err
    if proc.returncode == CLI_EXIT_RECEIPT_LOST:
        return {"state": "exit_49", "argv": argv}
    if proc.returncode != 0:
        return {"state": "absent", "rc": proc.returncode, "argv": argv}
    try:
        doc = json.loads(_decode(proc.stdout))
    except ValueError:
        return {"state": "incomplete", "reason": "worker_show_unparseable", "argv": argv}
    body = (
        doc.get("dispatch")
        if isinstance(doc, Mapping) and isinstance(doc.get("dispatch"), Mapping)
        else doc
    )
    if not isinstance(body, Mapping):
        return {"state": "incomplete", "reason": "worker_show_not_object", "argv": argv}
    observed = {
        "dispatch_id": _first_str(body, ("dispatch_id", "dispatchId", "id")),
        "task_id": _first_str(body, ("task_id", "taskId", "task")),
        "run_id": _first_str(body, ("run_id", "runId", "run")),
        "worktree": _first_str(body, ("worktree", "worktreePath", "worktree_path", "cwd")),
    }
    if any(observed[k] is None for k in ("dispatch_id", "task_id", "run_id", "worktree")):
        return {
            "state": "incomplete",
            "reason": "worker_identity_unverifiable",
            "observed": observed,
            "argv": argv,
        }
    if any(observed[k] != str(managed_receipt[k]) for k in ("dispatch_id", "task_id", "run_id")):
        return {"state": "foreign_dispatch", "observed": observed, "argv": argv}
    if observed["worktree"].removeprefix("path:").rstrip("/\\") != review_tree.rstrip("/\\"):
        return {"state": "foreign_dispatch", "observed": observed, "argv": argv}
    status = (_first_str(body, ("state", "status")) or "").lower()
    if status in _DISPATCH_DONE_STATES:
        return {"state": "absent", "observed": {**observed, "status": status}, "argv": argv}
    return {
        "state": "running",
        "handle": {k: str(managed_receipt[k]) for k in ("run_id", "task_id", "dispatch_id")},
        "argv": argv,
    }
