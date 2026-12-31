# SPDX-License-Identifier: Apache-2.0
"""Read-only coordinator-lease verification gate.

This standalone module verifies coordinator lease state strictly read-only by
invoking ``coord.py --db <path> lease status --json`` in a subprocess with
``-B`` placed before the script path. It never imports sqlite3 or mutates the
database, and reports observation and fencing failures through
``LeaseGateError`` with stable ASCII error codes.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable

VALID_HOLDERS: tuple[str, str] = ("zcode", "dsh")
LEASE_TIMEOUT_S: float = 15.0
DEFAULT_COORD_PY: Path = Path(__file__).resolve().parent.parent / "coord.py"


class LeaseGateError(Exception):
    """Lease gate observation or fencing error with a stable ASCII code.

    ``code`` is a stable ASCII identifier that callers and harnesses match on;
    ``message`` holds optional human-facing context; ``detail``,
    ``fenced_info``, and ``cause_exit_code`` preserve structured failure
    metadata.
    """

    code: str
    message: str
    detail: dict[str, Any] | None
    fenced_info: dict[str, Any] | None
    cause_exit_code: int | None

    def __init__(
        self,
        code: str,
        message: str = "",
        detail: dict[str, Any] | None = None,
        *,
        fenced_info: dict[str, Any] | None = None,
        cause_exit_code: int | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.detail = detail
        self.fenced_info = fenced_info
        self.cause_exit_code = cause_exit_code
        super().__init__(f"{code}: {message}" if message else code)


@dataclass(frozen=True)
class LeaseInfo:
    """Verified read-only lease snapshot."""

    db: str
    holder: str
    epoch: int
    state: str
    expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "db": self.db,
            "holder": self.holder,
            "epoch": self.epoch,
            "state": self.state,
            "expires_at": self.expires_at,
        }


class _DuplicateKeyError(ValueError):
    pass


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _DuplicateKeyError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonstandard_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token!r}")


def parse_strict_json_object(raw_text: str) -> dict[str, Any]:
    """Decode top-level JSON object, rejecting duplicate keys and NaN/Infinity."""
    try:
        doc = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonstandard_constant,
        )
    except (_DuplicateKeyError, ValueError) as exc:
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            f"lease status returned invalid or ambiguous JSON: {exc}",
            detail={"reason": "invalid_json"},
        ) from exc
    if not isinstance(doc, dict):
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            "lease status JSON top-level value is not an object",
            detail={"reason": "non_object_json"},
        )
    return doc


def build_lease_status_argv(db_path: Path | str, coord_py: Path | str | None = None) -> list[str]:
    """Build exact read-only argv with ``-B`` strictly before the coordinator script."""
    script = str(coord_py if coord_py is not None else DEFAULT_COORD_PY)
    return [sys.executable, "-B", script, "--db", str(db_path), "lease", "status", "--json"]


def _default_subprocess_runner(
    argv: list[str],
    *,
    timeout: float,
    env: dict[str, str],
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        argv,
        capture_output=True,
        timeout=timeout,
        env=env,
        shell=False,
    )


def _fetch_lease_status(
    db_path: Path | str,
    *,
    coord_py: Path | str | None = None,
    runner: Callable[..., Any] | None = None,
    timeout: float = LEASE_TIMEOUT_S,
) -> dict[str, Any]:
    """Run read-only ``lease status --json`` and classify observation failures."""
    argv = build_lease_status_argv(db_path, coord_py=coord_py)
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    run_fn = runner if runner is not None else _default_subprocess_runner

    try:
        proc = run_fn(argv, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            f"lease status timed out after {timeout}s",
            detail={"reason": "timeout", "timeout_s": timeout},
        ) from exc
    except OSError as exc:
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            f"failed to spawn lease status subprocess: {exc}",
            detail={"reason": "spawn_error", "os_error": str(exc)},
        ) from exc

    rc = proc.returncode
    stdout_raw = proc.stdout if proc.stdout is not None else b""
    stderr_raw = proc.stderr if proc.stderr is not None else b""
    if isinstance(stdout_raw, bytes):
        try:
            stdout_text = stdout_raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise LeaseGateError(
                "LEASE_STATUS_UNAVAILABLE",
                f"lease status stdout is not valid UTF-8: {exc}",
                detail={"reason": "invalid_utf8"},
                cause_exit_code=rc if rc != 0 else None,
            ) from exc
    else:
        stdout_text = str(stdout_raw)

    if isinstance(stderr_raw, bytes):
        stderr_text = stderr_raw.decode("utf-8", errors="replace").strip()
    else:
        stderr_text = str(stderr_raw).strip()

    if rc != 0:
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            f"lease status exited with rc={rc}: {stderr_text or 'no stderr'}",
            detail={"reason": "nonzero_exit", "subprocess_rc": rc, "stderr": stderr_text},
            cause_exit_code=rc,
        )

    doc = parse_strict_json_object(stdout_text)
    for key in ("state", "holder", "epoch"):
        if key not in doc:
            raise LeaseGateError(
                "LEASE_STATUS_UNAVAILABLE",
                f"lease status JSON missing required key {key!r}",
                detail={"reason": "missing_key", "missing_key": key},
            )
    return doc


def verify_lease_holder(
    db_path: Path | str,
    actor: str,
    epoch: int,
    *,
    coord_py: Path | str | None = None,
    runner: Callable[..., Any] | None = None,
    timeout: float = LEASE_TIMEOUT_S,
) -> LeaseInfo:
    """Four-way conjunctive holder verification for write commands.

    Confirms that lease status is observable, state is valid, holder matches
    ``actor``, and integer epoch matches ``epoch``.
    """
    doc = _fetch_lease_status(db_path, coord_py=coord_py, runner=runner, timeout=timeout)
    state = doc["state"]
    holder = doc["holder"]
    epoch_val = doc["epoch"]
    expires_at = doc.get("expires_at")

    def _fenced(code: str, reason: str, msg: str) -> LeaseGateError:
        return LeaseGateError(
            code,
            msg,
            detail={
                "db": str(db_path),
                "state": state,
                "holder": holder,
                "epoch": epoch_val,
                "expires_at": expires_at,
                "as": actor,
                "as_epoch": epoch,
            },
            fenced_info={
                "reason": reason,
                "holder": holder,
                "epoch": epoch_val,
                "expires_at": expires_at,
                "actor": actor,
                "as_epoch": epoch,
            },
        )

    if state == "vacant":
        raise _fenced("LEASE_VACANT", "lease_vacant", "coordinator lease is vacant")
    if state == "invalid":
        raise _fenced("LEASE_INVALID", "lease_invalid", "coordinator lease row is invalid")
    if state not in ("valid", "expired"):
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            f"unexpected lease state: {state!r}",
            detail={"reason": "unexpected_state", "state": state},
        )
    if holder != actor:
        raise _fenced(
            "LEASE_HELD_BY_OTHER",
            "held_by_other",
            f"lease is held by {holder!r}, not {actor!r}",
        )
    if state == "expired":
        raise _fenced("LEASE_EXPIRED", "lease_expired", "coordinator lease has expired")
    if type(epoch_val) is not int or epoch_val < 1 or epoch_val != epoch:
        raise _fenced(
            "LEASE_EPOCH_MISMATCH",
            "epoch_mismatch",
            f"lease epoch mismatch: db={epoch_val!r} expected={epoch!r}",
        )

    return LeaseInfo(
        db=str(db_path),
        holder=holder,
        epoch=epoch_val,
        state="valid",
        expires_at=expires_at if isinstance(expires_at, str) else None,
    )


def verify_lease_snapshot(
    db_path: Path | str,
    *,
    coord_py: Path | str | None = None,
    runner: Callable[..., Any] | None = None,
    timeout: float = LEASE_TIMEOUT_S,
) -> LeaseInfo:
    """Read-only database lease snapshot verification for migration dry-runs.

    Confirms that lease status is observable, state is valid, holder belongs
    to ``VALID_HOLDERS``, and epoch is a positive integer.
    """
    doc = _fetch_lease_status(db_path, coord_py=coord_py, runner=runner, timeout=timeout)
    state = doc["state"]
    holder = doc["holder"]
    epoch_val = doc["epoch"]
    expires_at = doc.get("expires_at")

    def _fenced(code: str, reason: str, msg: str) -> LeaseGateError:
        return LeaseGateError(
            code,
            msg,
            detail={
                "db": str(db_path),
                "state": state,
                "holder": holder,
                "epoch": epoch_val,
                "expires_at": expires_at,
            },
            fenced_info={
                "reason": reason,
                "holder": holder,
                "epoch": epoch_val,
                "expires_at": expires_at,
                "actor": None,
                "as_epoch": None,
            },
        )

    if state == "vacant":
        raise _fenced("LEASE_VACANT", "lease_vacant", "coordinator lease is vacant")
    if state == "invalid":
        raise _fenced("LEASE_INVALID", "lease_invalid", "coordinator lease row is invalid")
    if state == "expired":
        raise _fenced("LEASE_EXPIRED", "lease_expired", "coordinator lease has expired")
    if state != "valid":
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            f"unexpected lease state: {state!r}",
            detail={"reason": "unexpected_state", "state": state},
        )
    if holder not in VALID_HOLDERS or type(epoch_val) is not int or epoch_val < 1:
        raise LeaseGateError(
            "LEASE_STATUS_UNAVAILABLE",
            (
                "valid lease snapshot has invalid holder/epoch: "
                f"holder={holder!r}, epoch={epoch_val!r}"
            ),
            detail={"reason": "invalid_snapshot_fields", "holder": holder, "epoch": epoch_val},
        )

    return LeaseInfo(
        db=str(db_path),
        holder=holder,
        epoch=epoch_val,
        state="valid",
        expires_at=expires_at if isinstance(expires_at, str) else None,
    )
