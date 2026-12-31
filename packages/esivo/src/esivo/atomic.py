# SPDX-License-Identifier: Apache-2.0
"""Execute the atomic file-update critical section for runtime documents.

This module coordinates single-file transactional updates under a per-file
host lock: verifying path safety and read-only coordinator lease ownership,
reading raw bytes and ``(st_dev, st_ino)`` identity without following links,
validating source bytes, invoking a caller-supplied renderer, writing and
fsyncing a temporary file in the same directory, running an optional
pre-final-check hook, performing a joint final check (lease verification
first, then path, identity, and source SHA-256 verification) immediately
before ``os.replace`` with bounded Windows retry backoff, running an optional
post-replace readback hook, and cleaning up any uncommitted temporary file
before releasing the lock.

Failures produced directly by this module are reported through
``AtomicError`` with stable ASCII error codes; failures from sibling
``checkout``, ``filelock``, ``lease_gate``, and ``zones`` calls propagate as
their respective module-local exception types.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import tempfile
import time
from typing import Any, Callable

from . import checkout, filelock, lease_gate, zones

__all__ = [
    "AtomicError",
    "AtomicWriteResult",
    "WIN_RETRYABLE_ERRORS",
    "WIN_RETRY_BACKOFF_S",
    "atomic_update_file",
    "read_disk_sha256_verified",
    "read_target_raw_and_identity",
]

WIN_RETRY_BACKOFF_S: tuple[float, ...] = (0.05, 0.1, 0.2, 0.4, 0.8)
WIN_RETRYABLE_ERRORS: frozenset[int] = frozenset((5, 32))


class AtomicError(Exception):
    """Atomic file-update error with a stable machine-readable code.

    ``code`` is a stable ASCII identifier that callers and harnesses match on;
    ``message`` is optional human-facing prose; ``detail`` holds optional
    structured context.
    """

    code: str
    message: str
    detail: dict[str, Any]

    def __init__(
        self,
        code: str,
        message: str = "",
        detail: dict[str, Any] | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.detail = dict(detail) if detail is not None else {}
        super().__init__(f"{code}: {message}" if message else code)

    def __reduce__(self) -> tuple[Any, ...]:
        return (type(self), (self.code, self.message, self.detail))


@dataclass(frozen=True)
class AtomicWriteResult:
    """Result of a completed single-file critical section."""

    target_path: Path
    before_sha256: str
    after_sha256: str
    lease: lease_gate.LeaseInfo
    retries: int
    render_meta: dict[str, Any]
    warnings: list[dict[str, Any]]


def read_target_raw_and_identity(target_path: Path) -> tuple[bytes, tuple[int, int], str]:
    """Read raw bytes and (st_dev, st_ino) identity of target file without following links."""
    try:
        st = checkout.check_lstat_no_link(target_path, allow_missing=False)
        assert st is not None
        file_id = (st.st_dev, st.st_ino)
        raw = target_path.read_bytes()
    except checkout.CheckoutError:
        raise
    except FileNotFoundError as exc:
        raise AtomicError(
            "FILE_NOT_FOUND",
            f"target file not found: {target_path}",
            detail={"path": str(target_path)},
        ) from exc
    except OSError as exc:
        raise AtomicError(
            "OS_ERROR",
            f"failed to read target file {target_path}: {exc}",
            detail={"path": str(target_path)},
        ) from exc
    return raw, file_id, zones.sha256_bytes(raw)


def read_disk_sha256_verified(target_path: Path) -> str:
    """Read back actual on-disk bytes after replace (lstat + handle identity verified) and return SHA-256."""
    raw = checkout.read_file_bytes_verified(target_path)
    return zones.sha256_bytes(raw)


def _write_temp_file_synced(directory: Path, data: bytes) -> Path:
    """Step 6: write temp file in same directory, flush and fsync, then close handle."""
    fd = -1
    tmp_name: str | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".esivo.", suffix=".tmp", dir=str(directory))
        checkout.verify_handle_identity(Path(tmp_name), fd)
        with os.fdopen(fd, "wb") as fh:
            fd = -1  # ownership transferred to fh
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        return Path(tmp_name)
    except checkout.CheckoutError:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    except OSError as exc:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise AtomicError(
            "OS_ERROR",
            f"failed to write and fsync temp file in {directory}: {exc}",
            detail={"dir": str(directory)},
        ) from exc


def _cleanup_temp(tmp_path: Path | None) -> None:
    if tmp_path is None:
        return
    try:
        tmp_path.unlink(missing_ok=True)
    except OSError:
        pass


def _step7_joint_final_check(
    *,
    repo_root: Path,
    target_filename: str,
    target_path: Path,
    db_path: Path,
    actor: str,
    epoch: int,
    src_file_id: tuple[int, int],
    src_sha256: str,
    coord_py: Path | str | None = None,
    lease_runner: Callable[..., Any] | None = None,
    on_after_lease: Callable[[], None] | None = None,
) -> lease_gate.LeaseInfo:
    """Step 7: Fixed order -- lease status first (up to 15s), path/identity/source hash second.

    Zero extra disk I/O occurs after this function returns before os.replace().
    """
    # Part 1: lease re-verification first.
    lease_info = lease_gate.verify_lease_holder(
        db_path,
        actor,
        epoch,
        coord_py=coord_py,
        runner=lease_runner,
    )
    if on_after_lease is not None:
        on_after_lease()

    # Part 2: immediate path safety, file identity (st_dev, st_ino), and source SHA-256 re-check.
    checked_target = checkout.verify_runtime_and_target(repo_root, target_filename, must_exist=True)
    try:
        st_now = checkout.check_lstat_no_link(checked_target, allow_missing=False)
        assert st_now is not None
        now_id = (st_now.st_dev, st_now.st_ino)
        now_raw = checked_target.read_bytes()
    except checkout.CheckoutError:
        raise
    except FileNotFoundError as exc:
        raise AtomicError(
            "CONCURRENT_MODIFICATION",
            f"target file disappeared before atomic replace: {target_path}",
            detail={"path": str(target_path)},
        ) from exc
    except OSError as exc:
        raise AtomicError(
            "OS_ERROR",
            f"failed to re-read target file before replace: {exc}",
            detail={"path": str(target_path)},
        ) from exc

    now_sha = zones.sha256_bytes(now_raw)
    if now_id != src_file_id or now_sha != src_sha256:
        raise AtomicError(
            "CONCURRENT_MODIFICATION",
            f"target file modified concurrently before atomic replace: {target_path}",
            detail={
                "path": str(target_path),
                "expected_sha256": src_sha256,
                "actual_sha256": now_sha,
                "identity_changed": now_id != src_file_id,
            },
        )
    return lease_info


def atomic_update_file(
    *,
    repo_root: Path,
    file_key: str,
    target_filename: str,
    db_path: Path,
    actor: str,
    epoch: int,
    render_fn: Callable[[bytes, lease_gate.LeaseInfo], tuple[bytes, dict[str, Any]]],
    lock_timeout: float = filelock.DEFAULT_LOCK_TIMEOUT_S,
    expected_src_sha256: str | None = None,
    pre_final_check_hook: Callable[[str, str], list[dict[str, Any]]] | None = None,
    post_replace_hook: Callable[[str, str | None, Exception | None], list[dict[str, Any]]] | None = None,
    lock_dir: Path | None = None,
    coord_py: Path | str | None = None,
    lease_runner: Callable[..., Any] | None = None,
    replace_fn: Callable[[str | Path, str | Path], None] = os.replace,
    sleep_fn: Callable[[float], None] = time.sleep,
    on_after_step7_lease: Callable[[], None] | None = None,
) -> AtomicWriteResult:
    """Execute the full single-file atomic update critical section."""
    warnings: list[dict[str, Any]] = []

    # Step 1: path safety check on .runtime and target, plus lock path resolution.
    target_path = checkout.verify_runtime_and_target(repo_root, target_filename, must_exist=True)
    lock_path = filelock.target_lock_path(repo_root, file_key, lock_dir=lock_dir)

    tmp_path: Path | None = None
    # Step 2: acquire per-file host-level exclusive lock covering steps 3 through 8b.
    with filelock.HostFileLock(lock_path, timeout=lock_timeout):
        try:
            # Step 3: read-only lease check #1.
            lease1 = lease_gate.verify_lease_holder(
                db_path,
                actor,
                epoch,
                coord_py=coord_py,
                runner=lease_runner,
            )

            # Step 4: read raw bytes, lstat identity, and validate control bytes and UTF-8.
            src_raw, src_file_id, src_sha256 = read_target_raw_and_identity(target_path)
            zones.decode_source_bytes(src_raw)
            if expected_src_sha256 is not None and src_sha256 != expected_src_sha256:
                raise AtomicError(
                    "CONCURRENT_MODIFICATION",
                    f"source file hash diverged from manifest snapshot: expected={expected_src_sha256}, actual={src_sha256}",
                    detail={
                        "path": str(target_path),
                        "expected_sha256": expected_src_sha256,
                        "actual_sha256": src_sha256,
                    },
                )

            # Step 5: parse, validate, render, enforce outside-zone invariant, and validate candidate.
            dst_bytes, render_meta = render_fn(src_raw, lease1)
            candidate_sha256 = zones.sha256_bytes(dst_bytes)

            # Step 6: write temp file in same directory (<repo>/.runtime/) with flush and fsync.
            tmp_path = _write_temp_file_synced(target_path.parent, dst_bytes)

            # Step 6b: optional pre-final-check hook; runs before step 7, at most once,
            # and never on step 8 retry.
            if pre_final_check_hook is not None:
                w6b = pre_final_check_hook(src_sha256, candidate_sha256)
                if w6b:
                    warnings.extend(w6b)

            # Step 7 (first attempt) -> step 8 (zero extra disk I/O before os.replace)
            # with bounded Windows retry.
            retries = 0
            attempt = 0
            final_lease: lease_gate.LeaseInfo
            while True:
                final_lease = _step7_joint_final_check(
                    repo_root=repo_root,
                    target_filename=target_filename,
                    target_path=target_path,
                    db_path=db_path,
                    actor=actor,
                    epoch=epoch,
                    src_file_id=src_file_id,
                    src_sha256=src_sha256,
                    coord_py=coord_py,
                    lease_runner=lease_runner,
                    on_after_lease=on_after_step7_lease,
                )
                try:
                    # Step 8: zero extra disk I/O between step 7 part 2 and os.replace.
                    replace_fn(str(tmp_path), str(target_path))
                    tmp_path = None  # successfully moved into place
                    break
                except PermissionError as exc:
                    winerr = getattr(exc, "winerror", None)
                    if winerr in WIN_RETRYABLE_ERRORS and attempt < len(WIN_RETRY_BACKOFF_S):
                        sleep_fn(WIN_RETRY_BACKOFF_S[attempt])
                        attempt += 1
                        retries = attempt
                        continue
                    raise AtomicError(
                        "ATOMIC_REPLACE_FAILED",
                        f"atomic replace failed after {retries} retries: {exc}",
                        detail={
                            "path": str(target_path),
                            "retries": retries,
                            "winerror": winerr,
                        },
                    ) from exc
                except OSError as exc:
                    raise AtomicError(
                        "ATOMIC_REPLACE_FAILED",
                        f"atomic replace failed: {exc}",
                        detail={"path": str(target_path), "retries": retries},
                    ) from exc

            # Step 8b: optional post-replace hook; runs only after os.replace succeeded,
            # while still holding the target lock. Post-replace on-disk readback and
            # verification are scoped strictly to callers that supply post_replace_hook
            # (for example, migration receipt accounting). Callers without a
            # post_replace_hook return immediately after os.replace succeeds and never
            # raise ATOMIC_REPLACE_FAILED once the target file has already been replaced.
            if post_replace_hook is not None:
                measured_after_sha256: str | None = None
                readback_error: Exception | None = None
                try:
                    measured_after_sha256 = read_disk_sha256_verified(target_path)
                except Exception as exc:
                    readback_error = exc
                w8b = post_replace_hook(candidate_sha256, measured_after_sha256, readback_error)
                if w8b:
                    warnings.extend(w8b)
                assert measured_after_sha256 is not None
                result_after_sha256 = measured_after_sha256
            else:
                result_after_sha256 = candidate_sha256

            return AtomicWriteResult(
                target_path=target_path,
                before_sha256=src_sha256,
                after_sha256=result_after_sha256,
                lease=final_lease,
                retries=retries,
                render_meta=render_meta,
                warnings=warnings,
            )
        finally:
            # Step 9: clean up uncommitted temp file before releasing target lock.
            _cleanup_temp(tmp_path)
