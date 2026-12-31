# SPDX-License-Identifier: Apache-2.0
"""Provide host-level per-file exclusive locks and backup receipt locks.

This standalone module derives per-host lock file paths for repository target
files and backup batch receipts, and acquires them with a cross-platform,
non-blocking exclusive lock polled until a bounded timeout. Lock directories
and lock files are checked for symlinks and Windows reparse points before and
after opening. Failures are reported through ``FileLockError`` with stable
ASCII error codes.

The production lock directory never reads environment variables such as
``LOCALAPPDATA``, ``USERPROFILE``, ``HOME``, or ``XDG_STATE_HOME``:

- Windows: ``SHGetKnownFolderPath(FOLDERID_LocalAppData)`` joined with
  ``esivo/locks``. An API failure raises ``LOCK_NAMESPACE_INVALID`` (exit
  status 2 by convention); there is no ``Path.home()`` fallback.
- POSIX: ``pwd.getpwuid(os.getuid()).pw_dir`` joined with
  ``.local/state/esivo/locks``. A pwd failure raises
  ``LOCK_NAMESPACE_INVALID``; there is no environment fallback.

Global lock order: always acquire the target-file lock BEFORE the receipt lock.

Path validation helpers come from the sibling ``checkout`` module; errors they
raise propagate unchanged as ``checkout.CheckoutError``. ``FileLockError``
subclasses it, so a single ``except checkout.CheckoutError`` catches both.
"""

from __future__ import annotations

import hashlib
from io import BufferedRandom
import os
from pathlib import Path
import stat
import sys
import time
from types import TracebackType

from . import checkout

__all__ = [
    "DEFAULT_LOCK_TIMEOUT_S",
    "FILE_KEY_TO_LOCK_KEY",
    "FileLockError",
    "HostFileLock",
    "LOCK_NAMESPACE",
    "MAX_LOCK_TIMEOUT_S",
    "MIN_LOCK_TIMEOUT_S",
    "POLL_INTERVAL_S",
    "compute_batch_lock_hash",
    "compute_repo_hash",
    "receipt_lock_path",
    "resolve_lock_dir",
    "target_lock_path",
]


class FileLockError(checkout.CheckoutError):
    """Lock namespace or acquisition error with a stable machine-readable code.

    Same ``(code, message, detail)`` semantics as ``checkout.CheckoutError``:
    ``code`` is a stable ASCII identifier that callers and harnesses match on,
    ``message`` is human-facing prose, and ``detail`` holds optional context.
    """


POLL_INTERVAL_S: float = 0.025
DEFAULT_LOCK_TIMEOUT_S: float = 5.0
MIN_LOCK_TIMEOUT_S: float = 0.0
MAX_LOCK_TIMEOUT_S: float = 60.0

# Base name of the production lock directory namespace.
LOCK_NAMESPACE: str = "esivo"

FILE_KEY_TO_LOCK_KEY: dict[str, str] = {
    "handoff": "coordinator-handoff",
    "coordinator-handoff": "coordinator-handoff",
    "backlog": "backlog",
    "launch_review": "launch-review",
}


def compute_repo_hash(repo_root: Path | str) -> str:
    """Return the first 16 hex chars of SHA-256 of normcase(realpath(repo_root))."""
    norm = os.path.normcase(os.path.realpath(str(repo_root)))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def compute_batch_lock_hash(backup_dir: Path | str) -> str:
    """Return the first 16 hex chars of SHA-256 of normcase(realpath(backup_dir))."""
    norm = os.path.normcase(os.path.realpath(str(backup_dir)))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _resolve_os_lock_base() -> Path:
    """Resolve the production OS-level lock directory without trusting environment variables."""
    if sys.platform == "win32":
        try:
            local_app_data = checkout.get_known_folder_win(checkout.FOLDERID_LocalAppData)
        except Exception as exc:
            raise FileLockError(
                "LOCK_NAMESPACE_INVALID",
                f"Windows Known Folder API (LocalAppData) unavailable: {exc}",
                detail={"platform": "win32"},
            ) from exc
        base = local_app_data / LOCK_NAMESPACE / "locks"
    else:
        try:
            import pwd

            pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        except Exception as exc:
            raise FileLockError(
                "LOCK_NAMESPACE_INVALID",
                f"POSIX pwd lookup for current UID failed: {exc}",
                detail={"platform": sys.platform},
            ) from exc
        if not pw_dir or not os.path.isabs(pw_dir):
            raise FileLockError(
                "LOCK_NAMESPACE_INVALID",
                f"POSIX pwd returned invalid home directory: {pw_dir!r}",
                detail={"platform": sys.platform},
            )
        base = Path(pw_dir) / ".local" / "state" / LOCK_NAMESPACE / "locks"
    return base


def resolve_lock_dir(lock_dir: Path | None = None) -> Path:
    """Return a validated absolute lock directory with no symlinks or reparse points.

    An explicit ``lock_dir`` must be absolute; otherwise the production
    per-platform directory is used. The directory need not exist yet.
    """
    if lock_dir is not None:
        base = Path(lock_dir)
        if not base.is_absolute():
            raise FileLockError(
                "LOCK_NAMESPACE_INVALID",
                f"lock directory must be an absolute path: {base}",
                detail={"lock_dir": str(base)},
            )
    else:
        base = _resolve_os_lock_base()
        if not base.is_absolute():
            raise FileLockError(
                "LOCK_NAMESPACE_INVALID",
                f"resolved lock directory is not absolute: {base}",
                detail={"lock_dir": str(base)},
            )

    try:
        return checkout.check_no_links_in_path(
            base,
            must_exist=False,
            error_code_override="LOCK_NAMESPACE_INVALID",
        )
    except checkout.CheckoutError:
        raise
    except OSError as exc:
        raise FileLockError(
            "LOCK_NAMESPACE_INVALID",
            f"failed to validate lock directory {base}: {exc}",
            detail={"lock_dir": str(base)},
        ) from exc


def target_lock_path(
    repo_root: Path | str,
    file_key: str,
    *,
    lock_dir: Path | None = None,
) -> Path:
    """Return the lock file path guarding one repository target file.

    The name is ``<repo-hash>_<lock-key>.lock``; unknown ``file_key`` values
    raise ``USAGE_ERROR``.
    """
    if file_key not in FILE_KEY_TO_LOCK_KEY:
        raise FileLockError("USAGE_ERROR", f"unknown target file_key for lock: {file_key!r}")
    ldir = resolve_lock_dir(lock_dir)
    rhash = compute_repo_hash(repo_root)
    return ldir / f"{rhash}_{FILE_KEY_TO_LOCK_KEY[file_key]}.lock"


def receipt_lock_path(
    backup_dir: Path | str,
    *,
    lock_dir: Path | None = None,
) -> Path:
    """Return the lock file path guarding a backup batch receipt.

    The name is ``<batch-hash>_receipt.lock``. Acquire it only while already
    holding the corresponding target-file lock.
    """
    ldir = resolve_lock_dir(lock_dir)
    bhash = compute_batch_lock_hash(backup_dir)
    return ldir / f"{bhash}_receipt.lock"


def _ensure_lock_dir_exists(lock_dir: Path) -> None:
    """Create the lock directory if absent, verifying no link or reparse point before and after."""
    checkout.check_no_links_in_path(
        lock_dir,
        must_exist=False,
        error_code_override="LOCK_NAMESPACE_INVALID",
    )
    try:
        lock_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FileLockError(
            "LOCK_NAMESPACE_INVALID",
            f"failed to create lock directory {lock_dir}: {exc}",
            detail={"lock_dir": str(lock_dir)},
        ) from exc
    st = checkout.check_lstat_no_link(
        lock_dir,
        allow_missing=False,
        error_code_override="LOCK_NAMESPACE_INVALID",
    )
    assert st is not None
    if not stat.S_ISDIR(st.st_mode):
        raise FileLockError(
            "LOCK_NAMESPACE_INVALID",
            f"lock directory path is not a directory: {lock_dir}",
            detail={"lock_dir": str(lock_dir)},
        )


def _try_lock_fd(fd: int) -> None:
    """Take a non-blocking exclusive lock on fd; raise OSError if it is held elsewhere."""
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_fd(fd: int) -> None:
    """Release the exclusive lock held on fd."""
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


class HostFileLock:
    """Cross-platform non-blocking exclusive lock with a bounded polling wait.

    ``acquire`` retries every ``POLL_INTERVAL_S`` seconds until ``timeout``
    elapses, then raises ``LOCK_BUSY``. Usable as a context manager.
    """

    lock_path: Path
    timeout: float
    _file: BufferedRandom | None
    _held: bool

    def __init__(self, lock_path: Path, *, timeout: float = DEFAULT_LOCK_TIMEOUT_S) -> None:
        self.lock_path = Path(lock_path)
        self.timeout = float(timeout)
        self._file = None
        self._held = False

    def acquire(self) -> None:
        """Open and verify the lock file, then poll for the exclusive lock until timeout."""
        _ensure_lock_dir_exists(self.lock_path.parent)
        # Pre-open link and reparse point check on the lock file itself.
        st_pre = checkout.check_lstat_no_link(self.lock_path, allow_missing=True)
        if st_pre is not None and not stat.S_ISREG(st_pre.st_mode):
            raise FileLockError(
                "LOCK_NAMESPACE_INVALID",
                f"lock file path is not a regular file: {self.lock_path}",
                detail={"lock_path": str(self.lock_path)},
            )

        try:
            f = open(self.lock_path, "a+b")
        except OSError as exc:
            raise FileLockError(
                "OS_ERROR",
                f"failed to open lock file {self.lock_path}: {exc}",
                detail={"lock_path": str(self.lock_path)},
            ) from exc

        try:
            # Post-open identity and link/reparse point verification.
            checkout.verify_handle_identity(self.lock_path, f.fileno())
        except BaseException:
            f.close()
            raise

        deadline = time.monotonic() + self.timeout
        fd = f.fileno()
        while True:
            try:
                _try_lock_fd(fd)
            except OSError:
                if time.monotonic() >= deadline:
                    f.close()
                    raise FileLockError(
                        "LOCK_BUSY",
                        f"could not acquire lock {self.lock_path} within {self.timeout}s",
                        detail={"lock_path": str(self.lock_path), "timeout": self.timeout},
                    )
                remaining = deadline - time.monotonic()
                time.sleep(min(POLL_INTERVAL_S, max(0.0, remaining)))
            else:
                self._file = f
                self._held = True
                return

    def release(self) -> None:
        """Release the lock and close the lock file; a no-op when not acquired."""
        if self._file is None:
            return
        f, self._file = self._file, None
        held, self._held = self._held, False
        try:
            if held:
                _unlock_fd(f.fileno())
        except OSError:
            pass
        finally:
            try:
                f.close()
            except OSError:
                pass

    def __enter__(self) -> HostFileLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.release()
