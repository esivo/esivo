# SPDX-License-Identifier: Apache-2.0
"""Verify main Git checkouts and defend filesystem paths against links.

This standalone module positively authenticates that a repository argument is
the root of a main (non-linked) Git checkout, rejects symlinks and Windows
reparse points anywhere along inspected paths, locates a Git executable only
in fixed trusted installation locations, and validates database, backup-root,
and runtime-file paths. Failures are reported through ``CheckoutError`` with
stable ASCII error codes that callers and harnesses match on.

Windows Known Folders are resolved through ``SHGetKnownFolderPath`` only;
environment variables such as ``LOCALAPPDATA`` or ``PATH`` are never trusted.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import ctypes
import errno
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any

__all__ = [
    "CheckoutError",
    "DEFAULT_BACKUP_SUBDIR",
    "FOLDERID_LocalAppData",
    "FOLDERID_ProgramFiles",
    "FOLDERID_ProgramFilesX86",
    "FOLDERID_Windows",
    "GIT_TIMEOUT_S",
    "build_git_env",
    "check_lstat_no_link",
    "check_no_links_in_path",
    "default_backup_root",
    "get_known_folder_win",
    "is_path_inside",
    "is_reparse_point_stat",
    "is_symlink_stat",
    "read_file_bytes_verified",
    "resolve_trusted_git_exe",
    "verify_backup_root",
    "verify_batch_dir_under_backup_root",
    "verify_child_file",
    "verify_db_path",
    "verify_dir_created",
    "verify_handle_identity",
    "verify_main_checkout",
    "verify_path_outside_repo",
    "verify_runtime_and_target",
    "write_file_exclusive_synced",
]


class CheckoutError(Exception):
    """Checkout or path validation error with a stable machine-readable code.

    ``code`` is a stable ASCII identifier that callers and harnesses match on;
    ``message`` is human-facing prose; ``detail`` holds optional structured
    context; ``cause_exit_code`` carries the exit status of a failed child
    process when one caused the error.
    """

    code: str
    message: str
    detail: dict[str, Any]
    cause_exit_code: int | None

    def __init__(
        self,
        code: str,
        message: str,
        detail: Mapping[str, Any] | None = None,
        *,
        cause_exit_code: int | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.detail = dict(detail) if detail is not None else {}
        self.cause_exit_code = cause_exit_code
        super().__init__(f"{code}: {message}")

    def __reduce__(self) -> tuple[Any, ...]:
        return (
            type(self),
            (self.code, self.message, self.detail),
            {"cause_exit_code": self.cause_exit_code},
        )


GIT_TIMEOUT_S: float = 10.0

# Default backup root location below the Windows LocalAppData Known Folder.
DEFAULT_BACKUP_SUBDIR: tuple[str, ...] = ("esivo", "backups")

# Windows Known Folder GUIDs (names follow the Windows SDK spelling).
FOLDERID_LocalAppData: str = "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}"
FOLDERID_ProgramFiles: str = "{905E63B6-C1BF-494E-B29C-65B732D3D21A}"
FOLDERID_ProgramFilesX86: str = "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}"
FOLDERID_Windows: str = "{F38BF404-1D43-42F2-9305-67DE0B28FC23}"

_POSIX_GIT_DIRS: tuple[str, ...] = ("/usr/bin", "/usr/local/bin")


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


def _guid_from_str(guid_str: str) -> _GUID:
    s = guid_str.strip("{}").replace("-", "")
    if len(s) != 32:
        raise ValueError(f"invalid GUID: {guid_str!r}")
    d1 = int(s[0:8], 16)
    d2 = int(s[8:12], 16)
    d3 = int(s[12:16], 16)
    d4 = (ctypes.c_ubyte * 8)(*(int(s[16 + i * 2 : 18 + i * 2], 16) for i in range(8)))
    return _GUID(d1, d2, d3, d4)


def get_known_folder_win(folder_id: str) -> Path:
    """Resolve a Windows Known Folder via SHGetKnownFolderPath (no env fallback)."""
    if sys.platform != "win32":
        raise OSError("SHGetKnownFolderPath is Windows-only")
    guid = _guid_from_str(folder_id)
    ptr = ctypes.c_void_p()
    shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
    ole32 = ctypes.windll.ole32  # type: ignore[attr-defined]
    hr = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(ptr))
    if hr != 0 or not ptr.value:
        raise OSError(f"SHGetKnownFolderPath({folder_id}) failed with HRESULT={hr:#x}")
    try:
        path_str = ctypes.wstring_at(ptr.value)
    finally:
        ole32.CoTaskMemFree(ptr)
    if not path_str:
        raise OSError(f"SHGetKnownFolderPath({folder_id}) returned empty string")
    return Path(path_str)


def is_reparse_point_stat(st: os.stat_result) -> bool:
    """Check Windows FILE_ATTRIBUTE_REPARSE_POINT (0x400) on an os.lstat result."""
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & flag)


def is_symlink_stat(st: os.stat_result) -> bool:
    """Return True if an os.lstat result describes a symbolic link."""
    return stat.S_ISLNK(st.st_mode)


def _link_error_code(st: os.stat_result, error_code_override: str | None = None) -> str | None:
    if sys.platform == "win32":
        if is_reparse_point_stat(st):
            return error_code_override or "REPARSE_POINT_IN_PATH"
        if is_symlink_stat(st):
            return error_code_override or "SYMLINK_FORBIDDEN"
    else:
        if is_symlink_stat(st):
            return error_code_override or "SYMLINK_FORBIDDEN"
        if is_reparse_point_stat(st):
            return error_code_override or "REPARSE_POINT_IN_PATH"
    return None


def check_lstat_no_link(
    path: Path,
    *,
    allow_missing: bool = False,
    error_code_override: str | None = None,
) -> os.stat_result | None:
    """Call os.lstat(path) and reject a symlink or Windows reparse point.

    Returns None for a missing path when ``allow_missing`` is set; otherwise a
    missing path raises FileNotFoundError.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if allow_missing:
            return None
        raise
    code = _link_error_code(st, error_code_override=error_code_override)
    if code is not None:
        raise CheckoutError(
            code,
            f"forbidden symlink or reparse point at {path}",
            detail={"path": str(path)},
        )
    return st


def _walk_components_no_link(
    raw_path: Path,
    *,
    must_exist: bool = False,
    error_code_override: str | None = None,
) -> Path:
    """Walk every path component without resolving links, rejecting any link or reparse point.

    Relative paths are anchored at the current working directory, whose own
    components are checked first. Returns the lexically normalized absolute Path.
    """
    if not str(raw_path):
        raise CheckoutError("USAGE_ERROR", "empty path is not allowed")

    if raw_path.is_absolute():
        parts = raw_path.parts
        curr = Path(parts[0])
        rest = parts[1:]
    else:
        cwd = Path(os.getcwd())
        # First verify that the cwd components themselves have no links or reparse points.
        cwd_parts = cwd.parts
        curr = Path(cwd_parts[0])
        for part in cwd_parts[1:]:
            curr = curr / part
            check_lstat_no_link(curr, allow_missing=False, error_code_override=error_code_override)
        rest = raw_path.parts

    missing_depth = 0
    for part in rest:
        if part in ("", "."):
            continue
        if part == "..":
            parent = curr.parent
            if parent != curr:
                curr = parent
                if missing_depth > 0:
                    missing_depth -= 1
            if missing_depth == 0:
                st = check_lstat_no_link(
                    curr,
                    allow_missing=not must_exist,
                    error_code_override=error_code_override,
                )
                if st is None:
                    missing_depth = 1
            continue
        curr = curr / part
        if missing_depth == 0:
            st = check_lstat_no_link(
                curr,
                allow_missing=not must_exist,
                error_code_override=error_code_override,
            )
            if st is None:
                missing_depth = 1
        else:
            missing_depth += 1

    if must_exist and missing_depth > 0:
        raise FileNotFoundError(str(curr))
    return Path(os.path.abspath(str(curr)))


def check_no_links_in_path(
    path: Path | str,
    *,
    must_exist: bool = False,
    error_code_override: str | None = None,
) -> Path:
    """Validate that a path and all existing ancestors have no symlinks or reparse points.

    Returns the lexically normalized absolute Path. Missing paths raise
    FileNotFoundError only when ``must_exist`` is set; other OS failures map to
    ``OS_ERROR`` (or ``error_code_override`` when given).
    """
    p = Path(path)
    try:
        return _walk_components_no_link(
            p, must_exist=must_exist, error_code_override=error_code_override
        )
    except CheckoutError:
        raise
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise CheckoutError(
            error_code_override or "OS_ERROR",
            f"failed to inspect path {path}: {exc}",
            detail={"path": str(path)},
        ) from exc


def verify_handle_identity(
    path: Path, fd: int, *, error_code_override: str | None = None
) -> os.stat_result:
    """Post-open identity check: lstat(path) has no link or reparse point and matches fstat(fd)."""
    try:
        lst = check_lstat_no_link(
            path, allow_missing=False, error_code_override=error_code_override
        )
        assert lst is not None
        fst = os.fstat(fd)
    except CheckoutError:
        raise
    except OSError as exc:
        raise CheckoutError(
            error_code_override or "OS_ERROR",
            f"failed to verify file identity for {path}: {exc}",
            detail={"path": str(path)},
        ) from exc
    if (lst.st_dev, lst.st_ino) != (fst.st_dev, fst.st_ino):
        raise CheckoutError(
            error_code_override or "OS_ERROR",
            f"file identity mismatch after open for {path}",
            detail={"path": str(path)},
        )
    return lst


def _norm_compare(p: Path | str) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


def is_path_inside(child: Path | str, parent: Path | str) -> bool:
    """Return True if child equals or is located inside parent (case and realpath normalized)."""
    norm_child = _norm_compare(child)
    norm_parent = _norm_compare(parent)
    try:
        return os.path.commonpath([norm_child, norm_parent]) == norm_parent
    except ValueError:
        return False


def verify_path_outside_repo(path: Path, repo_root: Path, *, label: str = "backup path") -> None:
    """Reject any path inside or equal to repo_root with ``BACKUP_INSIDE_REPO``.

    Callers conventionally map this code to exit status 2.
    """
    if is_path_inside(path, repo_root):
        raise CheckoutError(
            "BACKUP_INSIDE_REPO",
            f"{label} cannot be inside repository root: {path}",
            detail={"path": str(path), "repo_root": str(repo_root)},
        )


def verify_batch_dir_under_backup_root(
    batch_dir: Path,
    backup_root: Path,
    repo_root: Path,
) -> Path:
    """Authenticate batch_dir as a link-free direct child of the out-of-repo backup_root.

    The batch directory must be outside the repository and its parent must
    equal the canonical backup root; otherwise ``USAGE_ERROR`` is raised.
    """
    checked = check_no_links_in_path(batch_dir, must_exist=False)
    verify_path_outside_repo(checked, repo_root, label="backup batch directory")
    norm_parent = _norm_compare(checked.parent)
    norm_root = _norm_compare(backup_root)
    if norm_parent != norm_root or not checked.name or checked.name in (".", ".."):
        raise CheckoutError(
            "USAGE_ERROR",
            f"backup batch directory {checked} is outside canonical backup root {backup_root}",
            detail={"batch_dir": str(checked), "backup_root": str(backup_root)},
        )
    return checked


def verify_dir_created(
    path: Path, parent: Path, *, error_code_override: str | None = None
) -> os.stat_result:
    """Verify a directory exists, is not a link, sits directly under parent, and matches its handle.

    On POSIX the directory is additionally opened with O_DIRECTORY|O_NOFOLLOW
    and its descriptor identity is compared against lstat.
    """
    st_parent = check_lstat_no_link(
        parent, allow_missing=False, error_code_override=error_code_override
    )
    assert st_parent is not None
    if not stat.S_ISDIR(st_parent.st_mode):
        raise CheckoutError(
            error_code_override or "OS_ERROR",
            f"parent is not a directory: {parent}",
            detail={"path": str(parent)},
        )
    st = check_lstat_no_link(path, allow_missing=False, error_code_override=error_code_override)
    assert st is not None
    if not stat.S_ISDIR(st.st_mode):
        raise CheckoutError(
            error_code_override or "OS_ERROR",
            f"path is not a regular directory: {path}",
            detail={"path": str(path)},
        )
    if _norm_compare(path.parent) != _norm_compare(parent):
        raise CheckoutError(
            error_code_override or "OS_ERROR",
            f"directory {path} does not resolve under {parent}",
            detail={"path": str(path), "parent": str(parent)},
        )
    # On POSIX, open a directory descriptor with O_DIRECTORY|O_NOFOLLOW to verify handle identity.
    if sys.platform != "win32" and hasattr(os, "O_DIRECTORY"):
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        try:
            dfd = os.open(str(path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise CheckoutError(
                    error_code_override or "SYMLINK_FORBIDDEN",
                    f"symlink encountered opening directory {path}",
                    detail={"path": str(path)},
                ) from exc
            raise CheckoutError(
                error_code_override or "OS_ERROR",
                f"failed to open directory {path}: {exc}",
                detail={"path": str(path)},
            ) from exc
        try:
            verify_handle_identity(path, dfd, error_code_override=error_code_override)
        finally:
            os.close(dfd)
    return st


def verify_child_file(
    parent_dir: Path,
    filename: str,
    *,
    allow_missing: bool = False,
    invalid_name_error_code: str = "USAGE_ERROR",
) -> tuple[Path, os.stat_result | None]:
    """Validate filename as a strict single child name under parent_dir with no links.

    Returns the child path and its lstat result (None if missing and allowed).
    """
    if (
        not isinstance(filename, str)
        or not filename
        or filename in (".", "..")
        or "/" in filename
        or "\\" in filename
        or os.sep in filename
        or (os.altsep and os.altsep in filename)
        or os.path.isabs(filename)
    ):
        raise CheckoutError(
            invalid_name_error_code,
            f"invalid child filename {filename!r} under {parent_dir}",
            detail={"parent": str(parent_dir), "filename": filename},
        )
    st_parent = check_lstat_no_link(parent_dir, allow_missing=False)
    assert st_parent is not None
    if not stat.S_ISDIR(st_parent.st_mode):
        raise CheckoutError(
            "OS_ERROR",
            f"parent is not a directory: {parent_dir}",
            detail={"path": str(parent_dir)},
        )
    child = parent_dir / filename
    st = check_lstat_no_link(child, allow_missing=allow_missing)
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise CheckoutError(
            "OS_ERROR",
            f"expected regular file at {child}",
            detail={"path": str(child)},
        )
    return child, st


def read_file_bytes_verified(path: Path, *, verify_ancestors: bool = False) -> bytes:
    """Open a regular file without following links, verify lstat==fstat identity, and read it."""
    if verify_ancestors:
        check_no_links_in_path(path, must_exist=True)
    else:
        st = check_lstat_no_link(path, allow_missing=False)
        assert st is not None
        if not stat.S_ISREG(st.st_mode):
            raise CheckoutError(
                "OS_ERROR", f"expected regular file at {path}", detail={"path": str(path)}
            )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CheckoutError(
                "SYMLINK_FORBIDDEN",
                f"forbidden symlink at {path}",
                detail={"path": str(path)},
            ) from exc
        raise
    try:
        verify_handle_identity(path, fd)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def write_file_exclusive_synced(path: Path, data: bytes) -> None:
    """Exclusively create a regular file, verify handle identity, then write and fsync.

    The file is opened with O_CREAT|O_EXCL|O_NOFOLLOW and mode 0o600; an
    existing file raises FileExistsError.
    """
    st_parent = check_lstat_no_link(path.parent, allow_missing=False)
    assert st_parent is not None
    if not stat.S_ISDIR(st_parent.st_mode):
        raise CheckoutError(
            "OS_ERROR",
            f"parent is not a directory: {path.parent}",
            detail={"path": str(path.parent)},
        )
    check_lstat_no_link(path, allow_missing=True)

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(path), flags, 0o600)
    except FileExistsError:
        raise
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CheckoutError(
                "SYMLINK_FORBIDDEN",
                f"forbidden symlink at {path}",
                detail={"path": str(path)},
            ) from exc
        raise
    try:
        verify_handle_identity(path, fd)
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _git_candidates_win() -> list[tuple[Path, tuple[str, ...]]]:
    """Trusted Windows Git candidates: HKLM GitForWindows, then Known Folder Program Files."""
    candidates: list[tuple[Path, tuple[str, ...]]] = []
    seen: set[str] = set()

    def _add(root: Path, rel: tuple[str, ...]) -> None:
        full = root.joinpath(*rel)
        key = os.path.normcase(os.path.abspath(str(full)))
        if key not in seen:
            seen.add(key)
            candidates.append((root, rel))

    # 1. Machine-level HKLM GitForWindows install path (never HKCU).
    try:
        import winreg

        for subkey in (r"SOFTWARE\GitForWindows", r"SOFTWARE\WOW6432Node\GitForWindows"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                    install_path, _ = winreg.QueryValueEx(key, "InstallPath")
                    if isinstance(install_path, str) and install_path.strip():
                        _add(Path(install_path), ("cmd", "git.exe"))
            except OSError:
                continue
    except ImportError:
        pass

    # 2. Known Folders ProgramFiles and ProgramFilesX86.
    for fid in (FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86):
        try:
            pf = get_known_folder_win(fid)
            _add(pf, ("Git", "cmd", "git.exe"))
        except OSError:
            continue

    return candidates


def _git_candidates_posix() -> list[tuple[Path, tuple[str, ...]]]:
    """Trusted POSIX fixed absolute Git locations."""
    return [(Path(d), ("git",)) for d in _POSIX_GIT_DIRS]


def _authenticate_git_candidate(trusted_root: Path, rel_parts: tuple[str, ...]) -> Path | None:
    """Authenticate a Git candidate by original-path os.lstat from trusted_root down to the exe.

    Returns the authenticated Path if present and valid; returns None if the
    candidate does not exist; raises CheckoutError if an inspected component
    is a symlink or reparse point, or the executable is invalid.
    """
    if not trusted_root.is_absolute():
        return None
    try:
        root_st = os.lstat(trusted_root)
    except FileNotFoundError:
        return None
    except OSError:
        return None

    # Check whether the candidate executable exists before flagging unrelated missing dirs.
    target = trusted_root.joinpath(*rel_parts)
    try:
        os.lstat(target)
    except FileNotFoundError:
        # The executable is absent. An intermediate component (for example the Git
        # directory under Program Files) may still be a link or reparse point whose
        # target is missing: lstat of the full path then fails while lstat of that
        # component succeeds. Reject such a link; otherwise treat the candidate as absent.
        curr = trusted_root
        for part in rel_parts[:-1]:
            curr = curr / part
            try:
                ist = os.lstat(curr)
            except OSError:
                return None
            code = _link_error_code(ist)
            if code is not None:
                raise CheckoutError(
                    code,
                    f"trusted git path component is symlink/reparse point: {curr}",
                    detail={"path": str(curr)},
                )
        return None
    except OSError:
        return None

    # The candidate exists: authenticate trusted_root and every component down to the exe.
    root_code = _link_error_code(root_st)
    if root_code is not None:
        raise CheckoutError(
            root_code,
            f"trusted git root is symlink/reparse point: {trusted_root}",
            detail={"path": str(trusted_root)},
        )

    curr = trusted_root
    for part in rel_parts[:-1]:
        curr = curr / part
        st = check_lstat_no_link(curr, allow_missing=False)
        assert st is not None
        if not stat.S_ISDIR(st.st_mode):
            raise CheckoutError(
                "MAIN_CHECKOUT_UNVERIFIED",
                f"trusted git parent is not a directory: {curr}",
                detail={"path": str(curr)},
            )

    exe_path = curr / rel_parts[-1]
    exe_st = check_lstat_no_link(exe_path, allow_missing=False)
    assert exe_st is not None
    if not stat.S_ISREG(exe_st.st_mode):
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"trusted git executable is not a regular file: {exe_path}",
            detail={"path": str(exe_path)},
        )
    if sys.platform == "win32":
        if exe_path.suffix.lower() != ".exe":
            raise CheckoutError(
                "MAIN_CHECKOUT_UNVERIFIED",
                f"trusted git executable does not have .exe suffix: {exe_path}",
                detail={"path": str(exe_path)},
            )
    else:
        if not (os.access(exe_path, os.X_OK) and bool(exe_st.st_mode & 0o111)):
            raise CheckoutError(
                "MAIN_CHECKOUT_UNVERIFIED",
                f"trusted git executable is not executable: {exe_path}",
                detail={"path": str(exe_path)},
            )
    return exe_path


def resolve_trusted_git_exe() -> Path:
    """Resolve and authenticate the Git executable strictly from platform trusted locations.

    PATH is never consulted. Raises ``MAIN_CHECKOUT_UNVERIFIED`` when no
    trusted candidate exists.
    """
    candidates = _git_candidates_win() if sys.platform == "win32" else _git_candidates_posix()
    for root, rel in candidates:
        found = _authenticate_git_candidate(root, rel)
        if found is not None:
            return found
    raise CheckoutError(
        "MAIN_CHECKOUT_UNVERIFIED",
        "no trusted git executable found in platform trusted installation locations",
        detail={"platform": sys.platform},
    )


def build_git_env() -> dict[str, str]:
    """Build the exact platform-specific minimal environment for running Git (no PATH)."""
    if sys.platform == "win32":
        try:
            win_dir = str(get_known_folder_win(FOLDERID_Windows))
        except OSError as exc:
            raise CheckoutError(
                "MAIN_CHECKOUT_UNVERIFIED",
                f"failed to resolve Windows directory via Known Folder API: {exc}",
                detail={"reason": "known_folder_windows_failed"},
            ) from exc
        return {
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "SYSTEMROOT": win_dir,
            "WINDIR": win_dir,
        }
    return {
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "LC_ALL": "C",
    }


def _default_git_runner(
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


def _verify_local_dotgit(repo_path: Path) -> None:
    """Verify .git, .git/HEAD, .git/objects, and the absence of .git/commondir by os.lstat.

    A regular-file .git or any form of .git/commondir indicates a linked
    worktree and raises ``LINKED_WORKTREE_FORBIDDEN``.
    """
    dotgit = repo_path / ".git"
    try:
        st_git = check_lstat_no_link(dotgit, allow_missing=False)
    except FileNotFoundError as exc:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"missing .git at {repo_path}",
            detail={"path": str(dotgit)},
        ) from exc
    assert st_git is not None
    if stat.S_ISREG(st_git.st_mode):
        raise CheckoutError(
            "LINKED_WORKTREE_FORBIDDEN",
            f".git is a regular file (linked worktree): {repo_path}",
            detail={"path": str(dotgit)},
        )
    if not stat.S_ISDIR(st_git.st_mode):
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f".git is not a regular directory: {dotgit}",
            detail={"path": str(dotgit)},
        )

    # .git/HEAD must be a regular file (no link or reparse point).
    head_path = dotgit / "HEAD"
    try:
        st_head = check_lstat_no_link(head_path, allow_missing=False)
    except FileNotFoundError as exc:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"missing .git/HEAD at {repo_path}",
            detail={"path": str(head_path)},
        ) from exc
    assert st_head is not None
    if not stat.S_ISREG(st_head.st_mode):
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f".git/HEAD is not a regular file: {head_path}",
            detail={"path": str(head_path)},
        )

    # .git/objects must be a regular directory (no link or reparse point).
    objects_path = dotgit / "objects"
    try:
        st_obj = check_lstat_no_link(objects_path, allow_missing=False)
    except FileNotFoundError as exc:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"missing .git/objects at {repo_path}",
            detail={"path": str(objects_path)},
        ) from exc
    assert st_obj is not None
    if not stat.S_ISDIR(st_obj.st_mode):
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f".git/objects is not a directory: {objects_path}",
            detail={"path": str(objects_path)},
        )

    # .git/commondir must not exist in any form.
    commondir_path = dotgit / "commondir"
    try:
        os.lstat(commondir_path)
    except FileNotFoundError:
        pass
    else:
        raise CheckoutError(
            "LINKED_WORKTREE_FORBIDDEN",
            f".git/commondir exists (linked worktree forbidden): {repo_path}",
            detail={"path": str(commondir_path)},
        )


def verify_main_checkout(
    repo_arg: str | Path,
    *,
    git_runner: Callable[..., Any] | None = None,
) -> Path:
    """Positively authenticate that repo_arg is the root of a main Git checkout.

    The path must be link-free and contain a real .git directory; a trusted
    Git executable then cross-checks with a read-only ``rev-parse`` that the
    path is the toplevel and that git-dir equals git-common-dir equals
    ``<repo>/.git``. Returns the realpath of the repository root.
    """
    if not isinstance(repo_arg, (str, Path)) or not str(repo_arg).strip():
        raise CheckoutError("USAGE_ERROR", "--repo must be a non-empty path")

    try:
        repo_path = check_no_links_in_path(Path(repo_arg), must_exist=True)
    except FileNotFoundError as exc:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"repository path does not exist: {repo_arg}",
            detail={"path": str(repo_arg)},
        ) from exc

    if not repo_path.is_absolute():
        raise CheckoutError("USAGE_ERROR", f"--repo resolved to non-absolute path: {repo_path}")

    st_repo = check_lstat_no_link(repo_path, allow_missing=False)
    assert st_repo is not None
    if not stat.S_ISDIR(st_repo.st_mode):
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"repository path is not a directory: {repo_path}",
            detail={"path": str(repo_path)},
        )

    # Step A: local .git and subcomponent lstat checks.
    _verify_local_dotgit(repo_path)

    # Step B: minimal trusted read-only git rev-parse cross-verification.
    git_exe = resolve_trusted_git_exe()
    git_env = build_git_env()
    argv = [
        str(git_exe),
        "--no-optional-locks",
        "-C",
        str(repo_path),
        "rev-parse",
        "--path-format=absolute",
        "--show-toplevel",
        "--git-dir",
        "--git-common-dir",
    ]
    run_fn = git_runner if git_runner is not None else _default_git_runner
    try:
        proc = run_fn(argv, timeout=GIT_TIMEOUT_S, env=git_env)
    except subprocess.TimeoutExpired as exc:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"git rev-parse timed out after {GIT_TIMEOUT_S}s",
            detail={"repo": str(repo_path)},
        ) from exc
    except OSError as exc:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"failed to run trusted git executable: {exc}",
            detail={"git_exe": str(git_exe)},
        ) from exc

    rc = proc.returncode
    out_raw = proc.stdout if proc.stdout is not None else b""
    err_raw = proc.stderr if proc.stderr is not None else b""
    if isinstance(out_raw, bytes):
        out_text = out_raw.decode("utf-8", errors="replace")
    else:
        out_text = str(out_raw)
    if isinstance(err_raw, bytes):
        err_text = err_raw.decode("utf-8", errors="replace").strip()
    else:
        err_text = str(err_raw).strip()

    if rc != 0:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"git rev-parse failed (rc={rc}): {err_text}",
            detail={"repo": str(repo_path), "git_rc": rc},
            cause_exit_code=rc,
        )

    lines = [ln.strip() for ln in out_text.splitlines() if ln.strip()]
    if len(lines) != 3:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"unexpected git rev-parse output (expected 3 lines, got {len(lines)})",
            detail={"repo": str(repo_path)},
        )

    toplevel, git_dir, git_common_dir = lines
    norm_repo = _norm_compare(repo_path)
    norm_top = _norm_compare(toplevel)
    norm_gdir = _norm_compare(git_dir)
    norm_common = _norm_compare(git_common_dir)
    norm_expected_git = _norm_compare(repo_path / ".git")

    if norm_top != norm_repo:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"path is not git toplevel: repo={repo_path} toplevel={toplevel}",
            detail={"repo": str(repo_path), "toplevel": toplevel},
        )
    if norm_gdir != norm_common:
        raise CheckoutError(
            "LINKED_WORKTREE_FORBIDDEN",
            f"git_dir != git_common_dir (linked worktree): {repo_path}",
            detail={"git_dir": git_dir, "git_common_dir": git_common_dir},
        )
    if norm_gdir != norm_expected_git:
        raise CheckoutError(
            "MAIN_CHECKOUT_UNVERIFIED",
            f"git_dir does not match <repo>/.git: {git_dir}",
            detail={"git_dir": git_dir},
        )

    return Path(os.path.realpath(str(repo_path)))


def default_backup_root() -> Path:
    """Return the per-platform default backup root, derived at call time.

    On Windows this is ``<LocalAppData>/esivo/backups``, with LocalAppData
    resolved through the Known Folder API (no environment fallback); if that
    API fails, ``USAGE_ERROR`` asks for an explicit ``--backup-root``. Other
    platforms have no default and always raise ``USAGE_ERROR``.
    """
    if sys.platform != "win32":
        raise CheckoutError(
            "USAGE_ERROR",
            "--backup-root is required on POSIX platforms and must be an absolute path",
        )
    try:
        local_app_data = get_known_folder_win(FOLDERID_LocalAppData)
    except OSError as exc:
        raise CheckoutError(
            "USAGE_ERROR",
            "cannot derive default backup root via Known Folder API (LocalAppData); "
            f"pass an explicit absolute --backup-root: {exc}",
            detail={"reason": "known_folder_local_app_data_failed"},
        ) from exc
    return local_app_data.joinpath(*DEFAULT_BACKUP_SUBDIR)


def verify_backup_root(backup_root_arg: str | None, repo_root: Path) -> Path:
    """Validate --backup-root is absolute, outside repo_root, and free of links.

    When no argument is given, the platform default from
    ``default_backup_root`` is used and validated identically.
    """
    if backup_root_arg is None:
        raw_str = str(default_backup_root())
    else:
        raw_str = str(backup_root_arg)
        if not raw_str.strip():
            raise CheckoutError("USAGE_ERROR", "--backup-root cannot be empty")
        if sys.platform != "win32" and not os.path.isabs(raw_str):
            raise CheckoutError(
                "USAGE_ERROR",
                f"--backup-root must be an absolute path on POSIX: {raw_str}",
            )

    backup_path = check_no_links_in_path(Path(raw_str), must_exist=False)
    if not backup_path.is_absolute():
        raise CheckoutError("USAGE_ERROR", f"--backup-root must be an absolute path: {raw_str}")

    norm_backup = _norm_compare(backup_path)
    norm_repo = _norm_compare(repo_root)
    try:
        if os.path.commonpath([norm_backup, norm_repo]) == norm_repo:
            raise CheckoutError(
                "BACKUP_INSIDE_REPO",
                f"--backup-root cannot be inside repository root: {backup_path}",
                detail={"backup_root": str(backup_path), "repo_root": str(repo_root)},
            )
    except ValueError:
        pass  # Different drives on Windows: the backup root is outside the repo.

    return backup_path


def verify_db_path(db_path_str: str) -> Path:
    """Validate the --db path has no symlinks or reparse points; return the absolute Path."""
    if not db_path_str or not str(db_path_str).strip():
        raise CheckoutError("USAGE_ERROR", "--db path is required")
    return check_no_links_in_path(Path(db_path_str), must_exist=False)


def verify_runtime_and_target(
    repo_root: Path,
    filename: str,
    *,
    must_exist: bool = True,
) -> Path:
    """Validate ``<repo>/.runtime`` and ``<repo>/.runtime/<filename>`` have no links.

    Missing or wrongly typed entries raise ``FILE_NOT_FOUND``; missing entries
    are tolerated when ``must_exist`` is False.
    """
    runtime_dir = repo_root / ".runtime"
    try:
        st_rt = check_lstat_no_link(runtime_dir, allow_missing=not must_exist)
    except FileNotFoundError as exc:
        raise CheckoutError(
            "FILE_NOT_FOUND",
            f"runtime directory not found: {runtime_dir}",
            detail={"path": str(runtime_dir)},
        ) from exc
    if st_rt is not None and not stat.S_ISDIR(st_rt.st_mode):
        raise CheckoutError(
            "FILE_NOT_FOUND",
            f".runtime is not a directory: {runtime_dir}",
            detail={"path": str(runtime_dir)},
        )

    target = runtime_dir / filename
    try:
        st_tgt = check_lstat_no_link(target, allow_missing=not must_exist)
    except FileNotFoundError as exc:
        raise CheckoutError(
            "FILE_NOT_FOUND",
            f"target runtime file not found: {target}",
            detail={"path": str(target)},
        ) from exc
    if st_tgt is not None and not stat.S_ISREG(st_tgt.st_mode):
        raise CheckoutError(
            "FILE_NOT_FOUND",
            f"target runtime file is not a regular file: {target}",
            detail={"path": str(target)},
        )
    return target
