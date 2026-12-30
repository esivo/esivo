# SPDX-License-Identifier: Apache-2.0
"""Physical project identity resolution and S3 rejection detection.

This module answers one question: *which physical repository is the
current checkout actually connected to, and does that agree with the
trusted binding?* It is the detection wiring behind spec S3 (cases
R1-R5) and the positive worktree-sharing path (S2.4).

Identity model
--------------
* The canonical identity of a checkout is the realpath of its git
  *common dir* (``git rev-parse --git-common-dir``), normalized with
  ``os.path.normcase``. A linked worktree shares the common dir with
  its main checkout, so worktrees resolve to the same project identity
  and share one binding and one ledger (spec S2.4, U-18=A).
* The physical origin (``git remote get-url origin``) is a plain path,
  ``file://`` URL, or network URL. Path-like origins canonicalize to
  their realpath, so a repository re-exposed under a path alias or
  junction resolves to the *same* canonical identity (S3/R3) while a
  fork (a genuinely different repository with the same tree content)
  resolves to a *different* one (S3/R2).
* The declared identity is a normalized HTTPS URL supplied by the
  caller (or the ``esivo.toml`` ``[project] url`` declaration). Its
  repository slug (last two path segments) is compared against the
  origin's slug as the offline same-repo evidence (S3/R2).

Detection functions (one per S3 case, harness-drivable)
-------------------------------------------------------
Each ``check_*`` function returns ``(matches, evidence)`` where
``matches`` says whether that case's decisive criterion holds and
``evidence`` is a JSON-serializable dict. They never raise for their
own case and never mutate anything.

R1 ``E-BIND-ORIGIN-MISMATCH``    :func:`check_origin_mismatch`
R2 ``E-BIND-NOT-SAME-REPO``      :func:`check_not_same_repo`
R3 ``E-BIND-ORIGIN-MOVED``       :func:`check_origin_moved`
R4 ``E-BIND-URL-FORM``           :func:`check_url_form`
R5 ``E-BIND-IDENTITY-CONFLICT``  :func:`check_identity_conflict`

No network anywhere: git is invoked only for local metadata reads
(``rev-parse``, ``remote get-url``, ``rev-parse --verify``); no
fetch, push, or ls-remote is ever run, and no socket is created by
this module or by anything it calls.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

from esivo.errors import EsivoError
from esivo.workspace.binding import (
    Binding,
    BindingUrlFormError,
    normalize_https_url,
)

PROJECT_CONFIG_FILENAME = "esivo.toml"

_GIT_EXECUTABLE: Optional[str] = None


class GitUnavailableError(EsivoError):
    """The git executable is not available on PATH (E-GIT-UNAVAILABLE).

    Git is a documented system prerequisite; resolution uses PATH only
    (no configurable override) so acceptance receipts are reproducible.
    """

    code = "E-GIT-UNAVAILABLE"


class NoOriginError(EsivoError):
    """The checkout has no ``origin`` remote (E-BIND-NO-ORIGIN).

    Bind-time precondition failure: physical identity verification
    needs a physical origin to compare against. This is not one of the
    five pairwise-distinct S3 rejection codes; it is a precondition.
    """

    code = "E-BIND-NO-ORIGIN"


class ProjectConfigError(EsivoError):
    """``esivo.toml`` exists but cannot be parsed (E-CONFIG-INVALID)."""

    code = "E-CONFIG-INVALID"


@dataclass(frozen=True)
class ProjectConfig:
    """The ``[project]`` declarations of the repo's ``esivo.toml``.

    The repository carries policy + logical channel declarations only
    (spec section 2); ``id`` and ``url`` are the identity-relevant
    subset read here. Missing file = empty config (no error).
    """

    project_id: Optional[str] = None
    declared_url: Optional[str] = None


@dataclass(frozen=True)
class CheckoutIdentity:
    """Resolved physical identity of the current checkout."""

    # Canonical common dir (normcase + realpath). Shared by all linked
    # worktrees of the same repository: this IS the project identity.
    common_dir: str
    # Per-checkout git dir (differs from common_dir in a worktree).
    git_dir: str
    is_linked_worktree: bool
    inside_work_tree: bool
    config: ProjectConfig
    evidence: dict = field(default_factory=dict)


@dataclass(frozen=True)
class OriginIdentity:
    """Resolved physical identity of the checkout's origin remote."""

    raw_url: str
    kind: str  # "path" | "file" | "network"
    canonical_identity: str
    slug: str
    evidence: dict = field(default_factory=dict)


def git_executable() -> str:
    """Resolve the git executable from PATH (system prerequisite)."""
    global _GIT_EXECUTABLE
    if _GIT_EXECUTABLE is None:
        found = shutil.which("git")
        if not found:
            raise GitUnavailableError(
                "git executable not found on PATH; git is a system "
                "prerequisite of the esivo engine")
        _GIT_EXECUTABLE = found
    return _GIT_EXECUTABLE


def run_git(work_dir: os.PathLike | str, args: list[str]) -> str:
    """Run a local, read-only git command and return its stdout.

    Only local metadata reads are permitted here (``rev-parse``,
    ``remote get-url``); the environment pins GIT_TERMINAL_PROMPT=0
    (never hang on a credential prompt) and GIT_OPTIONAL_LOCKS=0
    (never refresh/rewrite the index as a side effect). No network
    operation is reachable through this path by construction.
    """
    exe = git_executable()
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        proc = subprocess.run(
            [exe, *args],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except OSError as exc:
        raise GitUnavailableError(f"git execution failed: {exc}") from exc
    if proc.returncode != 0:
        raise EsivoError(
            f"git {' '.join(args)} failed (exit {proc.returncode}): "
            f"{proc.stderr.strip()}")
    return proc.stdout.strip()


def branch_exists(work_dir: os.PathLike | str, branch: str) -> bool:
    """True when a local branch ``refs/heads/<branch>`` exists.

    Read-only metadata probe (``rev-parse --verify``); no network, no
    index write. Malformed branch names (empty, leading dash,
    whitespace) return False rather than probing git at all.
    """
    name = branch.strip()
    if (
        not name
        or name.startswith("-")
        or any(ch.isspace() or ord(ch) < 32 for ch in name)
        or name.startswith("refs/heads/")
    ):
        return False
    exe = git_executable()
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        proc = subprocess.run(
            [exe, "rev-parse", "--verify", "--quiet",
             f"refs/heads/{name}"],
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except OSError as exc:
        raise GitUnavailableError(f"git execution failed: {exc}") from exc
    return proc.returncode == 0


def canonical_path(path: os.PathLike | str) -> str:
    """Canonical filesystem form: realpath + normcase.

    normcase lowercases and normalizes separators on Windows only, so
    identity comparisons are case-insensitive exactly where the
    filesystem is. Junctions, symlinks, and path aliases resolve away,
    which is what makes same-repo/different-path detection (R3) work.
    """
    return os.path.normcase(os.path.realpath(os.path.abspath(str(path))))


def load_project_config(work_dir: os.PathLike | str) -> ProjectConfig:
    """Read the identity subset of ``<repo>/esivo.toml``.

    A missing file yields an empty config. An unparsable file, a
    missing ``[project]`` table with stray identity keys, or
    non-string ``id``/``url`` values raise :class:`ProjectConfigError`
    (``E-CONFIG-INVALID``).
    """
    path = Path(work_dir) / PROJECT_CONFIG_FILENAME
    if not path.exists():
        return ProjectConfig()
    try:
        with path.open("rb") as handle:
            raw = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ProjectConfigError(
            f"unreadable {PROJECT_CONFIG_FILENAME}: {path} ({exc})") from exc
    table = raw.get("project", {})
    if not isinstance(table, dict):
        raise ProjectConfigError(
            f"{PROJECT_CONFIG_FILENAME}: [project] must be a table")
    project_id = table.get("id")
    declared_url = table.get("url")
    for key, value in (("id", project_id), ("url", declared_url)):
        if value is not None and not isinstance(value, str):
            raise ProjectConfigError(
                f"{PROJECT_CONFIG_FILENAME}: project.{key} must be a string")
    return ProjectConfig(project_id=project_id, declared_url=declared_url)


def resolve_checkout(work_dir: os.PathLike | str) -> CheckoutIdentity:
    """Resolve the canonical physical identity of the current checkout.

    Worktree-aware by construction: the identity is the common dir
    realpath, which a linked worktree shares with its main checkout
    (spec S2.4). Raises :class:`EsivoError` (generic ``E-ESIVO``) when
    the directory is not inside a git work tree at all.
    """
    common_dir_raw = run_git(work_dir, ["rev-parse", "--git-common-dir"])
    git_dir_raw = run_git(work_dir, ["rev-parse", "--absolute-git-dir"])
    inside_raw = run_git(work_dir, ["rev-parse", "--is-inside-work-tree"])
    inside = inside_raw == "true"
    if not inside:
        raise EsivoError(
            f"not inside a git work tree: {work_dir}")

    # rev-parse prints relative paths in some layouts; resolve against
    # the working directory we ran in.
    base = Path(work_dir).resolve()
    common_dir = canonical_path(
        common_dir_raw if os.path.isabs(common_dir_raw)
        else base / common_dir_raw)
    git_dir = canonical_path(
        git_dir_raw if os.path.isabs(git_dir_raw)
        else base / git_dir_raw)
    config = load_project_config(work_dir)
    return CheckoutIdentity(
        common_dir=common_dir,
        git_dir=git_dir,
        is_linked_worktree=git_dir != common_dir,
        inside_work_tree=inside,
        config=config,
        evidence={
            "work_dir": str(base),
            "git_common_dir_raw": common_dir_raw,
            "git_dir_raw": git_dir_raw,
            "project_id": config.project_id,
            "toml_declared_url": config.declared_url,
        },
    )


def _file_url_to_path(raw: str) -> str:
    """Convert a ``file://`` URL to a local path (no network, ever)."""
    parts = urlsplit(raw)
    path = parts.path
    if re.match(r"^/[A-Za-z]:", path):  # file:///D:/x -> D:/x
        path = path[1:]
    return path


def _looks_like_path(raw: str) -> bool:
    """True when *raw* is best interpreted as a filesystem path."""
    if os.path.exists(raw):
        return True
    if raw.startswith(("/", "\\\\")):
        return True
    if re.match(r"^[A-Za-z]:[\\/]", raw):
        return True
    return raw.startswith(("./", "../"))


def _is_scp_like(raw: str) -> bool:
    """True for scp-style ``[user@]host:path`` remote syntax.

    A single leading letter before the colon is a Windows drive, not a
    host, so ``D:/repo/x`` is a path, not scp syntax.
    """
    head = raw.split(":", 1)[0]
    return ":" in raw and "/" not in head and len(head) > 1


def classify_origin(raw_url: str) -> tuple[str, str]:
    """Classify an origin URL; return ``(kind, local_path_or_empty)``."""
    raw = raw_url.strip()
    if raw.startswith("file://"):
        return "file", _file_url_to_path(raw)
    if "://" in raw:
        return "network", ""
    if _is_scp_like(raw):
        return "network", ""
    if _looks_like_path(raw):
        return "path", raw
    # Unrecognized text: treat as network form (conservative).
    return "network", ""


def repo_slug(url: str) -> str:
    """Derive the ``owner/repo`` slug from any remote URL form.

    Rule: strip scheme/scp host, take the path, drop the ``.git``
    suffix and empty segments, join the last two segments, lowercase.
    This is the offline same-repo evidence for S3/R2 (fork detection):
    a fork of ``acme/widgets`` lives under a different owner path than
    ``acme/widgets`` even when the tree content is identical.
    """
    text = url.strip().replace("\\", "/")
    if "://" in text:
        parts = urlsplit(text)
        text = parts.path
    elif _is_scp_like(text):
        text = text.split(":", 1)[1]
    segments = [seg for seg in text.split("/") if seg]
    if segments and segments[-1].lower().endswith(".git"):
        segments[-1] = segments[-1][: -len(".git")]
    segments = [seg for seg in segments if seg]
    if not segments:
        return ""
    return "/".join(segments[-2:]).lower()


def resolve_origin(work_dir: os.PathLike | str) -> OriginIdentity:
    """Resolve the physical identity of the checkout's origin remote.

    Path-like origins canonicalize through realpath (so a junction or
    path alias resolves to the same identity as the real path, which
    is exactly the S3/R3 same-canonical-identity criterion). Network
    origins have no offline physical canonicalization; their canonical
    identity is the URL text itself.
    """
    raw = run_git(work_dir, ["remote", "get-url", "origin"])
    kind, local_path = classify_origin(raw)
    if kind in ("path", "file"):
        identity = canonical_path(local_path)
    else:
        identity = raw.strip()
    return OriginIdentity(
        raw_url=raw.strip(),
        kind=kind,
        canonical_identity=identity,
        slug=repo_slug(raw.strip()),
        evidence={
            "kind": kind,
            "local_path": local_path or None,
        },
    )


# ---------------------------------------------------------------------------
# S3 detection functions: one per case, each returns (matches, evidence).
# ---------------------------------------------------------------------------


def check_url_form(declared_url: str) -> tuple[bool, dict]:
    """S3 case R4 (``E-BIND-URL-FORM``): declared URL form rule.

    Matches when the declared identity URL fails the normalized-HTTPS
    form rule (``ssh://``, ``git://``, plain paths, mirror-suffixed
    paths, ...). The physical origin is intentionally exempt: plain
    path / ``file://`` origins are the expected physical form.
    """
    try:
        normalized = normalize_https_url(declared_url)
    except BindingUrlFormError as exc:
        return True, {"declared_url": declared_url, "reason": exc.message}
    return False, {"declared_url": declared_url, "normalized": normalized}


def origin_resolves_to_slug(origin: OriginIdentity, slug: str) -> bool:
    """Offline same-repo evidence between a physical origin and a slug.

    Two agreements count, either suffices:
    * the origin URL's own slug equals *slug*, or
    * the origin is path-like and its canonical (realpath) path ends
      with ``/owner/repo`` - this is what lets a repository exposed
      through a junction or path alias still resolve as the same repo
      (the alias directory name is arbitrary, the realpath is not).
    """
    wanted = (slug or "").strip().lower()
    if not wanted:
        return False
    if origin.slug == wanted:
        return True
    if origin.kind in ("path", "file"):
        text = origin.canonical_identity.replace("\\", "/").lower()
        if text.endswith(".git"):
            text = text[: -len(".git")]
        return text.endswith("/" + wanted) or text == wanted
    return False


def check_not_same_repo(
    declared_https_url: str,
    origin: OriginIdentity,
) -> tuple[bool, dict]:
    """S3 case R2 (``E-BIND-NOT-SAME-REPO``): fork at bind time.

    Matches when the declared URL's repository slug differs from the
    physical origin's slug: same tree content, different owner/repo
    path (fork simulation). Bind-time only; no binding is consulted.
    """
    declared_slug = repo_slug(declared_https_url)
    matches = not origin_resolves_to_slug(origin, declared_slug)
    return matches, {
        "declared_slug": declared_slug,
        "origin_slug": origin.slug,
        "origin_resolves_to_slug": not matches,
        "origin_raw_url": origin.raw_url,
        "origin_kind": origin.kind,
        "origin_canonical_identity": origin.canonical_identity,
    }


def check_origin_moved(
    binding: Binding,
    origin: OriginIdentity,
) -> tuple[bool, dict]:
    """S3 case R3 (``E-BIND-ORIGIN-MOVED``): same repo, new access path.

    Matches when the current origin resolves to the *same* canonical
    identity recorded at bind time but through a different URL (path
    alias / junction). Skipped (no match) when the stored binding
    carries no physical origin facts (wave 1 era record).
    """
    if not binding.origin_identity or not binding.origin_url:
        return False, {
            "skipped": "binding carries no recorded origin identity",
            "origin_raw_url": origin.raw_url,
        }
    matches = (
        binding.origin_identity == origin.canonical_identity
        and binding.origin_url != origin.raw_url
    )
    return matches, {
        "recorded_origin_identity": binding.origin_identity,
        "resolved_origin_identity": origin.canonical_identity,
        "recorded_origin_url": binding.origin_url,
        "current_origin_url": origin.raw_url,
        "same_identity": (
            binding.origin_identity == origin.canonical_identity),
        "url_changed": binding.origin_url != origin.raw_url,
    }


def check_origin_mismatch(
    binding: Binding,
    origin: OriginIdentity,
) -> tuple[bool, dict]:
    """S3 case R1 (``E-BIND-ORIGIN-MISMATCH``): origin retargeted away.

    Matches when the current origin resolves to a different canonical
    identity than the one recorded at bind time (origin retargeted to
    a different repository on the same test remote). Skipped when the
    stored binding carries no physical origin facts. Runs *after*
    :func:`check_origin_moved`, which owns the same-identity case.
    """
    if not binding.origin_identity:
        return False, {
            "skipped": "binding carries no recorded origin identity",
            "origin_raw_url": origin.raw_url,
        }
    matches = binding.origin_identity != origin.canonical_identity
    return matches, {
        "recorded_origin_identity": binding.origin_identity,
        "resolved_origin_identity": origin.canonical_identity,
        "recorded_origin_url": binding.origin_url,
        "current_origin_url": origin.raw_url,
        "current_origin_slug": origin.slug,
        "bound_https_slug": repo_slug(binding.https_url),
    }


def check_identity_conflict(
    binding: Binding,
    checkout: CheckoutIdentity,
) -> tuple[bool, dict]:
    """S3 case R5 (``E-BIND-IDENTITY-CONFLICT``): conflicting identity.

    Matches when the resolving checkout's canonical common dir differs
    from the recorded binding identity (bind attempted from inside
    another project's checkout), or when the checkout's ``esivo.toml``
    project id disagrees with the recorded one (both present). A
    linked worktree shares the common dir, so worktrees do *not*
    match this case (spec S2.4 positive path).
    """
    dir_conflict = checkout.common_dir != binding.canonical_identity
    id_conflict = (
        checkout.config.project_id is not None
        and binding.project_id != ""
        and checkout.config.project_id != binding.project_id
    )
    return (dir_conflict or id_conflict), {
        "recorded_identity": binding.canonical_identity,
        "resolved_common_dir": checkout.common_dir,
        "common_dir_conflict": dir_conflict,
        "recorded_project_id": binding.project_id or None,
        "resolved_project_id": checkout.config.project_id,
        "project_id_conflict": id_conflict,
        "is_linked_worktree": checkout.is_linked_worktree,
    }
