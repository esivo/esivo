# SPDX-License-Identifier: Apache-2.0
"""Binding store: trusted per-user record of a bound project.

The store is one JSON file in the esivo user-data directory
(``%LOCALAPPDATA%/esivo`` on Windows, ``$XDG_DATA_HOME/esivo`` else,
default ``~/.local/share/esivo``). It holds the canonical physical
repo identity, the normalized HTTPS identity URL, and the default
branch of the bound project (spec section 2, U-17=A tier 3). The
repository itself carries only ``esivo.toml`` (policy + logical
channel declarations, no authorization).

At bind time the caller declares the canonical HTTPS identity; the
physical origin (plain path / file://) is used solely for physical
verification elsewhere (spec S2.2).

Wave 1 shipped the store mechanics, URL-form normalization (https
only), and the stable refusal codes of spec S3 (cases R1-R5). Wave 2
adds the physical-origin facts the drift/fork/move/conflict detection
needs: the record now also carries the observed physical origin URL,
its canonical identity, and the ``esivo.toml`` project id. The three
new fields are optional (default empty) so Wave 1 stores keep loading,
and the store version stays 1 (v8 is draft until acceptance).
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Union
from urllib.parse import urlsplit

from esivo.errors import EsivoError

STORE_SCHEMA_VERSION = 1
STORE_FILENAME = "bindings.json"

PathLike = Union[str, os.PathLike]


class BindingError(EsivoError):
    """Base for binding-store refusals; concrete errors carry S3 codes."""


class BindingStoreError(BindingError):
    """The binding store is unreadable or has an unsupported layout.

    Raised by :func:`load_binding` when the store file exists but
    cannot be parsed, or lacks the expected store version or record
    fields (code ``E-BIND-STORE``).
    """

    code = "E-BIND-STORE"


class BindingConflictError(BindingError):
    """Re-bind with facts that differ from the stored binding (E-BIND-CONFLICT).

    Raised by :func:`bind` when the store already holds a binding
    whose canonical identity, HTTPS URL, or default branch differs
    from the presented facts. Identical facts are an idempotent
    success (spec S2.3).
    """

    code = "E-BIND-CONFLICT"


class BindingOriginMismatchError(BindingError):
    """Post-bind drift: origin retargeted to a different repo (S3 case R1).

    Decisive criterion (spec S3/R1): the current-origin identity
    differs from the bound identity, and the new URL is a different
    repository (different canonical identity, e.g. a different repo
    name on the same test remote). Detected by
    :mod:`esivo.workspace.identity` (``check_origin_mismatch``).
    """

    code = "E-BIND-ORIGIN-MISMATCH"


class BindingNotSameRepoError(BindingError):
    """Bind-time refusal against a fork of the claimed repo (S3 case R2).

    Decisive criterion (spec S3/R2): the target's tree content matches
    the recorded/claimed repo, but its owner/repo (canonical identity)
    is a different repository. Detected by
    :mod:`esivo.workspace.identity` (``check_not_same_repo``).
    """

    code = "E-BIND-NOT-SAME-REPO"


class BindingOriginMovedError(BindingError):
    """Post-bind move: same repo re-exposed under a new URL (S3 case R3).

    Decisive criterion (spec S3/R3): the new URL resolves to the
    *same* canonical identity as the binding (same object store /
    common dir on the remote, different access path). Stale-URL use is
    refused and explicit re-confirmation is required (CLI
    ``--reconfirm``). Detected by :mod:`esivo.workspace.identity`
    (``check_origin_moved``).
    """

    code = "E-BIND-ORIGIN-MOVED"


class BindingUrlFormError(BindingError):
    """Bind-time refusal of a non-normalizable URL form (S3 case R4).

    Decisive criterion (spec S3/R4): the URL fails the
    normalized-HTTPS form rule - ``ssh://``, ``git://``, plain local
    paths, or mirror-suffixed paths. :func:`normalize_https_url`
    raises this for every non-HTTPS form; the bind flow also surfaces
    it via :mod:`esivo.workspace.identity` (``check_url_form``).
    """

    code = "E-BIND-URL-FORM"


class BindingIdentityConflictError(BindingError):
    """Linked worktree resolves a conflicting identity (S3 case R5).

    Decisive criterion (spec S3/R5): a linked worktree's project id or
    canonical common dir disagrees with the recorded binding, so the
    resolved identity differs from it. Detected by
    :mod:`esivo.workspace.identity` (``check_identity_conflict``).
    """

    code = "E-BIND-IDENTITY-CONFLICT"


class NotBoundError(BindingError):
    """No trusted binding exists in the store (``E-NOT-BOUND``).

    Raised by gate precheck (spec S4) when an operation that requires
    a trusted project binding runs against an unbound store.
    """

    code = "E-NOT-BOUND"


class BindingBranchFormError(BindingError):
    """The default branch value fails the branch form rule
    (``E-BIND-BRANCH-FORM``).

    Library-depth validation via :func:`is_safe_branch_name`. The CLI
    layer already blocks malformed values for its own paths; this
    guard protects direct library callers.
    """

    code = "E-BIND-BRANCH-FORM"


def is_safe_branch_name(name: object) -> bool:
    """Strict branch-literal grammar for stored branch values.

    Deliberately stricter than git-check-ref-format: in addition to
    git's own ref rules this rejects every ``@`` and every ``{``/``}``
    (so reflog expressions like ``main@{1}`` can never hide in a
    stored branch value - they would otherwise be accepted by git as
    revision expressions), plus option-like leading dashes and
    reserved dot/lock spellings. Allowed shapes: ordinary branch
    names with internal ``/``, ``-``, ``_`` and ``.`` (never leading
    or trailing), e.g. ``main``, ``feat/gate``, ``wt.branch-x``.

    This is the single grammar used by the bind-time validation, the
    branch-existence probe, and the line-close merge evidence probe,
    so a value that passed bind cannot be re-interpreted as anything
    other than a branch literal later.
    """
    if not isinstance(name, str):
        return False
    value = name
    if (
        not value
        or value.startswith("-")
        or value.endswith("-")
        or value.startswith(".")
        or value.startswith("/")
        or value.endswith(".")
        or value.endswith("/")
        or value.endswith(".lock")
        or ".lock/" in value
        or value.startswith("refs/")
        or ".." in value
        or "/." in value
        or "//" in value
        # leading/trailing whitespace is REJECTED, never silently
        # normalized (S1)
        or value != value.strip()
    ):
        return False
    for ch in value:
        if ch.isspace() or ord(ch) < 32 or ord(ch) == 127:
            return False
        # '@' and braces block reflog/revision expressions entirely;
        # the rest are git's forbidden ref characters.
        if ch in "@{}~^:?*[]\\":
            return False
    return True


@dataclass(frozen=True)
class Binding:
    """One trusted binding record as persisted in the store.

    The three wave 1 fields are the declared identity facts. The three
    wave 2 fields record the physical verification facts observed at
    bind time: the raw origin URL (plain path / file:// / network),
    its canonical identity (realpath form for path-like origins), and
    the ``esivo.toml`` project id of the bound checkout. Empty strings
    mean "not recorded" (possible only for wave 1 era stores); the
    drift/move checks skip their comparisons for such legacy records.
    """

    canonical_identity: str
    https_url: str
    default_branch: str
    bound_at: str
    origin_url: str = ""
    origin_identity: str = ""
    project_id: str = ""


def user_data_dir() -> Path:
    """Return the esivo user-data directory (not created here).

    Windows: ``%LOCALAPPDATA%/esivo`` (falling back to
    ``~/AppData/Local/esivo`` when LOCALAPPDATA is unset).
    Elsewhere: ``$XDG_DATA_HOME/esivo``, default
    ``~/.local/share/esivo``.
    """
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(
            os.path.expanduser("~"), ".local", "share")
    return Path(base) / "esivo"


def default_store_path() -> Path:
    """Return the default binding-store JSON path in the user-data dir."""
    return user_data_dir() / STORE_FILENAME


def normalize_https_url(url: str) -> str:
    """Normalize a declared HTTPS identity URL; refuse every other form.

    Accepts only ``https://`` URLs with a host, no userinfo, no query
    and no fragment. Normalization: lowercase scheme and host, keep
    explicit non-default ports (drop the default 443), require a
    non-empty path, strip trailing slashes and exactly one trailing
    ``.git`` path suffix (suffix match is case-insensitive - ``.GIT``
    and ``.Git`` strip identically; the rest of the path stays
    case-sensitive, preserving the existing decision). Everything else
    (``ssh://``, ``git://``, ``http://``, ``file://``, plain local
    paths, mirror-suffixed paths) raises :class:`BindingUrlFormError`
    (spec S3 case R4).
    """
    candidate = url.strip()
    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as exc:
        raise BindingUrlFormError(
            f"unparseable URL: {url!r} ({exc})") from exc
    if parts.scheme.lower() != "https":
        raise BindingUrlFormError(
            f"not a normalizable HTTPS URL: {url!r}")
    hostname = parts.hostname
    if not hostname:
        raise BindingUrlFormError(f"HTTPS URL has no host: {url!r}")
    if parts.username or parts.password:
        raise BindingUrlFormError(
            f"HTTPS URL with userinfo is not canonical: {url!r}")
    if parts.query or parts.fragment:
        raise BindingUrlFormError(
            f"HTTPS URL with query or fragment is not canonical: {url!r}")
    path = parts.path.rstrip("/")
    if path.lower().endswith(".git"):
        path = path[: -len(".git")].rstrip("/")
    if not path:
        raise BindingUrlFormError(
            f"HTTPS URL has no repository path: {url!r}")
    host = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None and port != 443:
        return f"https://{host}:{port}{path}"
    return f"https://{host}{path}"


def load_binding(store_path: PathLike) -> Optional[Binding]:
    """Load the stored binding; None when the store does not exist yet.

    Raises :class:`BindingStoreError` when the file exists but cannot
    be parsed or does not carry the expected layout.
    """
    path = Path(store_path)
    if not path.exists():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BindingStoreError(
            f"binding store unreadable: {path} ({exc})") from exc
    if not isinstance(raw, dict) or raw.get("store_version") != STORE_SCHEMA_VERSION:
        raise BindingStoreError(
            f"binding store has unsupported layout: {path}")
    record = raw.get("binding")
    if not isinstance(record, dict):
        raise BindingStoreError(
            f"binding store holds no binding record: {path}")
    try:
        return Binding(
            canonical_identity=str(record["canonical_identity"]),
            https_url=str(record["https_url"]),
            default_branch=str(record["default_branch"]),
            bound_at=str(record["bound_at"]),
            # Wave 2 physical facts; legacy stores may omit them.
            origin_url=str(record.get("origin_url", "")),
            origin_identity=str(record.get("origin_identity", "")),
            project_id=str(record.get("project_id", "")),
        )
    except KeyError as exc:
        raise BindingStoreError(
            f"binding record missing field {exc}: {path}") from exc


def bind(
    store_path: PathLike,
    *,
    declared_https_url: str,
    canonical_identity: str,
    default_branch: str,
    origin_url: str = "",
    origin_identity: str = "",
    project_id: str = "",
) -> Binding:
    """Record (or idempotently confirm) the trusted project binding.

    Refusals: a non-HTTPS URL form raises
    :class:`BindingUrlFormError` (S3/R4); a differing stored binding
    raises :class:`BindingConflictError` (``E-BIND-CONFLICT``).
    Identical facts are a no-op that returns the stored record
    (spec S2.3). This call records the declared canonical HTTPS
    identity plus the physical verification facts passed in (spec
    S2.2); drift/fork/move/conflict detection against those facts
    lives in :mod:`esivo.workspace.identity`.

    Idempotency compares the three declared identity facts strictly.
    The three physical facts may be missing on wave 1 era records: a
    stored empty value upgrades to the presented value (the store is
    rewritten once with the enriched record); differing non-empty
    values conflict like any other fact change.
    """
    normalized = normalize_https_url(declared_https_url)
    identity = canonical_identity.strip()
    # No silent normalization (S1): the branch value is validated
    # verbatim - padded or malformed spellings refuse instead of
    # being trimmed into a different name.
    branch = default_branch
    if not identity:
        raise ValueError("canonical_identity must be a non-empty string")
    if not branch:
        raise ValueError("default_branch must be a non-empty string")
    # Branch form rule (library depth; single shared grammar, see
    # is_safe_branch_name). A leading dash would read as an option
    # flag; '@'/braces would enable revision expressions like
    # main@{1}; the refs/ prefix and dot/lock spellings are reserved.
    if not is_safe_branch_name(branch):
        raise BindingBranchFormError(
            f"default_branch fails the branch form rule: {branch!r}")

    existing = load_binding(store_path)
    presented = Binding(
        canonical_identity=identity,
        https_url=normalized,
        default_branch=branch,
        bound_at=_now_iso(),
        origin_url=origin_url.strip(),
        origin_identity=origin_identity.strip(),
        project_id=project_id.strip(),
    )
    if existing is not None:
        if (
            existing.canonical_identity != presented.canonical_identity
            or existing.https_url != presented.https_url
            or existing.default_branch != presented.default_branch
        ):
            raise BindingConflictError(
                "binding store already holds a different binding: "
                f"stored=({existing.canonical_identity}, "
                f"{existing.https_url}, {existing.default_branch}) "
                f"presented=({identity}, {normalized}, {branch})")
        upgrades = {
            "origin_url": (existing.origin_url, presented.origin_url),
            "origin_identity": (
                existing.origin_identity, presented.origin_identity),
            "project_id": (existing.project_id, presented.project_id),
        }
        enriched = any(
            stored == "" and presented_value != ""
            for stored, presented_value in upgrades.values())
        conflicts = any(
            stored != "" and presented_value != stored
            for stored, presented_value in upgrades.values())
        if conflicts:
            raise BindingConflictError(
                "binding store already holds a different binding: "
                "physical facts differ for an identical declared "
                f"identity ({existing.canonical_identity}, "
                f"{existing.https_url}, {existing.default_branch})")
        if enriched:
            record = Binding(
                canonical_identity=existing.canonical_identity,
                https_url=existing.https_url,
                default_branch=existing.default_branch,
                bound_at=existing.bound_at,
                origin_url=presented.origin_url,
                origin_identity=presented.origin_identity,
                project_id=presented.project_id,
            )
            _write_store(store_path, record)
            return record
        return existing  # Idempotent re-bind with identical facts.

    _write_store(store_path, presented)
    return presented


def update_origin_facts(
    store_path: PathLike,
    *,
    origin_url: str,
    origin_identity: str,
) -> Binding:
    """Update only the physical origin facts of the stored binding.

    This is the explicit re-confirmation path for spec S3/R3: the
    repository is unchanged (same canonical identity) but its access
    path moved, so the recorded origin URL must be reconfirmed after
    an operator accepts the move (``esivo project bind --reconfirm``).
    The declared identity facts (URL, branch, bound_at) are kept
    verbatim. Refuses with :class:`NotBoundError` when the store is
    empty.
    """
    existing = load_binding(store_path)
    if existing is None:
        raise NotBoundError(
            "cannot update origin facts: binding store holds no binding")
    record = Binding(
        canonical_identity=existing.canonical_identity,
        https_url=existing.https_url,
        default_branch=existing.default_branch,
        bound_at=existing.bound_at,
        origin_url=origin_url.strip(),
        origin_identity=origin_identity.strip(),
        project_id=existing.project_id,
    )
    _write_store(store_path, record)
    return record


def _now_iso() -> str:
    """Current UTC time as ISO-8601 text (ASCII)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_store(store_path: PathLike, record: Binding) -> None:
    """Persist the store atomically (temp file + replace)."""
    path = Path(store_path)
    if str(path.parent):
        path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "store_version": STORE_SCHEMA_VERSION,
        "binding": {
            "canonical_identity": record.canonical_identity,
            "https_url": record.https_url,
            "default_branch": record.default_branch,
            "bound_at": record.bound_at,
            "origin_url": record.origin_url,
            "origin_identity": record.origin_identity,
            "project_id": record.project_id,
        },
    }
    handle_fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".bindings-", suffix=".tmp")
    try:
        with os.fdopen(handle_fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
        raise
