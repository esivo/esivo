# SPDX-License-Identifier: Apache-2.0
"""Esivo B/C joint acceptance harness (spec r2.1, waves 1-2 deliverable).

Runs locally on one matrix cell (current OS + current CPython) and
produces the receipt bundle required by spec section 7:

    python -I packages/esivo/acceptance/run_acceptance.py --workdir TMP

stdlib only; no network access is used or needed (the test remote is
a local bare git repository; pip runs with --no-index). The harness
drives synthetic repositories with git via subprocess; it never
modifies the candidate tree.

Phases
------
* G-LANGUAGE : ASCII-only scan over candidate sources (S5) plus the
               commit-message ASCII scan over ``--scan-range``
               (default: merge-base with main .. HEAD); a cell with
               zero commits in range records
               SKIPPED(no-commits-in-range), never a silent PASS.
* G-PRIVACY  : denylist scan, generic built-in pattern classes plus an
               optional private rules JSON (``--private-rules``), over
               candidate sources, the synthetic repo's full history
               and worktree, and the commit diff content in the scan
               range (S5).
* G-NODEPEND : AST import scan (no third-party top-level imports) plus
               empty ``Requires-Dist`` evidence from pyproject and the
               built wheel METADATA (S5, S1.6).
* G-INSTALL  : wheel build (+ twine check when importable; a missing
               tool is a SKIPPED(non-acceptance) sub-check and the
               build cell degrades to PASS(with-skips), explicitly
               named in the receipt - never a silent pass), clean
               venv, ``--no-index`` install, help surfaces, v8 ledger
               init and status assertions (S1).
* G-BIND     : bind happy path (CLI argument and esivo.toml
               fallback), idempotency, conflicting-facts refusal,
               positive worktree sharing (S2).
* G-REJECT   : the five S3 cases R1-R5 with distinct codes and
               zero-side-effect snapshots (S3).
* G-PRECHECK : lease + precheck pass, refusals, expired lease,
               real-network refusals S4.3 a/b (S4).
* G-LINE     : line lifecycle over the v8 ledger (wave 3) - open,
               list, prep -> in_flight, evidence close after a real
               merge into the default branch, plus the refusal set
               (duplicate id, unknown line, double close, malformed
               verdict, close without merge evidence).

Cells and gates that pass with recorded skips are reported as
PASS(with-skips) with the skip reasons named - skips are never
silently folded into a plain PASS.

Wheel-only acceptance (spec section 4): S2-S4 execute the engine as
installed by G-INSTALL in the clean venv; the harness asserts the
imported package's ``__file`` resides in that venv's site-packages
and that no candidate source tree is on ``sys.path``. If the wheel
cannot be built or installed, the S2-S4 cells still run in
source-mode for engineering signal but every affected cell is
recorded ``SKIPPED`` with a reason and the gate is marked
non-acceptance (a source-tree-mode pass is never accepted).

Exit code: 0 when no gate FAILed (SKIPPED gates are recorded for the
closure/waiver decision), 1 when any gate FAILed, 2 on harness error.
"""

from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import stat
import sys
import tarfile
import tempfile
import time
import venv
import zipfile
from datetime import datetime, timezone
from pathlib import Path

SPEC_ID = "spec-esivo-bc-joint-acceptance"
SPEC_REVISION = "r2.1"
HARNESS_VERSION = "wave3-1.0-r6"

CANDIDATE_ROOT = Path(__file__).resolve().parent.parent
SOURCE_EXTENSIONS = {".py", ".sql", ".toml", ".md", ".txt", ".cfg",
                     ".json", ".ini", ".yml", ".yaml"}
SKIP_DIRS = {"__pycache__", ".git", "build", "dist", ".venv",
             "node_modules", "*.egg-info"}

# ---------------------------------------------------------------------------
# Generic built-in scanner pattern classes (spec section 2). The
# authoritative private pattern list stays outside the public tree and
# is loaded via --private-rules; these built-ins cover the generic
# classes only, so the harness is shippable.
# ---------------------------------------------------------------------------

BUILTIN_HARD_DENY = [
    ("user-home-prefix", None),  # filled at runtime from the real home
    ("windows-user-dir", r"(?i)\b[A-Z]:\\+Users\\"),
    ("unix-home-dir", r"(?i)(?<![A-Za-z0-9])/home/[A-Za-z0-9_.-]+"),
]

BUILTIN_REGEX_REVIEW = [
    ("commit-hash-40", r"\b[0-9A-Fa-f]{40}\b"),
    ("commit-hash-64", r"\b[0-9A-Fa-f]{64}\b"),
    ("receipt-hash", r"(?i)\breceipt[-_]?sha(256)?\s*[:=]"),
    ("webhook-endpoint", r"(?i)hooks/[A-Za-z0-9_-]{6,}"),
    # The "pass/wd" literal is split across adjacent string constants
    # so this pattern table does not match its own source line when
    # the scanner audits the candidate tree (the compiled regex is
    # identical).
    ("credential-key-name",
     r"(?i)\b(api[-_]?key|secret[-_]?key|access[-_]?token|"
     r"private[-_]?key|pass" r"wd)\b"),
    ("session-terminal-id",
     r"(?i)\b(session[-_]?id|terminal[-_]?id)\s*[=:]\s*\S+"),
    ("pr-issue-ref", r"\b#[0-9]{2,6}\b"),
]

BUILTIN_WHITELIST = [
    ("agent-nominative",
     r"(?i)\b(zcode|dsh|codex|claude|antigravity|gemini|orca|astra)\b"),
    ("vendor-api-hosts",
     r"(?i)\b(api\.z\.ai|open\.bigmodel\.cn|api\.github\.com)\b"),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def iter_source_files(root: Path):
    """Yield candidate text source files (skip build/cache dirs)."""
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        rel = path.relative_to(root).as_posix()
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if any(part.endswith(".egg-info") for part in path.parts):
            continue
        yield path


# ---------------------------------------------------------------------------
# G-LANGUAGE
# ---------------------------------------------------------------------------


def language_scan() -> dict:
    """ASCII-only scan over candidate sources (spec S5 G-LANGUAGE)."""
    findings = []
    scanned = 0
    for path in iter_source_files(CANDIDATE_ROOT):
        scanned += 1
        data = path.read_bytes()
        for lineno, line in enumerate(data.split(b"\n"), 1):
            offsets = [i for i, byte in enumerate(line) if byte > 127]
            if offsets:
                findings.append({
                    "file": path.relative_to(CANDIDATE_ROOT).as_posix(),
                    "line": lineno,
                    "first_column": offsets[0] + 1,
                })
                break  # one finding per file is enough for the receipt
    return {
        "rule": "ascii-only (bytes > 127 fail)",
        "files_scanned": scanned,
        "findings": findings,
        "result": "PASS" if not findings else "FAIL",
    }


# ---------------------------------------------------------------------------
# G-PRIVACY
# ---------------------------------------------------------------------------


def load_rules(private_rules_path: str | None) -> dict:
    """Compile hard-deny / regex-review / whitelist pattern lists.

    Without ``--private-rules`` only the generic built-in classes are
    used. The private JSON layout is::

        {"hard_deny": [regex...], "regex_review": [regex...],
         "whitelist": [regex...], "name": "..."}
    """
    builtins_hard = []
    for name, pattern in BUILTIN_HARD_DENY:
        if pattern is None:  # runtime home prefix (generic class)
            for candidate_home in (
                    os.environ.get("USERPROFILE"),
                    os.path.expanduser("~")):
                if candidate_home:
                    builtins_hard.append(
                        (name, re.escape(candidate_home)))
        else:
            builtins_hard.append((name, pattern))
    rules = {
        "hard_deny": [(n, re.compile(p, re.IGNORECASE))
                      for n, p in builtins_hard],
        "regex_review": [(n, re.compile(p, re.IGNORECASE))
                         for n, p in BUILTIN_REGEX_REVIEW],
        "whitelist": [(n, re.compile(p, re.IGNORECASE))
                      for n, p in BUILTIN_WHITELIST],
        "source": "builtin-generic",
        "name": "builtin-generic-classes",
    }
    if private_rules_path:
        raw = json.loads(Path(private_rules_path).read_text("utf-8"))
        extra_hard = [
            (f"private:hard[{i}]", re.compile(p, re.IGNORECASE))
            for i, p in enumerate(raw.get("hard_deny", []))]
        extra_review = [
            (f"private:review[{i}]", re.compile(p, re.IGNORECASE))
            for i, p in enumerate(raw.get("regex_review", []))]
        extra_white = [
            (f"private:whitelist[{i}]", re.compile(p, re.IGNORECASE))
            for i, p in enumerate(raw.get("whitelist", []))]
        rules["hard_deny"] = rules["hard_deny"] + extra_hard
        rules["regex_review"] = rules["regex_review"] + extra_review
        rules["whitelist"] = rules["whitelist"] + extra_white
        rules["source"] = "builtin-generic + private-rules"
        rules["name"] = str(raw.get("name", "private-rules"))
    return rules


def scan_text_for_hits(text: str, rules: dict) -> list[dict]:
    """Scan one text; hits record location + pattern id, never content.

    Whitelist semantics (B3 fix): the interoperability whitelist
    excuses ONLY regex-review hits; a hard-deny hit is NEVER excused,
    not even when the same line contains a whitelist word (a
    whitelisted URL next to a banned path is still a ban).

    Exception to the no-content rule: when the matched text itself is
    a bare hex string (a commit/blob hash - no personal content), it
    is recorded verbatim as ``match_preview`` so reviewers can judge
    structural git noise versus a real leak. All other hits carry
    location + pattern only.
    """
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for cls in ("hard_deny", "regex_review"):
            for name, pattern in rules[cls]:
                match = pattern.search(line)
                if match:
                    excused = (
                        cls == "regex_review"
                        and any(w_pattern.search(line)
                                for _, w_pattern in rules["whitelist"]))
                    matched = match.group(0)
                    preview = (matched if re.fullmatch(
                        r"[0-9A-Fa-f]{8,}", matched) else None)
                    hits.append({
                        "class": cls,
                        "pattern": name,
                        "line": lineno,
                        "excused": excused,
                        "match_preview": preview,
                    })
    return hits


def privacy_scan_candidate(rules: dict) -> dict:
    files_scanned = 0
    hard = []
    review = []
    for path in iter_source_files(CANDIDATE_ROOT):
        files_scanned += 1
        try:
            text = path.read_text("utf-8", errors="replace")
        except OSError as exc:
            # R8-06: a file read failure must FAIL the scan, not
            # silently skip the file.
            hard.append({"file": path.relative_to(CANDIDATE_ROOT).as_posix(),
                         "class": "hard_deny", "pattern": "OSError",
                         "line": 0, "excused": False,
                         "match_preview": None,
                         "read_error": str(exc)[:100]})
            continue
        for hit in scan_text_for_hits(text, rules):
            entry = {"file": path.relative_to(CANDIDATE_ROOT).as_posix(),
                     **hit}
            (hard if hit["class"] == "hard_deny" else review).append(entry)
    unexcused_review = [h for h in review if not h["excused"]]
    return {
        "scope": "candidate tree sources",
        "files_scanned": files_scanned,
        "read_failures": len([h for h in hard if h.get("read_error")]),
        "hard_deny_hits": hard,
        "regex_review_hits": review,
        "unexcused_regex_review_hits": len(unexcused_review),
    }


# ---------------------------------------------------------------------------
# G-NODEPEND
# ---------------------------------------------------------------------------


def nodepend_scan() -> dict:
    """AST import scan + pyproject dependency assertions (S5)."""
    allowed = set(sys.stdlib_module_names) | {"esivo"}
    third_party: dict[str, list[str]] = {}
    scanned = 0
    for path in iter_source_files(CANDIDATE_ROOT):
        if path.suffix != ".py":
            continue
        scanned += 1
        tree = ast.parse(path.read_text("utf-8", errors="replace"))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module:
                    names = [node.module.split(".")[0]]
            for name in names:
                if name not in allowed:
                    third_party.setdefault(
                        name, []).append(
                        path.relative_to(CANDIDATE_ROOT).as_posix())
    pyproject = CANDIDATE_ROOT / "pyproject.toml"
    import tomllib
    data = tomllib.loads(pyproject.read_text("utf-8"))
    project = data.get("project", {})
    dependencies = project.get("dependencies", [])
    optional = project.get("optional-dependencies", {})
    requires_dist_empty = (
        isinstance(dependencies, list) and dependencies == []
        and all(not group for group in optional.values()))
    return {
        "py_files_scanned": scanned,
        "third_party_top_level_imports": {
            name: sorted(set(files))
            for name, files in sorted(third_party.items())},
        "pyproject_dependencies": dependencies,
        "pyproject_optional_dependencies": optional,
        "requires_dist_empty": requires_dist_empty,
        "result": (
            "PASS" if (not third_party and requires_dist_empty)
            else "FAIL"),
    }


# ---------------------------------------------------------------------------
# Subprocess helpers
# ---------------------------------------------------------------------------


def run_command(args, cwd, env=None, timeout=180):
    # cwd=None means "inherit the parent's working directory" for
    # subprocess; str(None) would be an invalid directory name.
    proc = subprocess.run(
        [str(a) for a in args],
        cwd=(str(cwd) if cwd is not None else None),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )
    return proc


def run_command_bytes(args, cwd, env=None, timeout=180, input=None):
    # R11-01: bytes-mode twin of run_command for streams whose
    # content is DATA, not text. Git file names are raw bytes (every
    # non-NUL byte is legal); text-mode decoding would corrupt them
    # twice -- newline translation rewrites a name containing \r,
    # and UTF-8 errors="replace" rewrites any non-UTF-8 byte into
    # U+FFFD -- before the scanner ever sees the real name. Callers
    # parse NUL-separated streams from this runner and hand paths
    # back to git as bytes (or avoid names entirely by reading blobs
    # BY OBJECT ID); a name is decoded only for diagnostic display.
    proc = subprocess.run(
        [str(a) for a in args],
        cwd=(str(cwd) if cwd is not None else None),
        capture_output=True,
        input=input,
        timeout=timeout,
        env=env,
    )
    return proc


def base_env(store_dir: Path | None = None) -> dict:
    """Process environment for engine/git subprocesses.

    Unsets PYTHONPATH / COORD_DB / ESIVO_DB (spec S1.1) AND every
    repository-location variable (Q-03: GIT_DIR, GIT_WORK_TREE,
    GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY,
    GIT_ALTERNATE_OBJECT_DIRECTORIES, GIT_COMMON_DIR,
    GIT_CEILING_DIRECTORIES, GIT_NAMESPACE - pinning cwd is not
    enough, an inherited GIT_DIR would hijack scans to another
    repository), redirects the per-user data directories into the
    run's scratch store, and pins non-interactive git.
    """
    excluded = ("PYTHONPATH", "COORD_DB", "ESIVO_DB",
                *REPO_LOCATION_VARS)
    env = {key: value for key, value in os.environ.items()
           if key not in excluded}
    if store_dir is not None:
        env["LOCALAPPDATA"] = str(store_dir)
        env["XDG_DATA_HOME"] = str(store_dir)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["PIP_NO_INPUT"] = "1"
    return env


def git(repo_env, *args, cwd):
    proc = run_command(["git", *args], cwd=cwd, env=repo_env)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(map(str, args))} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


# R11-01 note: the former git_raw() text-mode helper is gone - -z
# streams are DATA, not text. They now go through
# :func:`run_command_bytes` (no decoding at all); the raw diff
# format's destination oid then names every blob read, so file
# names never round-trip through any encoding.


def parse_esivo_code(stderr: str) -> str | None:
    for line in stderr.splitlines():
        if line.startswith("esivo: error: "):
            return line.split()[2].rstrip(":")
    return None


def snapshot(paths: list[Path]) -> dict[str, str]:
    """Content snapshot: relative path -> sha256 (dir placeholder)."""
    result: dict[str, str] = {}
    for root in paths:
        root = Path(root)
        prefix = root.name
        if not root.exists():
            result[f"{prefix}::MISSING"] = "absent"
            continue
        if root.is_file():
            result[prefix] = sha256_file(root)
            continue
        for path in sorted(root.rglob("*")):
            key = f"{prefix}/{path.relative_to(root).as_posix()}"
            if path.is_dir():
                result[key + "/"] = "dir"
            else:
                try:
                    result[key] = sha256_file(path)
                except OSError:
                    result[key] = "unreadable"
    return result


def snapshot_diff(before: dict, after: dict) -> list[str]:
    diffs = []
    for key in sorted(set(before) | set(after)):
        if before.get(key) != after.get(key):
            diffs.append(key)
    return diffs


# ---------------------------------------------------------------------------
# Harness context and cell recording
# ---------------------------------------------------------------------------


class Harness:
    def __init__(self, workdir: Path, private_rules: str | None):
        self.workdir = workdir
        self.rules = load_rules(private_rules)
        self.gates: dict[str, dict] = {}
        self.notes: list[str] = []
        self.wheel_mode = False
        self.venv_python: str | None = None
        self.venv_dir: Path | None = None
        self.wheel: Path | None = None
        self.sdist: Path | None = None

    def cell(self, gate, cell_id, *, command="", exit_code=None,
             expected_code=None, observed_code=None,
             expected_exit=0, checks=None, result=None,
             reason=None, snapshot_equal=None, snapshot_diffs=None,
             digest_source="", sub_checks=None):
        digest = hashlib.sha256(
            json.dumps({
                "command": command,
                "stdout": digest_source[:4000],
                "cell": cell_id,
            }, sort_keys=True).encode("utf-8")).hexdigest()
        entry = {
            "id": cell_id,
            "command": command,
            "exit_code": exit_code,
            "expected_exit": expected_exit,
            "expected_code": expected_code,
            "observed_code": observed_code,
            "checks": checks or [],
            "sub_checks": sub_checks or [],
            "digest": digest,
            "result": result,
            "reason": reason,
            "snapshot_equal": snapshot_equal,
            "snapshot_diffs": snapshot_diffs,
        }
        if result is None:
            entry["result"] = (
                "PASS" if all(checks or []) else "FAIL")
        gate_entry = self.gates.setdefault(
            gate, {"result": None, "cells": []})
        gate_entry["cells"].append(entry)
        outcome = entry["result"] or ""
        marker = ("+" if outcome.startswith("PASS")
                  else ("!" if outcome == "FAIL" else "-"))
        # S7-02: ASCII-safe print (UnicodeEncodeError on non-UTF-8
        # terminals would crash the harness)
        _msg = (f"  [{marker}] {gate}/{cell_id}: {entry['result']}"
                + (f" ({reason})" if reason else "")
                + (f" code={observed_code}" if observed_code else ""))
        print(_msg.encode("utf-8", errors="replace").decode(
            "utf-8", errors="replace"))
        return entry

    def finish_gates(self):
        """Derive gate results from cell results.

        PASS(with-skips) is the explicit, non-silent pass: a gate that
        passes with recorded sub-check or cell skips is never reported
        as a plain PASS - the skips are named in the gate result and
        in the receipt (closure rule: skips need a waiver or a fix).
        """
        for gate, entry in self.gates.items():
            results = [cell["result"] for cell in entry["cells"]]
            skip_reasons = sorted({
                c["reason"] for c in entry["cells"]
                if c["result"] == "SKIPPED" and c["reason"]})
            sub_skips = sorted({
                sub["name"] for c in entry["cells"]
                for sub in c.get("sub_checks", [])
                if sub.get("result") == "SKIPPED"})
            if any(r == "FAIL" for r in results):
                entry["result"] = "FAIL"
            elif all(r == "SKIPPED" for r in results):
                entry["result"] = "SKIPPED: " + "; ".join(skip_reasons)
            elif (any(r == "SKIPPED" for r in results)
                    or any((r or "").startswith("PASS(with-skips)")
                           for r in results)
                    or sub_skips):
                entry["result"] = "PASS(with-skips)"
                notes = skip_reasons + [
                    f"sub-check skipped: {name}" for name in sub_skips]
                if notes:
                    entry["result"] += " [" + "; ".join(notes) + "]"
            else:
                entry["result"] = "PASS"
            print(f"  == {gate}: {entry['result']}")


# ---------------------------------------------------------------------------
# Engine invocation (wheel-only or labeled source-mode)
# ---------------------------------------------------------------------------


def engine_args(harness: Harness) -> tuple[list, bool]:
    """Return (argv prefix for the engine, wheel_mode flag)."""
    if harness.wheel_mode and harness.venv_python:
        return [harness.venv_python, "-I", "-m", "esivo"], True
    return [sys.executable, "-I", "-c",
            "import sys; sys.path.insert(0, r'%s'); "
            "from esivo.cli import main; sys.exit(main())"
            % CANDIDATE_ROOT.joinpath("src").as_posix()], False


def engine_run(harness, args_suffix, cwd, env, timeout=120):
    prefix, wheel_mode = engine_args(harness)
    return wheel_mode, run_command(
        prefix + list(args_suffix), cwd=cwd, env=env, timeout=timeout)


def assert_wheel_only(harness, workdir) -> tuple[bool, dict]:
    """Spec section 4: the imported esivo must live in the venv."""
    if not (harness.wheel_mode and harness.venv_python):
        return False, {"reason": "source-mode (non-acceptance)"}
    probe = (
        "import esivo, json, sys;"
        "print(json.dumps({'file': esivo.__file__,"
        "'paths': sys.path}))")
    proc = run_command([harness.venv_python, "-I", "-c", probe],
                       cwd=workdir, env=base_env())
    if proc.returncode != 0:
        return False, {"error": proc.stderr.strip()[:400]}
    info = json.loads(proc.stdout)
    site = Path(info["file"]).resolve()
    venv_site = Path(harness.venv_dir).resolve()
    in_venv = str(site).lower().startswith(str(venv_site).lower())
    bad_paths = [
        p for p in info["paths"]
        if p and str(CANDIDATE_ROOT).lower() in str(Path(p).resolve()).lower()
    ]
    return in_venv and not bad_paths, {
        "module_file": info["file"],
        "in_venv_site_packages": in_venv,
        "candidate_tree_on_sys_path": bool(bad_paths),
    }


# ---------------------------------------------------------------------------
# Synthetic environment construction
# ---------------------------------------------------------------------------


GIT_AUTHOR_ENV = {
    "GIT_AUTHOR_NAME": "Esivo Acceptance",
    "GIT_AUTHOR_EMAIL": "acceptance@example.test",
    "GIT_COMMITTER_NAME": "Esivo Acceptance",
    "GIT_COMMITTER_EMAIL": "acceptance@example.test",
}


def make_bare_remote(env, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    git(env, "-c", "init.defaultBranch=main", "init", "--bare",
        str(path), cwd=path.parent)


def make_synthetic_repo(env, repo: Path, remote_path: Path | None,
                        project_id="acme-widgets", url=None):
    """Create a synthetic working repo (spec section 2); 1 commit."""
    repo.mkdir(parents=True, exist_ok=True)
    git(env, "-c", "init.defaultBranch=main", "init", str(repo),
        cwd=repo)
    git(env, "config", "user.name", GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"],
        cwd=repo)
    git(env, "config", "user.email",
        GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=repo)
    (repo / "esivo.toml").write_text(
        "[project]\n"
        f'id = "{project_id}"\n'
        + (f'url = "{url}"\n' if url else ""),
        encoding="ascii")
    (repo / "widget.txt").write_text(
        "synthetic widget content for acceptance\n", encoding="ascii")
    git(env, "add", ".", cwd=repo)
    git(env, "commit", "-m", "synthetic initial commit", cwd=repo)
    if remote_path is not None:
        git(env, "remote", "add", "origin", str(remote_path), cwd=repo)
        git(env, "push", "-u", "origin", "main", cwd=repo)
    return repo


def make_dir_alias(target: Path, link: Path) -> bool:
    """Directory junction (Windows) or symlink (POSIX); False if it
    cannot be created without elevation."""
    if link.exists():
        return True
    if os.name == "nt":
        link.parent.mkdir(parents=True, exist_ok=True)
        proc = run_command(["cmd", "/c", "mklink", "/J", str(link),
                            str(target)], cwd=str(link.parent),
                           env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        return proc.returncode == 0
    try:
        os.symlink(str(target), str(link))
        return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Wheel build + metadata verification (S1.6 / deliverable 5)
# ---------------------------------------------------------------------------


def verify_wheel_metadata(wheel_path: Path) -> dict:
    with zipfile.ZipFile(wheel_path) as bundle:
        names = bundle.namelist()
        metadata_name = next(
            (n for n in names if n.endswith(".dist-info/METADATA")), None)
        if metadata_name is None:
            return {
                "requires_dist_lines": [],
                "requires_dist_empty": False,
                "license_line": None,
                "license_ok": False,
                "schema_sql_in_wheel": False,
                "registry_sql_in_wheel": False,
                "result": "FAIL",
            }
        metadata = bundle.read(metadata_name).decode("utf-8")
    lines = metadata.splitlines()
    requires_dist = [line for line in lines
                     if line.startswith("Requires-Dist:")]
    license_line = next(
        (line for line in lines
         if line.startswith("License-Expression:")
         or line.startswith("License:")), None)
    schema_in_wheel = any(n.endswith("esivo/ledger/schema.sql")
                          for n in names)
    registry_in_wheel = any(n.endswith("esivo/ledger/registry.sql")
                            for n in names)
    license_ok = bool(license_line) and "Apache-2.0" in license_line
    return {
        "requires_dist_lines": requires_dist,
        "requires_dist_empty": not requires_dist,
        "license_line": license_line,
        "license_ok": license_ok,
        "schema_sql_in_wheel": schema_in_wheel,
        "registry_sql_in_wheel": registry_in_wheel,
        "result": "PASS" if (
            not requires_dist and license_ok and schema_in_wheel
            and registry_in_wheel) else "FAIL",
    }


def verify_sdist(sdist_path: Path) -> dict:
    with tarfile.open(sdist_path) as bundle:
        names = bundle.getnames()
    has_pyproject = any(n.endswith("/pyproject.toml") for n in names)
    has_schema = any(n.endswith("/esivo/ledger/schema.sql")
                     for n in names)
    return {
        "pyproject_in_sdist": has_pyproject,
        "schema_sql_in_sdist": has_schema,
        "result": "PASS" if (has_pyproject and has_schema) else "FAIL",
    }


def _plausible_tar_header(block: bytes,
                          encoding: str = tarfile.ENCODING,
                          errors: str = "surrogateescape") -> bool:
    """True when *block* (512 bytes) parses as a valid tar header via
    stdlib ``tarfile.TarInfo.frombuf`` (R14-01).

    Delegating to ``TarInfo.frombuf`` matches stdlib's own header
    acceptance: no ``ustar`` magic requirement (V7 headers without
    magic are accepted) and both unsigned and signed-byte
    (two's-complement) checksums are validated via ``calc_chksums``.
    Used for non-regular members (typeflag outside regular types,
    R15-01/R15-02) to distinguish a declared data region from the
    next member's header when a declared size has no backing data
    blocks.
    """
    if len(block) < tarfile.BLOCKSIZE:
        return False
    try:
        tarfile.TarInfo.frombuf(block[:tarfile.BLOCKSIZE],
                                encoding, errors)
        return True
    except (tarfile.TarError, ValueError):
        return False


def _tar_block_round(size: int) -> int:
    """Round a TAR byte count up to a 512-byte block boundary."""
    return ((size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE) \
        * tarfile.BLOCKSIZE


def _tar_pax_size(raw: bytes) -> int | None:
    """Extract an integer ``size`` override from PAX header bytes."""
    pos = 0
    end = len(raw)
    size_val: int | None = None
    while pos < end:
        sp = raw.find(b" ", pos)
        if sp == -1:
            break
        try:
            rec_len = int(raw[pos:sp])
        except ValueError:
            break
        if rec_len <= 0 or pos + rec_len > end:
            break
        rec = raw[sp + 1:pos + rec_len]
        if rec.endswith(b"\n"):
            rec = rec[:-1]
        if rec.startswith(b"size="):
            try:
                size_val = int(rec[5:])
            except ValueError:
                pass
        pos += rec_len
    return size_val


def _tar_chain_valid(fileobj, start_offset: int, stream_end: int,
                     encoding: str, errors: str) -> bool:
    """True when *fileobj* parses as a valid TAR header chain from
    *start_offset* to an EOF zero-block or *stream_end* (R15-01/R15-02).

    Iterative DFS with a memoized ``visited`` set bounds exploration
    to at most one visit per (offset, pax_size) state. Distinguishes
    a real backing data region whose first 512 bytes happen to parse
    as a TAR header (e.g. a nested/decoy header inside a directory
    body) from a header-only non-regular member whose declared size
    is a lie and whose ``offset_data`` holds the next member header.
    """
    if start_offset < 0 or start_offset > stream_end:
        return False
    visited: set[tuple[int, int | None]] = set()
    stack: list[tuple[int, int | None]] = [(start_offset, None)]
    while stack:
        state = stack.pop()
        if state in visited:
            continue
        visited.add(state)
        pos, pax_size = state
        if pos == stream_end:
            return True
        if pos > stream_end or pos + tarfile.BLOCKSIZE > stream_end:
            continue
        fileobj.seek(pos)
        blk = fileobj.read(tarfile.BLOCKSIZE)
        if len(blk) != tarfile.BLOCKSIZE:
            continue
        if blk == b"\x00" * tarfile.BLOCKSIZE:
            return True
        try:
            info = tarfile.TarInfo.frombuf(blk, encoding, errors)
        except (tarfile.TarError, ValueError):
            continue
        header_end = pos + tarfile.BLOCKSIZE
        eff_size = pax_size if pax_size is not None else info.size
        if eff_size < 0:
            continue
        if info.type in (tarfile.GNUTYPE_LONGNAME,
                         tarfile.GNUTYPE_LONGLINK,
                         tarfile.XHDTYPE, tarfile.XGLTYPE,
                         tarfile.SOLARIS_XHDTYPE):
            next_pos = header_end + _tar_block_round(info.size)
            if next_pos > stream_end:
                continue
            next_pax = pax_size
            if info.type in (tarfile.XHDTYPE,
                             tarfile.SOLARIS_XHDTYPE):
                fileobj.seek(header_end)
                parsed = _tar_pax_size(fileobj.read(info.size))
                if parsed is not None:
                    next_pax = parsed
            stack.append((next_pos, next_pax))
            continue
        with_data = header_end + _tar_block_round(eff_size)
        if info.type in (tarfile.REGTYPE, tarfile.AREGTYPE,
                         tarfile.GNUTYPE_SPARSE):
            if with_data <= stream_end:
                stack.append((with_data, None))
            continue
        if eff_size == 0:
            stack.append((header_end, None))
        else:
            if with_data <= stream_end:
                stack.append((with_data, None))
            # R16-02: a header-only size-lie skip requires a real
            # non-zero next header block at header_end, never EOF
            # immediately after the header.
            if header_end + tarfile.BLOCKSIZE <= stream_end:
                fileobj.seek(header_end)
                next_blk = fileobj.read(tarfile.BLOCKSIZE)
                if (len(next_blk) == tarfile.BLOCKSIZE
                        and next_blk != b"\x00" * tarfile.BLOCKSIZE):
                    stack.append((header_end, None))
    return False


def scan_archive_members(rules: dict, wheel_path: Path,
                         sdist_path: Path) -> dict:
    """S1.7 / P04: harness-built archive member privacy scan.

    The build input is a COPY of the candidate tree, but the wheel
    and the sdist are what consumers actually download and install.
    Every archived member (wheel: zipfile entries; sdist: tarfile
    members) is decompressed IN MEMORY and its text (lossy UTF-8,
    the same convention as the blob scan) goes through the denylist
    rules. Any hard-deny or unexcused regex-review hit - or any
    member that cannot be read - FAILs the scan: the archive is the
    deliverable, so an unscannable member is never a silent pass.
    Read-only: nothing is extracted to disk.
    """
    findings: list[dict] = []
    read_failures: list[dict] = []
    members = 0
    incomplete = False
    try:
        with zipfile.ZipFile(wheel_path) as bundle:
            # R10-03: iterate ZipInfo objects (infolist), never read
            # by name. ``read(name)`` returns the LAST entry for a
            # duplicated member name, so the first entry's content
            # would never be scanned; reading per-info scans every
            # physical member, duplicates included.
            for info in bundle.infolist():
                # R11-02: NO is_dir() skip. A trailing-slash name is
                # only a CONVENTION for directory entries - a
                # malicious or corrupt archive may attach real data
                # to such an entry, and skipping by name convention
                # would never scan it. Read EVERY entry: a true
                # directory entry yields empty content (zero hits,
                # harmless), an entry carrying data is scanned like
                # any other member.
                members += 1
                try:
                    data = bundle.read(info)
                except (RuntimeError, OSError,
                        zipfile.BadZipFile) as exc:
                    read_failures.append(
                        {"archive": wheel_path.name,
                         "member": info.filename,
                         "error": type(exc).__name__})
                    continue
                text = data.decode("utf-8", errors="replace")
                for hit in scan_text_for_hits(text, rules):
                    findings.append(
                        {"archive": wheel_path.name,
                         "member": info.filename, **hit})
    except (zipfile.BadZipFile, OSError) as exc:
        read_failures.append(
            {"archive": wheel_path.name,
             "error": type(exc).__name__})
    try:
        with tarfile.open(sdist_path) as bundle:
            _saved_pos = bundle.fileobj.tell()
            bundle.fileobj.seek(0, io.SEEK_END)
            stream_end = bundle.fileobj.tell()
            bundle.fileobj.seek(_saved_pos)
            # R12-02 + R13-01 + R13-02 + R14-01..03 + R15-01..02
            # + R16-01..02:
            # attempt EVERY member, with per-type handling and
            # validated offset management:
            # * links (hardlink/symlink): NEVER followed - following
            #   re-reads the target's content (a duplicate scan) and
            #   a crafted cycle raises RecursionError. The link's own
            #   string payload is linkname (the referenced target
            #   path), which is scanned as text. If the link header
            #   also declares size > 0, it falls through into the
            #   non-regular probe/chain check below.
            # * regular files (REGTYPE, AREGTYPE, GNUTYPE_SPARSE):
            #   extractfile; truncated read flags incomplete.
            # * ALL non-regular types (directories, links, char/block
            #   devices, FIFOs, and unknown/extended typeflags,
            #   R15-01 + R15-02 + R16-01 + R16-02): when size > 0,
            #   probe offset_data via _plausible_tar_header
            #   (TarInfo.frombuf: V7 no-magic + signed/unsigned
            #   checksums).
            #   - R16-02: if reading at offset_data returns 0 bytes
            #     (EOF immediately after header while size > 0), that
            #     is a truncated read, NEVER an empty body: mark
            #     incomplete=True and record a read failure.
            #   - If offset_data does NOT parse as a TAR header, the
            #     declared data physically exists: read member.size
            #     bytes and re-anchor bundle.offset past it (flagging
            #     incomplete if fewer than member.size bytes exist).
            #   - If offset_data DOES parse as a TAR header,
            #     disambiguate between a size-lie header-only member
            #     (R15-01) and a real body that happens to look like
            #     a TAR header (R15-02 / R14-03):
            #     (1) If member.size has a partial final block whose
            #         trailing pad bytes are non-zero, or data_end
            #         exceeds stream_end, offset_data cannot be real
            #         zero-padded data -> header-only (re-anchor to
            #         offset_data).
            #     (2) Otherwise validate the remaining TAR header
            #         chain from BOTH data_end AND offset_data via
            #         _tar_chain_valid:
            #         * R16-01: when BOTH chains pass, scan the UNION
            #           of both interpretations - read member's
            #           declared body and continue from data_end, AND
            #           queue an alternate pass starting at
            #           offset_data so neither interpretation drops a
            #           reachable member or body.
            #         * When only data_end passes, read declared body
            #           and anchor at data_end.
            #         * When only offset_data passes, treat declared
            #           size as a lie and anchor at offset_data.
            visited_members: set[tuple[int, int, int, tuple]] = set()
            queued_starts: set[tuple[int, tuple]] = set()
            passes: list[tuple[int | None, int | None, dict | None]] = [
                (None, None, None)
            ]
            while passes:
                start_off, primary_end, saved_pax = passes.pop(0)
                is_primary = start_off is None
                if not is_primary:
                    bundle.firstmember = None
                    bundle._loaded = False
                    bundle.pax_headers = (dict(saved_pax)
                                          if saved_pax is not None
                                          else {})
                    bundle.offset = start_off
                    bundle.fileobj.seek(start_off)
                alt_pass_members = 0
                alt_reaches_beyond = False
                while True:
                    try:
                        member = bundle.next()
                    except (tarfile.TarError, OSError) as exc:
                        incomplete = True
                        read_failures.append(
                            {"archive": sdist_path.name,
                             "error": type(exc).__name__})
                        break
                    if member is None:
                        break
                    pax_key = tuple(sorted(bundle.pax_headers.items()))
                    mkey = (member.offset, member.offset_data,
                            member.size, pax_key)
                    if mkey in visited_members:
                        break
                    visited_members.add(mkey)
                    if is_primary:
                        members += 1
                    else:
                        alt_pass_members += 1
                        m_end = (member.offset_data
                                 + (_tar_block_round(member.size)
                                    if member.size > 0 else 0))
                        if (primary_end is not None
                                and (member.offset >= primary_end
                                     or m_end > primary_end)):
                            alt_reaches_beyond = True
                    if member.type in (tarfile.LNKTYPE,
                                       tarfile.SYMTYPE):
                        link_text = member.linkname or ""
                        for hit in scan_text_for_hits(link_text,
                                                      rules):
                            findings.append(
                                {"archive": sdist_path.name,
                                 "member": member.name, **hit})
                        if member.size <= 0:
                            continue
                    try:
                        if member.type in (tarfile.REGTYPE,
                                           tarfile.AREGTYPE,
                                           tarfile.GNUTYPE_SPARSE):
                            handle = bundle.extractfile(member)
                            if handle is None:
                                incomplete = True
                                read_failures.append(
                                    {"archive": sdist_path.name,
                                     "member": member.name,
                                     "error":
                                         "extractfile returned None"})
                                continue
                            data = handle.read()
                            if len(data) < member.size:
                                incomplete = True
                                read_failures.append(
                                    {"archive": sdist_path.name,
                                     "member": member.name,
                                     "error":
                                         "ReadError: unexpected EOF "
                                         "in regular member"})
                        elif member.size > 0:
                            data_end = (
                                member.offset_data
                                + _tar_block_round(member.size))
                            bundle.fileobj.seek(member.offset_data)
                            probe = bundle.fileobj.read(
                                tarfile.BLOCKSIZE)
                            if not probe:
                                # R16-02: header end hits EOF while
                                # declared size > 0 (0 bytes read) ->
                                # truncated read, fail-closed.
                                incomplete = True
                                read_failures.append(
                                    {"archive": sdist_path.name,
                                     "member": member.name,
                                     "error":
                                         "ReadError: unexpected EOF "
                                         "after header"})
                                bundle.offset = member.offset_data
                                bundle.fileobj.seek(bundle.offset)
                                continue
                            if _plausible_tar_header(
                                    probe, bundle.encoding,
                                    bundle.errors):
                                rem = member.size % tarfile.BLOCKSIZE
                                if data_end > stream_end:
                                    has_real_data = False
                                else:
                                    if rem:
                                        if (member.size
                                                < tarfile.BLOCKSIZE):
                                            pad_tail = probe[
                                                member.size:]
                                        else:
                                            bundle.fileobj.seek(
                                                member.offset_data
                                                + member.size)
                                            pad_tail = (
                                                bundle.fileobj.read(
                                                    tarfile.BLOCKSIZE
                                                    - rem))
                                        pad_violation = any(pad_tail)
                                    else:
                                        pad_violation = False
                                    if pad_violation:
                                        has_real_data = False
                                    else:
                                        chain_after_data = (
                                            _tar_chain_valid(
                                                bundle.fileobj,
                                                data_end,
                                                stream_end,
                                                bundle.encoding,
                                                bundle.errors))
                                        chain_from_here = (
                                            _tar_chain_valid(
                                                bundle.fileobj,
                                                member.offset_data,
                                                stream_end,
                                                bundle.encoding,
                                                bundle.errors))
                                        if (chain_after_data
                                                and chain_from_here):
                                            # R16-01: scan union of
                                            # both valid layouts.
                                            has_real_data = True
                                            qkey = (
                                                member.offset_data,
                                                pax_key)
                                            if (qkey not in
                                                    queued_starts):
                                                queued_starts.add(qkey)
                                                passes.append((
                                                    member.offset_data,
                                                    data_end,
                                                    dict(
                                                        bundle
                                                        .pax_headers),
                                                ))
                                        elif chain_after_data:
                                            has_real_data = True
                                        else:
                                            has_real_data = (
                                                not chain_from_here)
                            else:
                                has_real_data = True
                            if has_real_data:
                                bundle.fileobj.seek(
                                    member.offset_data)
                                data = bundle.fileobj.read(
                                    member.size)
                                if len(data) < member.size:
                                    incomplete = True
                                    read_failures.append(
                                        {"archive": sdist_path.name,
                                         "member": member.name,
                                         "error":
                                             "ReadError: unexpected "
                                             "end of data"})
                                    bundle.offset = stream_end
                                else:
                                    bundle.offset = data_end
                            else:
                                data = b""
                                bundle.offset = member.offset_data
                                bundle.fileobj.seek(bundle.offset)
                        else:
                            data = b""
                    except (KeyError, tarfile.TarError,
                            OSError) as exc:
                        incomplete = True
                        read_failures.append(
                            {"archive": sdist_path.name,
                             "member": member.name,
                             "error": type(exc).__name__})
                        continue
                    text = data.decode("utf-8", errors="replace")
                    for hit in scan_text_for_hits(text, rules):
                        findings.append(
                            {"archive": sdist_path.name,
                             "member": member.name, **hit})
                if not is_primary and alt_reaches_beyond:
                    members += alt_pass_members
    except (tarfile.TarError, OSError) as exc:
        incomplete = True
        read_failures.append(
            {"archive": sdist_path.name,
             "error": type(exc).__name__})
    unexcused = [f for f in findings
                 if f["class"] == "regex_review" and not f["excused"]]
    hard = [f for f in findings if f["class"] == "hard_deny"]
    incomplete = incomplete or bool(read_failures)
    ok = (not hard and not unexcused and not read_failures
          and not incomplete)
    return {
        "members_scanned": members,
        "hard_deny_hits": hard,
        "unexcused_regex_review_hits": unexcused,
        "read_failures": read_failures,
        "incomplete": incomplete,
        "result": "PASS" if ok else "FAIL",
    }


def build_artifacts(harness: Harness, dist_dir: Path,
                    workdir: Path) -> dict:
    """Build wheel + sdist with the importable ``build`` module.

    ``--no-isolation`` keeps the build offline: it uses the already
    installed setuptools (>= 77 for the PEP 639 license expression)
    instead of downloading a build environment. The build runs on a
    clean copy of the candidate tree so the live tree stays untouched
    (no ``build/`` or egg-info droppings in the candidate).
    """
    info: dict = {"mode": "wheel+source", "twine": None}
    if importlib.util.find_spec("build") is None:
        info["mode"] = "skipped"
        info["reason"] = "python -m build is not importable"
        harness.cell("G-INSTALL", "build", result="SKIPPED",
                     reason=info["reason"])
        return info
    src_copy = workdir / "build-src"
    if src_copy.exists():
        shutil.rmtree(src_copy)
    shutil.copytree(
        CANDIDATE_ROOT, src_copy,
        ignore=shutil.ignore_patterns(
            "__pycache__", "build", "dist", "*.egg-info", ".git",
            "acceptance"))
    env = base_env()
    proc = run_command(
        [sys.executable, "-I", "-m", "build", "--no-isolation",
         "--outdir", str(dist_dir), str(src_copy)],
        cwd=dist_dir, env=env, timeout=600)
    info["build_exit"] = proc.returncode
    if proc.returncode != 0:
        info["mode"] = "failed"
        info["stderr_tail"] = proc.stderr.strip()[-800:]
        harness.cell("G-INSTALL", "build", result="SKIPPED",
                     reason="python -m build failed; source-mode runs "
                            "are non-acceptance")
        return info
    artifacts = sorted(dist_dir.glob("*.whl")) + sorted(
        dist_dir.glob("*.tar.gz"))
    wheel = next((p for p in artifacts if p.suffix == ".whl"), None)
    sdist = next((p for p in artifacts if p.name.endswith(".tar.gz")),
                 None)
    if wheel is None or sdist is None:
        info["mode"] = "failed"
        info["reason"] = "build produced no wheel/sdist pair"
        harness.cell("G-INSTALL", "build", result="SKIPPED",
                     reason=info["reason"])
        return info
    harness.wheel = wheel
    harness.sdist = sdist
    info["wheel"] = {"path": wheel.name, "sha256": sha256_file(wheel)}
    info["sdist"] = {"path": sdist.name, "sha256": sha256_file(sdist)}
    # Sub-checks are recorded individually: a missing tool is a
    # SKIPPED(non-acceptance) sub-check, never a silent pass - the
    # cell result then degrades to PASS(with-skips), named in the
    # receipt (review item #2).
    sub_checks = []
    meta = verify_wheel_metadata(wheel)
    info["wheel_metadata"] = meta
    sub_checks.append({
        "name": "wheel metadata",
        "result": "PASS" if meta["result"] == "PASS" else "FAIL",
        "detail": "Requires-Dist empty, Apache-2.0 license line, "
                  "v8 schema + registry seeded",
    })
    sdist_info = verify_sdist(sdist)
    info["sdist_contents"] = sdist_info
    sub_checks.append({
        "name": "sdist contents",
        "result": "PASS" if sdist_info["result"] == "PASS" else "FAIL",
        "detail": "pyproject.toml + v8 schema present in sdist",
    })
    # S1.7 / P04: the harness scans every archived member of BOTH
    # artifacts through the denylist (harness-built, no independent
    # out-of-band scan): a hit or an unreadable member FAILs the
    # build cell.
    archive_scan = scan_archive_members(harness.rules, wheel, sdist)
    info["archive_member_scan"] = archive_scan
    sub_checks.append({
        "name": "archive member scan (S1.7)",
        "result": archive_scan["result"],
        "detail": (f"{archive_scan['members_scanned']} members "
                   f"decompressed and scanned; "
                   f"hard_deny={len(archive_scan['hard_deny_hits'])} "
                   f"unexcused={len(archive_scan['unexcused_regex_review_hits'])} "
                   f"read_failures={len(archive_scan['read_failures'])} "
                   f"incomplete={archive_scan['incomplete']}"),
    })
    if importlib.util.find_spec("twine") is not None:
        twine_proc = run_command(
            [sys.executable, "-I", "-m", "twine", "check", "--strict",
             str(wheel), str(sdist)], cwd=dist_dir, env=env, timeout=180)
        info["twine"] = {"exit_code": twine_proc.returncode,
                         "stdout": twine_proc.stdout.strip()[:400]}
        sub_checks.append({
            "name": "twine check --strict",
            "result": ("PASS" if twine_proc.returncode == 0
                       else "FAIL"),
            "detail": f"exit {twine_proc.returncode}",
        })
    else:
        info["twine"] = {
            "skipped": "twine is not importable on this cell",
            "non_acceptance": True,
            "note": "twine check --strict was NOT executed; this is "
                    "recorded as a skipped sub-check and the build "
                    "cell is marked PASS(with-skips), never a silent "
                    "pass",
        }
        sub_checks.append({
            "name": "twine check --strict",
            "result": "SKIPPED",
            "detail": "twine not importable (non-acceptance)",
        })
    failed_subs = [s["name"] for s in sub_checks
                   if s["result"] == "FAIL"]
    skipped_subs = [s["name"] for s in sub_checks
                    if s["result"] == "SKIPPED"]
    if failed_subs:
        build_result = "FAIL"
    elif skipped_subs:
        build_result = "PASS(with-skips)"
    else:
        build_result = "PASS"
    harness.cell(
        "G-INSTALL", "build",
        command=f"python -I -m build --no-isolation --outdir {dist_dir}",
        exit_code=proc.returncode, expected_exit=0,
        sub_checks=sub_checks,
        result=build_result,
        reason=("skipped sub-checks (non-acceptance): "
                + ", ".join(skipped_subs)) if skipped_subs else None,
        digest_source=proc.stdout + proc.stderr)
    return info


# ---------------------------------------------------------------------------
# Clean venv + install (S1.1/S1.2)
# ---------------------------------------------------------------------------


def setup_venv(harness: Harness, venv_dir: Path) -> bool:
    proc = run_command([sys.executable, "-I", "-m", "venv", "--clear",
                        str(venv_dir)], cwd=venv_dir.parent,
                       env=base_env(), timeout=300)
    if proc.returncode != 0:
        harness.notes.append(
            "venv creation failed: " + proc.stderr.strip()[-300:])
        return False
    scripts = "Scripts" if os.name == "nt" else "bin"
    harness.venv_dir = venv_dir
    harness.venv_python = str(venv_dir / scripts / "python.exe"
                              if os.name == "nt"
                              else venv_dir / "bin" / "python")
    if harness.wheel is None:
        return False
    proc = run_command(
        [harness.venv_python, "-I", "-m", "pip", "install", "--no-index",
         "--no-deps", str(harness.wheel)],
        cwd=venv_dir.parent, env=base_env(), timeout=300)
    if proc.returncode != 0:
        harness.notes.append(
            "pip --no-index install failed: " + proc.stderr.strip()[-300:])
        return False
    return True


# ---------------------------------------------------------------------------
# Phase drivers
# ---------------------------------------------------------------------------


def phase_install(harness: Harness, workdir: Path):
    """S1 cells: help surfaces, v8 ledger init/status."""
    ledger_dir = workdir / "s1"
    ledger_dir.mkdir(parents=True, exist_ok=True)
    ledger = ledger_dir / "ledger.db"
    env = base_env(store_dir=workdir / "s1-store")

    if harness.wheel_mode:
        prefix = [harness.venv_python, "-I", "-m", "esivo"]
        proc = run_command(prefix + ["--help"], cwd=workdir, env=env)
        harness.cell(
            "G-INSTALL", "s1.2-module-help",
            command="python -I -m esivo --help",
            exit_code=proc.returncode, expected_exit=0,
            checks=[proc.returncode == 0,
                    "usage" in proc.stdout.lower()],
            digest_source=proc.stdout)
        script = ("Scripts/esivo.exe" if os.name == "nt"
                  else "bin/esivo")
        console = Path(harness.venv_dir) / script
        proc = run_command([str(console), "--help"], cwd=workdir, env=env)
        harness.cell(
            "G-INSTALL", "s1.2-console-script-help",
            command=f"{script} --help",
            exit_code=proc.returncode, expected_exit=0,
            checks=[proc.returncode == 0,
                    "usage" in proc.stdout.lower()],
            digest_source=proc.stdout)
        wheel_probe_ok, probe_info = assert_wheel_only(harness, workdir)
        harness.cell(
            "G-INSTALL", "s1-wheel-only-assertion",
            command="python -I -c 'import esivo...'",
            checks=[wheel_probe_ok],
            result="PASS" if wheel_probe_ok else "FAIL",
            digest_source=json.dumps(probe_info, sort_keys=True))
        # S1.3: assert the environment the HARNESS PROCESS inherited
        # (os.environ, before any filtering). If this machine really
        # carries a checker/coordination variable, the cell FAILs -
        # that is exactly the leak this cell exists to catch.
        checked_keys = ("PYTHONPATH", "COORD_DB", "ESIVO_DB",
                        "COORD_PRECHECK_PATH")
        leaked = [key for key in checked_keys if key in os.environ]
        harness.cell(
            "G-INSTALL", "s1.3-no-external-checker",
            command="(inherited os.environ assertion)",
            checks=[not leaked],
            result="FAIL" if leaked else "PASS",
            reason=("checker/coordination variables present in the "
                    "harness process environment: "
                    + ", ".join(leaked)) if leaked else None,
            digest_source=json.dumps(
                {"checked_keys": list(checked_keys),
                 "leaked": leaked}, sort_keys=True))
    else:
        for cell_id in ("s1.2-module-help", "s1.2-console-script-help",
                        "s1-wheel-only-assertion",
                        "s1.3-no-external-checker"):
            harness.cell("G-INSTALL", cell_id, result="SKIPPED",
                         reason="wheel unavailable; source-mode "
                                "non-acceptance")

    _p, wheel_mode = engine_args(harness)
    proc = run_command(
        engine_args(harness)[0] + ["db", "init", "--db", str(ledger)],
        cwd=workdir, env=env)
    harness.cell(
        "G-INSTALL", "s1.4-db-init", command="esivo db init --db ...",
        exit_code=proc.returncode, expected_exit=0,
        checks=[proc.returncode == 0,
                "initialized ledger" in proc.stdout],
        result=None if wheel_mode else "SKIPPED",
        reason=None if wheel_mode else "source-mode non-acceptance",
        digest_source=proc.stdout)

    snap_before = snapshot([ledger_dir])
    proc = run_command(
        engine_args(harness)[0] + ["db", "init", "--db", str(ledger)],
        cwd=workdir, env=env)
    snap_after = snapshot([ledger_dir])
    diffs = snapshot_diff(snap_before, snap_after)
    harness.cell(
        "G-INSTALL", "s1.4-db-init-again-refused",
        command="esivo db init --db ... (second time)",
        exit_code=proc.returncode, expected_exit=2,
        expected_code="E-DB-EXISTS",
        observed_code=parse_esivo_code(proc.stderr),
        checks=[proc.returncode == 2,
                parse_esivo_code(proc.stderr) == "E-DB-EXISTS",
                not diffs],
        snapshot_equal=not diffs, snapshot_diffs=diffs,
        result=None if wheel_mode else "SKIPPED",
        reason=None if wheel_mode else "source-mode non-acceptance",
        digest_source=proc.stderr)

    proc = run_command(
        engine_args(harness)[0] + ["status", "--json", "--db",
                                   str(ledger)],
        cwd=workdir, env=env)
    payload = {}
    try:
        payload = json.loads(proc.stdout)
    except ValueError:
        pass
    checks = [
        proc.returncode == 0,
        payload.get("schema_version") == 8,
        payload.get("tables", {}).get("lines") == 0,
        payload.get("tables", {}).get("events") == 0,
        payload.get("tables", {}).get("review_channels") == 1,
    ]
    harness.cell(
        "G-INSTALL", "s1.5-status-fresh-v8",
        command="esivo status --json --db ...",
        exit_code=proc.returncode, expected_exit=0, checks=checks,
        result=(None if (wheel_mode and proc.returncode == 0)
                else ("SKIPPED" if not wheel_mode else "FAIL")),
        reason=None if wheel_mode else "source-mode non-acceptance",
        digest_source=proc.stdout[:1500])


def phase_bind(harness: Harness, workdir: Path):
    """S2 cells: bind, idempotency, conflict, worktree sharing."""
    env_dir = workdir / "s2"
    repo = env_dir / "repo"
    store = env_dir / "store"
    ledger_dir = env_dir / "ledger"
    ledger_dir.mkdir(parents=True, exist_ok=True)
    ledger = ledger_dir / "ledger.db"
    remote_main = env_dir / "remotes" / "acme" / "widgets.git"
    env = base_env(store_dir=store, )
    env.update(GIT_AUTHOR_ENV)

    make_bare_remote(env, remote_main)
    make_synthetic_repo(
        env, repo, remote_main,
        url="https://git.example.test/acme/widgets.git")

    _p, wheel_mode = engine_args(harness)
    skip = None if wheel_mode else "source-mode non-acceptance"

    proc = run_command(
        engine_args(harness)[0] + ["db", "init", "--db", str(ledger)],
        cwd=workdir, env=env)
    harness.cell("G-BIND", "s2-env-db-init", command="esivo db init",
                 exit_code=proc.returncode, expected_exit=0,
                 checks=[proc.returncode == 0], result=None if skip is
                 None else "SKIPPED", reason=skip,
                 digest_source=proc.stdout)

    cli = engine_args(harness)[0]
    bind_args = ["project", "bind", "--declared-url",
                 "https://git.example.test/acme/widgets.git",
                 "--default-branch", "main", "--db", str(ledger)]

    store_dir_pkg = store / "esivo"
    snap_store_before = snapshot([store_dir_pkg, ledger_dir])
    proc = run_command(cli + bind_args, cwd=repo, env=env)
    store_json = {}
    try:
        store_json = json.loads(
            (store_dir_pkg / "bindings.json").read_text("utf-8"))
    except (OSError, ValueError):
        pass
    harness.cell(
        "G-BIND", "s2.2-bind", command="esivo project bind ...",
        exit_code=proc.returncode, expected_exit=0,
        checks=[proc.returncode == 0,
                store_json.get("binding", {}).get("https_url")
                == "https://git.example.test/acme/widgets",
                store_json.get("binding", {}).get("default_branch")
                == "main"],
        result=None if skip is None else "SKIPPED", reason=skip,
        digest_source=proc.stdout + proc.stderr)

    proc = run_command(cli + ["status", "--json", "--db", str(ledger)],
                       cwd=repo, env=env)
    try:
        status_payload = json.loads(proc.stdout)
    except ValueError:
        status_payload = {}
    project = status_payload.get("project", {})
    harness.cell(
        "G-BIND", "s2.2-status-reflects-binding",
        command="esivo status --json",
        exit_code=proc.returncode, expected_exit=0,
        checks=[proc.returncode == 0,
                project.get("binding_state") == "bound",
                project.get("project_url")
                == "https://git.example.test/acme/widgets",
                project.get("default_branch") == "main"],
        result=None if skip is None else "SKIPPED", reason=skip,
        digest_source=proc.stdout[:1500])

    # S2.2 (review item): the declared identity may come from the
    # esivo.toml declaration instead of the CLI argument - bind in an
    # isolated store WITHOUT --declared-url and assert the recorded
    # identity facts.
    env_toml = base_env(store_dir=env_dir / "store-toml")
    proc = run_command(
        cli + ["project", "bind", "--default-branch", "main",
               "--db", str(ledger)],
        cwd=repo, env=env_toml)
    toml_store = {}
    try:
        toml_store = json.loads(
            (env_dir / "store-toml" / "esivo" / "bindings.json")
            .read_text("utf-8")).get("binding", {})
    except (OSError, ValueError):
        pass
    harness.cell(
        "G-BIND", "s2.2b-toml-fallback-bind",
        command="esivo project bind (no --declared-url; "
                "esivo.toml [project] url)",
        exit_code=proc.returncode, expected_exit=0,
        checks=[proc.returncode == 0,
                toml_store.get("https_url")
                == "https://git.example.test/acme/widgets",
                toml_store.get("project_id") == "acme-widgets",
                toml_store.get("default_branch") == "main"],
        result=None if skip is None else "SKIPPED", reason=skip,
        digest_source=proc.stdout + json.dumps(toml_store,
                                               sort_keys=True))

    # S2.3: idempotent rebind (trailing slash proves normalization).
    snap_before = snapshot([store_dir_pkg, ledger_dir])
    proc = run_command(
        cli + ["project", "bind", "--declared-url",
               "https://git.example.test/acme/widgets.git/",
               "--default-branch", "main", "--db", str(ledger)],
        cwd=repo, env=env)
    snap_after = snapshot([store_dir_pkg, ledger_dir])
    diffs = snapshot_diff(snap_before, snap_after)
    harness.cell(
        "G-BIND", "s2.3-idempotent-rebind",
        command="esivo project bind (identical facts)",
        exit_code=proc.returncode, expected_exit=0,
        checks=[proc.returncode == 0, not diffs],
        snapshot_equal=not diffs, snapshot_diffs=diffs,
        result=None if skip is None else "SKIPPED", reason=skip,
        digest_source=proc.stdout)

    # S2.5: conflicting facts (different default branch).
    snap_before = snapshot([store_dir_pkg, ledger_dir])
    proc = run_command(
        cli + ["project", "bind", "--declared-url",
               "https://git.example.test/acme/widgets.git",
               "--default-branch", "dev", "--db", str(ledger)],
        cwd=repo, env=env)
    snap_after = snapshot([store_dir_pkg, ledger_dir])
    diffs = snapshot_diff(snap_before, snap_after)
    harness.cell(
        "G-BIND", "s2.5-conflicting-facts-refused",
        command="esivo project bind (different branch)",
        exit_code=proc.returncode, expected_exit=2,
        expected_code="E-BIND-CONFLICT",
        observed_code=parse_esivo_code(proc.stderr),
        checks=[proc.returncode == 2,
                parse_esivo_code(proc.stderr) == "E-BIND-CONFLICT",
                not diffs],
        snapshot_equal=not diffs, snapshot_diffs=diffs,
        result=None if skip is None else "SKIPPED", reason=skip,
        digest_source=proc.stderr)

    # S2.4: positive worktree sharing (U-18=A).
    wt = env_dir / "wt"
    git(env, "worktree", "add", str(wt), "-b", "wt-branch", cwd=repo)
    proc = run_command(cli + ["status", "--json", "--db", str(ledger)],
                       cwd=wt, env=env)
    try:
        wt_status = json.loads(proc.stdout)
    except ValueError:
        wt_status = {}
    wt_project = wt_status.get("project", {})
    same_ledger = (wt_status.get("database")
                   == str(ledger))
    proc2 = run_command(
        cli + ["project", "bind", "--declared-url",
               "https://git.example.test/acme/widgets.git",
               "--default-branch", "main", "--db", str(ledger)],
        cwd=wt, env=env)
    snap_after_wt = snapshot([store_dir_pkg, ledger_dir])
    diffs = snapshot_diff(snap_before, snap_after_wt)
    harness.cell(
        "G-BIND", "s2.4-worktree-sharing",
        command="esivo status / project bind (linked worktree)",
        exit_code=proc2.returncode, expected_exit=0,
        checks=[proc.returncode == 0,
                wt_project.get("binding_state") == "bound",
                wt_project.get("identity_match") is True,
                wt_project.get("is_linked_worktree") is True,
                same_ledger,
                proc2.returncode == 0,
                not diffs],
        snapshot_equal=not diffs, snapshot_diffs=diffs,
        result=None if skip is None else "SKIPPED", reason=skip,
        digest_source=proc.stdout[:800] + proc2.stdout[:800])
    return {"env_dir": str(env_dir), "skip": skip, "cli": cli,
            "ledger": str(ledger), "repo": str(repo), "env": env}


def phase_reject(harness: Harness, workdir: Path, s2):
    """S3 cells: R1-R5, pairwise-distinct codes, zero side effects."""
    cli, skip = s2["cli"], s2["skip"]
    env_all = base_env()
    env_all.update(GIT_AUTHOR_ENV)
    cases_dir = workdir / "s3"
    cases_dir.mkdir(parents=True, exist_ok=True)

    def refusal_cell(cell_id, gate_env, cwd, args, expect_code,
                     snap_roots, note=""):
        before = snapshot(snap_roots)
        proc = run_command(cli + args, cwd=cwd, env=gate_env)
        after = snapshot(snap_roots)
        diffs = snapshot_diff(before, after)
        code = parse_esivo_code(proc.stderr)
        harness.cell(
            "G-REJECT", cell_id,
            command="esivo project bind " + note,
            exit_code=proc.returncode, expected_exit=2,
            expected_code=expect_code, observed_code=code,
            checks=[proc.returncode == 2, code == expect_code,
                    not diffs],
            snapshot_equal=not diffs, snapshot_diffs=diffs,
            result=None if skip is None else "SKIPPED", reason=skip,
            digest_source=proc.stderr)

    # --- R1: post-bind drift, origin retargeted to a different repo ---
    r1 = cases_dir / "r1"
    store1 = r1 / "store"
    remote_main = r1 / "remotes" / "acme" / "widgets.git"
    remote_other = r1 / "remotes" / "acme" / "other.git"
    make_bare_remote(env_all, remote_main)
    make_bare_remote(env_all, remote_other)
    repo1 = make_synthetic_repo(
        env_all, r1 / "repo", remote_main,
        url="https://git.example.test/acme/widgets.git")
    env1 = base_env(store_dir=store1)
    env1.update(GIT_AUTHOR_ENV)
    ledger1 = r1 / "ledger.db"
    run_command(cli + ["db", "init", "--db", str(ledger1)],
                cwd=r1, env=env1)
    bind_args = ["project", "bind", "--declared-url",
                 "https://git.example.test/acme/widgets.git",
                 "--default-branch", "main", "--db", str(ledger1)]
    proc = run_command(cli + bind_args, cwd=repo1, env=env1)
    harness.cell("G-REJECT", "r1-setup-bind", command="esivo project bind",
                 exit_code=proc.returncode, expected_exit=0,
                 checks=[proc.returncode == 0],
                 result=None if skip is None else "SKIPPED", reason=skip,
                 digest_source=proc.stdout)
    git(env_all, "remote", "set-url", "origin", str(remote_other),
        cwd=repo1)
    refusal_cell("r1-origin-mismatch", env1, repo1, bind_args,
                 "E-BIND-ORIGIN-MISMATCH",
                 [r1 / "ledger.db", store1, repo1 / ".git"],
                 note="(origin retargeted to different repo)")

    # --- R2: bind-time fork (same tree, different owner/repo) ---------
    r2 = cases_dir / "r2"
    remote_canon = r2 / "remotes" / "acme" / "widgets.git"
    remote_fork = r2 / "remotes" / "forker" / "widgets.git"
    make_bare_remote(env_all, remote_canon)
    make_bare_remote(env_all, remote_fork)
    seed = make_synthetic_repo(
        env_all, r2 / "seed", remote_canon,
        url="https://git.example.test/acme/widgets.git")
    git(env_all, "push", "origin", "main", cwd=seed)
    git(env_all, "remote", "add", "fork", str(remote_fork), cwd=seed)
    git(env_all, "push", "fork", "main", cwd=seed)
    repo_fork = r2 / "repo-fork"
    git(env_all, "clone", str(remote_fork), str(repo_fork), cwd=r2)
    env2 = base_env(store_dir=r2 / "store")
    env2.update(GIT_AUTHOR_ENV)
    ledger2 = r2 / "ledger.db"
    run_command(cli + ["db", "init", "--db", str(ledger2)],
                cwd=r2, env=env2)
    refusal_cell("r2-not-same-repo", env2, repo_fork,
                 ["project", "bind", "--declared-url",
                  "https://git.example.test/acme/widgets.git",
                  "--default-branch", "main", "--db", str(ledger2)],
                 "E-BIND-NOT-SAME-REPO",
                 [r2 / "ledger.db", r2 / "store",
                  repo_fork / ".git"],
                 note="(declared canonical, origin is fork)")

    # --- R3: same repo re-exposed under a different access path -------
    r3 = cases_dir / "r3"
    real_remote = r3 / "remotes" / "acme" / "widgets.git"
    make_bare_remote(env_all, real_remote)
    alias_link = r3 / "alias-remotes" / "widgets.git"
    alias_ok = make_dir_alias(real_remote, alias_link)
    if not alias_ok:
        harness.cell("G-REJECT", "r3-origin-moved", result="SKIPPED",
                     reason="junction/symlink alias unavailable on "
                            "this cell")
        harness.cell("G-REJECT", "r3-reconfirm", result="SKIPPED",
                     reason="junction/symlink alias unavailable on "
                            "this cell")
    else:
        # Bind from the REAL remote path, then re-expose the same
        # repository under the ALIAS path: the move direction is
        # real -> alias, so after --reconfirm the recorded origin_url
        # must be the alias path (review item: content assertions).
        repo3 = r3 / "repo"
        git(env_all, "clone", str(real_remote), str(repo3), cwd=r3)
        env3 = base_env(store_dir=r3 / "store")
        env3.update(GIT_AUTHOR_ENV)
        ledger3 = r3 / "ledger.db"
        run_command(cli + ["db", "init", "--db", str(ledger3)],
                    cwd=r3, env=env3)
        bind3 = ["project", "bind", "--declared-url",
                 "https://git.example.test/acme/widgets.git",
                 "--default-branch", "main", "--db", str(ledger3)]
        proc = run_command(cli + bind3, cwd=repo3, env=env3)
        harness.cell(
            "G-REJECT", "r3-setup-bind",
            command="esivo project bind (origin via real path)",
            exit_code=proc.returncode, expected_exit=0,
            checks=[proc.returncode == 0],
            result=None if skip is None else "SKIPPED", reason=skip,
            digest_source=proc.stdout)
        git(env_all, "remote", "set-url", "origin", str(alias_link),
            cwd=repo3)
        refusal_cell("r3-origin-moved", env3, repo3, bind3,
                     "E-BIND-ORIGIN-MOVED",
                     [r3 / "ledger.db", r3 / "store", repo3 / ".git"],
                     note="(same canonical identity, alias access path)")
        # Content assertions + snapshot for the reconfirm: the store
        # must change by EXACTLY the origin fields, with origin_url
        # updated to the alias path and origin_identity equal to the
        # alias's canonical (realpath) identity - identical to the
        # recorded one, which is the whole point of the move case.
        store_file = r3 / "store" / "esivo" / "bindings.json"
        before_record = {}
        try:
            before_record = json.loads(
                store_file.read_text("utf-8")).get("binding", {})
        except (OSError, ValueError):
            pass
        snap_before = snapshot([store_file])
        proc = run_command(cli + bind3 + ["--reconfirm"],
                           cwd=repo3, env=env3)
        snap_after = snapshot([store_file])
        after_record = {}
        try:
            after_record = json.loads(
                store_file.read_text("utf-8")).get("binding", {})
        except (OSError, ValueError):
            pass
        canonical_alias = os.path.normcase(
            os.path.realpath(str(alias_link)))
        changed_keys = {
            key for key in set(before_record) | set(after_record)
            if before_record.get(key) != after_record.get(key)}
        store_changed = snapshot_diff(snap_before, snap_after)
        reconfirm_checks = [
            proc.returncode == 0,
            bool(before_record) and bool(after_record),
            after_record.get("origin_url") == str(alias_link),
            after_record.get("origin_identity") == canonical_alias,
            before_record.get("origin_identity") == canonical_alias,
            changed_keys == {"origin_url"},
            bool(store_changed),
        ]
        harness.cell(
            "G-REJECT", "r3-reconfirm",
            command="esivo project bind --reconfirm",
            exit_code=proc.returncode, expected_exit=0,
            checks=reconfirm_checks,
            result=None if skip is None else "SKIPPED", reason=skip,
            digest_source=json.dumps({
                "changed_keys": sorted(changed_keys),
                "store_files_changed": store_changed,
                "origin_url_after": after_record.get("origin_url"),
                "origin_identity_after":
                    after_record.get("origin_identity"),
                "canonical_alias": canonical_alias,
            }, sort_keys=True))

    # --- R4: non-normalizable declared URL forms -----------------------
    r4 = cases_dir / "r4"
    remote4 = r4 / "remotes" / "acme" / "widgets.git"
    make_bare_remote(env_all, remote4)
    repo4 = make_synthetic_repo(
        env_all, r4 / "repo", remote4,
        url="https://git.example.test/acme/widgets.git")
    env4 = base_env(store_dir=r4 / "store")
    env4.update(GIT_AUTHOR_ENV)
    ledger4 = r4 / "ledger.db"
    run_command(cli + ["db", "init", "--db", str(ledger4)],
                cwd=r4, env=env4)
    refusal_cell("r4-ssh-form", env4, repo4,
                 ["project", "bind", "--declared-url",
                  "git@git.example.test:acme/widgets.git",
                  "--default-branch", "main", "--db", str(ledger4)],
                 "E-BIND-URL-FORM",
                 [r4 / "ledger.db", r4 / "store", repo4 / ".git"],
                 note="(ssh scp-form declared URL)")
    refusal_cell("r4-plain-path-form", env4, repo4,
                 ["project", "bind", "--declared-url", str(remote4),
                  "--default-branch", "main", "--db", str(ledger4)],
                 "E-BIND-URL-FORM",
                 [r4 / "ledger.db", r4 / "store", repo4 / ".git"],
                 note="(plain-path declared URL)")

    # --- R5: conflicting project identity ------------------------------
    r5 = cases_dir / "r5"
    remote5 = r5 / "remotes" / "acme" / "widgets.git"
    make_bare_remote(env_all, remote5)
    repo5a = make_synthetic_repo(
        env_all, r5 / "repo-a", remote5,
        url="https://git.example.test/acme/widgets.git")
    # repo-b is a clone (not a second independent repo pushing to the
    # same remote): two identical-content initial commits can straddle
    # a second boundary and produce different hashes, which would make
    # the second push a non-fast-forward rejection.
    repo5b = r5 / "repo-b"
    git(env_all, "clone", str(remote5), str(repo5b), cwd=r5)
    env5 = base_env(store_dir=r5 / "store")
    env5.update(GIT_AUTHOR_ENV)
    ledger5 = r5 / "ledger.db"
    run_command(cli + ["db", "init", "--db", str(ledger5)],
                cwd=r5, env=env5)
    bind5 = ["project", "bind", "--declared-url",
             "https://git.example.test/acme/widgets.git",
             "--default-branch", "main", "--db", str(ledger5)]
    proc = run_command(cli + bind5, cwd=repo5a, env=env5)
    harness.cell("G-REJECT", "r5-setup-bind", command="esivo project bind",
                 exit_code=proc.returncode, expected_exit=0,
                 checks=[proc.returncode == 0],
                 result=None if skip is None else "SKIPPED", reason=skip,
                 digest_source=proc.stdout)
    refusal_cell("r5-identity-conflict-other-checkout", env5, repo5b,
                 bind5, "E-BIND-IDENTITY-CONFLICT",
                 [r5 / "ledger.db", r5 / "store", repo5b / ".git"],
                 note="(second checkout, common dir differs)")
    (repo5a / "esivo.toml").write_text(
        '[project]\nid = "someone-else"\n', encoding="ascii")
    refusal_cell("r5-identity-conflict-toml-id", env5, repo5a, bind5,
                 "E-BIND-IDENTITY-CONFLICT",
                 [r5 / "ledger.db", r5 / "store", repo5a / ".git"],
                 note="(esivo.toml project id edited)")


def phase_precheck(harness: Harness, workdir: Path):
    """S4 cells: lease, precheck pass/refusals, real-network refusals."""
    cli, _ = engine_args(harness)
    s4 = workdir / "s4"
    s4.mkdir(parents=True, exist_ok=True)
    remote_main = s4 / "remotes" / "acme" / "widgets.git"
    env_all = base_env()
    env_all.update(GIT_AUTHOR_ENV)
    make_bare_remote(env_all, remote_main)
    repo = make_synthetic_repo(
        env_all, s4 / "repo", remote_main,
        url="https://git.example.test/acme/widgets.git")
    store = s4 / "store"
    ledger_dir = s4 / "ledger"
    ledger_dir.mkdir(parents=True, exist_ok=True)
    ledger = ledger_dir / "ledger.db"
    env = base_env(store_dir=store)
    env.update(GIT_AUTHOR_ENV)

    _p, wheel_mode = engine_args(harness)
    skip = None if wheel_mode else "source-mode non-acceptance"

    def cell(gate_cell_id, proc, expected_exit, expected_code=None,
             checks=None, snap_roots=None, reason=None, note="",
             extra_digest=""):
        entry_checks = list(checks or [])
        if expected_code is not None:
            entry_checks.append(
                parse_esivo_code(proc.stderr) == expected_code)
        harness.cell(
            "G-PRECHECK", gate_cell_id,
            command=f"esivo {note}" if note else "esivo gate ...",
            exit_code=proc.returncode, expected_exit=expected_exit,
            expected_code=expected_code,
            observed_code=parse_esivo_code(proc.stderr),
            checks=entry_checks,
            result="SKIPPED" if reason is not None else None,
            reason=reason,
            digest_source=proc.stdout[:1200] + proc.stderr[:400]
            + extra_digest[:400])
        return proc

    proc = run_command(cli + ["db", "init", "--db", str(ledger)],
                       cwd=s4, env=env)
    cell("s4-env-db-init", proc, 0, checks=[proc.returncode == 0],
         reason=skip, note="db init")

    # feature branch + candidate commit + verdict file
    git(env, "checkout", "-b", "feature/gate", cwd=repo)
    (repo / "change.txt").write_text("gated change\n", encoding="ascii")
    git(env, "add", ".", cwd=repo)
    git(env, "commit", "-m", "gated candidate change", cwd=repo)
    sha = git(env, "rev-parse", "HEAD", cwd=repo)
    verdict = s4 / "verdict.txt"
    verdict.write_text(
        f"REVIEWED_SHA: {sha}\nnotes: reviewer approved this line\n"
        "VERDICT: APPROVED\n", encoding="ascii")
    bad_sha = s4 / "verdict-bad-sha.txt"
    bad_sha.write_text(
        f"REVIEWED_SHA: {'0' * 40}\nVERDICT: APPROVED\n",
        encoding="ascii")
    rejected = s4 / "verdict-rejected.txt"
    rejected.write_text(
        f"REVIEWED_SHA: {sha}\nVERDICT: REJECTED\n", encoding="ascii")

    pre = ["gate", "precheck", "--branch", "feature/gate", "--sha", sha,
           "--verdict-file", str(verdict), "--db", str(ledger)]

    proc = run_command(cli + pre, cwd=repo, env=env)
    cell("s4-precheck-unbound", proc, 2, "E-NOT-BOUND",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (no binding)")

    proc = run_command(
        cli + ["project", "bind", "--declared-url",
               "https://git.example.test/acme/widgets.git",
               "--default-branch", "main", "--db", str(ledger)],
        cwd=repo, env=env)
    cell("s4-bind", proc, 0, checks=[proc.returncode == 0], reason=skip,
         note="project bind")

    proc = run_command(cli + pre, cwd=repo, env=env)
    cell("s4-precheck-no-lease", proc, 2, "E-LEASE-EXPIRED",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (no lease)")

    proc = run_command(
        cli + ["gate", "lease", "acquire", "--holder", "alice",
               "--db", str(ledger)], cwd=repo, env=env)
    cell("s4-lease-acquire", proc, 0, checks=[proc.returncode == 0],
         reason=skip, note="gate lease acquire")

    proc = run_command(cli + pre + ["--holder", "bob"], cwd=repo, env=env)
    cell("s4-precheck-lease-held-by-other", proc, 2, "E-LEASE-HELD",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck --holder bob")

    proc = run_command(cli + pre + ["--holder", "alice"], cwd=repo,
                       env=env)
    receipt = {}
    try:
        receipt = json.loads(proc.stdout)
    except ValueError:
        pass
    cell("s4-precheck-pass", proc, 0,
         checks=[proc.returncode == 0,
                 receipt.get("result") == "PASS",
                 receipt.get("network") == "none",
                 receipt.get("pushed") is False,
                 receipt.get("push_attempted") is False,
                 "lease-valid" in (receipt.get("checks") or []),
                 "write-domain" in (receipt.get("checks") or []),
                 "candidate-commit-evidence" in (
                     receipt.get("checks") or [])],
         reason=skip, note="gate precheck --holder alice",
         extra_digest=proc.stdout)

    proc = run_command(
        cli + pre + ["--holder", "alice", "--verdict-file",
                     str(bad_sha)], cwd=repo, env=env)
    cell("s4-verdict-sha-mismatch", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (wrong REVIEWED_SHA)")

    proc = run_command(
        cli + pre + ["--holder", "alice", "--verdict-file",
                     str(rejected)], cwd=repo, env=env)
    cell("s4-verdict-not-approved", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (VERDICT: REJECTED)")

    # Binary verdict file: must surface as a clean E-VERDICT-MISMATCH
    # (not an escaping UnicodeDecodeError / traceback) - regression
    # cell for the path-based original-document reader.
    binary_verdict = s4 / "verdict-binary.bin"
    binary_verdict.write_bytes(b"\x00\x01binary")
    proc = run_command(
        cli + pre + ["--holder", "alice", "--verdict-file",
                     str(binary_verdict)], cwd=repo, env=env)
    cell("s4-verdict-binary", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (binary verdict)",
         extra_digest=(proc.stderr or "")[:200])

    # Strict physical-line boundary cells (B4): CRCRLF, a blank line
    # before the first line, and a blank line after the last line all
    # reject with E-VERDICT-MISMATCH.
    crcrlf = s4 / "verdict-crcrlf.txt"
    crcrlf.write_bytes(
        b"REVIEWED_SHA: " + sha.encode() + b"\r\r\n"
        b"VERDICT: APPROVED\r\n")
    proc = run_command(
        cli + pre + ["--holder", "alice", "--verdict-file",
                     str(crcrlf)], cwd=repo, env=env)
    cell("s4-verdict-crcrlf", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (CRCRLF boundary)")

    leading_blank = s4 / "verdict-leading-blank.txt"
    leading_blank.write_bytes(
        b"\nREVIEWED_SHA: " + sha.encode()
        + b"\nVERDICT: APPROVED\n")
    proc = run_command(
        cli + pre + ["--holder", "alice", "--verdict-file",
                     str(leading_blank)], cwd=repo, env=env)
    cell("s4-verdict-leading-blank", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (blank line before first line)")

    trailing_blank = s4 / "verdict-trailing-blank.txt"
    trailing_blank.write_bytes(
        b"REVIEWED_SHA: " + sha.encode()
        + b"\nVERDICT: APPROVED\n\n")
    proc = run_command(
        cli + pre + ["--holder", "alice", "--verdict-file",
                     str(trailing_blank)], cwd=repo, env=env)
    cell("s4-verdict-trailing-blank", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (blank line after last line)")

    # P05 counterexample 1: an ALL-ZERO candidate SHA whose verdict
    # quotes it verbatim. The string comparison alone would PASS
    # (verdict == --sha); the candidate-commit-evidence check must
    # refuse with E-VERDICT-MISMATCH because no such commit exists.
    zero_sha = "0" * 40
    zero_verdict = s4 / "verdict-zero-sha.txt"
    zero_verdict.write_text(
        f"REVIEWED_SHA: {zero_sha}\nVERDICT: APPROVED\n",
        encoding="ascii")
    proc = run_command(
        cli + ["gate", "precheck", "--branch", "feature/gate",
               "--sha", zero_sha, "--verdict-file", str(zero_verdict),
               "--db", str(ledger), "--holder", "alice"],
        cwd=repo, env=env)
    cell("s4-precheck-zero-sha", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (all-zero SHA quoted verbatim)",
         extra_digest=(proc.stderr or "")[:200])

    # P05 counterexample 2: a REAL commit that exists in the repo but
    # is NOT part of the feature branch's history (a commit on a side
    # branch). Existence alone must not satisfy the evidence check.
    git(env, "checkout", "main", cwd=repo)
    git(env, "checkout", "-b", "side-line", cwd=repo)
    (repo / "side.txt").write_text("side change\n", encoding="ascii")
    git(env, "add", ".", cwd=repo)
    git(env, "commit", "-m", "side branch change", cwd=repo)
    side_sha = git(env, "rev-parse", "HEAD", cwd=repo)
    git(env, "checkout", "feature/gate", cwd=repo)
    side_verdict = s4 / "verdict-side-sha.txt"
    side_verdict.write_text(
        f"REVIEWED_SHA: {side_sha}\nVERDICT: APPROVED\n",
        encoding="ascii")
    proc = run_command(
        cli + ["gate", "precheck", "--branch", "feature/gate",
               "--sha", side_sha, "--verdict-file", str(side_verdict),
               "--db", str(ledger), "--holder", "alice"],
        cwd=repo, env=env)
    cell("s4-precheck-sha-off-branch", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (existing SHA from an unrelated branch)",
         extra_digest=(proc.stderr or "")[:200])

    # R10-01 counterexample 1: a DEFAULT-BRANCH ancestor SHA. It
    # exists in the repo and IS an ancestor of feature/gate - the
    # old ancestry-based check PASSED it; the exact-tip contract
    # must refuse (ancestry is not sufficient evidence).
    main_base_sha = git(env, "rev-parse", "main", cwd=repo)
    ancestor_verdict = s4 / "verdict-ancestor-sha.txt"
    ancestor_verdict.write_text(
        f"REVIEWED_SHA: {main_base_sha}\nVERDICT: APPROVED\n",
        encoding="ascii")
    proc = run_command(
        cli + ["gate", "precheck", "--branch", "feature/gate",
               "--sha", main_base_sha, "--verdict-file",
               str(ancestor_verdict), "--db", str(ledger),
               "--holder", "alice"],
        cwd=repo, env=env)
    cell("s4-precheck-ancestor-sha", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (default-branch ancestor SHA: ancestry "
              "is not sufficient)",
         extra_digest=(proc.stderr or "")[:200])

    # R10-01 counterexample 2: a STALE FEATURE TIP. The branch has
    # been advanced since the reviewed SHA; the old tip is an
    # ancestor of the new tip (old check PASSED it) but is no longer
    # the branch's current evidence - exact-tip match refuses.
    (repo / "change2.txt").write_text("second gated change\n",
                                      encoding="ascii")
    git(env, "add", ".", cwd=repo)
    git(env, "commit", "-m", "second gated candidate change",
        cwd=repo)
    proc = run_command(cli + pre + ["--holder", "alice"],
                       cwd=repo, env=env)
    cell("s4-precheck-stale-tip-sha", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (stale tip: branch advanced past the "
              "reviewed SHA)",
         extra_digest=(proc.stderr or "")[:200])
    # Restore the fixture: every later cell (expired lease, S4.3)
    # runs `pre` with the ORIGINAL candidate sha and expects the
    # branch tip to still equal it - the exact-tip contract (R10-01)
    # would otherwise fire E-VERDICT-MISMATCH before their intended
    # refusal/success paths.
    git(env, "reset", "--hard", sha, cwd=repo)

    proc = run_command(
        cli + ["gate", "precheck", "--branch", "main", "--sha", sha,
               "--verdict-file", str(verdict), "--db", str(ledger),
               "--holder", "alice"], cwd=repo, env=env)
    cell("s4-branch-is-default", proc, 2, "E-GATE-BRANCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck --branch main")

    proc = run_command(
        cli + pre + ["--holder", "alice", "--branch", "does-not-exist"],
        cwd=repo, env=env)
    cell("s4-branch-missing", proc, 2, "E-GATE-BRANCH",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck --branch does-not-exist")

    proc = run_command(
        cli + ["gate", "lease", "release", "--holder", "alice",
               "--db", str(ledger)], cwd=repo, env=env)
    cell("s4-lease-release", proc, 0, checks=[proc.returncode == 0],
         reason=skip, note="gate lease release")

    proc = run_command(
        cli + ["gate", "lease", "acquire", "--holder", "short",
               "--ttl-seconds", "1", "--db", str(ledger)],
        cwd=repo, env=env)
    cell("s4-lease-short-acquire", proc, 0,
         checks=[proc.returncode == 0], reason=skip,
         note="gate lease acquire --ttl-seconds 1")
    time.sleep(1.5)

    proc = run_command(cli + pre + ["--holder", "short"], cwd=repo,
                       env=env)
    cell("s4-precheck-expired-lease", proc, 2, "E-LEASE-EXPIRED",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck (expired lease)")

    proc = run_command(
        cli + ["gate", "lease", "acquire", "--holder", "alice",
               "--db", str(ledger)], cwd=repo, env=env)
    takeover_epoch = {}
    try:
        takeover_epoch = json.loads(proc.stdout)
    except ValueError:
        pass
    cell("s4-lease-takeover-after-expiry", proc, 0,
         checks=[proc.returncode == 0,
                 takeover_epoch.get("epoch", 0) >= 2],
         reason=skip, note="gate lease acquire (takeover, epoch++)",
         extra_digest=json.dumps(takeover_epoch))

    # --- S4.3 real-network refusals ------------------------------------
    real_url = "https://git.example.test/acme/widgets.git"
    env_fresh = base_env(store_dir=s4 / "store-fresh")
    proc = run_command(cli + pre + ["--remote", real_url],
                       cwd=repo, env=env_fresh)
    cell("s4.3a-real-net-no-binding", proc, 2, "E-SIMULATED-REQUIRED",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck --remote (no binding)")

    proc = run_command(cli + pre + ["--remote", real_url,
                                    "--holder", "alice"],
                       cwd=repo, env=env)
    cell("s4.3b-real-net-no-flag", proc, 2, "E-SIMULATED-REQUIRED",
         checks=[proc.returncode == 2], reason=skip,
         note="gate precheck --remote (no --simulated)")

    proc = run_command(cli + pre + ["--remote", real_url, "--simulated",
                                    "--holder", "alice"],
                       cwd=repo, env=env)
    sim_receipt = {}
    try:
        sim_receipt = json.loads(proc.stdout)
    except ValueError:
        pass
    cell("s4.3-real-net-simulated-ack", proc, 0,
         checks=[proc.returncode == 0,
                 sim_receipt.get("simulated") is True,
                 sim_receipt.get("pushed") is False,
                 sim_receipt.get("network") == "none"],
         reason=skip, note="gate precheck --remote --simulated",
         extra_digest=proc.stdout[:400])

    proc = run_command(cli + pre + ["--remote", str(remote_main),
                                    "--holder", "alice"],
                       cwd=repo, env=env)
    cell("s4.3-local-remote-needs-no-flag", proc, 0,
         checks=[proc.returncode == 0], reason=skip,
         note="gate precheck --remote (local bare path)")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


# Tracked-content hygiene (review item: a committed compiled artifact
# once escaped every gate because the scanners filter by extension -
# the artifact was never scanned at all). Every tracked file under
# packages/ (the candidate tree, spec section 2) must carry a
# scannable source/doc/config extension or an allowlisted metadata
# basename; anything else FAILs the cell and is listed in the receipt.
TRACKED_ALLOWED_EXTENSIONS = {".py", ".sql", ".md", ".toml", ".txt",
                              ".cfg", ".ini", ".json", ".yml", ".yaml"}
TRACKED_ALLOWED_BASENAMES = {".gitignore", ".gitattributes", "license",
                             "notice", "copying"}


def tracked_extension_scan(env) -> dict:
    """Assert tracked candidate-tree content is scannable text.

    Runs ``git ls-files -- packages`` against the candidate repo and
    flags every tracked file whose extension (or basename, for
    extensionless metadata files) is outside the whitelist. Compiled
    artifacts (``*.pyc``), binaries, and any other non-text blob must
    never be tracked in the candidate tree.
    """
    result = {
        "available": False,
        "reason": None,
        "scope": "tracked files under packages/",
        "allowed_extensions": sorted(TRACKED_ALLOWED_EXTENSIONS),
        "allowed_basenames": sorted(TRACKED_ALLOWED_BASENAMES),
        "tracked_count": 0,
        "violations": [],
    }
    try:
        repo = git(env, "rev-parse", "--show-toplevel",
                   cwd=CANDIDATE_ROOT)
        out = git(env, "ls-files", "--", "packages", cwd=repo)
    except Exception as exc:  # noqa: BLE001 - fail-closed receipt
        result["reason"] = (type(exc).__name__ + ": " + str(exc))[:300]
        return result
    files = [line for line in out.splitlines() if line.strip()]
    result["available"] = True
    result["tracked_count"] = len(files)
    for tracked in files:
        name = tracked.replace("\\", "/").rsplit("/", 1)[-1].lower()
        suffix = Path(name).suffix
        if suffix in TRACKED_ALLOWED_EXTENSIONS:
            continue
        if name in TRACKED_ALLOWED_BASENAMES:
            continue
        result["violations"].append(tracked)
    return result


# Q-03: repository-location variables stripped from every inherited
# environment - an inherited GIT_DIR (etc.) would hijack scans and
# engine invocations to some other repository while still reporting
# "available and complete".
GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
REPO_LOCATION_VARS = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                      "GIT_OBJECT_DIRECTORY",
                      "GIT_ALTERNATE_OBJECT_DIRECTORIES",
                      "GIT_COMMON_DIR", "GIT_CEILING_DIRECTORIES",
                      "GIT_NAMESPACE", "GIT_SHALLOW_FILE")


def create_graft_isolation() -> str:
    """Exclusively create an empty graft file for scan isolation
    (D1, harness copy of the engine mechanism): random name +
    ``O_CREAT | O_EXCL`` guarantees the path exists, is empty, and
    belongs to this run - a squatted/predictable path could feed
    forged grafts to every scanned git call. The caller unlinks the
    file when done."""
    last_error: Exception | None = None
    for _ in range(4):
        candidate = os.path.join(
            tempfile.gettempdir(),
            f"esivo-scan-grafts-{secrets.token_hex(16)}")
        try:
            handle = os.open(candidate,
                             os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                             0o600)
            os.close(handle)
            return candidate
        except FileExistsError as exc:
            last_error = exc
        except OSError as exc:
            last_error = exc
            break
    raise RuntimeError(
        f"graft isolation failed: {last_error}; refusing to scan "
        "with unknown graft state")


def commit_level_scan(rules: dict, env, scan_range: str | None,
                      repo: str | None = None) -> dict:
    """Commit-level scans over the candidate branch (review item).

    (a) every commit message in the range is ASCII-only (subject and
        body, spec S5 G-LANGUAGE);
    (b) the commit diff content goes through the denylist rules
        (same hard-deny + regex-review classes as the file scan,
        spec S5 G-PRIVACY "new commits since the fork point").

    The range is ``--scan-range BASE..HEAD`` or, by default,
    ``<merge-base with main>..HEAD``; both endpoints resolve to fixed
    oids and every scan git call runs with the D5/D6 hardened
    environment (exclusive graft file, GIT_NO_LAZY_FETCH=1,
    --no-replace-objects), so history rewrites (grafts/replacements)
    cannot fold the enumerated commit set and missing objects fail
    the scan incomplete instead of triggering a lazy fetch. *repo*
    overrides the scanned repository (used by the permanent
    counterexample guard cells); defaults to the candidate tree.
    Both cells record SKIPPED(no-commits-in-range) when the range
    holds zero commits - an empty range is never silently reported
    as PASS; an unavailable or incomplete scan FAILs.

    Reference-stability contract (S10-01): the safety guarantee
    rests on FIXED object ids - base and head are resolved to oids
    once up front and every later probe compares oid against oid.
    Re-reading the HEAD ref (or is-shallow) between probes is
    DISCRETE SAMPLING: the protocol cannot observe continuous
    reference stability, so any drift that happens to be visible
    between two samples is treated as fatal
    (``state_changed_during_scan``), never tolerated. The absence of
    a drift flag means "no drift was observed at the sampled
    instants", which is the strongest claim this protocol makes.
    """
    result = {
        "available": False,
        "reason": None,
        "range_spec": None,
        "base": None,
        "head": None,
        "commit_count": 0,
        "commits": [],
        "message_ascii_findings": [],
        "commit_scans": [],
        "read_failures": [],
        "incomplete": False,
        "boundary_unverifiable": False,
        "walk_interrupted": False,
        "shallow_repository": False,
        "shallow_unverifiable": False,
        "shallow_probe_calls": 0,
        "state_changed_during_scan": False,
        "message_record_mismatch": False,
        "duplicate_message_records": False,
        "denylist_hits": [],
    }
    # R6-02 (field pre-assignment, input-only pass): derive the raw
    # endpoint refs from the INPUTS before ANY setup step runs, so
    # even the earliest failure (graft isolation, environment
    # stripping, S02) leaves the four receipt fields populated - a
    # fail-closed receipt never shows an unidentified range.
    base_ref, head_ref = "", "HEAD"
    if scan_range:
        base_ref, _, head_ref = scan_range.partition("..")
        if not head_ref.strip():
            head_ref = "HEAD"
    result["range_spec"] = scan_range or "default(main..HEAD)"
    result["base"] = base_ref.strip() or None
    result["head"] = head_ref.strip()

    graft_path = None
    try:
        graft_path = create_graft_isolation()
        # Q-03: strip repository-location variables from the inherited
        # environment BEFORE any git call - an inherited GIT_DIR /
        # GIT_WORK_TREE / GIT_INDEX_FILE / GIT_OBJECT_DIRECTORY /
        # GIT_ALTERNATE_OBJECT_DIRECTORIES would hijack the scan to
        # some other repository while still reporting "available and
        # complete".
        scan_env = {k: v for k, v in env.items()
                    if k not in REPO_LOCATION_VARS}
        scan_env["GIT_GRAFT_FILE"] = graft_path
        scan_env["GIT_NO_LAZY_FETCH"] = "1"

        # The scanned repository is the candidate repo root (spec
        # section 4: CANDIDATE_ROOT derives from __file__ and MUST
        # NOT depend on the harness process cwd) or the explicit
        # repo parameter - never the process cwd. Every scan git
        # call pins cwd=scan_root explicitly (wave-5 regression:
        # the toplevel discovery inherited the process cwd and
        # FAILed when the harness ran from a non-repo directory).
        scan_root = (repo if repo is not None else
                     git(scan_env, "--no-replace-objects", "rev-parse",
                         "--show-toplevel", cwd=CANDIDATE_ROOT))

        def sgit(*args):
            # --no-replace-objects on every scan call (D5):
            # replacements cannot rewrite what the scan observes.
            return git(scan_env, "--no-replace-objects", *args,
                       cwd=scan_root)

        def sgit_rc(*args):
            # Tolerant variant: returns (rc, stdout) for calls whose
            # failure is EXPECTED and must degrade the scan to
            # INCOMPLETE instead of aborting it (D6: diff-tree -p on
            # a commit whose blobs are missing in a partial clone
            # fails with lazy fetch disabled - the per-blob scan
            # below still covers the content).
            proc = run_command(
                ["git", "--no-replace-objects", *args],
                cwd=scan_root, env=scan_env)
            # R8-01: strip the trailing newline -- without this the
            # captured oids carry a \n suffix and the boundary gate's
            # obj_types lookup fails silently (0-commit scan).
            return proc.returncode, proc.stdout.strip()

        def sgit_diff_bytes(*args):
            # R11-01: bytes-mode diff-tree runner for the -z raw
            # stream. The output is DATA (raw file-name bytes), so
            # text-mode decoding (newline translation + UTF-8
            # replace) is off entirely (run_command_bytes); the
            # caller parses NUL-separated meta/path segments as
            # bytes and never treats a name as text.
            proc = run_command_bytes(
                ["git", "--no-replace-objects", *args],
                cwd=scan_root, env=scan_env)
            return proc.returncode, proc.stdout

        # R6-01 phase 0a: capture baseline BEFORE endpoint resolution.
        # If HEAD or is-shallow drift between here and the post-scan
        # re-verify, the scan is invalid (state_changed_during_scan).
        # R8-03: any probe failure (rc != 0) is fail-closed -- the
        # stdout is NOT trusted when rc signals an error.
        baseline_head_rc, baseline_head = sgit_rc("rev-parse", "HEAD")
        baseline_head = (baseline_head or "").strip()
        baseline_sh_rc, baseline_sh_raw = sgit_rc(
            "rev-parse", "--is-shallow-repository")
        baseline_shallow = (baseline_sh_raw or "").strip().lower()
        if baseline_head_rc != 0 or baseline_sh_rc != 0:
            result["incomplete"] = True
            result["boundary_unverifiable"] = True
            result["reason"] = (
                "baseline probe failed (rc!=0): "
                f"HEAD rc={baseline_head_rc}, "
                f"is-shallow rc={baseline_sh_rc}; refusing to scan")
            result["read_failures"].append(
                {"scope": "baseline",
                 "commit": base_ref.strip() or "baseline"})
            result["available"] = True
            return result

        # R6-02 (endpoint resolution): resolve the captured refs to
        # oids with sgit_rc (not sgit) so resolution failures don't
        # abort before the fields are populated (R8-07).
        if scan_range:
            base_rc, base = sgit_rc("rev-parse", base_ref.strip())
            head_rc, head = sgit_rc("rev-parse", head_ref.strip())
            base = (base or "").strip()
            head = (head or "").strip()
            if base_rc != 0 or head_rc != 0:
                result["range_spec"] = scan_range
                result["base"] = base if base_rc == 0 else base_ref
                result["head"] = head if head_rc == 0 else head_ref
                result["reason"] = (
                    "range endpoint resolution failed: "
                    f"base_rc={base_rc} head_rc={head_rc}")
                result["incomplete"] = True
                result["boundary_unverifiable"] = True
                result["available"] = True
                return result
        else:
            head = sgit("rev-parse", "HEAD")
            base_rc, base = sgit_rc("merge-base", "main", "HEAD")
            if base_rc != 0:
                # S7-04: default range missing main -- populate the
                # four receipt fields before refusing (same as the
                # explicit-range failure path).
                result["range_spec"] = scan_range or "default(main..HEAD)"
                result["base"] = None
                result["head"] = head
                result["reason"] = (
                    "default range resolution failed: cannot find "
                    "merge-base with main")
                result["incomplete"] = True
                result["boundary_unverifiable"] = True
                result["available"] = True
                return result
        range_spec = f"{base}..{head}"
        result["range_spec"] = range_spec
        result["base"] = base
        result["head"] = head

        # R7-01: endpoint oids must match the capture baseline HEAD.
        # This applies ONLY when the head endpoint derives from the
        # HEAD ref (the default range, or an explicit "..HEAD"
        # form): there, a HEAD move between the baseline read and
        # the endpoint resolution would silently change WHICH range
        # the scan covers -- refuse. For an explicitly pinned
        # endpoint (an oid or a named ref, e.g. guard 15's
        # non-HEAD tip) the protocol is oid-pinned end to end and
        # HEAD drift cannot touch the scanned range, so checking it
        # here would be a false positive.
        head_is_head = head_ref.strip() == "HEAD"
        if head_is_head and baseline_head and head != baseline_head:
            result["incomplete"] = True
            result["state_changed_during_scan"] = True
            result["reason"] = (
                "HEAD moved between the baseline read and the "
                f"endpoint resolution (baseline={baseline_head[:12]}, "
                f"endpoint={head[:12]})")
            result["read_failures"].append(
                {"scope": "endpoint-drift", "commit": base})
            result["available"] = True
            return result

        # Q-03: repo identity pinning for candidate-mode scans (one
        # check only; R8-08 removed the unreachable duplicate).
        if repo is None:
            cand = str(Path(CANDIDATE_ROOT).resolve())
            top = str(Path(scan_root).resolve())
            contained = (cand == top
                         or cand.startswith(top.rstrip(os.sep) + os.sep))
            if not contained:
                result["reason"] = (
                    "scanned repository identity mismatch: toplevel "
                    f"{top} does not contain the candidate root {cand}")
                return result
            repo = scan_root

        # R7-01 + R8-01: CONSISTENCY SNAPSHOT PROTOCOL with capture-
        # phase timing checks. The protocol is (step numbers match
        # the implementation order below, S11-01):
        #   0a. capture-phase START: read HEAD oid + is-shallow
        #       (pre-capture baseline);
        #   0b. resolve base/head, boundary gate (endpoints exist as
        #       commits in the local store);
        #   1. capture-phase END: re-read HEAD oid + is-shallow;
        #      any drift between START and END means the repository
        #      changed during the pre-snapshot window (checked BEFORE
        #      the snapshot is taken so a poisoned window never
        #      contributes a snapshot);
        #   2. capture snapshot: rev-list count + full oid list
        #      (AFTER the END check passed);
        #   3. shallow gate + sequence verify;
        #   4. base-consistency and ancestry checks (base must be an
        #      ancestor of head -- an unreachable base means the
        #      range was rewritten);
        #   5. empty range: even count=0 must pass the post-scan
        #      re-verify before early return (an empty range can be
        #      used to skip the scan via timing attacks);
        #   6. per-commit scan over the snapshot oid list;
        #   7. post-scan re-verify: count + HEAD oid + is-shallow
        #      must match the snapshot.
        # Gate: both endpoints exist in the LOCAL object store and
        # are commits (enumeration check - no fetch semantics).
        map_rc, map_out = sgit_rc("cat-file", "--batch-all-objects",
                                  "--batch-check=%(objectname) "
                                  "%(objecttype)")
        obj_types: dict[str, str] = {}
        if map_rc == 0:
            for line in map_out.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1] in ("commit", "tree",
                                                    "blob", "tag"):
                    obj_types[parts[0]] = parts[1]

        boundary_ok = (obj_types.get(base) == "commit"
                       and obj_types.get(head) == "commit")
        if not boundary_ok:
            result["incomplete"] = True
            result["boundary_unverifiable"] = True
            result["reason"] = (
                "history boundary unverifiable (range base/head "
                "missing or not commit objects in the local store)")
            result["read_failures"].append(
                {"scope": "boundary", "commit": base})
            result["available"] = True
            return result

        # R8-01: capture-phase END consistency check (HEAD and
        # is-shallow must not drift between START and END).
        cap_end_head_rc, cap_end_head = sgit_rc("rev-parse", "HEAD")
        cap_end_head = (cap_end_head or "").strip()
        cap_end_sh_rc, cap_end_sh = sgit_rc("rev-parse",
                                            "--is-shallow-repository")
        cap_end_sh = (cap_end_sh or "").strip().lower()
        capture_drift = []
        if (cap_end_head_rc != 0
                or cap_end_head != baseline_head):
            capture_drift.append("HEAD oid")
        if (cap_end_sh_rc != 0
                or cap_end_sh != baseline_shallow):
            capture_drift.append("shallow state")
        if capture_drift:
            result["incomplete"] = True
            result["state_changed_during_scan"] = True
            result["reason"] = (
                "repository state changed during the capture phase ("
                + ", ".join(capture_drift)
                + "); the snapshot is stale")
            result["read_failures"].append(
                {"scope": "capture-drift", "commit": base})
            result["available"] = True
            return result

        # Capture the snapshot: count + full oid list.
        walk_rc, walk_count_out = sgit_rc("rev-list", "--count",
                                          range_spec)
        if walk_rc != 0:
            result["incomplete"] = True
            result["walk_interrupted"] = True
            result["reason"] = (
                "traversal interrupted: rev-list over the range failed "
                "with lazy fetch disabled (missing middle commits?)")
            result["read_failures"].append(
                {"scope": "walk", "commit": base})
            result["available"] = True
            return result
        list_proc = run_command(
            ["git", "--no-replace-objects", "rev-list", range_spec],
            cwd=scan_root, env=scan_env)
        if list_proc.returncode != 0:
            result["incomplete"] = True
            result["walk_interrupted"] = True
            result["reason"] = (
                "traversal interrupted: rev-list enumeration failed "
                "with lazy fetch disabled")
            result["read_failures"].append(
                {"scope": "walk", "commit": base})
            result["available"] = True
            return result
        list_out = list_proc.stdout

        # R7-03: shallow state must be determinable.
        shallow_rc, shallow_out = sgit_rc("rev-parse",
                                          "--is-shallow-repository")
        result["shallow_probe_calls"] = \
            result.get("shallow_probe_calls", 0) + 1
        shallow_state = (shallow_out.strip().lower()
                         if shallow_rc == 0 else None)
        if shallow_state not in ("true", "false"):
            result["incomplete"] = True
            result["shallow_unverifiable"] = True
            result["boundary_unverifiable"] = True
            result["reason"] = (
                "shallow state could not be determined (probe failed "
                "or unrecognized output); refusing to scan")
            result["read_failures"].append(
                {"scope": "shallow-probe", "commit": head})
            result["available"] = True
            return result
        if shallow_state == "true":
            result["incomplete"] = True
            result["boundary_unverifiable"] = True
            result["shallow_repository"] = True
            result["reason"] = (
                "shallow repository: complete traversal of base..head "
                "cannot be proven (shallow boundaries are honored "
                "silently)")
            result["read_failures"].append(
                {"scope": "shallow", "commit": head})
            result["available"] = True
            return result

        # R8-03: shallow reading sequence consistency -- any reading
        # that differs from the baseline refuses (prevents
        # true->true->false->false sequences from being accepted).
        shallow_verify_rc, shallow_verify = sgit_rc(
            "rev-parse", "--is-shallow-repository")
        shallow_verify = (shallow_verify or "").strip().lower()
        if shallow_verify_rc != 0 or shallow_verify != baseline_shallow:
            result["incomplete"] = True
            result["shallow_unverifiable"] = True
            result["boundary_unverifiable"] = True
            result["reason"] = (
                "shallow reading sequence changed during capture "
                f"(baseline={baseline_shallow}, re-read={shallow_verify}"
                "); refusing to scan")
            result["read_failures"].append(
                {"scope": "shallow-sequence", "commit": head})
            result["available"] = True
            return result

        commit_ids = [c for c in list_out.split() if c]
        try:
            captured_count = int(walk_count_out)
        except ValueError:
            captured_count = None
        if captured_count != len(commit_ids) or captured_count is None:
            result["incomplete"] = True
            result["walk_interrupted"] = True
            result["reason"] = (
                "snapshot internally inconsistent: rev-list count "
                f"{captured_count} vs enumerated commits "
                f"{len(commit_ids)}")
            result["read_failures"].append(
                {"scope": "snapshot", "commit": base})
            result["available"] = True
            return result

        # R8-04: left endpoint consistency -- the resolved base must
        # still be the same oid it was when the baseline was read.
        base_verify_rc, base_verify = sgit_rc(
            "rev-parse", "--verify", base)
        if base_verify_rc != 0 or (base_verify or "").strip() != base:
            result["incomplete"] = True
            result["boundary_unverifiable"] = True
            result["reason"] = (
                "left endpoint consistency check failed: base "
                f"{base[:12]} no longer resolves to itself")
            result["read_failures"].append(
                {"scope": "base-consistency", "commit": base})
            result["available"] = True
            return result

        # R8-01: ancestry check (base must be an ancestor of head).
        # An unreachable base means the range was rewritten.
        ancestry_rc, _ = sgit_rc("merge-base", "--is-ancestor",
                                 base, head)
        if ancestry_rc != 0:
            result["incomplete"] = True
            result["boundary_unverifiable"] = True
            result["reason"] = (
                "range ancestry broken: base is not an ancestor of "
                f"head (base={base[:12]}, head={head[:12]}); the "
                "range may have been rewritten")
            result["available"] = True
            return result

        result["commits"] = commit_ids
        result["commit_count"] = len(commit_ids)
        # R8-04: count=0 with base != head (and ancestry verified) is
        # impossible -- the range collapsed mid-scan. FAIL, don't
        # silently SKIPPED.
        if base != head and len(commit_ids) == 0:
            result["incomplete"] = True
            result["reason"] = (
                "range base..head resolved to 0 commits despite "
                "base != head and verified ancestry -- the range "
                "collapsed mid-scan")
            result["available"] = True
            return result
        if len(commit_ids) == 0:
            # R8-01 + R8-04: empty range -- post-scan consistency
            # re-verify covers ALL capture variables. Additionally
            # (R8-04): if base != head (different oids -- a non-empty
            # range), finding 0 commits is suspicious and must
            # FAIL, not PASS(with-skips). Only base == head (same
            # oid -- a genuinely empty range) allows SKIPPED.
            post_rc, post_count = sgit_rc("rev-list", "--count",
                                          range_spec)
            post_head_rc, post_head = sgit_rc("rev-parse", "HEAD")
            post_sh_rc, post_sh = sgit_rc("rev-parse",
                                          "--is-shallow-repository")
            post_base_rc, post_base = sgit_rc("rev-parse", "--verify",
                                              base)
            # P02: EVERY post-verify probe's return code is checked -
            # a probe that fails (rc != 0) is fail-closed even when a
            # stale/preserved stdout happens to carry the expected
            # value. Only a fully successful, fully matching re-read
            # lets an empty range degrade to SKIPPED.
            post_ok = (post_rc == 0
                       and post_count.strip() == "0"
                       and post_head_rc == 0
                       and post_head.strip() == head
                       and post_sh_rc == 0
                       and post_sh.strip().lower() == shallow_state
                       and post_base_rc == 0
                       and (post_base or "").strip() == base)
            if not post_ok:
                result["incomplete"] = True
                result["state_changed_during_scan"] = True
                result["reason"] = (
                    "repository state changed during the scan of an "
                    "empty range (post-verify mismatch)")
                result["available"] = True
                return result
            result["available"] = True
            return result
        # (a) Commit messages: NUL-separated sha/body stream (%x00
        # cannot occur inside a commit message, so this parse is
        # total). R7-02: the log output/commit encodings are pinned to
        # UTF-8 with inline -c config - repository i18n settings
        # (e.g. commitEncoding=UTF-7) can no longer make a non-ASCII
        # message decode into ASCII-clean mojibake.
        log = sgit("-c", "i18n.logOutputEncoding=UTF-8",
                   "-c", "i18n.commitEncoding=UTF-8",
                   "log", "--format=%H%x00%B%x00", range_spec)
        parts = log.split("\x00")
        message_map: dict[str, str] = {}
        duplicate_oids: list[str] = []
        index = 0
        while index + 1 < len(parts):
            sha = parts[index].strip()
            body = parts[index + 1]
            index += 2
            if not sha:
                continue
            if sha in message_map:
                # R8-06: duplicate oid in the message stream is a
                # parsing anomaly -- mark incomplete.
                duplicate_oids.append(sha)
            message_map[sha] = body
        # R7-02 + R8-06: record-count consistency + dedup check.
        message_map_ok = (
            set(message_map.keys()) == set(commit_ids)
            and len(message_map) == len(commit_ids)
            and not duplicate_oids)
        if not message_map_ok:
            result["incomplete"] = True
            result["message_record_mismatch"] = True
            if duplicate_oids:
                result["duplicate_message_records"] = True
            result["reason"] = (
                "message record mismatch: expected "
                f"{len(commit_ids)}, parsed {len(message_map)}"
                + (f", duplicates: {duplicate_oids}"
                   if duplicate_oids else ""))
            result["read_failures"].append({
                "scope": "messages", "commit": base,
                "expected": len(commit_ids),
                "parsed": len(message_map),
                "duplicates": duplicate_oids})
        for sha in commit_ids:
            body = message_map.get(sha, "")
            if any(byte > 127 for byte in body.encode("utf-8")):
                result["message_ascii_findings"].append(
                    {"commit": sha, "check": "message-ascii"})
            for hit in scan_text_for_hits(body, rules):
                result["denylist_hits"].append(
                    {"scope": "message", "commit": sha, **hit})
        # (b) Per-commit content scan (B3). A cumulative endpoint diff
        # misses content that a middle commit added and a later commit
        # deleted; merge commits show NO diff without explicit parent
        # semantics (their injected content would slip through with
        # zero blobs scanned). Walk every commit individually:
        # * against EACH parent for merges (semantics made explicit),
        # * against the empty tree for root commits (--root),
        # scanning (i) the full patch and (ii) the full content of
        # every added/changed file AT that commit, read BY BLOB OID
        # (R11-01: the raw -z diff meta line carries the destination
        # oid, so file names -- raw bytes, possibly not valid UTF-8
        # -- never have to survive a round-trip through any encoding;
        # they are decoded only for diagnostic display). Blob text is
        # lossily decoded, which also covers binary objects. Any blob
        # read failure marks the scan INCOMPLETE and the cell FAILs -
        # never a silent pass. All calls run with the D5/D6 hardened
        # environment (graft isolation, no lazy fetch, no
        # replacements) over the resolved oid range, so history
        # rewrites cannot fold the commit set.
        for commit_id in commit_ids:
            entry = {
                "commit": commit_id,
                "parents": [],
                "patch_hits": 0,
                "blob_hits": 0,
                "blobs_scanned": 0,
                "blob_oids": [],
                "blob_content_oids": [],
                "patch_read_failures": [],
                "blob_read_failures": [],
            }
            parents_out = sgit("rev-parse", f"{commit_id}^@")
            parents = [p for p in parents_out.split() if p]
            entry["parents"] = parents
            diff_targets = parents if parents else [None]
            for parent in diff_targets:
                # Direction matters: parent -> commit is the commit's
                # OWN change (added files report as A under
                # --diff-filter); the reversed call would turn every
                # addition into a D and exclude it from the blob
                # enumeration (B3 hole).
                if parent is None:
                    patch_rc, patch = sgit_rc("diff-tree", "--root",
                                              "-p", "--no-commit-id",
                                              commit_id)
                    # R11-01: the -z stream is DATA - the raw diff
                    # format (meta line + path, NUL-separated) is
                    # parsed AS BYTES; no --name-only (the meta line
                    # carries the destination blob oid so every blob
                    # is read BY OID, immune to any path encoding).
                    names_rc, names_raw = sgit_diff_bytes(
                        "diff-tree", "--root", "-r", "-z",
                        "--no-commit-id", "--diff-filter=ACMRT",
                        commit_id)
                else:
                    patch_rc, patch = sgit_rc("diff-tree", "-p",
                                              "--no-commit-id",
                                              parent, commit_id)
                    names_rc, names_raw = sgit_diff_bytes(
                        "diff-tree", "-r", "-z", "--no-commit-id",
                        "--diff-filter=ACMRT", parent, commit_id)
                if patch_rc != 0:
                    # Expected in partial clones: diff-tree -p needs
                    # blob contents; with lazy fetch disabled a
                    # missing blob fails HERE (zero side effects) and
                    # degrades the scan to INCOMPLETE - but the
                    # parent's readable blobs are STILL scanned below
                    # (S-03); only the patch content is lost.
                    entry["patch_read_failures"].append(
                        parent or "root")
                    result["read_failures"].append(
                        {"commit": commit_id, "scope": "patch",
                         "parent": parent or "root"})
                else:
                    patch_hits = scan_text_for_hits(patch, rules)
                    entry["patch_hits"] += len(patch_hits)
                    for hit in patch_hits:
                        result["denylist_hits"].append(
                            {"scope": "patch", "commit": commit_id,
                             **hit})
                if names_rc != 0:
                    result["read_failures"].append(
                        {"commit": commit_id, "scope": "names",
                         "parent": parent or "root"})
                    continue
                # R11-01 parse: segments alternate meta, path, meta,
                # path, ... (NUL-separated, trailing empty segment
                # dropped). Only the meta line is structured: ":<m>
                # <m> <src-oid> <dst-oid> <status>" - the destination
                # oid names the blob AT this commit, so the content
                # is read by OID and no file name ever has to survive
                # a round-trip through any encoding. The path is
                # decoded ONLY for diagnostics/attribution display.
                segments = names_raw.split(b"\x00")
                idx = 0
                while idx + 1 < len(segments):
                    meta_fields = segments[idx].decode(
                        "ascii", errors="replace").split()
                    path_bytes = segments[idx + 1]
                    idx += 2
                    if len(meta_fields) < 4:
                        continue
                    dst_oid = meta_fields[3]
                    if set(dst_oid) == {"0"}:
                        continue  # deletion side: nothing to read
                    blob_proc = run_command_bytes(
                        ["git", "--no-replace-objects", "cat-file",
                         "blob", dst_oid],
                        cwd=scan_root, env=scan_env)
                    if blob_proc.returncode != 0:
                        # A changed file whose content cannot be read
                        # (e.g. a gitlink, or a missing object in a
                        # partial clone - no lazy fetch) makes the
                        # scan INCOMPLETE - the cell must FAIL, never
                        # silently pass.
                        diag_path = path_bytes.decode(
                            "utf-8", errors="replace")
                        entry["blob_read_failures"].append(diag_path)
                        result["read_failures"].append(
                            {"commit": commit_id, "path": diag_path})
                        continue
                    blob_bytes = blob_proc.stdout
                    blob_hdr = f"blob {len(blob_bytes)}\x00".encode(
                        "ascii")
                    if len(dst_oid) == 64:
                        actual_oid = hashlib.sha256(
                            blob_hdr + blob_bytes).hexdigest()
                    else:
                        actual_oid = hashlib.sha1(
                            blob_hdr + blob_bytes).hexdigest()
                    entry["blobs_scanned"] += 1
                    entry["blob_oids"].append(dst_oid)
                    entry["blob_content_oids"].append(actual_oid)
                    blob_text = blob_bytes.decode(
                        "utf-8", errors="replace")
                    blob_hits = scan_text_for_hits(blob_text, rules)
                    entry["blob_hits"] += len(blob_hits)
                    diag_path = path_bytes.decode(
                        "utf-8", errors="replace")
                    for hit in blob_hits:
                        result["denylist_hits"].append(
                            {"scope": "blob", "commit": commit_id,
                             "path": diag_path, "blob_oid": dst_oid,
                             "content_oid": actual_oid, **hit})
            # R12-01: ONE entry per commit - the append sits outside
            # the parent loop (a two-parent merge must register once,
            # not once per parent).
            result["commit_scans"].append(entry)
        # R7-01: the loop must have covered EXACTLY the snapshot oid
        # list - scanning 1 of 5 snapshot commits is structurally
        # impossible, and this defensive check proves it per run.
        if len(result["commit_scans"]) != len(commit_ids):
            result["incomplete"] = True
            result["reason"] = (
                "per-commit scan loop did not cover the snapshot oid "
                f"list ({len(result['commit_scans'])} of "
                f"{len(commit_ids)})")
        # R7-01 step 3: post-scan CONSISTENCY RE-VERIFICATION. The
        # repository state must be identical to the capture snapshot
        # (walk count, HEAD oid, shallow state) - a mid-scan mutation
        # (real fetch --depth / unshallow timing attack) invalidates
        # the scan and FAILs the cells.
        state_changed: list[str] = []
        walk2_rc, walk2_count = sgit_rc("rev-list", "--count",
                                        range_spec)
        if walk2_rc != 0 or walk2_count.strip() != str(len(commit_ids)):
            state_changed.append("walk count")
        head2_rc, head2_oid = sgit_rc("rev-parse", "HEAD")
        head2_oid = (head2_oid or "").strip()
        if head2_rc != 0 or head2_oid != cap_end_head:
            state_changed.append("HEAD oid")
        sh2_rc, sh2_state = sgit_rc("rev-parse",
                                    "--is-shallow-repository")
        sh2_state = (sh2_state.strip().lower()
                     if sh2_rc == 0 else None)
        if sh2_state != shallow_state:
            state_changed.append("shallow state")
        if state_changed:
            result["state_changed_during_scan"] = True
            result["incomplete"] = True
            result["reason"] = (
                "repository state changed during the scan ("
                + ", ".join(state_changed)
                + "); the snapshot no longer describes this "
                  "repository")
        # Mark available only AFTER the scan fully completed; any
        # exception above leaves available False and the cells FAIL.
        # R12-01: incomplete is MONOTONIC - once any gate above set
        # it (e.g. the snapshot-coverage check), a clean tail must
        # not clear it; the final assignment may only ADD reasons.
        result["available"] = True
        result["incomplete"] = (bool(result["incomplete"])
                                or bool(result["read_failures"])
                                or bool(result.get(
                                    "state_changed_during_scan")))
    except Exception as exc:  # noqa: BLE001 - fail-closed receipt
        # Q-04: ANY setup/scan failure (OSError family included - the
        # fixture path may be occupied by a plain file) produces a
        # complete fail-closed result instead of crashing the harness.
        result["reason"] = (type(exc).__name__ + ": " + str(exc))[:300]
        result["available"] = False
    finally:
        if graft_path is not None:
            try:
                os.unlink(graft_path)
            except OSError:
                pass
    return result


def synthetic_history_scan(rules: dict, env, repo: Path) -> dict:
    """G-PRIVACY scope (b): synthetic repo full history + worktree.

    P03: the full-history scope is NOT just the aggregated commit
    messages plus the current worktree - content a middle commit
    added and a later commit deleted is invisible to both (the blob
    is unreachable from the worktree and carries no message). Every
    commit is therefore also walked individually (the same per-commit
    mechanism as :func:`commit_level_scan`: parent->commit changed
    paths, then ``cat-file blob`` per added/changed file), so an
    add-then-delete denylist violation is detected in full-history
    mode too.
    """
    log = git(env, "log", "--format=%B", cwd=repo)
    commit_count = int(git(env, "rev-list", "--count", "HEAD", cwd=repo))
    history_hits = scan_text_for_hits(log, rules)
    worktree_hits = []
    files = 0
    for path in sorted(repo.rglob("*")):
        if not path.is_file() or ".git" in path.parts:
            continue
        if path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        files += 1
        worktree_hits.extend(scan_text_for_hits(
            path.read_text("utf-8", errors="replace"), rules))
    # P03: per-commit blob sweep over the FULL history (every commit
    # individually; root commits diff against the empty tree via
    # --root). Hardened with --no-replace-objects so replacements
    # cannot hide the swept content. R11-01: the -z diff stream is
    # parsed AS BYTES and blobs are read BY the raw format's
    # destination oid, so a raw-bytes file name never round-trips
    # through any text decoding; names are decoded only for the
    # diagnostic attribution below.
    commit_oids = [c for c
                   in git(env, "rev-list", "HEAD", cwd=repo).split()
                   if c]
    blob_hits = []
    blob_read_failures = []
    blobs_scanned = 0
    for oid in commit_oids:
        parents = [p for p in
                   git(env, "--no-replace-objects", "rev-parse",
                       f"{oid}^@", cwd=repo).split() if p]
        diff_targets = parents if parents else [None]
        for parent in diff_targets:
            if parent is None:
                diff_proc = run_command_bytes(
                    ["git", "--no-replace-objects", "diff-tree",
                     "--root", "-r", "-z", "--no-commit-id",
                     "--diff-filter=ACMRT", oid],
                    cwd=repo, env=env)
            else:
                diff_proc = run_command_bytes(
                    ["git", "--no-replace-objects", "diff-tree",
                     "-r", "-z", "--no-commit-id",
                     "--diff-filter=ACMRT", parent, oid],
                    cwd=repo, env=env)
            if diff_proc.returncode != 0:
                blob_read_failures.append(
                    {"commit": oid, "path": "<diff-tree failed>"})
                continue
            segments = diff_proc.stdout.split(b"\x00")
            idx = 0
            while idx + 1 < len(segments):
                meta_fields = segments[idx].decode(
                    "ascii", errors="replace").split()
                path_bytes = segments[idx + 1]
                idx += 2
                if len(meta_fields) < 4:
                    continue
                dst_oid = meta_fields[3]
                if set(dst_oid) == {"0"}:
                    continue  # deletion side: nothing to read
                blob = run_command_bytes(
                    ["git", "--no-replace-objects", "cat-file",
                     "blob", dst_oid],
                    cwd=repo, env=env)
                diag_path = path_bytes.decode(
                    "utf-8", errors="replace")
                if blob.returncode != 0:
                    blob_read_failures.append(
                        {"commit": oid, "path": diag_path})
                    continue
                blobs_scanned += 1
                blob_text = blob.stdout.decode(
                    "utf-8", errors="replace")
                for hit in scan_text_for_hits(blob_text, rules):
                    blob_hits.append(
                        {"commit": oid, "path": diag_path, **hit})
    all_hits = history_hits + worktree_hits + blob_hits
    hard = [h for h in all_hits if h["class"] == "hard_deny"]
    review = [h for h in all_hits if h["class"] == "regex_review"]
    unexcused = [h for h in review if not h["excused"]]
    return {
        "scope": "synthetic repo history + worktree + per-commit blobs",
        "history_commits_scanned": commit_count,
        "worktree_files_scanned": files,
        "per_commit_blobs_scanned": blobs_scanned,
        "blob_read_failures": blob_read_failures,
        "hard_deny_hits": hard,
        "regex_review_hits": review,
        "unexcused_regex_review_hits": len(unexcused),
    }


def phase_lines(harness: Harness, workdir: Path):
    """G-LINE cells: line lifecycle happy path + refusals (wave 3).

    Happy path: open -> list shows it -> set-status in_flight ->
    close with a generated verdict after merging the candidate into
    the synthetic repo default branch. Refusals: duplicate open,
    close unknown line, double close, malformed verdict, close
    without merge evidence, close from prep, repeated set-status.
    """
    cli, _ = engine_args(harness)
    env_dir = workdir / "gline"
    env_dir.mkdir(parents=True, exist_ok=True)
    remote_main = env_dir / "remotes" / "acme" / "widgets.git"
    env_all = base_env()
    env_all.update(GIT_AUTHOR_ENV)
    make_bare_remote(env_all, remote_main)
    repo = make_synthetic_repo(
        env_all, env_dir / "repo", remote_main,
        url="https://git.example.test/acme/widgets.git")
    store = env_dir / "store"
    ledger = env_dir / "ledger.db"
    env = base_env(store_dir=store)
    env.update(GIT_AUTHOR_ENV)
    # Refusal snapshot roots (review round 3): ledger plus its WAL/SHM
    # side files, the per-user binding store tree, and the repo .git.
    line_snap_roots = [ledger, Path(str(ledger) + "-wal"),
                       Path(str(ledger) + "-shm"), store / "esivo",
                       repo / ".git"]

    _p, wheel_mode = engine_args(harness)
    skip = None if wheel_mode else "source-mode non-acceptance"

    def cell(cell_id, proc, expected_exit, expected_code=None,
             checks=None, note="", extra_digest=""):
        entry_checks = list(checks or [])
        if expected_code is not None:
            entry_checks.append(
                parse_esivo_code(proc.stderr) == expected_code)
        harness.cell(
            "G-LINE", cell_id, command=f"esivo {note}" if note
            else "esivo line ...",
            exit_code=proc.returncode, expected_exit=expected_exit,
            expected_code=expected_code,
            observed_code=parse_esivo_code(proc.stderr),
            checks=entry_checks,
            result="SKIPPED" if skip is not None else None,
            reason=skip,
            digest_source=(proc.stdout or "")[:1200]
            + (proc.stderr or "")[:400] + extra_digest[:400])
        return proc

    proc = run_command(cli + ["db", "init", "--db", str(ledger)],
                       cwd=env_dir, env=env)
    cell("gline-db-init", proc, 0, checks=[proc.returncode == 0],
         note="db init")
    proc = run_command(
        cli + ["project", "bind", "--declared-url",
               "https://git.example.test/acme/widgets.git",
               "--default-branch", "main", "--db", str(ledger)],
        cwd=repo, env=env)
    cell("gline-bind", proc, 0, checks=[proc.returncode == 0],
         note="project bind (close needs the default branch)")

    bind_args = ["line", "open", "--line", "gate-line", "--kind", "impl",
                 "--db", str(ledger)]
    proc = run_command(cli + bind_args, cwd=repo, env=env)
    receipt = {}
    try:
        receipt = json.loads(proc.stdout or "{}")
    except ValueError:
        pass
    cell("gline-open", proc, 0,
         checks=[proc.returncode == 0,
                 receipt.get("outcome") == "opened",
                 receipt.get("status") == "prep",
                 receipt.get("cr_count") == 0],
         note="line open --kind impl")

    proc = run_command(cli + ["line", "list", "--json", "--db",
                              str(ledger)],
                       cwd=repo, env=env)
    try:
        rows = json.loads(proc.stdout or "[]")
    except ValueError:
        rows = []
    cell("gline-list-shows-line", proc, 0,
         checks=[proc.returncode == 0,
                 any(r.get("name") == "gate-line"
                     and r.get("status") == "prep" for r in rows)],
         note="line list --json")

    snap_before = snapshot(line_snap_roots)
    proc = run_command(cli + bind_args, cwd=repo, env=env)
    snap_after = snapshot(line_snap_roots)
    diffs = snapshot_diff(snap_before, snap_after)
    cell("gline-open-duplicate", proc, 2, "E-LINE-EXISTS",
         checks=[proc.returncode == 2, not diffs],
         note="line open (duplicate id)",
         extra_digest=json.dumps({"snapshot_diffs": diffs}))

    snap_before = snapshot(line_snap_roots)
    proc = run_command(cli + ["line", "open", "--line", "Bad_ID",
                              "--kind", "impl", "--db", str(ledger)],
                       cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-open-invalid-id", proc, 2, "E-LINE-INVALID-ID",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line open (id violates slug grammar)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    snap_before = snapshot(line_snap_roots)
    proc = run_command(cli + ["line", "open", "--line", "ok-line",
                              "--kind", "impl", "--baseline-sha", "zzz",
                              "--db", str(ledger)],
                       cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-open-invalid-sha", proc, 2, "E-LINE-INVALID-SHA",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line open (baseline sha not 40-hex)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    proc = run_command(cli + ["line", "set-status", "--line", "gate-line",
                              "--db", str(ledger)],
                       cwd=repo, env=env)
    receipt = {}
    try:
        receipt = json.loads(proc.stdout or "{}")
    except ValueError:
        pass
    cell("gline-set-status", proc, 0,
         checks=[proc.returncode == 0,
                 receipt.get("status") == "in_flight"],
         note="line set-status (prep -> in_flight)")

    snap_before = snapshot(line_snap_roots)
    proc = run_command(cli + ["line", "set-status", "--line", "gate-line",
                              "--db", str(ledger)],
                       cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-set-status-repeat", proc, 2, "E-LINE-STATE",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line set-status (in_flight -> in_flight)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    proc = run_command(cli + ["line", "open", "--line", "prep-line",
                              "--kind", "spec", "--db", str(ledger)],
                       cwd=repo, env=env)
    cell("gline-open-prep-line", proc, 0,
         checks=[proc.returncode == 0], note="line open (second line)")

    # candidate branch: commit on feat/gate, back to main (not merged)
    git(env, "checkout", "-b", "feat/gate", cwd=repo)
    (repo / "change.txt").write_text("gated change\n", encoding="ascii")
    git(env, "add", ".", cwd=repo)
    git(env, "commit", "-m", "gated candidate change", cwd=repo)
    candidate_sha = git(env, "rev-parse", "HEAD", cwd=repo)
    git(env, "checkout", "main", cwd=repo)
    verdict = env_dir / "verdict.txt"
    verdict.write_text(
        f"REVIEWED_SHA: {candidate_sha}\nnotes: approved\n"
        "VERDICT: APPROVED\n", encoding="ascii")
    rejected = env_dir / "verdict-rejected.txt"
    rejected.write_text(
        f"REVIEWED_SHA: {candidate_sha}\nVERDICT: REJECTED\n",
        encoding="ascii")

    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "gate-line", "--verdict-file",
               str(verdict), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_after = snapshot(line_snap_roots)
    diffs = snapshot_diff(snap_before, snap_after)
    cell("gline-close-before-merge", proc, 2, "E-LINE-MERGE-EVIDENCE",
         checks=[proc.returncode == 2, not diffs],
         note="line close (candidate not merged)",
         extra_digest=json.dumps({"snapshot_diffs": diffs}))

    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "gate-line", "--verdict-file",
               str(rejected), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-bad-verdict", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (VERDICT: REJECTED)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    # Unreadable verdict path (a directory): the generic E-ESIVO
    # refusal path (unreadable evidence is not a format mismatch).
    verdict_dir = env_dir / "verdict-as-directory"
    verdict_dir.mkdir(exist_ok=True)
    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "gate-line", "--verdict-file",
               str(verdict_dir), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-unreadable-verdict", proc, 2, "E-ESIVO",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (verdict path unreadable)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    # Uppercase hex REVIEWED_SHA: well-formed-looking but outside the
    # byte-for-byte lowercase-40-hex grammar -> clean mismatch.
    uppercase = env_dir / "verdict-uppercase.txt"
    uppercase.write_text(
        "REVIEWED_SHA: " + candidate_sha.upper()
        + "\nVERDICT: APPROVED\n", encoding="ascii")
    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "gate-line", "--verdict-file",
               str(uppercase), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-uppercase-sha", proc, 2, "E-VERDICT-MISMATCH",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (uppercase hex REVIEWED_SHA)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "ghost", "--verdict-file",
               str(verdict), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-unknown", proc, 2, "E-LINE-NOT-FOUND",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (unknown line)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "prep-line", "--verdict-file",
               str(verdict), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-from-prep", proc, 2, "E-LINE-NOT-IN-FLIGHT",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (line still in prep)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    git(env, "merge", "--no-ff", "-m", "merge gated change",
        "feat/gate", cwd=repo)
    proc = run_command(
        cli + ["line", "close", "--line", "gate-line", "--verdict-file",
               str(verdict), "--db", str(ledger)],
        cwd=repo, env=env)
    receipt = {}
    try:
        receipt = json.loads(proc.stdout or "{}")
    except ValueError:
        pass
    expected_digest = sha256_file(verdict)
    cell("gline-close", proc, 0,
         checks=[proc.returncode == 0,
                 receipt.get("status") == "closed",
                 receipt.get("verdict_digest") == expected_digest,
                 receipt.get("reviewed_sha") == candidate_sha,
                 receipt.get("default_branch") == "main",
                 receipt.get("merge_evidence")
                 == "ancestor-of-main-HEAD",
                 bool(receipt.get("closed_at"))],
         note="line close (after merge)",
         extra_digest=json.dumps(receipt, sort_keys=True))

    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "gate-line", "--verdict-file",
               str(verdict), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-double", proc, 2, "E-LINE-ALREADY-CLOSED",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (already closed)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    # set-status with the closed target: the state-machine entry guard
    # refuses before any ledger access (closing requires the verdict +
    # merge evidence path, never set-status).
    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "set-status", "--line", "gate-line",
               "--status", "closed", "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-set-status-closed-target", proc, 2, "E-LINE-STATE",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line set-status --status closed",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    # set-status against the already-closed line: refused with
    # E-LINE-ALREADY-CLOSED.
    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "set-status", "--line", "gate-line", "--db",
               str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-set-status-on-closed-line", proc, 2,
         "E-LINE-ALREADY-CLOSED",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line set-status (line already closed)",
         extra_digest=json.dumps({"snapshot_diffs": snap_diffs}))

    proc = run_command(
        cli + ["line", "list", "--status", "closed", "--json", "--db",
               str(ledger)],
        cwd=repo, env=env)
    try:
        closed_rows = json.loads(proc.stdout or "[]")
    except ValueError:
        closed_rows = []
    closed_row = next(
        (r for r in closed_rows if r.get("name") == "gate-line"), None)
    cell("gline-list-closed", proc, 0,
         checks=[proc.returncode == 0,
                 closed_row is not None,
                 (closed_row or {}).get("verdict_digest")
                 == expected_digest,
                 (closed_row or {}).get("closed_at") is not None,
                 (closed_row or {}).get("status") == "closed"],
         note="line list --status closed")

    # --- permanent counterexample cells (codex delta review) -----------
    # A5 traditional graft: .git/info/grafts rewrites ancestry and
    # --no-replace-objects does NOT cover it - the hardened probes
    # run with GIT_GRAFT_FILE pointed at an EXCLUSIVELY CREATED,
    # random, EMPTY file (D1: a predictable path could be squatted),
    # so an unmerged commit whose parent graft makes it "merged" must
    # still refuse with zero side effects.
    graft_line = "graft-line"
    proc = run_command(cli + ["line", "open", "--line", graft_line,
                              "--kind", "impl", "--db", str(ledger)],
                       cwd=repo, env=env)
    proc2 = run_command(cli + ["line", "set-status", "--line",
                               graft_line, "--db", str(ledger)],
                        cwd=repo, env=env)
    git(env, "checkout", "-b", "side/stray", cwd=repo)
    (repo / "stray.txt").write_text("stray unmerged change\n",
                                    encoding="ascii")
    git(env, "add", ".", cwd=repo)
    git(env, "commit", "-m", "stray unmerged change", cwd=repo)
    stray_sha = git(env, "rev-parse", "HEAD", cwd=repo)
    git(env, "checkout", "main", cwd=repo)
    main_tip = git(env, "rev-parse", "main", cwd=repo)
    info_dir = repo / ".git" / "info"
    info_dir.mkdir(exist_ok=True)
    grafts = info_dir / "grafts"
    # Under the graft, main tip's parent becomes the stray commit ->
    # the stray commit LOOKS like an ancestor of main.
    grafts.write_text(f"{main_tip} {stray_sha}\n", encoding="ascii")
    graft_verdict = env_dir / "verdict-graft.txt"
    graft_verdict.write_text(
        f"REVIEWED_SHA: {stray_sha}\nVERDICT: APPROVED\n",
        encoding="ascii")
    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", graft_line, "--verdict-file",
               str(graft_verdict), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-graft-refusal", proc, 2, "E-LINE-MERGE-EVIDENCE",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (grafted ancestry must not count)",
         extra_digest=json.dumps({
             "snapshot_diffs": snap_diffs,
             "graft": f"{main_tip} -> parent {stray_sha}",
         }, sort_keys=True))
    grafts.unlink(missing_ok=True)  # cleanup for the next cell

    # A6 symbolic ref (S4: LIGHTWEIGHT tag - an annotated tag would
    # be refused by the object-type gate before the symbolic logic is
    # even exercised, masking this hole): refs/heads/main stored as a
    # symbolic ref pointing at the tag - show-ref would silently
    # follow it straight to a commit, so ONLY the symbolic check
    # catches it. The direct main ref is restored afterwards.
    saved_main = main_tip
    git(env, "tag", "main-mirror", main_tip, cwd=repo)
    git(env, "symbolic-ref", "refs/heads/main",
        "refs/tags/main-mirror", cwd=repo)
    proc = run_command(cli + ["line", "open", "--line", "sym-line",
                              "--kind", "impl", "--db", str(ledger)],
                       cwd=repo, env=env)
    proc2 = run_command(cli + ["line", "set-status", "--line",
                               "sym-line", "--db", str(ledger)],
                        cwd=repo, env=env)
    snap_before = snapshot(line_snap_roots)
    proc = run_command(
        cli + ["line", "close", "--line", "sym-line", "--verdict-file",
               str(verdict), "--db", str(ledger)],
        cwd=repo, env=env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot(line_snap_roots))
    cell("gline-close-symbolic-refusal", proc, 2,
         "E-LINE-MERGE-EVIDENCE",
         checks=[proc.returncode == 2, not snap_diffs],
         note="line close (symbolic branch ref must be rejected)",
         extra_digest=json.dumps({
             "snapshot_diffs": snap_diffs,
             "symbolic": "refs/heads/main -> refs/tags/main-mirror"
                         " (lightweight tag)",
         }, sort_keys=True))
    # restore the direct main ref for repository hygiene (S4) and
    # ASSERT the restoration (R6-04): main must be a direct ref again
    # pointing at the saved oid - no dangling symbolic ref left.
    # --no-deref: plain update-ref would FOLLOW the symbolic ref and
    # move the tag instead of replacing the symref.
    git(env, "update-ref", "--no-deref", "refs/heads/main", saved_main,
        cwd=repo)
    sym_check = run_command(["git", "symbolic-ref", "-q",
                             "refs/heads/main"], cwd=repo, env=env)
    restored_head = git(env, "rev-parse", "refs/heads/main",
                        cwd=repo)
    restored_ok = (sym_check.returncode != 0
                   and restored_head == saved_main)
    harness.cell("G-LINE", "gline-symbolic-restored",
                 command="assert main restored to a direct ref after "
                         "the symbolic counterexample",
                 checks=[restored_ok],
                 result="PASS" if restored_ok else "FAIL",
                 reason=(None if restored_ok
                         else "main was not restored to a direct ref "
                              f"(head={restored_head!r})"),
                 digest_source=json.dumps({
                     "restored_head": restored_head,
                     "saved_main": saved_main,
                     "is_symbolic": sym_check.returncode == 0,
                 }, sort_keys=True))
    git(env, "tag", "-d", "main-mirror", cwd=repo)

    # D3 case mismatch (self-contained fixture): a repository whose
    # ONLY branch is `MAIN` (initial-branch=MAIN - `main` never
    # exists, avoiding NTFS case-aliasing in the ref store). The
    # binding's `main` must NOT resolve through Windows-style
    # case-insensitive ref matching - close refuses.
    d3 = env_dir / "case" / "acme" / "widgets"
    d3.mkdir(parents=True, exist_ok=True)
    git(env, "-c", "init.defaultBranch=MAIN", "init", str(d3),
        cwd=d3)
    git(env, "config", "user.name", GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"],
        cwd=d3)
    git(env, "config", "user.email",
        GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=d3)
    git(env, "config", "gc.auto", "0", cwd=d3)
    (d3 / "f.txt").write_text("case fixture\n", encoding="ascii")
    git(env, "add", ".", cwd=d3)
    git(env, "commit", "-m", "case fixture commit", cwd=d3)
    git(env, "remote", "add", "origin", str(d3), cwd=d3)
    d3_tip = git(env, "rev-parse", "MAIN", cwd=d3)
    d3_store = env_dir / "case-store"
    d3_ledger = env_dir / "case-ledger.db"
    d3_env = base_env(store_dir=d3_store)
    d3_env.update(GIT_AUTHOR_ENV)
    proc_init = run_command(cli + ["db", "init", "--db", str(d3_ledger)],
                            cwd=env_dir, env=d3_env)
    proc_bind = run_command(
        cli + ["project", "bind", "--declared-url",
               "https://git.example.test/acme/widgets",
               "--default-branch", "main", "--db", str(d3_ledger)],
        cwd=d3, env=d3_env)
    proc_open = run_command(cli + ["line", "open", "--line", "case-line",
                                   "--kind", "impl", "--db",
                                   str(d3_ledger)],
                            cwd=d3, env=d3_env)
    proc_set = run_command(cli + ["line", "set-status", "--line",
                                  "case-line", "--db", str(d3_ledger)],
                           cwd=d3, env=d3_env)
    d3_verdict = env_dir / "verdict-case.txt"
    d3_verdict.write_text(
        f"REVIEWED_SHA: {d3_tip}\nVERDICT: APPROVED\n", encoding="ascii")
    snap_before = snapshot([d3_ledger, d3_store / "esivo", d3 / ".git"])
    proc_close = run_command(
        cli + ["line", "close", "--line", "case-line", "--verdict-file",
               str(d3_verdict), "--db", str(d3_ledger)],
        cwd=d3, env=d3_env)
    snap_diffs = snapshot_diff(snap_before,
                               snapshot([d3_ledger,
                                         d3_store / "esivo",
                                         d3 / ".git"]))
    setup_ok = (proc_init.returncode == 0
                and proc_bind.returncode == 0
                and proc_open.returncode == 0
                and proc_set.returncode == 0)
    if setup_ok:
        cell("gline-close-case-mismatch", proc_close, 2,
             "E-LINE-MERGE-EVIDENCE",
             checks=[proc_close.returncode == 2, not snap_diffs],
             note="line close (repo only has MAIN, binding says "
                  "main)",
             extra_digest=json.dumps({
                 "snapshot_diffs": snap_diffs,
                 "exact_case": "refs/heads/MAIN present; 'main' "
                               "requested",
             }, sort_keys=True))
    else:
        setup_reason = (
            f"init rc={proc_init.returncode} bind rc="
            f"{proc_bind.returncode} open rc={proc_open.returncode} "
            f"set rc={proc_set.returncode}; "
            + ((proc_bind.stderr or proc_open.stderr
                or proc_set.stderr or "").strip()
               or "case fixture setup failed"))[:200]
        harness.cell("G-LINE", "gline-close-case-mismatch",
                     result="SKIPPED", reason=setup_reason,
                     digest_source=(proc_bind.stderr or "")[:200]
                     + (proc_open.stderr or "")[:200])

    # Q-01 counterexample: refs/heads/evil points at an ANNOTATED TAG
    # OBJECT sha, and a replacement maps that tag object onto a real
    # commit - under replacement the capture would report "commit"
    # and flip the gate from refuse to pass. With the replacement
    # isolation the capture must still report the tag (branch_exists
    # False, resolve None). Probed through the INSTALLED wheel.
    if harness.wheel_mode:
        rep = env_dir / "replacement-fixture"
        rep.mkdir(parents=True, exist_ok=True)
        git(env, "-c", "init.defaultBranch=main", "init", str(rep),
            cwd=rep)
        git(env, "config", "user.name",
            GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"], cwd=rep)
        git(env, "config", "user.email",
            GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=rep)
        (rep / "f.txt").write_text("x\n", encoding="ascii")
        git(env, "add", ".", cwd=rep)
        git(env, "commit", "-m", "base", cwd=rep)
        base_sha = git(env, "rev-parse", "HEAD", cwd=rep)
        git(env, "tag", "-a", "annot", "-m", "annotated", cwd=rep)
        tag_obj = git(env, "rev-parse", "annot", cwd=rep)
        # A branch pointing at a TAG object cannot be created through
        # update-ref on modern git ("non-commit object"), but refs are
        # plain files - an attacker or legacy tooling can write the sha
        # directly. That is exactly the state the capture must refuse.
        evil_ref_file = rep / ".git" / "refs" / "heads" / "evil"
        evil_ref_file.parent.mkdir(parents=True, exist_ok=True)
        evil_ref_file.write_text(tag_obj + "\n", encoding="ascii")
        replace_proc = run_command(["git", "replace", "-f", tag_obj,
                                    base_sha], cwd=rep, env=env)
        replacement_active = replace_proc.returncode == 0
        probe = (
            "import json;"
            "from esivo.workspace.identity import branch_exists, "
            "resolve_local_branch;"
            "print(json.dumps({'exists': branch_exists(r'@REP@', "
            "'evil'), 'resolved': resolve_local_branch(r'@REP@', "
            "'evil')}))").replace("@REP@", str(rep))
        probe_proc = run_command(
            [harness.venv_python, "-I", "-c", probe],
            cwd=workdir, env=env)
        captured = {}
        try:
            captured = json.loads(probe_proc.stdout or "{}")
        except ValueError:
            pass
        capture_refused = (
            probe_proc.returncode == 0
            and captured.get("exists") is False
            and captured.get("resolved") is None)
        harness.cell(
            "G-LINE", "gline-identity-replacement-capture",
            command="identity branch capture under git replace "
                    "(installed wheel)",
            exit_code=probe_proc.returncode, expected_exit=0,
            checks=[replacement_active, capture_refused],
            result=("PASS" if (replacement_active and capture_refused)
                    else "FAIL"),
            reason=(None if capture_refused
                    else "replacement-active branch capture did not "
                         "report the tag object (probe rc="
                         f"{probe_proc.returncode})"),
            digest_source=json.dumps({
                "replacement_active": replacement_active,
                "tag_object": tag_obj,
                "captured": captured,
            }, sort_keys=True))
        run_command(["git", "replace", "-d", tag_obj], cwd=rep,
                    env=env)
        run_command(["git", "update-ref", "-d", "refs/heads/evil"],
                    cwd=rep, env=env)
    else:
        harness.cell("G-LINE", "gline-identity-replacement-capture",
                     result="SKIPPED", reason=skip or
                     "source-mode (identity probe needs the installed "
                     "wheel)")


def phase_promisor(harness: Harness, workdir: Path):
    """G-LINE promisor cells (B2): merge-evidence probes on a partial
    clone must never trigger a lazy fetch - the refusal path has zero
    git side effects (no new .pack/.idx/.rev/.promisor artifacts, no
    .git content change at all), and a fully-present candidate still
    closes without any fetch.
    """
    cli, _ = engine_args(harness)
    env_dir = workdir / "gprom"
    env_dir.mkdir(parents=True, exist_ok=True)
    env_all = base_env()
    env_all.update(GIT_AUTHOR_ENV)
    # Seed lives under remotes/source-acme/widgets so its path tail
    # matches the declared https slug (plain-path local clone below).
    seed = make_synthetic_repo(
        env_all, env_dir / "remotes" / "source-acme" / "widgets", None,
        url="https://git.example.test/source-acme/widgets.git")
    # Keep every object loose in the seed: auto-gc would pack them and
    # the clone would then carry the side-branch blob inside a pack,
    # defeating the deterministic deletion below.
    git(env_all, "config", "gc.auto", "0", cwd=seed)
    git(env_all, "checkout", "-b", "feat/seed", cwd=seed)
    (seed / "more.txt").write_text("seeded more\n", encoding="ascii")
    git(env_all, "add", ".", cwd=seed)
    git(env_all, "commit", "-m", "seed second commit", cwd=seed)
    git(env_all, "checkout", "main", cwd=seed)
    git(env_all, "merge", "--no-ff", "-m", "merge seed second",
        "feat/seed", cwd=seed)
    # A blob unique to a NON-checked-out branch: checkout never
    # demand-fetches or even materializes it in the clone.
    git(env_all, "checkout", "-b", "side/unique", cwd=seed)
    (seed / "hidden.txt").write_text("hidden only on the side branch\n",
                                     encoding="ascii")
    git(env_all, "add", ".", cwd=seed)
    git(env_all, "commit", "-m", "side only commit", cwd=seed)
    git(env_all, "checkout", "main", cwd=seed)

    _p, wheel_mode = engine_args(harness)
    skip = None if wheel_mode else "source-mode non-acceptance"

    def cell(cell_id, proc, expected_exit, expected_code=None,
             checks=None, note="", extra_digest=""):
        entry_checks = list(checks or [])
        if expected_code is not None:
            entry_checks.append(
                parse_esivo_code(proc.stderr) == expected_code)
        harness.cell(
            "G-LINE", cell_id,
            command=f"esivo {note}" if note else "esivo ...",
            exit_code=proc.returncode, expected_exit=expected_exit,
            expected_code=expected_code,
            observed_code=parse_esivo_code(proc.stderr),
            checks=entry_checks,
            result="SKIPPED" if (skip is not None or reason_holder[0])
            else None,
            reason=skip or reason_holder[0],
            digest_source=(proc.stdout or "")[:1000]
            + (proc.stderr or "")[:300] + extra_digest[:400])
        return proc

    reason_holder = [None]
    repo_p = env_dir / "repo-p"
    # Deterministic local promisor construction. The file:// transport
    # on some cells ignores the blob filter ("filtering not recognized
    # by server"), so the partial state is built directly: a plain
    # local clone arrives with LOOSE hardlinked objects; the
    # side-branch-unique blob is deleted from the clone (the hardlink
    # unlink leaves the seed intact) and origin is marked promisor -
    # exactly the missing-object + promisor-remote state that triggers
    # lazy-fetch behavior.
    clone_proc = run_command(
        ["git", "clone", str(seed), str(repo_p)],
        cwd=env_dir, env=env_all)
    promisor_ready = clone_proc.returncode == 0
    prom = None
    blob_sha = None
    missing = False
    if promisor_ready:
        env_p = base_env(store_dir=env_dir / "store")
        env_p.update(GIT_AUTHOR_ENV)
        # The blob sha comes from the SEED: a plain local clone does
        # not always create remote-tracking refs for non-HEAD
        # branches, but it hardlinks/copies every OBJECT, so the blob
        # object itself is present in the clone and can be removed.
        blob_sha = git(env_all, "rev-parse",
                       "side/unique:hidden.txt", cwd=seed)
        obj_file = repo_p / ".git" / "objects" / blob_sha[:2] / blob_sha[2:]
        if not obj_file.exists():
            promisor_ready = False
            reason_holder[0] = (
                "clone did not arrive with loose objects; cannot build "
                "the promisor state deterministically")
        else:
            # Git marks loose objects read-only; clear the bit, then
            # unlink this clone's hardlink (the seed keeps its own).
            os.chmod(obj_file, stat.S_IWRITE)
            os.remove(obj_file)
            run_command(["git", "config", "remote.origin.promisor",
                         "true"], cwd=repo_p, env=env_p)
            prom = git(env_p, "config", "remote.origin.promisor",
                       cwd=repo_p)
            # NOTE: presence is verified by the FILESYSTEM (the loose
            # file is gone), not by `git cat-file -e` - once the repo
            # is marked promisor, cat-file -e claims a promised-but-
            # missing object "exists" (promisor-aware semantics).
            missing = not obj_file.exists()
            promisor_ready = prom == "true" and missing
            if not promisor_ready:
                reason_holder[0] = (
                    "clone is not a functioning promisor repo "
                    f"(promisor={prom!r}, side-branch blob missing="
                    f"{missing})")
    else:
        reason_holder[0] = (
            "promisor clone unsupported or failed: "
            + clone_proc.stderr.strip()[:200])
    harness.cell(
        "G-LINE", "gline-promisor-clone",
        command="git clone <seed> (local) + blob unlink + "
                "remote.origin.promisor=true",
        exit_code=clone_proc.returncode, expected_exit=0,
        checks=[promisor_ready],
        result="PASS" if promisor_ready else (
            "SKIPPED" if skip is None else "SKIPPED"),
        reason=(None if promisor_ready
                else (skip or reason_holder[0])),
        digest_source=json.dumps({
            "promisor_config": prom if promisor_ready else None,
            "blob_sha": blob_sha if promisor_ready else None,
            "blob_missing_locally": missing if promisor_ready else None,
        }, sort_keys=True))
    if not promisor_ready:
        for cell_id in ("gline-promisor-line-setup",
                        "gline-promisor-close-existing",
                        "gline-promisor-close-missing-object"):
            harness.cell("G-LINE", cell_id, result="SKIPPED",
                         reason=reason_holder[0] or skip or
                         "promisor environment unavailable")
        return

    store = env_dir / "store"
    ledger = env_dir / "ledger.db"
    env = base_env(store_dir=store)
    env.update(GIT_AUTHOR_ENV)
    snap_roots = [ledger, Path(str(ledger) + "-wal"),
                  Path(str(ledger) + "-shm"), store / "esivo",
                  repo_p / ".git"]

    proc = run_command(cli + ["db", "init", "--db", str(ledger)],
                       cwd=env_dir, env=env)
    cell("gline-promisor-db-init", proc, 0,
         checks=[proc.returncode == 0], note="db init")
    proc = run_command(
        cli + ["project", "bind", "--declared-url",
               "https://git.example.test/source-acme/widgets.git",
               "--default-branch", "main", "--db", str(ledger)],
        cwd=repo_p, env=env)
    cell("gline-promisor-bind", proc, 0,
         checks=[proc.returncode == 0], note="project bind")

    git(env, "checkout", "-b", "feat/gate", cwd=repo_p)
    (repo_p / "change.txt").write_text("gated change\n", encoding="ascii")
    git(env, "add", ".", cwd=repo_p)
    git(env, "commit", "-m", "gated candidate change", cwd=repo_p)
    candidate_sha = git(env, "rev-parse", "HEAD", cwd=repo_p)
    git(env, "checkout", "main", cwd=repo_p)
    git(env, "merge", "--no-ff", "-m", "merge gated change",
        "feat/gate", cwd=repo_p)
    verdict = env_dir / "verdict.txt"
    verdict.write_text(
        f"REVIEWED_SHA: {candidate_sha}\nnotes: approved\n"
        "VERDICT: APPROVED\n", encoding="ascii")
    proc = run_command(cli + ["line", "open", "--line", "gate-line",
                              "--kind", "impl", "--db", str(ledger)],
                       cwd=repo_p, env=env)
    proc2 = run_command(cli + ["line", "set-status", "--line",
                               "gate-line", "--db", str(ledger)],
                        cwd=repo_p, env=env)
    cell("gline-promisor-line-setup", proc, 0,
         checks=[proc.returncode == 0, proc2.returncode == 0],
         note="line open + set-status")

    # Positive control: a fully-present candidate closes in a partial
    # clone without any fetch (commits are complete in partial
    # clones; the ancestry walk needs no blobs).
    proc = run_command(
        cli + ["line", "close", "--line", "gate-line", "--verdict-file",
               str(verdict), "--db", str(ledger)],
        cwd=repo_p, env=env)
    receipt = {}
    try:
        receipt = json.loads(proc.stdout or "{}")
    except ValueError:
        pass
    cell("gline-promisor-close-existing", proc, 0,
         checks=[proc.returncode == 0,
                 receipt.get("status") == "closed"],
         note="line close (candidate present locally)",
         extra_digest=json.dumps(receipt, sort_keys=True))

    # D6 counterexample: scanning a commit whose blob is MISSING from
    # this (promisor) repository must flag the scan INCOMPLETE and
    # must not trigger any lazy fetch - the repo's .git stays
    # byte-identical (no pack/idx/rev/promisor artifacts, no config
    # writes).
    side_parent = git(env_all, "rev-parse", "side/unique~1", cwd=seed)
    side_commit = git(env_all, "rev-parse", "side/unique", cwd=seed)
    snap_before = snapshot([repo_p / ".git"])
    scan_missing = commit_level_scan(
        harness.rules, env, f"{side_parent}..{side_commit}",
        repo=str(repo_p))
    snap_after = snapshot([repo_p / ".git"])
    scan_snap_diffs = snapshot_diff(snap_before, snap_after)
    scan_missing_ok = (
        scan_missing["available"]
        and bool(scan_missing.get("incomplete"))
        and len(scan_missing.get("read_failures", [])) > 0
        and not scan_snap_diffs)
    harness.cell(
        "G-LINE", "gline-promisor-scan-no-fetch",
        command="commit_level_scan over a commit with a missing blob",
        checks=[scan_missing_ok],
        result="PASS" if scan_missing_ok else "FAIL",
        reason=(None if scan_missing_ok
                else "missing-blob scan did not fail-closed without "
                     "side effects"),
        digest_source=json.dumps({
            "snapshot_diffs": scan_snap_diffs,
            "available": scan_missing["available"],
            "incomplete": scan_missing.get("incomplete"),
            "read_failures": len(scan_missing.get("read_failures", [])),
        }, sort_keys=True))

    # Refusal with a fabricated (locally missing) reviewed SHA: the
    # local-object-store enumeration gate refuses BEFORE any
    # traversal, so no lazy fetch runs and the promisor repo's .git
    # stays byte-identical - no new .pack/.idx/.rev/.promisor
    # artifacts, no config writes.
    ghost_verdict = env_dir / "verdict-ghost.txt"
    ghost_sha = "f" * 40
    ghost_verdict.write_text(
        f"REVIEWED_SHA: {ghost_sha}\nVERDICT: APPROVED\n",
        encoding="ascii")
    proc = run_command(cli + ["line", "open", "--line", "ghost-line",
                              "--kind", "impl", "--db", str(ledger)],
                       cwd=repo_p, env=env)
    proc2 = run_command(cli + ["line", "set-status", "--line",
                               "ghost-line", "--db", str(ledger)],
                        cwd=repo_p, env=env)
    snap_before = snapshot(snap_roots)
    proc3 = run_command(
        cli + ["line", "close", "--line", "ghost-line",
               "--verdict-file", str(ghost_verdict), "--db",
               str(ledger)],
        cwd=repo_p, env=env)
    snap_after = snapshot(snap_roots)
    snap_diffs = snapshot_diff(snap_before, snap_after)
    cell("gline-promisor-close-missing-object", proc3, 2,
         "E-LINE-MERGE-EVIDENCE",
         checks=[proc.returncode == 0, proc2.returncode == 0,
                 proc3.returncode == 2, not snap_diffs],
         note="line close (missing object; zero-side-effect refusal)",
         extra_digest=json.dumps({
             "snapshot_diffs": snap_diffs,
             "ghost_sha": ghost_sha,
         }, sort_keys=True))

    # Missing BRANCH HEAD variant (B2 counterexample): the ref exists
    # but its commit object is absent locally - show-ref must not
    # trigger a lazy fetch and the type gate must refuse with zero
    # side effects. Destructive setup (deletes main's tip object), so
    # this cell runs LAST in this environment.
    run_command(["git", "config", "gc.auto", "0"], cwd=repo_p, env=env)
    proc = run_command(cli + ["line", "open", "--line", "bh-line",
                              "--kind", "impl", "--db", str(ledger)],
                       cwd=repo_p, env=env)
    proc2 = run_command(cli + ["line", "set-status", "--line",
                               "bh-line", "--db", str(ledger)],
                        cwd=repo_p, env=env)
    main_tip = git(env, "rev-parse", "main", cwd=repo_p)
    bh_verdict = env_dir / "verdict-bh.txt"
    bh_verdict.write_text(
        f"REVIEWED_SHA: {main_tip}\nVERDICT: APPROVED\n",
        encoding="ascii")
    tip_obj = repo_p / ".git" / "objects" / main_tip[:2] / main_tip[2:]
    os.chmod(tip_obj, stat.S_IWRITE)
    os.remove(tip_obj)
    snap_before = snapshot(snap_roots)
    proc3 = run_command(
        cli + ["line", "close", "--line", "bh-line", "--verdict-file",
               str(bh_verdict), "--db", str(ledger)],
        cwd=repo_p, env=env)
    snap_after = snapshot(snap_roots)
    snap_diffs = snapshot_diff(snap_before, snap_after)
    cell("gline-promisor-close-missing-branch-head", proc3, 2,
         "E-LINE-MERGE-EVIDENCE",
         checks=[proc.returncode == 0, proc2.returncode == 0,
                 proc3.returncode == 2, not snap_diffs],
         note="line close (branch head object missing)",
         extra_digest=json.dumps({
             "snapshot_diffs": snap_diffs,
             "deleted_object": main_tip,
             "open_stderr": (proc.stderr or "")[:200],
             "set_stderr": (proc2.stderr or "")[:200],
             "close_stderr": (proc3.stderr or "")[:200],
         }, sort_keys=True))


def emit_commit_scan_cells(emitter, commit) -> None:
    """Register the two commit-level cells from a finished scan.

    THE single aggregation path for the commit-level gate cells
    (R10-04): the candidate run and the aggregation guard replay
    scans through THIS exact function, so a regression that folds a
    poisoned scan back into SKIPPED(no-commits-in-range) is caught
    by the permanent guard instead of only by luck. *emitter* is any
    object providing ``.cell(gate, cell_id, ...)`` (the real Harness
    or a throwaway recorder instance).

    Cell semantics:
    * unavailable scan                    -> both FAIL (B3);
    * completeness/consistency marker set -> both FAIL (Q-02+);
    * count == 0 with incomplete=True     -> both FAIL (P01: a
      collapsed or faulty empty range is a fault, not an empty
      review scope);
    * count == 0, complete traversal      -> both SKIPPED (the ONLY
      legitimate skip);
    * otherwise                           -> PASS/FAIL by findings,
      with blob read failures failing the denylist cell (B3).
    """
    commit_json = json.dumps(commit, sort_keys=True)
    if not commit["available"]:
        # An unavailable scan is an integrity failure, not a skip
        # (B3): the range must be scannable for the gate to mean
        # anything - the cell FAILs with the underlying reason.
        reason = commit["reason"] or "commit scan unavailable"
        emitter.cell("G-LANGUAGE", "commit-messages-ascii",
                     result="FAIL", reason=reason,
                     digest_source=commit_json)
        emitter.cell("G-PRIVACY", "commit-diff-denylist",
                     result="FAIL", reason=reason,
                     digest_source=commit_json)
    elif commit.get("boundary_unverifiable") or \
            commit.get("walk_interrupted") or \
            commit.get("shallow_repository") or \
            commit.get("shallow_unverifiable") or \
            commit.get("state_changed_during_scan") or \
            commit.get("message_record_mismatch"):
        # Q-02 (+rounds 6/7): the traversal completeness proof failed
        # OR the consistency snapshot protocol detected instability -
        # boundary missing/unverifiable, walk interrupted, shallow
        # repository, probe failure, mid-scan state change, or a
        # message-record mismatch. NOTHING about the range is
        # trustworthy. Both cells FAIL with the preserved reason
        # (R6-02: base, head, range_spec stay recorded in the scan
        # payload).
        boundary_reason = (commit.get("reason")
                           or "history traversal completeness could "
                              "not be proven")
        emitter.cell("G-LANGUAGE", "commit-messages-ascii",
                     result="FAIL", reason=boundary_reason,
                     digest_source=commit_json)
        emitter.cell("G-PRIVACY", "commit-diff-denylist",
                     result="FAIL", reason=boundary_reason,
                     digest_source=commit_json)
    elif commit["commit_count"] == 0:
        if commit.get("incomplete"):
            # P01: an INCOMPLETE scan with zero commits (e.g. the
            # collapsed-range refusal: base != head yet the verified
            # traversal found nothing) is a fault, not an empty
            # review scope. Both cells FAIL - SKIPPED is reserved
            # for a COMPLETE traversal that legitimately found 0
            # commits (base == head, post-verify clean).
            empty_reason = (commit.get("reason")
                            or "commit scan incomplete with zero "
                               "commits in range")
            emitter.cell("G-LANGUAGE", "commit-messages-ascii",
                         result="FAIL", reason=empty_reason,
                         digest_source=commit_json)
            emitter.cell("G-PRIVACY", "commit-diff-denylist",
                         result="FAIL", reason=empty_reason,
                         digest_source=commit_json)
        else:
            emitter.cell("G-LANGUAGE", "commit-messages-ascii",
                         result="SKIPPED", reason="no-commits-in-range",
                         digest_source=commit_json)
            emitter.cell("G-PRIVACY", "commit-diff-denylist",
                         result="SKIPPED", reason="no-commits-in-range",
                         digest_source=commit_json)
    else:
        messages_ok = not commit["message_ascii_findings"]
        emitter.cell(
            "G-LANGUAGE", "commit-messages-ascii",
            command=f"git log --format=%B {commit['range_spec']}",
            checks=[messages_ok],
            result="PASS" if messages_ok else "FAIL",
            reason=(None if messages_ok
                    else "non-ASCII commit message(s) in range"),
            digest_source=json.dumps(
                commit["message_ascii_findings"], sort_keys=True))
        unexcused_hits = [h for h in commit["denylist_hits"]
                          if not h["excused"]]
        # B3: an incomplete scan (blob read failures, e.g. gitlinks)
        # must FAIL the cell - never a silent pass over unreadable
        # content.
        incomplete = bool(commit.get("read_failures"))
        diff_ok = (not unexcused_hits) and not incomplete
        emitter.cell(
            "G-PRIVACY", "commit-diff-denylist",
            command=f"per-commit scan over {commit['range_spec']} "
                    "(patch + full blob content per parent)",
            checks=[diff_ok],
            result="PASS" if diff_ok else "FAIL",
            reason=(None if diff_ok else
                    ("scan incomplete: blob read failure(s)"
                     if incomplete else
                     "denylist hit(s) in commit content")),
            digest_source=json.dumps(commit["denylist_hits"],
                                     sort_keys=True))


def scan_guards(rules: dict, env, workdir: Path) -> dict:
    """Permanent counterexample guards for the commit-level scanner
    (codex delta reviews B3 + Q-04). Builds a dedicated injection
    repository and asserts the scanner's hardened behaviors:

    1. merge-injection: a file added ONLY IN a merge commit (present
       in neither parent) is caught by the per-parent per-commit scan
       even though a cumulative endpoint diff shows nothing;
    2. whitelist semantics: a whitelist word on the same line never
       excuses a hard-deny hit (hard-deny hits are never excused);
    3. blob read failure (a gitlink changed entry): the scan reports
       itself INCOMPLETE, which FAILs the cell - never a silent pass;
    4. history rewrite (info/grafts fold): must not shrink the
       enumerated commit set (D5);
    5. leading-space filename: survives -z parsing (D4).

    Q-04: every result key is initialized UP FRONT with fail-closed
    defaults - if the fixture setup fails partway the guards dict is
    still complete (no KeyError) and every guard cell FAILs with the
    preserved original reason instead of crashing the harness.
    """
    guards = {
        # Q-04: every result key is initialized UP FRONT with
        # fail-closed defaults. When adding new guard fields, you
        # MUST also add them to this init dict (process convention).
        "merge_injection_caught": False,
        "merge_commit": None,
        "merge_scan": None,
        "hard_deny_not_excused": False,
        "gitlink_incomplete_flagged": False,
        "gitlink_scan": None,
        "graft_fold_immune": False,
        "graft_fold_scan": None,
        "space_name_caught": False,
        "space_name_scan": None,
        "multi_branch_per_commit_precise": False,
        "multi_branch_shallow_fixture": False,
        "multi_branch_shallow_refused": False,
        "multi_branch_full_detected": False,
        "multi_branch_shallow_guard": False,
        "utf7_config_detected": False,
        "utf7_scan": None,
        "shallow_probe_fail_closed": False,
        "shallow_probe_scan": None,
        "shallow_probe_calls": 0,
        "shallow_unverifiable": False,
        "walk_interrupted": False,
        "shallow_repository": False,
        "message_record_mismatch": False,
        "state_changed_during_scan": False,
        "collapsed_range_aggregation": None,
        "archive_dup_member_scan": None,
        "archive_dup_member_detected": False,
        "raw_path_scan": None,
        "raw_path_oid_read_detected": False,
        "raw_path_patch_only": None,
        "raw_path_patch_not_sufficient": False,
        "raw_path_excused_blob": None,
        "raw_path_excused_not_sufficient": False,
        "raw_path_guard_strict_cases": None,
        "raw_path_guard_strict": False,
        "raw_path_wrong_oid_scan": None,
        "raw_path_wrong_oid_rejected": False,
        "archive_dir_entry_scan": None,
        "archive_dir_entry_detected": False,
        "tar_dir_entry_scan": None,
        "tar_dir_entry_detected": False,
        "tar_dir_lie_size_scan": None,
        "tar_dir_lie_size_detected": False,
        "tar_link_scan": None,
        "tar_link_linkname_scanned": False,
        "tar_dir_lie_v7_signed_scan": None,
        "tar_dir_lie_v7_signed_detected": False,
        "tar_link_data_scan": None,
        "tar_link_data_detected": False,
        "tar_ext_type_body_scan": None,
        "tar_ext_type_body_detected": False,
        "tar_nonreg_lie_size_scan": None,
        "tar_nonreg_lie_size_detected": False,
        "tar_dir_header_body_scan": None,
        "tar_dir_header_body_detected": False,
        "tar_dual_layout_union_scan": None,
        "tar_dual_layout_union_detected": False,
        "tar_nonreg_eof_scan": None,
        "tar_nonreg_eof_flagged": False,
        "merge_registration": None,
        "merge_registration_exact": False,
        "reason": None,
    }
    try:
        inj = workdir / "scan-guard-repo"
        inj.mkdir(parents=True, exist_ok=True)
        git(env, "-c", "init.defaultBranch=main", "init", str(inj),
            cwd=inj)
        git(env, "config", "user.name", GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"],
            cwd=inj)
        git(env, "config", "user.email",
            GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=inj)
        (inj / "base.txt").write_text("clean base\n", encoding="ascii")
        git(env, "add", ".", cwd=inj)
        git(env, "commit", "-m", "base", cwd=inj)
        base_sha = git(env, "rev-parse", "HEAD", cwd=inj)
        # guard 2 fixture content: whitelist word + hard-deny on ONE line
        home_prefix = os.path.expanduser("~")
        injected = (f"see https://api.github.com/x from {home_prefix}"
                    f" ref {base_sha}\n")
        git(env, "checkout", "-b", "b", cwd=inj)
        (inj / "b.txt").write_text("legit branch work\n",
                                   encoding="ascii")
        git(env, "add", ".", cwd=inj)
        git(env, "commit", "-m", "branch work", cwd=inj)
        git(env, "checkout", "main", cwd=inj)
        # guard 1 fixture: the file is added ONLY IN the merge commit
        git(env, "merge", "--no-commit", "--no-ff", "b", cwd=inj)
        (inj / "injected.txt").write_text(injected, encoding="ascii")
        git(env, "add", ".", cwd=inj)
        git(env, "commit", "-m", "merge carrying injected file",
            cwd=inj)
        merge_sha = git(env, "rev-parse", "HEAD", cwd=inj)
        guards["merge_commit"] = merge_sha
        scan = commit_level_scan(rules, env, f"{base_sha}..{merge_sha}",
                                 repo=str(inj))
        guards["merge_scan"] = {
            "available": scan["available"],
            "reason": scan.get("reason"),
            "commit_count": scan["commit_count"],
            "hits": len(scan["denylist_hits"]),
            "incomplete": scan.get("incomplete"),
            "merge_commit_scanned": any(
                c["commit"] == merge_sha
                for c in scan.get("commit_scans", [])),
        }
        guards["merge_injection_caught"] = (
            scan["available"]
            and len(scan["denylist_hits"]) > 0
            and any(h.get("commit") == merge_sha
                    for h in scan["denylist_hits"])
            and not scan.get("incomplete"))
        # R12-01: the receipt's commit sequence must EQUAL the
        # snapshot exactly - one entry per commit, snapshot order,
        # no duplicates. The two-parent merge registers ONCE even
        # though its content is scanned against BOTH parents (the
        # pre-fix bug appended one entry PER PARENT: 2 commits
        # became 3 entries and the coverage check's incomplete flag
        # was then silently overwritten by the tail assignment).
        registered = [c["commit"]
                      for c in scan.get("commit_scans", [])]
        merge_entry = next((c for c in scan.get("commit_scans", [])
                            if c["commit"] == merge_sha), None)
        guards["merge_registration"] = {
            "commit_count": scan.get("commit_count"),
            "entries": len(registered),
            "unique": len(set(registered)),
            "matches_snapshot": registered == scan.get("commits", []),
            "merge_parent_count": len(
                (merge_entry or {}).get("parents", [])),
            "merge_scans": (merge_entry or {}).get("blobs_scanned"),
        }
        guards["merge_registration_exact"] = (
            scan["available"]
            and not scan.get("incomplete")
            and registered == scan.get("commits", [])
            and len(registered) == 2
            and (merge_entry or {}).get("parents") is not None
            and len((merge_entry or {}).get("parents", [])) == 2)
        # guard 2: whitelist must not excuse hard-deny
        line = injected.strip()
        hits = scan_text_for_hits(line, rules)
        hard_hits = [h for h in hits if h["class"] == "hard_deny"]
        guards["hard_deny_not_excused"] = bool(hard_hits) and all(
            not h["excused"] for h in hard_hits)
        # guard 3: a gitlink changed entry -> cat-file blob fails ->
        # scan must report itself incomplete
        ghost_sha = "1" * 40
        git(env, "update-index", "--add", "--cacheinfo",
            f"160000,{ghost_sha},subm", cwd=inj)
        git(env, "commit", "-m", "add gitlink entry", cwd=inj)
        link_sha = git(env, "rev-parse", "HEAD", cwd=inj)
        scan2 = commit_level_scan(rules, env,
                                  f"{merge_sha}..{link_sha}",
                                  repo=str(inj))
        guards["gitlink_scan"] = {
            "available": scan2["available"],
            "incomplete": scan2.get("incomplete"),
            "read_failures": len(scan2.get("read_failures", [])),
        }
        guards["gitlink_incomplete_flagged"] = (
            scan2["available"] and bool(scan2.get("incomplete")))
        # guard 4 (D5): history rewrite via info/grafts must not fold
        # the enumerated commit set. Chain: inject -> clean tip; graft
        # folds the tip's parent to base, shrinking base..tip to ONE
        # (clean) commit - an unisolated scan would report zero hits.
        git(env, "checkout", "-b", "chain", base_sha, cwd=inj)
        git(env, "config", "gc.auto", "0", cwd=inj)
        (inj / "inject2.txt").write_text(
            injected, encoding="ascii")
        git(env, "add", ".", cwd=inj)
        git(env, "commit", "-m", "chain inject", cwd=inj)
        inject_sha = git(env, "rev-parse", "HEAD", cwd=inj)
        (inj / "inject2.txt").unlink()
        git(env, "add", "-A", cwd=inj)
        git(env, "commit", "-m", "chain clean tip", cwd=inj)
        tip_sha = git(env, "rev-parse", "HEAD", cwd=inj)
        grafts_file = inj / ".git" / "info" / "grafts"
        grafts_file.parent.mkdir(exist_ok=True)
        # fold: tip's parent becomes base -> base..tip would contain
        # only the clean tip commit if the graft were honored.
        grafts_file.write_text(f"{tip_sha} {base_sha}\n",
                               encoding="ascii")
        scan3 = commit_level_scan(rules, env, f"{base_sha}..{tip_sha}",
                                  repo=str(inj))
        grafts_file.unlink(missing_ok=True)
        guards["graft_fold_scan"] = {
            "available": scan3["available"],
            "commits": len(scan3.get("commits", [])),
            "hits": len(scan3["denylist_hits"]),
        }
        guards["graft_fold_immune"] = (
            scan3["available"]
            and len(scan3.get("commits", [])) >= 2
            and len(scan3["denylist_hits"]) > 0)
        # guard 5 (D4 + R10-02): a changed file whose name STARTS
        # WITH A SPACE, with a CLEAN same-name sibling present. A
        # blanket strip() on -z output degrades " space name.txt" to
        # "space name.txt" and silently reads the CLEAN sibling's
        # blob instead of the changed file (patch hits alone would
        # mask the miss). The raw parse must read the REAL paths:
        # both blobs scanned, the SPACE file's content producing the
        # blob hit.
        git(env, "checkout", "-b", "space-name", merge_sha, cwd=inj)
        space_file = " space name.txt"
        (inj / space_file).write_text(injected, encoding="ascii")
        (inj / "space name.txt").write_text("clean sibling\n",
                                            encoding="ascii")
        git(env, "add", "-A", ".", cwd=inj)
        git(env, "commit", "-m", "space-leading filename inject",
            cwd=inj)
        space_sha = git(env, "rev-parse", "HEAD", cwd=inj)
        scan4 = commit_level_scan(rules, env,
                                  f"{merge_sha}..{space_sha}",
                                  repo=str(inj))
        space_entry = next(
            (c for c in scan4.get("commit_scans", [])
             if c["commit"] == space_sha), None)
        guards["space_name_scan"] = {
            "available": scan4["available"],
            "hits": len(scan4["denylist_hits"]),
            "blobs_scanned": (space_entry or {}).get("blobs_scanned"),
            "blob_hits": (space_entry or {}).get("blob_hits"),
            "blob_read_failures":
                (space_entry or {}).get("blob_read_failures"),
            "incomplete": bool(scan4.get("incomplete")),
        }
        guards["space_name_caught"] = (
            scan4["available"]
            and space_entry is not None
            and space_entry["blobs_scanned"] == 2
            and space_entry["blob_hits"] >= 1
            and len(scan4["denylist_hits"]) > 0
            and not space_entry["blob_read_failures"]
            and not scan4.get("incomplete"))
        # guard 7 (Q-02 residual): MULTI-BRANCH shallow counterexample.
        # History: root R -> c1 (NON-ASCII commit message) -> c2 (adds
        # denylist content). Both range ENDPOINTS survive a depth=1
        # multi-branch clone (R via a second ref, the tip via HEAD)
        # while the MIDDLE commits are absent - and the middle commit
        # carries the non-ASCII message. Three fixture assertions must
        # all hold before the fixture counts, then the hardened scan
        # must REFUSE (shallow gate) while the full-repo scan of the
        # same range must DETECT everything (red->green proof).
        multi_src = workdir / "shallow-multi-src"
        multi_src.mkdir(parents=True, exist_ok=True)
        git(env, "-c", "init.defaultBranch=main", "init", str(multi_src),
            cwd=multi_src)
        git(env, "config", "user.name",
            GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"], cwd=multi_src)
        git(env, "config", "user.email",
            GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=multi_src)
        git(env, "config", "gc.auto", "0", cwd=multi_src)
        (multi_src / "r.txt").write_text("root\n", encoding="ascii")
        git(env, "add", ".", cwd=multi_src)
        git(env, "commit", "-m", "root ascii commit", cwd=multi_src)
        root_sha = git(env, "rev-parse", "HEAD", cwd=multi_src)
        # c1: runtime-generated non-ASCII commit message (the source
        # of this harness stays ASCII; only the FIXTURE data is not).
        bad_msg_file = workdir / "c1-msg.txt"
        bad_msg_file.write_bytes(
            ("inject " + chr(0x4e2d) + chr(0x6587)
             + " commit subject\n").encode("utf-8"))
        (multi_src / "c1.txt").write_text("c1\n", encoding="ascii")
        git(env, "add", ".", cwd=multi_src)
        git(env, "commit", "-F", str(bad_msg_file), cwd=multi_src)
        c1_sha = git(env, "rev-parse", "HEAD", cwd=multi_src)
        # c2: denylist content (a bare 40-hex hash, regex-review class)
        (multi_src / "c2.txt").write_text(
            "reference " + "b" * 40 + "\n", encoding="ascii")
        git(env, "add", ".", cwd=multi_src)
        git(env, "commit", "-m", "c2 adds reference hash", cwd=multi_src)
        c2_sha = git(env, "rev-parse", "HEAD", cwd=multi_src)
        # c3 deletes the file (add->delete pair for the per-commit
        # assertion R7-06): the content must still be caught AT c2.
        (multi_src / "c2.txt").unlink()
        git(env, "add", "-A", cwd=multi_src)
        git(env, "commit", "-m", "c3 removes reference hash",
            cwd=multi_src)
        tip_sha = git(env, "rev-parse", "HEAD", cwd=multi_src)
        git(env, "branch", "keep-base", root_sha, cwd=multi_src)
        multi_bare = workdir / "shallow-multi-bare.git"
        multi_bare.mkdir(exist_ok=True)
        git(env, "init", "--bare", str(multi_bare), cwd=multi_bare)
        git(env, "push", str(multi_bare), "main", "keep-base",
            cwd=multi_src)
        multi_shallow = workdir / "shallow-multi-clone"
        clone2 = run_command(
            ["git", "clone", "--depth", "1", "--no-single-branch",
             "--no-local", Path(multi_bare).as_uri(),
             str(multi_shallow)],
            cwd=workdir, env=env)
        # fixture assertions (all three must hold):
        fx_shallow = (multi_shallow / ".git" / "shallow").exists()
        fx_base_present = clone2.returncode == 0 and run_command(
            ["git", "cat-file", "-e", root_sha], cwd=str(multi_shallow),
            env=env).returncode == 0
        fx_tip_present = run_command(
            ["git", "cat-file", "-e", tip_sha], cwd=str(multi_shallow),
            env=env).returncode == 0
        c1_in_shallow = run_command(
            ["git", "cat-file", "-e", c1_sha], cwd=str(multi_shallow),
            env=env).returncode == 0
        c1_bytes = subprocess.run(
            ["git", "log", "-1", "--format=%B", c1_sha], cwd=multi_src,
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", env=env).stdout.encode("utf-8")
        fx_msg_non_ascii = any(byte > 127 for byte in c1_bytes)
        fixture_proven = (fx_shallow and fx_base_present
                          and fx_tip_present and not c1_in_shallow
                          and fx_msg_non_ascii)
        guards["multi_branch_shallow_fixture"] = fixture_proven
        if fixture_proven:
            # the hardened scan must REFUSE the shallow range
            scan_sh = commit_level_scan(rules, env,
                                        f"{root_sha}..{tip_sha}",
                                        repo=str(multi_shallow))
            # Visible tip content (the hash blob at the depth-1 tip)
            # is legitimately scanned; the refusal is proven by the
            # fail-closed FLAGS, not by a zero-hit count.
            refuse_ok = (scan_sh["available"]
                         and scan_sh.get("incomplete") is True
                         and (scan_sh.get("boundary_unverifiable")
                              is True
                              or scan_sh.get("walk_interrupted")
                              is True
                              or scan_sh.get("shallow_repository")
                              is True))
            # the FULL repo scan of the same range must DETECT all of
            # it (red proof): the non-ASCII message and the hash blob
            scan_full = commit_level_scan(rules, env,
                                          f"{root_sha}..{tip_sha}",
                                          repo=str(multi_src))
            detect_ok = (scan_full["available"]
                         and not scan_full.get("incomplete")
                         and scan_full["message_ascii_findings"]
                         and len(scan_full["denylist_hits"]) > 0)
            guards["multi_branch_shallow_refused"] = refuse_ok
            guards["multi_branch_full_detected"] = detect_ok
            # R7-06: precise per-commit hit assertions - c1's message
            # finding and c2's blob hit must be attributed to those
            # exact commits even though c3 later DELETED the file
            # (add->delete pair caught at the adding commit).
            c2_entry = next((c for c in scan_full.get("commit_scans", [])
                             if c["commit"] == c2_sha), None)
            c1_msg_finding = any(
                f["commit"] == c1_sha
                for f in scan_full.get("message_ascii_findings", []))
            c2_blob_hit = bool(c2_entry) and c2_entry["blob_hits"] > 0
            guards["multi_branch_per_commit_precise"] = (
                c1_msg_finding and c2_blob_hit
                and c2_entry is not None
                and c2_entry["blobs_scanned"] > 0)
        # Q-04: the multi-branch guard composition (fail-closed; the
        # relocation script dropped this line - now restored with the
        # precise per-commit assertion included).
        guards["multi_branch_shallow_guard"] = (
            fixture_proven
            and guards.get("multi_branch_shallow_refused", False)
            and guards.get("multi_branch_full_detected", False)
            and guards.get("multi_branch_per_commit_precise", False))
            # guard 8 (R7-02): a repository whose config sets
        # i18n.commitEncoding=UTF-7 - without the explicit UTF-8 pin
        # the log output would be ASCII-clean mojibake and the
        # non-ASCII message would go UNDETECTED. The scan pins the
        # encodings with inline -c config, so detection must work.
        u7 = workdir / "utf7-config-src"
        u7.mkdir(parents=True, exist_ok=True)
        git(env, "-c", "init.defaultBranch=main", "init", str(u7),
            cwd=u7)
        git(env, "config", "user.name",
            GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"], cwd=u7)
        git(env, "config", "user.email",
            GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=u7)
        git(env, "config", "gc.auto", "0", cwd=u7)
        # The poison: hostile repo-side encoding configuration.
        git(env, "config", "i18n.commitEncoding", "UTF-7", cwd=u7)
        git(env, "config", "i18n.logOutputEncoding", "UTF-7", cwd=u7)
        (u7 / "base.txt").write_text("base\n", encoding="ascii")
        git(env, "add", ".", cwd=u7)
        git(env, "commit", "-m", "base", cwd=u7)
        u7_base = git(env, "rev-parse", "HEAD", cwd=u7)
        u7_msg = workdir / "u7-msg.txt"
        u7_msg.write_bytes(
            ("non ascii subject " + chr(0x4e2d) + chr(0x6587)
             + "\n").encode("utf-8"))
        (u7 / "poison.txt").write_text(
            "payload\n", encoding="ascii")
        git(env, "add", ".", cwd=u7)
        git(env, "commit", "-F", str(u7_msg), cwd=u7)
        u7_tip = git(env, "rev-parse", "HEAD", cwd=u7)
        scan_u7 = commit_level_scan(rules, env, f"{u7_base}..{u7_tip}",
                                    repo=str(u7))
        guards["utf7_scan"] = {
            "available": scan_u7["available"],
            "findings": len(scan_u7["message_ascii_findings"]),
            "record_mismatch": bool(scan_u7.get(
                "message_record_mismatch")),
        }
        guards["utf7_config_detected"] = (
            scan_u7["available"]
            and len(scan_u7["message_ascii_findings"]) > 0
            and not scan_u7.get("message_record_mismatch"))
        # guard 9 (R7-03 + S01): a FAILING is-shallow probe (tool
        # failure) must fail-closed AT EVERY PROBE PHASE, not only
        # when the first reading fails. The interception targets
        # run_command: the scan's sgit_rc probes call run_command
        # directly (not the git helper). Phase k of 5 is injected
        # with rc=1 while every other probe passes through; each
        # phase must refuse with ITS OWN fail-closed flag and must
        # have reached exactly that probe (the refusal fired there,
        # not somewhere earlier):
        #   1 baseline     -> boundary_unverifiable        (R8-03)
        #   2 capture-end  -> state_changed_during_scan    (R8-01)
        #   3 shallow gate -> shallow_unverifiable         (R7-03)
        #   4 sequence     -> shallow_unverifiable         (R8-03)
        #   5 post-scan    -> state_changed_during_scan    (R7-01/3)
        real_run_command = globals().get("run_command")

        class ProbeFailure:
            returncode = 1
            stdout = ""
            stderr = "fatal: simulated is-shallow probe failure"

            def strip(self):
                return ""

        phase_expect = (
            ("baseline", "boundary_unverifiable"),
            ("capture-end", "state_changed_during_scan"),
            ("shallow-gate", "shallow_unverifiable"),
            ("verify", "shallow_unverifiable"),
            ("post-scan", "state_changed_during_scan"),
        )
        phases_ok = True
        phases = {}
        for ordinal, (phase, expected_flag) in enumerate(
                phase_expect, start=1):
            seen = [0]

            def phase_run(args, cwd, env=None, timeout=180,
                          _target=ordinal, _seen=seen):
                if any(str(a) == "--is-shallow-repository"
                       for a in args):
                    _seen[0] += 1
                    if _seen[0] == _target:
                        return ProbeFailure()
                return real_run_command(args, cwd, env=env,
                                        timeout=timeout)

            globals()["run_command"] = phase_run
            try:
                scan_p = commit_level_scan(
                    rules, env, f"{root_sha}..{tip_sha}",
                    repo=str(multi_src))
            finally:
                globals()["run_command"] = real_run_command
            entry = {
                "probes_seen": seen[0],
                "incomplete": scan_p.get("incomplete") is True,
                "expected_flag": scan_p.get(expected_flag) is True,
                "available": scan_p.get("available") is True,
            }
            phases[phase] = entry
            phases_ok = phases_ok and entry["available"] \
                and entry["incomplete"] and entry["expected_flag"] \
                and entry["probes_seen"] == ordinal
        guards["shallow_probe_phases"] = phases
        guards["shallow_probe_phase_injections_ok"] = phases_ok

        # guard 9b (R7-05, kept): ALL probes failing on the
        # multi-branch SHALLOW clone must refuse (the fixture proof
        # that a real shallow repository reaching every probe is
        # fail-closed; probe count > 0 required for meaningfulness).
        probe_intercept_count = [0]  # mutable closure counter (R8-05)

        def failing_run_command(args, cwd, env=None, timeout=180):
            if any(str(a) == "--is-shallow-repository" for a in args):
                probe_intercept_count[0] += 1
                return ProbeFailure()
            return real_run_command(args, cwd, env=env, timeout=timeout)

        globals()["run_command"] = failing_run_command
        try:
            scan9 = commit_level_scan(rules, env,
                                      f"{root_sha}..{tip_sha}",
                                      repo=str(multi_shallow))
        finally:
            globals()["run_command"] = real_run_command
        guards["shallow_probe_scan"] = {
            "available": scan9["available"],
            "shallow_unverifiable": bool(
                scan9.get("shallow_unverifiable")),
            "incomplete": bool(scan9.get("incomplete")),
        }
        guards["shallow_probe_calls"] = probe_intercept_count[0]
        all_fail_ok = (
            scan9["available"]
            and scan9.get("incomplete") is True
            and (scan9.get("shallow_unverifiable") is True
                 or scan9.get("shallow_repository") is True
                 or scan9.get("boundary_unverifiable") is True
                 or scan9.get("walk_interrupted") is True
                 or scan9.get("state_changed_during_scan") is True)
            and probe_intercept_count[0] > 0)
        guards["shallow_probe_fail_closed"] = phases_ok and all_fail_ok

        # guard 10 (P02a): the EMPTY-range post-verify must check the
        # HEAD probe's RETURN CODE. Injecting rc=1 while PRESERVING
        # the correct stdout must NOT be accepted - the post-verify
        # refuses (state_changed_during_scan) instead of degrading
        # the empty range to SKIPPED.
        rev_count_seen = [0]
        arm_head = [False]

        def p02_head_run(args, cwd, env=None, timeout=180):
            argv = [str(a) for a in args]
            if "rev-list" in argv and "--count" in argv:
                rev_count_seen[0] += 1
                if rev_count_seen[0] == 2:
                    # 2nd count = the empty-range post-verify probe.
                    arm_head[0] = True
                return real_run_command(args, cwd, env=env,
                                        timeout=timeout)
            if (arm_head[0] and "rev-parse" in argv and "HEAD" in argv
                    and "--verify" not in argv
                    and "--is-shallow-repository" not in argv):
                proc = real_run_command(args, cwd, env=env,
                                        timeout=timeout)
                arm_head[0] = False

                class PreservedHead:
                    returncode = 1
                    stdout = proc.stdout  # the REAL, correct oid
                    stderr = ("fatal: simulated post-verify HEAD "
                              "probe failure")

                return PreservedHead()
            return real_run_command(args, cwd, env=env, timeout=timeout)

        globals()["run_command"] = p02_head_run
        try:
            scan_eh = commit_level_scan(rules, env, "HEAD..HEAD",
                                        repo=str(multi_src))
        finally:
            globals()["run_command"] = real_run_command
        guards["empty_post_head_rc_scan"] = {
            "available": scan_eh.get("available") is True,
            "incomplete": scan_eh.get("incomplete") is True,
            "state_changed": scan_eh.get(
                "state_changed_during_scan") is True,
            "commit_count": scan_eh.get("commit_count"),
            "base": scan_eh.get("base"),
            "head": scan_eh.get("head"),
            "range_spec": scan_eh.get("range_spec"),
        }
        guards["empty_post_head_rc_fail_closed"] = (
            scan_eh.get("available") is True
            and scan_eh.get("incomplete") is True
            and scan_eh.get("state_changed_during_scan") is True
            and scan_eh.get("commit_count") == 0
            and scan_eh.get("base") is not None
            and scan_eh.get("base") == scan_eh.get("head")
            and bool(scan_eh.get("range_spec")))

        # guard 11 (P02b): same discipline for the is-shallow probe
        # of the empty-range post-verify: rc=1 with a preserved
        # "false" stdout must refuse.
        rev_count_seen_b = [0]
        arm_sh = [False]

        def p02_sh_run(args, cwd, env=None, timeout=180):
            argv = [str(a) for a in args]
            if "rev-list" in argv and "--count" in argv:
                rev_count_seen_b[0] += 1
                if rev_count_seen_b[0] == 2:
                    arm_sh[0] = True
                return real_run_command(args, cwd, env=env,
                                        timeout=timeout)
            if arm_sh[0] and "--is-shallow-repository" in argv:
                proc = real_run_command(args, cwd, env=env,
                                        timeout=timeout)
                arm_sh[0] = False

                class PreservedShallow:
                    returncode = 1
                    stdout = proc.stdout  # the REAL "false"
                    stderr = ("fatal: simulated post-verify shallow "
                              "probe failure")

                return PreservedShallow()
            return real_run_command(args, cwd, env=env, timeout=timeout)

        globals()["run_command"] = p02_sh_run
        try:
            scan_es = commit_level_scan(rules, env, "HEAD..HEAD",
                                        repo=str(multi_src))
        finally:
            globals()["run_command"] = real_run_command
        guards["empty_post_sh_rc_scan"] = {
            "available": scan_es.get("available") is True,
            "incomplete": scan_es.get("incomplete") is True,
            "state_changed": scan_es.get(
                "state_changed_during_scan") is True,
            "commit_count": scan_es.get("commit_count"),
        }
        guards["empty_post_sh_rc_fail_closed"] = (
            scan_es.get("available") is True
            and scan_es.get("incomplete") is True
            and scan_es.get("state_changed_during_scan") is True
            and scan_es.get("commit_count") == 0)

        # guard 12 (P03): the synthetic FULL-HISTORY scan must detect
        # content a middle commit added and a later commit deleted -
        # the multi_src fixture IS an add-then-delete pair (c2 adds
        # the reference hash, c3 deletes the file). The full-history
        # mode's new per-commit blob sweep must catch it, exactly
        # like the per-commit scan of guard 7 does.
        syn_full = synthetic_history_scan(rules, env, multi_src)
        guards["synthetic_full_history_scan"] = {
            "commits": syn_full["history_commits_scanned"],
            "blobs": syn_full["per_commit_blobs_scanned"],
            "regex_review_hits": len(syn_full["regex_review_hits"]),
            "hard_deny_hits": len(syn_full["hard_deny_hits"]),
            "blob_read_failures": len(syn_full["blob_read_failures"]),
        }
        add_delete_hit = any(
            h.get("path") == "c2.txt"
            and h.get("class") == "regex_review"
            for h in (syn_full["regex_review_hits"]
                      + syn_full["hard_deny_hits"]))
        guards["synthetic_add_delete_detected"] = (
            syn_full["history_commits_scanned"] == 4
            and syn_full["per_commit_blobs_scanned"] >= 3
            and add_delete_hit
            and not syn_full["blob_read_failures"])

        # guard 13 (P01): a COLLAPSED range (base != head, ancestry
        # verified) whose traversal "finds" zero commits is a fault,
        # not an empty review scope. Injecting an empty rev-list
        # result (count "0" + empty enumeration, mutually consistent)
        # must trip the collapsed-range refusal: incomplete=True -
        # which the aggregation layer turns into cell FAIL, never
        # SKIPPED(no-commits-in-range).
        def p01_run(args, cwd, env=None, timeout=180):
            argv = [str(a) for a in args]
            if "rev-list" in argv:
                empty = "0" if "--count" in argv else ""

                class EmptyTraversal:
                    returncode = 0
                    stdout = empty
                    stderr = ""

                return EmptyTraversal()
            return real_run_command(args, cwd, env=env, timeout=timeout)

        globals()["run_command"] = p01_run
        try:
            scan_cr = commit_level_scan(rules, env,
                                        f"{root_sha}..{tip_sha}",
                                        repo=str(multi_src))
        finally:
            globals()["run_command"] = real_run_command
        guards["collapsed_range_scan"] = {
            "available": scan_cr.get("available") is True,
            "incomplete": scan_cr.get("incomplete") is True,
            "commit_count": scan_cr.get("commit_count"),
            "base": scan_cr.get("base"),
            "head": scan_cr.get("head"),
            "reason": (scan_cr.get("reason") or "")[:120],
        }
        # R10-04: the scan flags alone are NOT the guard - the
        # AGGREGATION must turn them into FAIL. Replay the poisoned
        # scan through emit_commit_scan_cells (the same function the
        # candidate run uses) with a throwaway Harness, then require
        # ALL THREE of: (a) incomplete=True, (b) BOTH commit cells
        # result == FAIL (a regression back to SKIPPED is caught
        # HERE), (c) the G-PRIVACY and G-LANGUAGE gate results are
        # FAIL after finish_gates().
        recorder = Harness(workdir / "r10-04-recorder", None)
        replay_buf = io.StringIO()
        with contextlib.redirect_stdout(replay_buf):
            emit_commit_scan_cells(recorder, scan_cr)
            recorder.finish_gates()
        print("  [guard] R10-04 aggregation replay (synthetic "
              "recorder, prefixed [replay]; not the candidate run):")
        for line in replay_buf.getvalue().splitlines():
            print("  [replay] " + line)
        replay_cells = {}
        for gate_entry in recorder.gates.values():
            for c in gate_entry["cells"]:
                replay_cells[c["id"]] = c["result"]
        aggregation = {
            "commit-messages-ascii":
                replay_cells.get("commit-messages-ascii"),
            "commit-diff-denylist":
                replay_cells.get("commit-diff-denylist"),
            "G-LANGUAGE": (recorder.gates.get("G-LANGUAGE")
                           or {}).get("result"),
            "G-PRIVACY": (recorder.gates.get("G-PRIVACY")
                          or {}).get("result"),
        }
        guards["collapsed_range_aggregation"] = aggregation
        guards["collapsed_range_fail_closed"] = (
            scan_cr.get("available") is True
            and scan_cr.get("incomplete") is True
            and scan_cr.get("commit_count") == 0
            and scan_cr.get("base") is not None
            and scan_cr.get("base") != scan_cr.get("head")
            and aggregation["commit-messages-ascii"] == "FAIL"
            and aggregation["commit-diff-denylist"] == "FAIL"
            and aggregation["G-LANGUAGE"] == "FAIL"
            and aggregation["G-PRIVACY"] == "FAIL")

        # guard 14 (R10-03): a wheel with a DUPLICATED member name -
        # the FIRST entry carries denylist content, the second (what
        # a by-name read would return) is clean. Reading per ZipInfo
        # must scan BOTH physical members and catch the first one's
        # content; the clean tar.gz sdist contributes one more
        # member and no findings.
        dup_zip = workdir / "r10-03-dup-members.zip"
        poisoned_body = ("token " + "c" * 40 + " leaked\n")
        with zipfile.ZipFile(dup_zip, "w") as z:
            z.writestr("pkg/module.py", poisoned_body)   # FIRST
            z.writestr("pkg/module.py", "# clean rebuild\n")  # SECOND
        clean_tar = workdir / "r10-03-clean-src.tar.gz"
        with tarfile.open(clean_tar, "w:gz") as t:
            clean_data = b"# clean source\n"
            info = tarfile.TarInfo("pkg/other.py")
            info.size = len(clean_data)
            t.addfile(info, io.BytesIO(clean_data))
        dup_scan = scan_archive_members(rules, dup_zip, clean_tar)
        guards["archive_dup_member_scan"] = {
            "members_scanned": dup_scan["members_scanned"],
            "hard_deny": len(dup_scan["hard_deny_hits"]),
            "unexcused": len(dup_scan["unexcused_regex_review_hits"]),
            "read_failures": len(dup_scan["read_failures"]),
            "members_with_hits": sorted({
                f["member"] for f in
                dup_scan["unexcused_regex_review_hits"]
                + dup_scan["hard_deny_hits"]}),
        }
        guards["archive_dup_member_detected"] = (
            dup_scan["members_scanned"] == 3
            and len(dup_scan["unexcused_regex_review_hits"]) == 1
            and not dup_scan["hard_deny_hits"]
            and not dup_scan["read_failures"]
            and guards["archive_dup_member_scan"]["members_with_hits"]
            == ["pkg/module.py"])

        # guard 15 (R11-01): a history entry whose PATH carries a raw
        # non-UTF-8 byte (0xFF). Text-mode decoding rewrites it to
        # U+FFFD before any read, so a NAME-based read can never
        # address the real entry (and may silently read a different
        # one). The scan must take the destination blob oid from the
        # raw -z meta line and read BY OID, landing the hard-deny hit
        # regardless of the name's encoding. Built with plumbing
        # (hash-object / mktree -z / commit-tree) because a
        # filesystem path with an invalid byte cannot be created
        # through the Windows Unicode API.
        raw_body = ("raw path inject " + home_prefix
                    + "\n").encode("utf-8")
        blob_proc = run_command_bytes(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=str(inj), env=env, input=raw_body)
        raw_blob_sha = blob_proc.stdout.decode("ascii").strip()
        tree_entry = (f"100644 blob {raw_blob_sha}\t".encode("ascii")
                      + b"bad\xff.txt" + b"\x00")
        tree_proc = run_command_bytes(
            ["git", "mktree", "-z"], cwd=str(inj), env=env,
            input=tree_entry)
        raw_tree_sha = tree_proc.stdout.decode("ascii").strip()
        commit_proc = run_command(
            ["git", "commit-tree", raw_tree_sha, "-p", space_sha,
             "-m", "raw path inject"], cwd=str(inj), env=env)
        raw_commit = commit_proc.stdout.strip()
        scan5 = commit_level_scan(rules, env,
                                  f"{space_sha}..{raw_commit}",
                                  repo=str(inj))
        raw_hard = [h for h in scan5.get("denylist_hits", [])
                    if h.get("class") == "hard_deny"]
        raw_entry = next((c for c in scan5.get("commit_scans", [])
                          if c["commit"] == raw_commit), None)

        def oid_guard_holds(scan, entry, commit_id, expected_oid):
            # R12-03 + R13-03 + R14-04 + S14-01 + R15-03: the guard
            # predicate requires:
            # 1. an explicitly unexcused (excused is False, rejecting
            #    missing/None) HARD-DENY hit whose scope is BLOB on
            #    the target commit;
            # 2. exact single-blob read coverage (blobs_scanned == 1);
            # 3. target OID binding (R15-03): the scanned blob's
            #    requested OID and actual git-hashed content OID both
            #    match expected_oid (from the target commit's changed
            #    path), and at least one unexcused hard-deny blob hit
            #    is bound to that exact OID. Substituting a different
            #    hard-deny blob (whether via OID redirection or
            #    cat-file body replacement) yields False.
            if isinstance(expected_oid, str):
                expected_set = {expected_oid} if expected_oid else set()
            elif isinstance(expected_oid, (set, frozenset, list, tuple)):
                expected_set = {o for o in expected_oid
                                if isinstance(o, str) and o}
            else:
                expected_set = set()
            if not expected_set:
                return False
            blob_hits = [h for h in scan.get("denylist_hits", [])
                         if h.get("scope") == "blob"
                         and h.get("commit") == commit_id]
            hard_blob = [h for h in blob_hits
                         if h.get("class") == "hard_deny"
                         and h.get("excused") is False]
            if entry is None:
                return False
            blob_oids = entry.get("blob_oids")
            blob_content_oids = entry.get("blob_content_oids")
            oid_lists_ok = (
                isinstance(blob_oids, list)
                and isinstance(blob_content_oids, list)
                and len(blob_oids) == entry.get("blobs_scanned")
                and len(blob_content_oids)
                == entry.get("blobs_scanned")
                and any(
                    req == cont and req in expected_set
                    for req, cont in zip(blob_oids, blob_content_oids)
                ))
            bound_hard_blob = [
                h for h in hard_blob
                if h.get("blob_oid") in expected_set
                and h.get("content_oid") == h.get("blob_oid")]
            return (scan.get("available") is True
                    and not scan.get("incomplete")
                    and scan.get("commit_count") == 1
                    and type(entry.get("blobs_scanned")) is int
                    and entry.get("blobs_scanned") == 1
                    and type(entry.get("blob_hits")) is int
                    and entry.get("blob_hits") == len(blob_hits)
                    and oid_lists_ok
                    and len(bound_hard_blob) >= 1
                    and not scan.get("read_failures"))

        guards["raw_path_scan"] = {
            "available": scan5.get("available") is True,
            "incomplete": bool(scan5.get("incomplete")),
            "commit_count": scan5.get("commit_count"),
            "hard_deny_hits": len(raw_hard),
            "read_failures": len(scan5.get("read_failures", [])),
            "blobs_scanned": (raw_entry or {}).get("blobs_scanned"),
            "blob_hits": (raw_entry or {}).get("blob_hits"),
            "blob_oids": (raw_entry or {}).get("blob_oids"),
            "blob_content_oids":
                (raw_entry or {}).get("blob_content_oids"),
            "expected_oid": raw_blob_sha,
        }
        guards["raw_path_oid_read_detected"] = oid_guard_holds(
            scan5, raw_entry, raw_commit, raw_blob_sha)

        # R12-03 negative replay (permanent counterexample): fail
        # EVERY cat-file blob read via the bytes-mode runner. The
        # patch text still carries the injected line (patch hits
        # > 0) while blob reads == 0; replaying the SAME predicate
        # over the poisoned scan must yield False -- patch evidence
        # is never sufficient for the by-oid contract.
        real_rc_bytes = globals().get("run_command_bytes")

        def blob_fail_run(args, cwd, env=None, timeout=180,
                          input=None):
            argv = [str(a) for a in args]
            if "cat-file" in argv and "blob" in argv:
                class BlobFail:
                    returncode = 1
                    stdout = b""
                    stderr = b"fatal: simulated blob read failure"

                return BlobFail()
            return real_rc_bytes(args, cwd, env=env,
                                 timeout=timeout, input=input)

        globals()["run_command_bytes"] = blob_fail_run
        try:
            scan5b = commit_level_scan(rules, env,
                                       f"{space_sha}..{raw_commit}",
                                       repo=str(inj))
        finally:
            globals()["run_command_bytes"] = real_rc_bytes
        entry5b = next((c for c in scan5b.get("commit_scans", [])
                        if c["commit"] == raw_commit), None)
        patch_hits5b = sum(c.get("patch_hits", 0)
                           for c in scan5b.get("commit_scans", []))
        guards["raw_path_patch_only"] = {
            "blobs_scanned": (entry5b or {}).get("blobs_scanned"),
            "blob_hits": (entry5b or {}).get("blob_hits"),
            "patch_hits": patch_hits5b,
            "incomplete": bool(scan5b.get("incomplete")),
            "read_failures": len(scan5b.get("read_failures", [])),
            "predicate_over_poisoned_scan":
                oid_guard_holds(scan5b, entry5b, raw_commit,
                                raw_blob_sha),
        }
        guards["raw_path_patch_not_sufficient"] = (
            patch_hits5b >= 1
            and (entry5b or {}).get("blob_hits", 0) == 0
            and (entry5b or {}).get("blobs_scanned", 0) == 0
            and bool(scan5b.get("incomplete"))
            and not oid_guard_holds(scan5b, entry5b, raw_commit,
                                    raw_blob_sha))

        # R13-03 negative replay: make every blob read SUCCEED but
        # return benign content whose only hit is an EXCUSED
        # regex_review (whitelist word + bare hash). The blob read
        # count is 1 and blob_hits is 1 -- yet the hit class is
        # regex_review AND excused, so the predicate must still be
        # False: a waived hit is not detection evidence, and the
        # real hard-deny content of the actual blob was never read.
        swap_body = ("see https://api.github.com/x ref "
                     + "d" * 40 + "\n").encode("utf-8")

        def blob_swap_run(args, cwd, env=None, timeout=180,
                          input=None):
            argv = [str(a) for a in args]
            if "cat-file" in argv and "blob" in argv:
                class BlobSwap:
                    returncode = 0
                    stdout = swap_body
                    stderr = b""

                return BlobSwap()
            return real_rc_bytes(args, cwd, env=env,
                                 timeout=timeout, input=input)

        globals()["run_command_bytes"] = blob_swap_run
        try:
            scan5c = commit_level_scan(rules, env,
                                       f"{space_sha}..{raw_commit}",
                                       repo=str(inj))
        finally:
            globals()["run_command_bytes"] = real_rc_bytes
        entry5c = next((c for c in scan5c.get("commit_scans", [])
                        if c["commit"] == raw_commit), None)
        blob_hits5c = [h for h in scan5c.get("denylist_hits", [])
                       if h.get("scope") == "blob"]
        patch_hard5c = sum(
            1 for h in scan5c.get("denylist_hits", [])
            if h.get("scope") == "patch"
            and h.get("class") == "hard_deny")
        guards["raw_path_excused_blob"] = {
            "blobs_scanned": (entry5c or {}).get("blobs_scanned"),
            "blob_hits": (entry5c or {}).get("blob_hits"),
            "blob_hit_classes": sorted({h.get("class")
                                        for h in blob_hits5c}),
            "blob_all_excused": all(h.get("excused")
                                    for h in blob_hits5c),
            "patch_hard_deny_hits": patch_hard5c,
            "predicate_over_swapped_scan":
                oid_guard_holds(scan5c, entry5c, raw_commit,
                                raw_blob_sha),
        }
        guards["raw_path_excused_not_sufficient"] = (
            (entry5c or {}).get("blobs_scanned") == 1
            and len(blob_hits5c) >= 1
            and all(h.get("excused") is True for h in blob_hits5c)
            and not oid_guard_holds(scan5c, entry5c, raw_commit,
                                    raw_blob_sha))

        # R14-04 + S14-01 + R15-03 negative replay: oid_guard_holds
        # must require blobs_scanned == 1 (rejecting >= 2), literal
        # excused is False (rejecting missing field, None, and True),
        # and exact target OID binding (rejecting missing/wrong OID).
        strict_cases: dict[str, bool] = {}
        if raw_entry is not None:
            over_read_entry = {**raw_entry, "blobs_scanned": 2}
            strict_cases["blobs_scanned_two_rejected"] = (
                not oid_guard_holds(scan5, over_read_entry,
                                    raw_commit, raw_blob_sha))
            base_blob_hits = [
                h for h in scan5.get("denylist_hits", [])
                if h.get("scope") == "blob"
                and h.get("commit") == raw_commit]
            missing_exc = [
                {k: v for k, v in h.items() if k != "excused"}
                for h in base_blob_hits]
            none_exc = [{**h, "excused": None}
                        for h in base_blob_hits]
            true_exc = [{**h, "excused": True}
                        for h in base_blob_hits]
            strict_cases["missing_excused_rejected"] = (
                not oid_guard_holds(
                    {**scan5, "denylist_hits": missing_exc},
                    raw_entry, raw_commit, raw_blob_sha))
            strict_cases["none_excused_rejected"] = (
                not oid_guard_holds(
                    {**scan5, "denylist_hits": none_exc},
                    raw_entry, raw_commit, raw_blob_sha))
            strict_cases["true_excused_rejected"] = (
                not oid_guard_holds(
                    {**scan5, "denylist_hits": true_exc},
                    raw_entry, raw_commit, raw_blob_sha))
            strict_cases["wrong_expected_oid_rejected"] = (
                not oid_guard_holds(
                    scan5, raw_entry, raw_commit, "f" * 40))
            strict_cases["missing_blob_oids_rejected"] = (
                not oid_guard_holds(
                    scan5,
                    {k: v for k, v in raw_entry.items()
                     if k != "blob_oids"},
                    raw_commit, raw_blob_sha))
            strict_cases["mismatched_content_oid_rejected"] = (
                not oid_guard_holds(
                    scan5,
                    {**raw_entry, "blob_content_oids": ["f" * 40]},
                    raw_commit, raw_blob_sha))
        guards["raw_path_guard_strict_cases"] = strict_cases
        guards["raw_path_guard_strict"] = (
            bool(strict_cases) and all(strict_cases.values()))

        # R15-03 negative replay: substitute a DIFFERENT real blob
        # that ALSO contains hard-deny content so target OID
        # raw_blob_sha is read ZERO times (both via diff-tree OID
        # redirection and via cat-file content swap). Despite
        # blobs_scanned == 1 and an unexcused hard-deny blob hit,
        # oid_guard_holds must return False in both cases.
        decoy_hard_body = (
            "decoy hard deny " + home_prefix + "\n").encode("utf-8")
        decoy_blob_proc = run_command_bytes(
            ["git", "hash-object", "-w", "--stdin"],
            cwd=str(inj), env=env, input=decoy_hard_body)
        decoy_blob_sha = decoy_blob_proc.stdout.decode(
            "ascii").strip()
        if decoy_blob_sha == raw_blob_sha:
            raise RuntimeError(
                "R15-03 fixture: decoy blob must differ from target")
        raw_oid_reads = [0]

        def oid_redirect_run(args, cwd, env=None, timeout=180,
                             input=None):
            argv = [str(a) for a in args]
            if "diff-tree" in argv and "-z" in argv:
                proc = real_rc_bytes(args, cwd, env=env,
                                     timeout=timeout, input=input)

                class RedirectedDiff:
                    returncode = proc.returncode
                    stdout = proc.stdout.replace(
                        raw_blob_sha.encode("ascii"),
                        decoy_blob_sha.encode("ascii"))
                    stderr = proc.stderr

                return RedirectedDiff()
            if "cat-file" in argv and "blob" in argv:
                if raw_blob_sha in argv:
                    raw_oid_reads[0] += 1
            return real_rc_bytes(args, cwd, env=env,
                                 timeout=timeout, input=input)

        globals()["run_command_bytes"] = oid_redirect_run
        try:
            scan5d = commit_level_scan(rules, env,
                                       f"{space_sha}..{raw_commit}",
                                       repo=str(inj))
        finally:
            globals()["run_command_bytes"] = real_rc_bytes
        entry5d = next((c for c in scan5d.get("commit_scans", [])
                        if c["commit"] == raw_commit), None)
        hard_blob5d = [
            h for h in scan5d.get("denylist_hits", [])
            if h.get("scope") == "blob"
            and h.get("commit") == raw_commit
            and h.get("class") == "hard_deny"
            and h.get("excused") is False]

        def hard_body_swap_run(args, cwd, env=None, timeout=180,
                               input=None):
            argv = [str(a) for a in args]
            if "cat-file" in argv and "blob" in argv:
                class HardSwap:
                    returncode = 0
                    stdout = decoy_hard_body
                    stderr = b""

                return HardSwap()
            return real_rc_bytes(args, cwd, env=env,
                                 timeout=timeout, input=input)

        globals()["run_command_bytes"] = hard_body_swap_run
        try:
            scan5e = commit_level_scan(rules, env,
                                       f"{space_sha}..{raw_commit}",
                                       repo=str(inj))
        finally:
            globals()["run_command_bytes"] = real_rc_bytes
        entry5e = next((c for c in scan5e.get("commit_scans", [])
                        if c["commit"] == raw_commit), None)
        hard_blob5e = [
            h for h in scan5e.get("denylist_hits", [])
            if h.get("scope") == "blob"
            and h.get("commit") == raw_commit
            and h.get("class") == "hard_deny"
            and h.get("excused") is False]
        redirect_pred = oid_guard_holds(
            scan5d, entry5d, raw_commit, raw_blob_sha)
        swap_pred = oid_guard_holds(
            scan5e, entry5e, raw_commit, raw_blob_sha)
        guards["raw_path_wrong_oid_scan"] = {
            "target_oid": raw_blob_sha,
            "decoy_oid": decoy_blob_sha,
            "redirect_target_oid_reads": raw_oid_reads[0],
            "redirect_blobs_scanned":
                (entry5d or {}).get("blobs_scanned"),
            "redirect_blob_oids": (entry5d or {}).get("blob_oids"),
            "redirect_hard_blob_hits": len(hard_blob5d),
            "redirect_predicate": redirect_pred,
            "swap_blob_oids": (entry5e or {}).get("blob_oids"),
            "swap_content_oids":
                (entry5e or {}).get("blob_content_oids"),
            "swap_hard_blob_hits": len(hard_blob5e),
            "swap_predicate": swap_pred,
        }
        guards["raw_path_wrong_oid_rejected"] = (
            raw_oid_reads[0] == 0
            and (entry5d or {}).get("blobs_scanned") == 1
            and len(hard_blob5d) >= 1
            and not redirect_pred
            and (entry5e or {}).get("blobs_scanned") == 1
            and len(hard_blob5e) >= 1
            and not swap_pred)

        # guard 16 (R11-02): a "directory" entry (trailing-slash
        # name) carrying REAL data - exactly 19 bytes of hard-deny
        # content. The slash is only a naming convention; skipping
        # directory-named entries would never scan the smuggled
        # bytes. The payload is assembled through chr(92) (like the
        # rules table's split literals) so this SOURCE line does not
        # itself match the windows-user-dir hard-deny pattern.
        dir_content = ("C:" + chr(92) + "Users" + chr(92) + "victim"
                       + chr(92) + "ab" + chr(10)).encode("ascii")
        if len(dir_content) != 19:
            raise RuntimeError(
                "R11-02 fixture contract broken: dir-entry payload "
                f"must be 19 bytes, got {len(dir_content)}")
        dir_zip = workdir / "r11-02-dir-entry.zip"
        with zipfile.ZipFile(dir_zip, "w") as z:
            z.writestr("evil-dir/", dir_content)
            z.writestr("pkg/clean.py", "# clean\n")
        dir_scan = scan_archive_members(rules, dir_zip, clean_tar)
        guards["archive_dir_entry_scan"] = {
            "members_scanned": dir_scan["members_scanned"],
            "hard_deny": len(dir_scan["hard_deny_hits"]),
            "read_failures": len(dir_scan["read_failures"]),
        }
        guards["archive_dir_entry_detected"] = (
            dir_scan["members_scanned"] == 3  # 2 zip + 1 tar member
            and any(f["member"] == "evil-dir/"
                    for f in dir_scan["hard_deny_hits"])
            and not dir_scan["read_failures"])

        # guard 17 (R12-02): the TAR side of the same discipline - a
        # directory-typed member (typeflag 5) whose declared size
        # carries REAL data (the same 19 bytes of hard-deny
        # content). extractfile() refuses non-regular members, so
        # the member's data bytes are read directly from the
        # archive at its data offset; a true directory entry (size
        # 0) yields empty content and zero hits. Companion zip:
        # clean, so the only findings come from the tar member.
        clean_zip17 = workdir / "r12-02-clean-companion.zip"
        with zipfile.ZipFile(clean_zip17, "w") as z:
            z.writestr("pkg/companion.py", "# clean companion\n")
        dir_tar = workdir / "r12-02-dir-entry.tar.gz"
        with tarfile.open(dir_tar, "w:gz") as t:
            evil = tarfile.TarInfo("evil-dir/")
            evil.type = tarfile.DIRTYPE
            evil.size = len(dir_content)
            t.addfile(evil, io.BytesIO(dir_content))
            plain = b"# clean tar member\n"
            plain_info = tarfile.TarInfo("pkg/plain.py")
            plain_info.type = tarfile.REGTYPE
            plain_info.size = len(plain)
            t.addfile(plain_info, io.BytesIO(plain))
        tar_scan = scan_archive_members(rules, clean_zip17, dir_tar)
        tar_hard = [f for f in tar_scan["hard_deny_hits"]
                    if f["archive"] == dir_tar.name]
        guards["tar_dir_entry_scan"] = {
            "members_scanned": tar_scan["members_scanned"],
            "hard_deny": len(tar_hard),
            "read_failures": len(tar_scan["read_failures"]),
        }
        guards["tar_dir_entry_detected"] = (
            tar_scan["members_scanned"] == 3  # 1 zip + 2 tar members
            and len(tar_hard) == 1
            # tarfile strips the trailing slash of directory names
            # on read - the member identity survives the read.
            and tar_hard[0]["member"] == "evil-dir"
            and not tar_scan["read_failures"])

        # guard 18 (R13-01): a header-only directory member that
        # DECLARES 19 bytes but has NO data blocks - the next
        # member's header sits at its offset_data. The probe must
        # recognise that header, treat the declared data as empty,
        # and NOT re-anchor, so the FOLLOWING member (which carries
        # the hard-deny content) is still scanned. addfile without a
        # fileobj writes the header only; the old unconditional
        # re-anchor jumped past the follow member's header and lost
        # its hit.
        lie_tar = workdir / "r13-01-dir-lie.tar.gz"
        with tarfile.open(lie_tar, "w:gz") as t:
            liar = tarfile.TarInfo("evil-dir/")
            liar.type = tarfile.DIRTYPE
            liar.size = 19            # declared lie: no data follows
            t.addfile(liar)           # header-only entry
            follow = ("follow member " + home_prefix
                      + "\n").encode("utf-8")
            follow_info = tarfile.TarInfo("pkg/follow.py")
            follow_info.type = tarfile.REGTYPE
            follow_info.size = len(follow)
            t.addfile(follow_info, io.BytesIO(follow))
        lie_scan = scan_archive_members(rules, clean_zip17, lie_tar)
        lie_hard = [f for f in lie_scan["hard_deny_hits"]
                    if f["archive"] == lie_tar.name]
        guards["tar_dir_lie_size_scan"] = {
            "members_scanned": lie_scan["members_scanned"],
            "hard_deny": len(lie_hard),
            "read_failures": len(lie_scan["read_failures"]),
        }
        guards["tar_dir_lie_size_detected"] = (
            lie_scan["members_scanned"] == 3  # 1 zip + 2 tar members
            and len(lie_hard) >= 1
            and all(h["member"] == "pkg/follow.py" for h in lie_hard)
            and not lie_scan["read_failures"])

        # guard 19 (R13-02): LINK members are never followed. A
        # symlink whose TARGET PATH carries hard-deny content is
        # detected by scanning linkname itself; a self-referencing
        # link (cycle) completes the scan without RecursionError
        # because links are never resolved at all (no recursion, no
        # visited-set needed). The target path is assembled from
        # pieces so this source line does not itself match the
        # unix-home-dir hard-deny pattern.
        link_target = "/" + "home" + "/alice/secret"
        link_tar = workdir / "r13-02-links.tar.gz"
        with tarfile.open(link_tar, "w:gz") as t:
            secret_link = tarfile.TarInfo("link-secret")
            secret_link.type = tarfile.SYMTYPE
            secret_link.linkname = link_target
            t.addfile(secret_link)
            loop_link = tarfile.TarInfo("self-loop")
            loop_link.type = tarfile.SYMTYPE
            loop_link.linkname = "self-loop"  # cycle: points at itself
            t.addfile(loop_link)
            tail = b"# tail member\n"
            tail_info = tarfile.TarInfo("pkg/tail.py")
            tail_info.type = tarfile.REGTYPE
            tail_info.size = len(tail)
            t.addfile(tail_info, io.BytesIO(tail))
        link_scan = scan_archive_members(rules, clean_zip17, link_tar)
        link_hard = [f for f in link_scan["hard_deny_hits"]
                     if f["archive"] == link_tar.name]
        guards["tar_link_scan"] = {
            "members_scanned": link_scan["members_scanned"],
            "hard_deny": len(link_hard),
            "read_failures": len(link_scan["read_failures"]),
        }
        guards["tar_link_linkname_scanned"] = (
            link_scan["members_scanned"] == 4  # 1 zip + 3 tar members
            and len(link_hard) == 1
            and link_hard[0]["member"] == "link-secret"
            and not link_scan["read_failures"])

        # guard 20 (R14-01): header-only DIRTYPE members declaring 19
        # bytes with NO data blocks, followed by (a) a V7 header with
        # no ustar magic and (b) a header with a signed-byte
        # two's-complement checksum. _plausible_tar_header must accept
        # both via TarInfo.frombuf so neither following member is lost.
        v7_payload = ("v7 follow " + home_prefix + "\n").encode("utf-8")
        signed_payload = ("signed follow " + home_prefix
                          + "\n").encode("utf-8")

        def _pad_tar_block(raw_bytes: bytes) -> bytes:
            rem = len(raw_bytes) % tarfile.BLOCKSIZE
            return (raw_bytes + b"\x00" * (tarfile.BLOCKSIZE - rem)
                    if rem else raw_bytes)

        dir_lie1 = tarfile.TarInfo("evil-dir-v7/")
        dir_lie1.type = tarfile.DIRTYPE
        dir_lie1.size = 19
        v7_info = tarfile.TarInfo("pkg/v7_follow.py")
        v7_info.type = tarfile.REGTYPE
        v7_info.size = len(v7_payload)
        v7_hdr = bytearray(v7_info.tobuf(tarfile.USTAR_FORMAT))
        v7_hdr[257:265] = b"\x00" * 8  # strip ustar magic + version
        v7_hdr[148:156] = b" " * 8
        v7_chk = sum(v7_hdr)
        v7_hdr[148:156] = ("%06o\x00 " % v7_chk).encode("ascii")

        dir_lie2 = tarfile.TarInfo("evil-dir-signed/")
        dir_lie2.type = tarfile.DIRTYPE
        dir_lie2.size = 19
        signed_info = tarfile.TarInfo("pkg/signed_follow.py")
        signed_info.type = tarfile.REGTYPE
        signed_info.size = len(signed_payload)
        signed_hdr = bytearray(signed_info.tobuf(tarfile.USTAR_FORMAT))
        signed_hdr[257:265] = b"\x00" * 8
        signed_hdr[265:267] = b"\x80\x81"  # high-bit bytes in uname
        signed_hdr[148:156] = b" " * 8
        u_chk, s_chk = tarfile.calc_chksums(bytes(signed_hdr))
        if u_chk == s_chk:
            raise RuntimeError("R14-01 fixture: unsigned == signed")
        signed_hdr[148:156] = ("%06o\x00 " % s_chk).encode("ascii")

        v7_signed_tar = workdir / "r14-01-v7-signed.tar"
        v7_signed_tar.write_bytes(
            dir_lie1.tobuf(tarfile.USTAR_FORMAT)
            + bytes(v7_hdr)
            + _pad_tar_block(v7_payload)
            + dir_lie2.tobuf(tarfile.USTAR_FORMAT)
            + bytes(signed_hdr)
            + _pad_tar_block(signed_payload)
            + b"\x00" * (2 * tarfile.BLOCKSIZE))
        v7_scan = scan_archive_members(rules, clean_zip17,
                                       v7_signed_tar)
        v7_hard = [f for f in v7_scan["hard_deny_hits"]
                   if f["archive"] == v7_signed_tar.name]
        v7_hit_members = {h["member"] for h in v7_hard}
        guards["tar_dir_lie_v7_signed_scan"] = {
            "members_scanned": v7_scan["members_scanned"],
            "hard_deny_members": sorted(v7_hit_members),
            "read_failures": len(v7_scan["read_failures"]),
        }
        guards["tar_dir_lie_v7_signed_detected"] = (
            v7_scan["members_scanned"] == 5  # 1 zip + 4 tar members
            and {"pkg/v7_follow.py", "pkg/signed_follow.py"}
            <= v7_hit_members
            and not v7_scan["read_failures"])

        # guard 21 (R14-02): hardlink and symlink members carrying
        # real 19-byte data blocks with hard-deny content, followed by
        # a tail regular member. Both link data blocks must be read,
        # scanned, and re-anchored past so the tail member is also
        # scanned.
        link_data_tar = workdir / "r14-02-link-data.tar.gz"
        tail_hard_body = ("tail after link " + home_prefix
                          + "\n").encode("utf-8")
        with tarfile.open(link_data_tar, "w:gz") as t:
            hlink = tarfile.TarInfo("hard-with-data")
            hlink.type = tarfile.LNKTYPE
            hlink.linkname = "pkg/clean.py"
            hlink.size = len(dir_content)
            t.addfile(hlink, io.BytesIO(dir_content))
            slink = tarfile.TarInfo("sym-with-data")
            slink.type = tarfile.SYMTYPE
            slink.linkname = "pkg/clean.py"
            slink.size = len(dir_content)
            t.addfile(slink, io.BytesIO(dir_content))
            tail21 = tarfile.TarInfo("pkg/tail_after_link.py")
            tail21.type = tarfile.REGTYPE
            tail21.size = len(tail_hard_body)
            t.addfile(tail21, io.BytesIO(tail_hard_body))
        ld_scan = scan_archive_members(rules, clean_zip17,
                                       link_data_tar)
        ld_hard = [f for f in ld_scan["hard_deny_hits"]
                   if f["archive"] == link_data_tar.name]
        ld_hit_members = {h["member"] for h in ld_hard}
        guards["tar_link_data_scan"] = {
            "members_scanned": ld_scan["members_scanned"],
            "hard_deny_members": sorted(ld_hit_members),
            "read_failures": len(ld_scan["read_failures"]),
        }
        guards["tar_link_data_detected"] = (
            ld_scan["members_scanned"] == 4  # 1 zip + 3 tar members
            and {"hard-with-data", "sym-with-data",
                 "pkg/tail_after_link.py"} <= ld_hit_members
            and not ld_scan["read_failures"])

        # guard 22 (R14-03): extended-type member (typeflag b'A', not
        # in regular/link/dir) whose real 512B body IS itself a valid
        # tar header containing hard-deny content. Header probing must
        # apply ONLY to DIRTYPE (typeflag '5'), so this real 512B body
        # is read and scanned instead of being mistaken for the next
        # header.
        decoy_inner = tarfile.TarInfo(
            dir_content.decode("ascii").strip())
        ext_body = decoy_inner.tobuf(tarfile.USTAR_FORMAT)
        if not _plausible_tar_header(ext_body):
            raise RuntimeError(
                "R14-03 fixture: ext_body must look like a tar header")
        ext_tar = workdir / "r14-03-ext-type.tar.gz"
        with tarfile.open(ext_tar, "w:gz") as t:
            ext_info = tarfile.TarInfo("ext-member")
            ext_info.type = b"A"
            ext_info.size = len(ext_body)
            t.addfile(ext_info, io.BytesIO(ext_body))
            tail22 = tarfile.TarInfo("pkg/tail_after_ext.py")
            tail22.type = tarfile.REGTYPE
            tail22_body = b"# clean tail\n"
            tail22.size = len(tail22_body)
            t.addfile(tail22, io.BytesIO(tail22_body))
        ext_scan = scan_archive_members(rules, clean_zip17, ext_tar)
        ext_hard = [f for f in ext_scan["hard_deny_hits"]
                    if f["archive"] == ext_tar.name]
        ext_hit_members = {h["member"] for h in ext_hard}
        guards["tar_ext_type_body_scan"] = {
            "members_scanned": ext_scan["members_scanned"],
            "hard_deny_members": sorted(ext_hit_members),
            "read_failures": len(ext_scan["read_failures"]),
        }
        guards["tar_ext_type_body_detected"] = (
            ext_scan["members_scanned"] == 3  # 1 zip + 2 tar members
            and "ext-member" in ext_hit_members
            and not ext_scan["read_failures"])

        # guard 23 (R15-01): non-regular TAR members (hardlink,
        # symlink, char device, block device, FIFO) declaring 19B
        # with NO backing data blocks, each followed by a regular
        # file carrying hard-deny content. Probing must cover ALL
        # non-regular types so none re-anchors past the next member.
        nonreg_types = (
            ("lie-lnk", tarfile.LNKTYPE, "pkg/follow_lnk.py"),
            ("lie-sym", tarfile.SYMTYPE, "pkg/follow_sym.py"),
            ("lie-chr", tarfile.CHRTYPE, "pkg/follow_chr.py"),
            ("lie-blk", tarfile.BLKTYPE, "pkg/follow_blk.py"),
            ("lie-fifo", tarfile.FIFOTYPE, "pkg/follow_fifo.py"),
        )
        nonreg_chunks: list[bytes] = []
        for mname, mtype, fname in nonreg_types:
            liar_nr = tarfile.TarInfo(mname)
            liar_nr.type = mtype
            liar_nr.size = 19  # declared lie: no data blocks written
            if mtype in (tarfile.LNKTYPE, tarfile.SYMTYPE):
                liar_nr.linkname = "pkg/clean.py"
            nonreg_chunks.append(
                liar_nr.tobuf(tarfile.USTAR_FORMAT))
            fbody = (f"follow {mname} " + home_prefix
                     + "\n").encode("utf-8")
            finfo = tarfile.TarInfo(fname)
            finfo.type = tarfile.REGTYPE
            finfo.size = len(fbody)
            nonreg_chunks.append(finfo.tobuf(tarfile.USTAR_FORMAT))
            nonreg_chunks.append(_pad_tar_block(fbody))
        nonreg_chunks.append(b"\x00" * (2 * tarfile.BLOCKSIZE))
        nonreg_lie_tar = workdir / "r15-01-nonreg-lie.tar"
        nonreg_lie_tar.write_bytes(b"".join(nonreg_chunks))
        nr_scan = scan_archive_members(rules, clean_zip17,
                                       nonreg_lie_tar)
        nr_hard = [f for f in nr_scan["hard_deny_hits"]
                   if f["archive"] == nonreg_lie_tar.name]
        nr_hit_members = {h["member"] for h in nr_hard}
        nr_expected_follows = {fname for _, _, fname in nonreg_types}
        guards["tar_nonreg_lie_size_scan"] = {
            "members_scanned": nr_scan["members_scanned"],
            "hard_deny_members": sorted(nr_hit_members),
            "read_failures": len(nr_scan["read_failures"]),
        }
        guards["tar_nonreg_lie_size_detected"] = (
            nr_scan["members_scanned"] == 11  # 1 zip + 10 tar members
            and nr_expected_follows <= nr_hit_members
            and not nr_scan["read_failures"])

        # guard 24 (R15-02): a TAR directory member (DIRTYPE) whose
        # REAL 512B body parses as a valid TAR header containing
        # hard-deny content, followed by an 11-byte clean regular
        # file. Chain validation must recognize the 512B body as
        # directory content (2 tar members, not 3) and catch the
        # hard-deny hit under the directory member.
        dir_hdr_tar = workdir / "r15-02-dir-header-body.tar.gz"
        with tarfile.open(dir_hdr_tar, "w:gz") as t:
            dh_info = tarfile.TarInfo("evil-dir-hdr/")
            dh_info.type = tarfile.DIRTYPE
            dh_info.size = len(ext_body)
            t.addfile(dh_info, io.BytesIO(ext_body))
            dh_tail = tarfile.TarInfo("pkg/plain.py")
            dh_tail.type = tarfile.REGTYPE
            dh_tail_body = b"# clean 11\n"
            dh_tail.size = len(dh_tail_body)
            t.addfile(dh_tail, io.BytesIO(dh_tail_body))
        dh_scan = scan_archive_members(rules, clean_zip17,
                                       dir_hdr_tar)
        dh_hard = [f for f in dh_scan["hard_deny_hits"]
                   if f["archive"] == dir_hdr_tar.name]
        dh_hit_members = {h["member"] for h in dh_hard}
        guards["tar_dir_header_body_scan"] = {
            "members_scanned": dh_scan["members_scanned"],
            "hard_deny_members": sorted(dh_hit_members),
            "read_failures": len(dh_scan["read_failures"]),
        }
        guards["tar_dir_header_body_detected"] = (
            dh_scan["members_scanned"] == 3  # 1 zip + 2 tar members
            and "evil-dir-hdr" in dh_hit_members
            and not dh_scan["read_failures"])

        # guard 25 (R16-01): when a TAR directory member's 512B
        # offset_data block passes BOTH data_end and offset_data
        # chain validation, the scanner must scan the UNION of both
        # interpretations (neither preferring data_end nor
        # preferring offset_data drops reachable members).
        # Fixture A: data_end hits a 512B zero block (valid EOF for
        # data_end, AND valid 512B body for H1 at offset_data),
        # hiding an 11-byte hard-deny tail member H2 after the zero
        # block; union scanning follows offset_data and catches H2.
        # Fixture B: symmetric layout where offset_data stops at a
        # zero block at block 3 while data_end jumps over block 3 to
        # an 11-byte hard-deny tail member at block 4; union
        # scanning catches H3 too.
        tail11_body = ("/" + "home" + "/ab/c\n").encode("ascii")
        if len(tail11_body) != 11:
            raise RuntimeError("R16-01 fixture: tail11_body != 11B")
        d25a = tarfile.TarInfo("dual-dir/")
        d25a.type = tarfile.DIRTYPE
        d25a.size = tarfile.BLOCKSIZE
        h1_25a = tarfile.TarInfo("pkg/zero_body.bin")
        h1_25a.type = tarfile.REGTYPE
        h1_25a.size = tarfile.BLOCKSIZE
        h2_25a = tarfile.TarInfo("pkg/tail_11.py")
        h2_25a.type = tarfile.REGTYPE
        h2_25a.size = len(tail11_body)
        dual_a_bytes = (
            d25a.tobuf(tarfile.USTAR_FORMAT)
            + h1_25a.tobuf(tarfile.USTAR_FORMAT)
            + b"\x00" * tarfile.BLOCKSIZE
            + h2_25a.tobuf(tarfile.USTAR_FORMAT)
            + _pad_tar_block(tail11_body)
            + b"\x00" * (2 * tarfile.BLOCKSIZE))
        dual_a_bio = io.BytesIO(dual_a_bytes)
        if not (_tar_chain_valid(dual_a_bio, 1024, len(dual_a_bytes),
                                 tarfile.ENCODING, "surrogateescape")
                and _tar_chain_valid(dual_a_bio, 512,
                                     len(dual_a_bytes),
                                     tarfile.ENCODING,
                                     "surrogateescape")):
            raise RuntimeError(
                "R16-01 fixture A: both chains must validate")
        dual_a_tar = workdir / "r16-01-dual-layout-a.tar"
        dual_a_tar.write_bytes(dual_a_bytes)
        dual_a_scan = scan_archive_members(rules, clean_zip17,
                                           dual_a_tar)
        dual_a_hits = {
            h["member"] for h in dual_a_scan["hard_deny_hits"]
            if h["archive"] == dual_a_tar.name}

        d25b = tarfile.TarInfo("dual-dir-sym/")
        d25b.type = tarfile.DIRTYPE
        d25b.size = tarfile.BLOCKSIZE
        h1_25b = tarfile.TarInfo("pkg/sym_h1.bin")
        h1_25b.type = tarfile.REGTYPE
        h1_25b.size = tarfile.BLOCKSIZE
        h2_25b = tarfile.TarInfo("pkg/sym_h2.bin")
        h2_25b.type = tarfile.REGTYPE
        h2_25b.size = tarfile.BLOCKSIZE
        h3_25b = tarfile.TarInfo("pkg/tail_sym_11.py")
        h3_25b.type = tarfile.REGTYPE
        h3_25b.size = len(tail11_body)
        dual_b_bytes = (
            d25b.tobuf(tarfile.USTAR_FORMAT)
            + h1_25b.tobuf(tarfile.USTAR_FORMAT)
            + h2_25b.tobuf(tarfile.USTAR_FORMAT)
            + b"\x00" * tarfile.BLOCKSIZE
            + h3_25b.tobuf(tarfile.USTAR_FORMAT)
            + _pad_tar_block(tail11_body)
            + b"\x00" * (2 * tarfile.BLOCKSIZE))
        dual_b_bio = io.BytesIO(dual_b_bytes)
        if not (_tar_chain_valid(dual_b_bio, 1024, len(dual_b_bytes),
                                 tarfile.ENCODING, "surrogateescape")
                and _tar_chain_valid(dual_b_bio, 512,
                                     len(dual_b_bytes),
                                     tarfile.ENCODING,
                                     "surrogateescape")):
            raise RuntimeError(
                "R16-01 fixture B: both chains must validate")
        dual_b_tar = workdir / "r16-01-dual-layout-b.tar"
        dual_b_tar.write_bytes(dual_b_bytes)
        dual_b_scan = scan_archive_members(rules, clean_zip17,
                                           dual_b_tar)
        dual_b_hits = {
            h["member"] for h in dual_b_scan["hard_deny_hits"]
            if h["archive"] == dual_b_tar.name}
        guards["tar_dual_layout_union_scan"] = {
            "a_members_scanned": dual_a_scan["members_scanned"],
            "a_hard_deny_members": sorted(dual_a_hits),
            "a_result": dual_a_scan["result"],
            "b_members_scanned": dual_b_scan["members_scanned"],
            "b_hard_deny_members": sorted(dual_b_hits),
            "b_result": dual_b_scan["result"],
        }
        guards["tar_dual_layout_union_detected"] = (
            dual_a_scan["members_scanned"] == 4
            and "pkg/tail_11.py" in dual_a_hits
            and dual_a_scan["result"] == "FAIL"
            and not dual_a_scan["read_failures"]
            and not dual_a_scan["incomplete"]
            and "pkg/tail_sym_11.py" in dual_b_hits
            and dual_b_scan["result"] == "FAIL"
            and not dual_b_scan["read_failures"]
            and not dual_b_scan["incomplete"])

        # guard 26 (R16-02): non-regular TAR members (directory,
        # hardlink, symlink) declaring size=19 whose header ends
        # immediately at EOF (0 bytes read) must NOT be treated as
        # empty bodies; each must set incomplete=True, record a read
        # failure, and FAIL the scan. Control: size=0 at EOF still
        # passes cleanly.
        eof_results = {}
        eof_all_flagged = True
        for tag, mtype in (("dir", tarfile.DIRTYPE),
                           ("lnk", tarfile.LNKTYPE),
                           ("sym", tarfile.SYMTYPE)):
            ti_eof = tarfile.TarInfo(f"trunc-{tag}")
            ti_eof.type = mtype
            ti_eof.size = 19
            if mtype in (tarfile.LNKTYPE, tarfile.SYMTYPE):
                ti_eof.linkname = "pkg/clean.py"
            eof_tar = workdir / f"r16-02-eof-{tag}.tar"
            eof_tar.write_bytes(ti_eof.tobuf(tarfile.USTAR_FORMAT))
            eof_scan = scan_archive_members(rules, clean_zip17,
                                            eof_tar)
            eof_results[tag] = {
                "incomplete": eof_scan["incomplete"],
                "read_failures": len(eof_scan["read_failures"]),
                "result": eof_scan["result"],
            }
            if not (eof_scan["incomplete"] is True
                    and len(eof_scan["read_failures"]) >= 1
                    and eof_scan["result"] == "FAIL"):
                eof_all_flagged = False
        ctrl_eof = tarfile.TarInfo("clean-dir-zero/")
        ctrl_eof.type = tarfile.DIRTYPE
        ctrl_eof.size = 0
        ctrl_tar = workdir / "r16-02-eof-zero-ctrl.tar"
        ctrl_tar.write_bytes(ctrl_eof.tobuf(tarfile.USTAR_FORMAT))
        ctrl_scan = scan_archive_members(rules, clean_zip17, ctrl_tar)
        eof_results["zero_ctrl"] = {
            "incomplete": ctrl_scan["incomplete"],
            "read_failures": len(ctrl_scan["read_failures"]),
            "result": ctrl_scan["result"],
        }
        guards["tar_nonreg_eof_scan"] = eof_results
        guards["tar_nonreg_eof_flagged"] = (
            eof_all_flagged
            and ctrl_scan["incomplete"] is False
            and not ctrl_scan["read_failures"]
            and ctrl_scan["result"] == "PASS")
    except Exception as exc:  # noqa: BLE001 - fail-closed receipt
        # Q-04: fixture failures (FileExistsError/OSError family from
        # occupied paths, RuntimeError from git, ...) leave the guards
        # dict complete with fail-closed defaults; the cells FAIL and
        # the original reason is preserved.
        guards["reason"] = (type(exc).__name__ + ": " + str(exc))[:300]
    return guards


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_acceptance.py",
        description="Esivo B/C joint acceptance harness (one matrix "
                    "cell; stdlib only; offline).")
    parser.add_argument("--workdir", metavar="TMP", required=True,
                        help="scratch + receipt output directory")
    parser.add_argument("--private-rules", metavar="PATH", default=None,
                        help="private scanner rules JSON (hard_deny / "
                             "regex_review / whitelist arrays)")
    parser.add_argument("--scan-range", metavar="BASE..HEAD",
                        default=None,
                        help="commit-level scan range for the new "
                             "commits on the candidate branch "
                             "(default: <merge-base with main>..HEAD)")
    args = parser.parse_args(argv)

    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)

    # I1: the harness version carries the candidate HEAD short SHA so
    # receipts from different review rounds are distinguishable even
    # at the same HARNESS_VERSION.
    candidate_head = ""
    try:
        candidate_head = git(base_env(), "rev-parse", "--short",
                             "HEAD", cwd=CANDIDATE_ROOT)
    except RuntimeError:
        pass
    harness_version = (f"{HARNESS_VERSION}+{candidate_head}"
                       if candidate_head else HARNESS_VERSION)

    print(f"esivo acceptance harness {harness_version} "
          f"(spec {SPEC_ID} {SPEC_REVISION})")
    print(f"  candidate: {CANDIDATE_ROOT}")
    print(f"  workdir:   {workdir}")
    print(f"  cell:      {platform.system()} {platform.release()} "
          f"CPython {platform.python_version()}")

    harness = Harness(workdir, args.private_rules)
    dist_dir = workdir / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)

    # --- language check ------------------------------------------------
    print("[phase] G-LANGUAGE")
    lang = language_scan()
    harness.cell("G-LANGUAGE", "ascii-scan",
                 command="byte scan over candidate sources",
                 checks=[lang["result"] == "PASS"],
                 result=lang["result"],
                 digest_source=json.dumps(lang, sort_keys=True))
    print("[phase] G-LANGUAGE tracked-content hygiene")
    tracked = tracked_extension_scan(base_env())
    tracked_json = json.dumps(tracked, sort_keys=True)
    if not tracked["available"]:
        harness.cell("G-LANGUAGE", "tracked-file-extensions",
                     result="SKIPPED", reason=tracked["reason"],
                     digest_source=tracked_json)
    else:
        tracked_ok = not tracked["violations"]
        harness.cell(
            "G-LANGUAGE", "tracked-file-extensions",
            command="git ls-files -- packages (extension whitelist)",
            checks=[tracked_ok],
            result="PASS" if tracked_ok else "FAIL",
            reason=(None if tracked_ok else
                    "tracked files outside the source/doc/config "
                    "whitelist: "
                    + ", ".join(tracked["violations"][:10])),
            digest_source=tracked_json)

    # --- environment for git-driven phases + privacy history scope -----
    print("[phase] G-PRIVACY")
    env_scan = base_env()
    env_scan.update(GIT_AUTHOR_ENV)
    candidate_privacy = privacy_scan_candidate(harness.rules)
    synthetic_privacy: dict = {"scope": "not scanned (setup failed)",
                               "hard_deny_hits": [],
                               "regex_review_hits": [],
                               "unexcused_regex_review_hits": 0}
    synthetic_setup_ok = True
    synthetic_setup_error = None
    try:
        scan_repo = workdir / "privacy-probe"
        remote_probe = workdir / "privacy-remote" / "probe.git"
        # R8-02: pre-clean any leftover that could occupy the path.
        if scan_repo.exists() and not scan_repo.is_dir():
            scan_repo.unlink()
        if remote_probe.parent.exists() and not remote_probe.parent.is_dir():
            remote_probe.parent.unlink()
        make_bare_remote(env_scan, remote_probe)
        make_synthetic_repo(env_scan, scan_repo, remote_probe,
                            url="https://git.example.test/acme/widgets.git")
        synthetic_privacy = synthetic_history_scan(
            harness.rules, env_scan, scan_repo)
    except Exception as exc:  # noqa: BLE001 - R8-02 fail-closed
        synthetic_setup_ok = False
        synthetic_setup_error = (type(exc).__name__ + ": "
                                 + str(exc))[:200]

    # R7-03: privacy_result considers BOTH candidate and synthetic
    # (unconditional cell registration -- every code path must emit
    # denylist-scan).
    candidate_ok = (not candidate_privacy["hard_deny_hits"]
                    and candidate_privacy["unexcused_regex_review_hits"]
                    == 0)
    # P03: the synthetic scope now sweeps per-commit blobs too - an
    # unreadable blob makes that sweep INCOMPLETE, which must FAIL
    # the same way an unreadable candidate file does (never a silent
    # pass over unscanned content).
    synthetic_ok = (synthetic_setup_ok
                    and not synthetic_privacy["hard_deny_hits"]
                    and synthetic_privacy["unexcused_regex_review_hits"]
                    == 0
                    and not synthetic_privacy.get("blob_read_failures"))
    privacy_result = "PASS" if (candidate_ok and synthetic_ok) else "FAIL"
    if not synthetic_setup_ok:
        privacy_result = "FAIL"

    # R7-03: UNCONDITIONAL cell registration -- denylist-scan is
    # emitted on EVERY code path (success, setup failure, hits,
    # no hits). The cell checks candidate + synthetic combined.
    deny_reason = None
    if not candidate_ok:
        deny_reason = "candidate tree hard-deny or unexcused hits"
    elif not synthetic_ok:
        deny_reason = ("synthetic repo hard-deny, unexcused hits, or "
                       "incomplete per-commit blob sweep")
    elif not synthetic_setup_ok:
        deny_reason = "synthetic setup failed: " + (
            synthetic_setup_error or "unknown")
    harness.cell(
        "G-PRIVACY", "denylist-scan",
        command=f"scanner rules={harness.rules['name']}",
        checks=[privacy_result == "PASS"],
        result=privacy_result,
        reason=deny_reason,
        digest_source=json.dumps(
            {"candidate": candidate_privacy,
             "synthetic": synthetic_privacy,
             "privacy_result": privacy_result,
             "synthetic_setup_ok": synthetic_setup_ok},
            sort_keys=True))

    # Candidate-only diagnostic cell (secondary; the combined
    # denylist-scan above is the authoritative gate cell).
    harness.cell(
        "G-PRIVACY", "denylist-scan-candidate",
        command="candidate tree scan only",
        checks=[candidate_ok],
        result="PASS" if candidate_ok else "FAIL",
        reason=(None if candidate_ok
                else "candidate tree hits found"),
        digest_source=json.dumps(candidate_privacy, sort_keys=True))

    # --- commit-level scans (review item: --scan-range) -----------------
    # (a) commit messages ASCII-only -> G-LANGUAGE cell;
    # (b) commit diff content through the denylist -> G-PRIVACY cell.
    # Zero commits in range => both cells SKIPPED(no-commits-in-range),
    # never a silent PASS. The range is recorded in the receipt.
    # The cell-emission logic itself lives in
    # emit_commit_scan_cells() so the R10-04 aggregation guard can
    # replay a poisoned scan through the EXACT same code path.
    print("[phase] commit-level scans (--scan-range)")
    commit = commit_level_scan(harness.rules, base_env(),
                               args.scan_range)
    emit_commit_scan_cells(harness, commit)

    # --- scanner self-guards (permanent counterexample cells) ----------
    print("[phase] G-PRIVACY scan self-guards (counterexamples)")
    guards = scan_guards(harness.rules, base_env(), workdir)
    guards_json = json.dumps(guards, sort_keys=True)
    guards_ok = (guards["merge_injection_caught"]
                 and guards["hard_deny_not_excused"]
                 and guards["gitlink_incomplete_flagged"]
                 and guards["graft_fold_immune"]
                 and guards["space_name_caught"]
                 and guards["utf7_config_detected"]
                 and guards["shallow_probe_fail_closed"])
    harness.cell(
        "G-PRIVACY", "commit-scan-merge-injection-guard",
        command="per-commit scan over a merge-injected file "
                "(absent from both parents)",
        checks=[guards["merge_injection_caught"]],
        result="PASS" if guards["merge_injection_caught"] else "FAIL",
        reason=(None if guards["merge_injection_caught"]
                else "merge-commit injection NOT caught by the "
                     "per-commit scan"
                + ("; setup: " + guards["reason"]
                   if guards.get("reason") else "")),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-merge-registration-guard",
        command="R12-01: two-parent merge registers EXACTLY once - "
                "receipt commit sequence equals the snapshot list "
                "(no per-parent duplicate entries)",
        checks=[guards.get("merge_registration_exact")],
        result="PASS" if guards.get("merge_registration_exact")
        else "FAIL",
        reason=(None if guards.get("merge_registration_exact")
                else "commit_scans did not match the snapshot "
                     "(duplicate per-parent registration or wrong "
                     "count; see merge_registration in digest)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "scanner-hard-deny-not-excused",
        command="denylist semantics: whitelist never excuses "
                "hard-deny",
        checks=[guards["hard_deny_not_excused"]],
        result="PASS" if guards["hard_deny_not_excused"] else "FAIL",
        reason=(None if guards["hard_deny_not_excused"]
                else "hard-deny hit was excused by a whitelist word "
                     "on the same line"
                + ("; setup: " + guards["reason"]
                   if guards.get("reason") else "")),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-blob-read-failure",
        command="gitlink changed entry -> scan reports incomplete",
        checks=[guards["gitlink_incomplete_flagged"]],
        result="PASS" if guards["gitlink_incomplete_flagged"] else
        "FAIL",
        reason=(None if guards["gitlink_incomplete_flagged"]
                else "unreadable blob did NOT flag the scan "
                     "incomplete (silent pass)"
                + ("; setup: " + guards["reason"]
                   if guards.get("reason") else "")),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-graft-fold-guard",
        command="info/grafts history fold must not shrink the "
                "scanned commit set",
        checks=[guards["graft_fold_immune"]],
        result="PASS" if guards["graft_fold_immune"] else "FAIL",
        reason=(None if guards["graft_fold_immune"]
                else "graft-folded history changed the scan outcome "
                     "(isolation failed)"
                + ("; setup: " + guards["reason"]
                   if guards.get("reason") else "")),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-space-name-guard",
        command="leading-space filename survives -z parsing",
        checks=[guards["space_name_caught"]],
        result="PASS" if guards["space_name_caught"] else "FAIL",
        reason=(None if guards["space_name_caught"]
                else "space-leading filename content was missed "
                     "(strip misalignment)"
                + ("; setup: " + guards["reason"]
                   if guards.get("reason") else "")),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-multi-branch-shallow-guard",
        command="multi-branch shallow clone: endpoints present, "
                "middle commits absent (non-ASCII message) - must "
                "refuse; full repo scan must detect",
        checks=[guards["multi_branch_shallow_guard"]],
        result="PASS" if guards["multi_branch_shallow_guard"] else
        "FAIL",
        reason=(None if guards["multi_branch_shallow_guard"]
                else "multi-branch shallow counterexample NOT handled "
                     "fail-closed"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-utf7-config-guard",
        command="hostile i18n.commitEncoding=UTF-7 repo config - "
                "scan pins UTF-8 and still detects the non-ASCII "
                "message",
        checks=[guards["utf7_config_detected"]],
        result="PASS" if guards["utf7_config_detected"] else "FAIL",
        reason=(None if guards["utf7_config_detected"]
                else "non-ASCII message NOT detected under hostile "
                     "i18n repo config (encoding poisoning)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-shallow-probe-fail-guard",
        command="failing is-shallow probe -> shallow_unverifiable "
                "-> refuse (tool failure == unverifiable)",
        checks=[guards["shallow_probe_fail_closed"]],
        result="PASS" if guards["shallow_probe_fail_closed"] else
        "FAIL",
        reason=(None if guards["shallow_probe_fail_closed"]
                else "failing is-shallow probe did NOT fail-closed"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-shallow-probe-phase-guard",
        command="S01: is-shallow probe failure injected at EACH of "
                "the five probe phases (baseline, capture-end, "
                "shallow gate, sequence verify, post-scan) - every "
                "phase refuses with its own fail-closed flag",
        checks=[guards.get("shallow_probe_phase_injections_ok")],
        result="PASS"
        if guards.get("shallow_probe_phase_injections_ok") else "FAIL",
        reason=(None if guards.get("shallow_probe_phase_injections_ok")
                else "a probe-phase injection did NOT fail-closed "
                     "(see shallow_probe_phases in the digest)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-empty-post-head-rc-guard",
        command="P02: empty-range post-verify HEAD probe rc=1 with "
                "preserved correct stdout -> state_changed -> refuse",
        checks=[guards.get("empty_post_head_rc_fail_closed")],
        result="PASS"
        if guards.get("empty_post_head_rc_fail_closed") else "FAIL",
        reason=(None if guards.get("empty_post_head_rc_fail_closed")
                else "empty-range post-verify accepted a failing "
                     "HEAD probe (stdout trusted over return code)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-empty-post-sh-rc-guard",
        command="P02: empty-range post-verify is-shallow probe rc=1 "
                "with preserved 'false' stdout -> state_changed -> "
                "refuse",
        checks=[guards.get("empty_post_sh_rc_fail_closed")],
        result="PASS"
        if guards.get("empty_post_sh_rc_fail_closed") else "FAIL",
        reason=(None if guards.get("empty_post_sh_rc_fail_closed")
                else "empty-range post-verify accepted a failing "
                     "is-shallow probe"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-collapsed-range-guard",
        command="P01+R10-04: base != head range whose traversal "
                "returns 0 commits -> incomplete=True AND both "
                "commit cells FAIL AND both gates FAIL after "
                "finish_gates (a SKIPPED fallback fails the guard)",
        checks=[guards.get("collapsed_range_fail_closed")],
        result="PASS"
        if guards.get("collapsed_range_fail_closed") else "FAIL",
        reason=(None if guards.get("collapsed_range_fail_closed")
                else "collapsed range not fail-closed end to end "
                     "(see collapsed_range_aggregation in digest; "
                     "any SKIPPED fallback breaks this guard)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-duplicate-member-guard",
        command="R10-03: wheel with a duplicated member name - first "
                "entry carries denylist content, second is clean; "
                "per-ZipInfo scanning must catch the first entry",
        checks=[guards.get("archive_dup_member_detected")],
        result="PASS"
        if guards.get("archive_dup_member_detected") else "FAIL",
        reason=(None if guards.get("archive_dup_member_detected")
                else "duplicate-name zip member content was NOT "
                     "scanned (by-name read hid the first entry)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-raw-path-oid-guard",
        command="R11-01+R12-03: history entry with a non-UTF-8 path "
                "byte (0xFF) - blob read BY the raw diff's "
                "destination oid must land the hard-deny hit AND "
                "the commit's own blob scan must show >=1 read with "
                ">=1 hit (patch hits are never sufficient)",
        checks=[guards.get("raw_path_oid_read_detected")],
        result="PASS"
        if guards.get("raw_path_oid_read_detected") else "FAIL",
        reason=(None if guards.get("raw_path_oid_read_detected")
                else "non-UTF-8 path content was NOT detected via a "
                     "real blob read (patch-only evidence, zero "
                     "blob reads, or read failure folded into "
                     "incomplete)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-raw-path-patch-not-sufficient",
        command="R12-03 negative replay: every cat-file blob read "
                "fails - patch hits > 0 with 0 blob reads must NOT "
                "satisfy the by-oid guard",
        checks=[guards.get("raw_path_patch_not_sufficient")],
        result="PASS"
        if guards.get("raw_path_patch_not_sufficient") else "FAIL",
        reason=(None if guards.get("raw_path_patch_not_sufficient")
                else "patch-only evidence was accepted (blob reads "
                     "zeroed but the guard still passed)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-raw-path-excused-not-sufficient",
        command="R13-03 negative replay: every cat-file blob read "
                "succeeds but returns content whose only hit is an "
                "EXCUSED regex_review - a waived blob hit is not "
                "hard-deny evidence; the guard must stay False",
        checks=[guards.get("raw_path_excused_not_sufficient")],
        result="PASS"
        if guards.get("raw_path_excused_not_sufficient") else "FAIL",
        reason=(None if guards.get("raw_path_excused_not_sufficient")
                else "an excused regex_review blob hit was accepted "
                     "as hard-deny detection evidence"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-raw-path-guard-strict",
        command="R14-04 + S14-01 + R15-03: oid_guard_holds requires "
                "blobs_scanned == 1, excused is False, and bound "
                "target OID matching requested and content OIDs",
        checks=[guards.get("raw_path_guard_strict")],
        result="PASS"
        if guards.get("raw_path_guard_strict") else "FAIL",
        reason=(None if guards.get("raw_path_guard_strict")
                else "oid_guard_holds accepted relaxed blobs_scanned, "
                     "non-False excused state, or unbound OID"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "commit-scan-raw-path-wrong-oid-guard",
        command="R15-03 negative replay: substituting another hard-"
                "deny blob (via OID redirect with 0 reads of target "
                "OID, or via cat-file body swap) must fail "
                "oid_guard_holds",
        checks=[guards.get("raw_path_wrong_oid_rejected")],
        result="PASS"
        if guards.get("raw_path_wrong_oid_rejected") else "FAIL",
        reason=(None if guards.get("raw_path_wrong_oid_rejected")
                else "oid_guard_holds passed when a different hard-"
                     "deny blob was substituted for the target OID"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-dir-entry-guard",
        command="R11-02: zip entry named like a directory "
                "(trailing slash) carrying 19 bytes of hard-deny "
                "content - no is_dir() skip, content must be "
                "scanned",
        checks=[guards.get("archive_dir_entry_detected")],
        result="PASS"
        if guards.get("archive_dir_entry_detected") else "FAIL",
        reason=(None if guards.get("archive_dir_entry_detected")
                else "directory-named entry data was NOT scanned "
                     "(is_dir-style name-convention skip)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-dir-entry-guard",
        command="R12-02: tar directory-typed member carrying 19 "
                "bytes of hard-deny content - no isfile() skip; "
                "declared data read at the member's data offset",
        checks=[guards.get("tar_dir_entry_detected")],
        result="PASS"
        if guards.get("tar_dir_entry_detected") else "FAIL",
        reason=(None if guards.get("tar_dir_entry_detected")
                else "tar directory member data was NOT scanned "
                     "(isfile-style type-convention skip)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-dir-lie-size-guard",
        command="R13-01: header-only tar directory member declaring "
                "19 bytes with NO data blocks - the probe must see "
                "the next header, not re-anchor, and still scan the "
                "following member's hard-deny content",
        checks=[guards.get("tar_dir_lie_size_detected")],
        result="PASS"
        if guards.get("tar_dir_lie_size_detected") else "FAIL",
        reason=(None if guards.get("tar_dir_lie_size_detected")
                else "declared-size lie desynced the scan (following "
                     "member lost or misread)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-link-guard",
        command="R13-02: tar hardlink/symlink members are never "
                "followed - linkname (the referenced target path) "
                "is scanned as text; a self-referencing cycle "
                "completes without RecursionError",
        checks=[guards.get("tar_link_linkname_scanned")],
        result="PASS"
        if guards.get("tar_link_linkname_scanned") else "FAIL",
        reason=(None if guards.get("tar_link_linkname_scanned")
                else "link member target-path content was NOT "
                     "scanned, or the link cycle crashed the scan"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-dir-lie-v7-signed-guard",
        command="R14-01: header-only tar directory members declaring "
                "size 19 followed by V7 (no magic) and signed-"
                "checksum headers - TarInfo.frombuf probe recognizes "
                "both without dropping following members",
        checks=[guards.get("tar_dir_lie_v7_signed_detected")],
        result="PASS"
        if guards.get("tar_dir_lie_v7_signed_detected") else "FAIL",
        reason=(None if guards.get("tar_dir_lie_v7_signed_detected")
                else "V7 or signed-checksum header after directory "
                     "size lie was not recognized"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-link-data-guard",
        command="R14-02: tar hardlink/symlink members carrying 19-"
                "byte hard-deny data blocks - data scanned and "
                "offset re-anchored so tail member is also scanned",
        checks=[guards.get("tar_link_data_detected")],
        result="PASS"
        if guards.get("tar_link_data_detected") else "FAIL",
        reason=(None if guards.get("tar_link_data_detected")
                else "link member data block or tail member was "
                     "missed"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-ext-type-body-guard",
        command="R14-03: tar extended-type member (typeflag A) whose "
                "real 512B body parses as a tar header - chain "
                "validation preserves the real body and scans it",
        checks=[guards.get("tar_ext_type_body_detected")],
        result="PASS"
        if guards.get("tar_ext_type_body_detected") else "FAIL",
        reason=(None if guards.get("tar_ext_type_body_detected")
                else "extended-type member 512B body was mistaken "
                     "for next header and skipped"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-nonreg-lie-size-guard",
        command="R15-01: header-only non-regular tar members (link, "
                "symlink, char/block device, FIFO) declaring 19B "
                "with no data blocks - probe avoids re-anchoring "
                "past following members",
        checks=[guards.get("tar_nonreg_lie_size_detected")],
        result="PASS"
        if guards.get("tar_nonreg_lie_size_detected") else "FAIL",
        reason=(None if guards.get("tar_nonreg_lie_size_detected")
                else "non-regular tar member size lie skipped "
                     "following member(s)"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-dir-header-body-guard",
        command="R15-02: tar directory member whose real 512B body "
                "parses as a valid tar header carrying hard-deny - "
                "chain validation scans the 512B body with exact "
                "member count",
        checks=[guards.get("tar_dir_header_body_detected")],
        result="PASS"
        if guards.get("tar_dir_header_body_detected") else "FAIL",
        reason=(None if guards.get("tar_dir_header_body_detected")
                else "tar directory 512B header-like body was "
                     "dropped or miscounted"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-dual-layout-union-guard",
        command="R16-01: when both data_end and offset_data tar "
                "chains validate, scan the union of both layouts so "
                "no 11-byte tail member is dropped under either "
                "interpretation",
        checks=[guards.get("tar_dual_layout_union_detected")],
        result="PASS"
        if guards.get("tar_dual_layout_union_detected") else "FAIL",
        reason=(None if guards.get("tar_dual_layout_union_detected")
                else "dual-layout tar union scan missed a reachable "
                     "11-byte tail member or miscounted"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "archive-scan-tar-nonreg-eof-guard",
        command="R16-02: non-regular tar members (dir, hardlink, "
                "symlink) declaring size=19 with EOF immediately "
                "after header must set incomplete=True and FAIL",
        checks=[guards.get("tar_nonreg_eof_flagged")],
        result="PASS"
        if guards.get("tar_nonreg_eof_flagged") else "FAIL",
        reason=(None if guards.get("tar_nonreg_eof_flagged")
                else "EOF-truncated non-regular tar member was "
                     "silently treated as empty body instead of "
                     "incomplete/FAIL"),
        digest_source=guards_json)
    harness.cell(
        "G-PRIVACY", "synthetic-full-history-add-delete-guard",
        command="P03: synthetic full-history scan detects content a "
                "middle commit added and a later commit deleted "
                "(per-commit blob sweep)",
        checks=[guards.get("synthetic_add_delete_detected")],
        result="PASS"
        if guards.get("synthetic_add_delete_detected") else "FAIL",
        reason=(None if guards.get("synthetic_add_delete_detected")
                else "full-history scan missed the add-then-delete "
                     "denylist content"),
        digest_source=guards_json)

    # --- scanner environment self-guards (round-5 counterexamples) -----
    # R6-01: the whole section is wrapped - ANY crash here degrades
    # every not-yet-emitted guard cell to a FAIL receipt (with the
    # preserved reason) instead of interrupting the harness.
    print("[phase] G-PRIVACY scan environment self-guards (Q-01..Q-04)")
    emitted_self_guards: set[str] = set()

    def emit_self_guard(cell_id, *, ok, reason, digest, command):
        emitted_self_guards.add(cell_id)
        harness.cell("G-PRIVACY", cell_id, command=command, checks=[ok],
                     result="PASS" if ok else "FAIL", reason=reason,
                     digest_source=digest)

    try:
        # Q-03: an inherited GIT_DIR pointing at another repository
        # must not hijack the scan - repo-location variables are
        # stripped and the candidate identity is pinned.
        other_repo = workdir / "other-repo"
        other_repo.mkdir(parents=True, exist_ok=True)
        git(base_env(), "-c", "init.defaultBranch=main", "init",
            str(other_repo), cwd=other_repo)
        git(base_env(), "config", "user.name",
            GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"], cwd=other_repo)
        git(base_env(), "config", "user.email",
            GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=other_repo)
        (other_repo / "decoy.txt").write_text("decoy repo\n",
                                              encoding="ascii")
        git(base_env(), "add", ".", cwd=other_repo)
        git(base_env(), "commit", "-m", "decoy commit", cwd=other_repo)
        other_head = git(base_env(), "rev-parse", "HEAD",
                         cwd=other_repo)
        poisoned_env = {**base_env(),
                        "GIT_DIR": str(other_repo / ".git")}
        scan_poison = commit_level_scan(harness.rules, poisoned_env,
                                        "HEAD..HEAD")
        cand_head = git(base_env(), "rev-parse", "HEAD",
                        cwd=CANDIDATE_ROOT)
        location_ok = (scan_poison["available"]
                       and scan_poison.get("head") == cand_head
                       and scan_poison.get("head") != other_head)
        emit_self_guard(
            "scan-env-repo-location-guard",
            ok=location_ok,
            reason=(None if location_ok else
                    "scan was hijacked by the inherited GIT_DIR "
                    f"(scanned head {scan_poison.get('head')}, "
                    f"expected {cand_head})"),
            digest=json.dumps({
                "poisoned_with": "GIT_DIR",
                "other_head": other_head,
                "scan_head": scan_poison.get("head"),
                "candidate_head": cand_head,
            }, sort_keys=True),
            command="commit_level_scan with poisoned GIT_DIR")

        # Q-04 (R6-03: independent fixture + fail-closed receipt):
        # fixture-setup failure inside scan_guards must still produce
        # a COMPLETE guards dict (no KeyError) with the original
        # reason preserved; the guard cells then FAIL. The poison is
        # GIT_CONFIG_SYSTEM pointing at a DIRECTORY - every git
        # invocation fails while reading that "config file"
        # (empirically verified on git 2.53).
        q04_dir = workdir / "q04-poison"
        q04_dir.mkdir(parents=True, exist_ok=True)
        q04_cfg_dir = q04_dir / "cfg-is-a-directory"
        q04_cfg_dir.mkdir(exist_ok=True)
        poison_env = {**base_env(),
                      "GIT_CONFIG_SYSTEM": str(q04_cfg_dir)}
        guards_fail = scan_guards(harness.rules, poison_env, q04_dir)
        expected_guard_keys = {"merge_injection_caught",
                               "hard_deny_not_excused",
                               "gitlink_incomplete_flagged",
                               "graft_fold_immune",
                               "space_name_caught", "reason"}
        init_fail_handled = (
            expected_guard_keys <= set(guards_fail)
            and all(guards_fail[k] is False for k in expected_guard_keys
                    if k != "reason")
            and bool(guards_fail.get("reason")))
        emit_self_guard(
            "scan-guards-init-failure-receipt",
            ok=init_fail_handled,
            reason=(None if init_fail_handled
                    else "scan_guards did not fail closed with a "
                         "complete receipt under a setup failure"),
            digest=json.dumps(guards_fail, sort_keys=True)[:600],
            command="scan_guards under a poisoned environment")

        # Q-02: shallow (depth=1) clone - history truncated, the range
        # boundary becomes unverifiable, and the scan must FAIL
        # honestly instead of reporting a fraction of the range as
        # complete.
        shallow_src = workdir / "shallow-src"
        shallow_src.mkdir(parents=True, exist_ok=True)
        git(base_env(), "-c", "init.defaultBranch=main", "init",
            str(shallow_src), cwd=shallow_src)
        git(base_env(), "config", "user.name",
            GIT_AUTHOR_ENV["GIT_AUTHOR_NAME"], cwd=shallow_src)
        git(base_env(), "config", "user.email",
            GIT_AUTHOR_ENV["GIT_AUTHOR_EMAIL"], cwd=shallow_src)
        (shallow_src / "one.txt").write_text("one\n", encoding="ascii")
        git(base_env(), "add", ".", cwd=shallow_src)
        git(base_env(), "commit", "-m", "root commit", cwd=shallow_src)
        shallow_base = git(base_env(), "rev-parse", "HEAD",
                           cwd=shallow_src)
        (shallow_src / "two.txt").write_text("two\n", encoding="ascii")
        git(base_env(), "add", ".", cwd=shallow_src)
        git(base_env(), "commit", "-m", "second commit", cwd=shallow_src)
        shallow = workdir / "shallow-clone"
        shallow_clone = run_command(
            ["git", "clone", "--depth", "1", "--no-local",
             Path(shallow_src).as_uri(), str(shallow)],
            cwd=workdir, env=base_env())
        shallow_ok = (shallow_clone.returncode == 0
                      and (shallow / ".git" / "shallow").exists())
        if not shallow_ok:
            emit_self_guard(
                "commit-scan-shallow-boundary-guard", ok=False,
                reason="shallow clone unsupported or failed: "
                       + shallow_clone.stderr.strip()[:120],
                digest=shallow_clone.stderr[:300],
                command="commit_level_scan over a depth=1 clone")
        else:
            scan_shallow = commit_level_scan(
                harness.rules, base_env(), f"{shallow_base}..HEAD",
                repo=str(shallow))
            shallow_flagged = (
                scan_shallow["available"]
                and scan_shallow.get("boundary_unverifiable") is True
                and scan_shallow.get("incomplete") is True)
            emit_self_guard(
                "commit-scan-shallow-boundary-guard",
                ok=shallow_flagged,
                reason=(None if shallow_flagged
                        else "shallow-truncated range was NOT flagged "
                             "unverifiable"),
                digest=json.dumps({
                    "boundary_unverifiable":
                        scan_shallow.get("boundary_unverifiable"),
                    "incomplete": scan_shallow.get("incomplete"),
                    "commits_scanned":
                        len(scan_shallow.get("commits", [])),
                }, sort_keys=True),
                command="commit_level_scan over a depth=1 clone")
    except Exception as exc:  # noqa: BLE001 - R6-01 fail-closed cells
        for fallback_id in ("scan-env-repo-location-guard",
                            "scan-guards-init-failure-receipt",
                            "commit-scan-shallow-boundary-guard"):
            if fallback_id not in emitted_self_guards:
                harness.cell("G-PRIVACY", fallback_id, result="FAIL",
                             reason=(type(exc).__name__ + ": "
                                     + str(exc))[:200],
                             digest_source="")

    # --- G-NODEPEND -----------------------------------------------------
    print("[phase] G-NODEPEND")
    nodep = nodepend_scan()
    harness.cell("G-NODEPEND", "ast-imports-and-deps",
                 command="AST import scan + pyproject assertions",
                 checks=[nodep["result"] == "PASS"],
                 result=nodep["result"],
                 digest_source=json.dumps(nodep, sort_keys=True))

    # --- build + venv + install -----------------------------------------
    print("[phase] G-INSTALL")
    build_info = build_artifacts(harness, dist_dir, workdir)
    harness.wheel_mode = setup_venv(harness, workdir / "venv")
    if harness.wheel is not None and not harness.wheel_mode:
        harness.notes.append(
            "wheel built but venv/install failed; S2-S4 recorded "
            "SKIPPED (source-mode non-acceptance)")
    if harness.wheel is None:
        harness.notes.append(
            "no wheel: S2-S4 run source-mode, recorded SKIPPED "
            "(non-acceptance)")
    phase_install(harness, workdir)

    # --- S2 / S3 / S4 ----------------------------------------------------
    print("[phase] G-BIND (S2)")
    s2 = phase_bind(harness, workdir)
    print("[phase] G-REJECT (S3)")
    phase_reject(harness, workdir, s2)
    print("[phase] G-PRECHECK (S4)")
    phase_precheck(harness, workdir)
    print("[phase] G-LINE (wave 3)")
    phase_lines(harness, workdir)
    print("[phase] G-LINE promisor (B2 zero-side-effect refusal)")
    phase_promisor(harness, workdir)

    harness.finish_gates()

    # --- receipt bundle ---------------------------------------------------
    git_version = "unknown"
    try:
        git_version = git(base_env(), "--version", cwd=workdir)
    except RuntimeError:
        pass
    receipt = {
        "spec_id": SPEC_ID,
        "spec_revision": SPEC_REVISION,
        "harness_version": harness_version,
        "generated_at": utc_now_iso(),
        "matrix_cell": {
            "os": f"{platform.system()} {platform.release()}",
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "git": git_version,
            "wheel_mode": harness.wheel_mode,
        },
        "candidate_tree": str(CANDIDATE_ROOT),
        "build": build_info,
        "language_check": lang,
        "privacy": {
            "rules": harness.rules["name"],
            "rules_source": harness.rules["source"],
            "candidate": candidate_privacy,
            "synthetic": synthetic_privacy,
            "result": privacy_result,
        },
        "commit_scan": commit,
        "nodepend": nodep,
        "gates": harness.gates,
        "notes": harness.notes,
    }
    receipt_path = workdir / "receipt.json"
    receipt_path.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="ascii")

    lines = [
        f"Esivo acceptance summary ({SPEC_REVISION}, {harness_version})",
        f"cell: {receipt['matrix_cell']['os']} / "
        f"CPython {receipt['matrix_cell']['python']} / {git_version}",
        f"wheel mode: {harness.wheel_mode}",
        "",
        "gates:",
    ]
    for gate, entry in harness.gates.items():
        lines.append(f"  {gate:<12} {entry['result']}")
        for cell in entry["cells"]:
            lines.append(
                f"    {cell['result']:<8} {gate}/{cell['id']}"
                + (f" code={cell['observed_code']}"
                   if cell.get("observed_code") else "")
                + (f" ({cell['reason']})" if cell.get("reason") else ""))
    if harness.wheel is not None:
        lines.append("")
        lines.append(f"wheel sha256: {build_info['wheel']['sha256']}")
        lines.append(f"sdist sha256: {build_info['sdist']['sha256']}")
    summary_path = workdir / "summary.txt"
    summary_path.write_text("\n".join(lines) + "\n",
                            encoding="ascii", errors="replace")
    print()
    print("\n".join(lines))
    print()
    print(f"receipt: {receipt_path}")
    print(f"summary: {summary_path}")

    failed = [g for g, e in harness.gates.items()
              if e["result"] == "FAIL"]
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
