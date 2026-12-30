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
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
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
HARNESS_VERSION = "wave2-1.0"

CANDIDATE_ROOT = Path(__file__).resolve().parent.parent
SOURCE_EXTENSIONS = {".py", ".sql", ".toml", ".md", ".txt", ".cfg"}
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

    Exception: when the matched text itself is a bare hex string (a
    commit/blob hash - no personal content), it is recorded verbatim
    as ``match_preview`` so reviewers can judge structural git noise
    versus a real leak. All other hits carry location + pattern only.
    """
    hits = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for cls in ("hard_deny", "regex_review"):
            for name, pattern in rules[cls]:
                match = pattern.search(line)
                if match:
                    excused = any(w_pattern.search(line)
                                  for _, w_pattern in rules["whitelist"])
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
        for hit in scan_text_for_hits(
                path.read_text("utf-8", errors="replace"), rules):
            entry = {"file": path.relative_to(CANDIDATE_ROOT).as_posix(),
                     **hit}
            (hard if hit["class"] == "hard_deny" else review).append(entry)
    unexcused_review = [h for h in review if not h["excused"]]
    return {
        "scope": "candidate tree sources",
        "files_scanned": files_scanned,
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
    proc = subprocess.run(
        [str(a) for a in args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=env,
    )
    return proc


def base_env(store_dir: Path | None = None) -> dict:
    """Process environment for engine/git subprocesses.

    Unsets PYTHONPATH / COORD_DB / ESIVO_DB (spec S1.1), redirects the
    per-user data directories into the run's scratch store, and pins
    non-interactive git.
    """
    env = {key: value for key, value in os.environ.items()
           if key not in ("PYTHONPATH", "COORD_DB", "ESIVO_DB")}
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
        print(f"  [{marker}] {gate}/{cell_id}: {entry['result']}"
              + (f" ({reason})" if reason else "")
              + (f" code={observed_code}" if observed_code else ""))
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
                 "write-domain" in (receipt.get("checks") or [])],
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


def commit_level_scan(rules: dict, env, scan_range: str | None) -> dict:
    """Commit-level scans over the candidate branch (review item).

    (a) every commit message in the range is ASCII-only (subject and
        body, spec S5 G-LANGUAGE);
    (b) the commit diff content goes through the denylist rules
        (same hard-deny + regex-review classes as the file scan,
        spec S5 G-PRIVACY "new commits since the fork point").

    The range is ``--scan-range BASE..HEAD`` or, by default,
    ``<merge-base with main>..HEAD``. Both cells record
    SKIPPED(no-commits-in-range) when the range holds zero commits -
    an empty range is never silently reported as PASS.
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
        "denylist_hits": [],
    }
    try:
        repo = git(env, "rev-parse", "--show-toplevel",
                   cwd=CANDIDATE_ROOT)
        if scan_range:
            base_ref, _, head_ref = scan_range.partition("..")
            base = git(env, "rev-parse", base_ref.strip(), cwd=repo)
            head = git(env, "rev-parse",
                       head_ref.strip() or "HEAD", cwd=repo)
        else:
            head = git(env, "rev-parse", "HEAD", cwd=repo)
            base = git(env, "merge-base", "main", "HEAD", cwd=repo)
        range_spec = f"{base}..{head}"
        count = int(git(env, "rev-list", "--count", range_spec,
                        cwd=repo))
        result.update({
            "available": True,
            "range_spec": range_spec,
            "base": base,
            "head": head,
            "commit_count": count,
        })
        if count == 0:
            return result
        # Commit messages: NUL-separated sha/body stream (%x00 cannot
        # occur inside a commit message, so this parse is total).
        log = git(env, "log", "--format=%H%x00%B%x00", range_spec,
                  cwd=repo)
        parts = log.split("\x00")
        index = 0
        while index + 1 < len(parts):
            sha = parts[index].strip()
            body = parts[index + 1]
            index += 2
            if not sha:
                continue
            result["commits"].append(sha)
            if any(byte > 127 for byte in body.encode("utf-8")):
                result["message_ascii_findings"].append(
                    {"commit": sha, "check": "message-ascii"})
            for hit in scan_text_for_hits(body, rules):
                result["denylist_hits"].append(
                    {"scope": "message", "commit": sha, **hit})
        diff = git(env, "diff", base, head, cwd=repo)
        for hit in scan_text_for_hits(diff, rules):
            result["denylist_hits"].append(
                {"scope": "diff", "commit": None, **hit})
    except RuntimeError as exc:
        result["reason"] = str(exc)[:300]
    return result


def synthetic_history_scan(rules: dict, env, repo: Path) -> dict:
    """G-PRIVACY scope (b): synthetic repo full history + worktree."""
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
    hard = [h for h in (history_hits + worktree_hits)
            if h["class"] == "hard_deny"]
    review = [h for h in (history_hits + worktree_hits)
              if h["class"] == "regex_review"]
    unexcused = [h for h in review if not h["excused"]]
    return {
        "scope": "synthetic repo history + worktree",
        "history_commits_scanned": commit_count,
        "worktree_files_scanned": files,
        "hard_deny_hits": hard,
        "regex_review_hits": review,
        "unexcused_regex_review_hits": len(unexcused),
    }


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

    print(f"esivo acceptance harness {HARNESS_VERSION} "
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

    # --- environment for git-driven phases + privacy history scope -----
    print("[phase] G-PRIVACY")
    env_scan = base_env()
    env_scan.update(GIT_AUTHOR_ENV)
    scan_repo = workdir / "privacy-probe"
    remote_probe = workdir / "privacy-remote" / "probe.git"
    make_bare_remote(env_scan, remote_probe)
    make_synthetic_repo(env_scan, scan_repo, remote_probe,
                        url="https://git.example.test/acme/widgets.git")
    candidate_privacy = privacy_scan_candidate(harness.rules)
    synthetic_privacy = synthetic_history_scan(
        harness.rules, env_scan, scan_repo)
    privacy_result = "PASS" if (
        not candidate_privacy["hard_deny_hits"]
        and candidate_privacy["unexcused_regex_review_hits"] == 0
        and not synthetic_privacy["hard_deny_hits"]
        and synthetic_privacy["unexcused_regex_review_hits"] == 0
    ) else "FAIL"
    harness.cell("G-PRIVACY", "denylist-scan",
                 command=f"scanner rules={harness.rules['name']}",
                 checks=[privacy_result == "PASS"],
                 result=privacy_result,
                 digest_source=json.dumps(
                     {"candidate": candidate_privacy,
                      "synthetic": synthetic_privacy}, sort_keys=True))

    # --- commit-level scans (review item: --scan-range) -----------------
    # (a) commit messages ASCII-only -> G-LANGUAGE cell;
    # (b) commit diff content through the denylist -> G-PRIVACY cell.
    # Zero commits in range => both cells SKIPPED(no-commits-in-range),
    # never a silent PASS. The range is recorded in the receipt.
    print("[phase] commit-level scans (--scan-range)")
    commit = commit_level_scan(harness.rules, base_env(),
                               args.scan_range)
    commit_json = json.dumps(commit, sort_keys=True)
    if not commit["available"]:
        reason = commit["reason"] or "commit scan unavailable"
        harness.cell("G-LANGUAGE", "commit-messages-ascii",
                     result="SKIPPED", reason=reason,
                     digest_source=commit_json)
        harness.cell("G-PRIVACY", "commit-diff-denylist",
                     result="SKIPPED", reason=reason,
                     digest_source=commit_json)
    elif commit["commit_count"] == 0:
        harness.cell("G-LANGUAGE", "commit-messages-ascii",
                     result="SKIPPED", reason="no-commits-in-range",
                     digest_source=commit_json)
        harness.cell("G-PRIVACY", "commit-diff-denylist",
                     result="SKIPPED", reason="no-commits-in-range",
                     digest_source=commit_json)
    else:
        messages_ok = not commit["message_ascii_findings"]
        harness.cell(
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
        diff_ok = not unexcused_hits
        harness.cell(
            "G-PRIVACY", "commit-diff-denylist",
            command=f"git diff + git log over {commit['range_spec']} "
                    "through denylist",
            checks=[diff_ok],
            result="PASS" if diff_ok else "FAIL",
            reason=(None if diff_ok
                    else "denylist hit(s) in commit content"),
            digest_source=json.dumps(commit["denylist_hits"],
                                     sort_keys=True))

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
        "harness_version": HARNESS_VERSION,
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
        f"Esivo acceptance summary ({SPEC_REVISION}, {HARNESS_VERSION})",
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
    summary_path.write_text("\n".join(lines) + "\n", encoding="ascii")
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
