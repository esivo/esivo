# SPDX-License-Identifier: Apache-2.0
"""Ledger database mechanics: initialize, open, version, counts.

The ledger is one SQLite file. :func:`initialize` creates it from the
packaged ``schema.sql`` + ``registry.sql`` resources and refuses an
existing target (``E-DB-EXISTS``) without writing anything.
:func:`open_ledger` opens an existing ledger and refuses a missing
file (``E-DB-NOTFOUND``) or a foreign schema version
(``E-DB-VERSION``); read helpers never write.
"""

from __future__ import annotations

import os
import sqlite3
from importlib import resources
from pathlib import Path
from typing import Optional, Union

from esivo.errors import EsivoError

EXPECTED_SCHEMA_VERSION = 8

_TABLES = ("lines", "ops", "events", "lease", "review_channels")
_UNFINISHED_OP_STATES = ("pending", "running")

PathLike = Union[str, os.PathLike]


class LedgerError(EsivoError):
    """Base for ledger failures; concrete errors carry stable codes."""


class LedgerExistsError(LedgerError):
    """Refusal to initialize over an existing database path (E-DB-EXISTS).

    Raised by :func:`initialize` when the target path already exists;
    nothing is written in that case - no database file, no WAL/SHM
    side files (spec S1.4: "a second ``db init`` on the same path
    fails with a distinct error and changes nothing").
    """

    code = "E-DB-EXISTS"


class LedgerNotFoundError(LedgerError):
    """The requested ledger database file does not exist (E-DB-NOTFOUND).

    Raised by read paths (:func:`open_ledger`) so that a status
    command never creates a database file as a side effect.
    """

    code = "E-DB-NOTFOUND"


class LedgerVersionError(LedgerError):
    """Ledger schema version differs from the expected one (E-DB-VERSION).

    Raised by :func:`open_ledger` when the database is missing the
    ``schema_version`` meta row, carries an unreadable value, or
    carries a value other than :data:`EXPECTED_SCHEMA_VERSION`.
    """

    code = "E-DB-VERSION"


def _resource_text(name: str) -> str:
    """Return a packaged SQL resource next to this module as text."""
    return (resources.files("esivo.ledger") / name).read_text(encoding="utf-8")


def _apply_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def initialize(db_path: PathLike) -> Path:
    """Create a fresh v8 ledger at *db_path*; refuse an existing path.

    Parent directories are created as needed. The packaged schema and
    registry seed are applied in one transaction; on any failure the
    half-written database and its side files are removed again. When
    the target path already exists, :class:`LedgerExistsError` is
    raised before anything is created or written.
    """
    path = Path(db_path)
    if path.exists():
        raise LedgerExistsError(
            f"refusing to initialize: ledger already exists: {path}")
    parent = path.parent
    if str(parent):
        parent.mkdir(parents=True, exist_ok=True)
    script = (
        "BEGIN;\n"
        + _resource_text("schema.sql")
        + "\n"
        + _resource_text("registry.sql")
        + "\nCOMMIT;\n"
    )
    conn = sqlite3.connect(path)
    try:
        _apply_pragmas(conn)
        conn.executescript(script)
    except BaseException:
        conn.close()
        # Leave nothing behind: not the database, not its side files.
        _unlink_quietly(Path(str(path) + "-wal"))
        _unlink_quietly(Path(str(path) + "-shm"))
        _unlink_quietly(path)
        raise
    conn.close()
    return path


def connect(db_path: PathLike) -> sqlite3.Connection:
    """Open the ledger with WAL journaling and foreign keys enforced."""
    conn = sqlite3.connect(db_path)
    _apply_pragmas(conn)
    return conn


def open_ledger(db_path: PathLike) -> sqlite3.Connection:
    """Open an existing ledger and assert its schema version.

    Raises :class:`LedgerNotFoundError` when the file is absent and
    :class:`LedgerVersionError` when the stored ``schema_version`` is
    missing or differs from :data:`EXPECTED_SCHEMA_VERSION`.
    """
    path = Path(db_path)
    if not path.exists():
        raise LedgerNotFoundError(f"ledger database not found: {path}")
    conn = connect(path)
    try:
        schema_version(conn)
    except BaseException:
        conn.close()
        raise
    return conn


def schema_version(conn: sqlite3.Connection) -> int:
    """Read and validate the ``schema_version`` meta row (read-only)."""
    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'schema_version'"
    ).fetchone()
    if row is None:
        raise LedgerVersionError(
            "ledger has no schema_version meta row (foreign or corrupt "
            "database)")
    try:
        version = int(row[0])
    except (TypeError, ValueError):
        raise LedgerVersionError(
            f"ledger schema_version is not an integer: {row[0]!r}") from None
    if version != EXPECTED_SCHEMA_VERSION:
        raise LedgerVersionError(
            f"ledger schema version {version} does not match expected "
            f"{EXPECTED_SCHEMA_VERSION}")
    return version


def counts(conn: sqlite3.Connection) -> dict[str, int]:
    """Return per-table row counts (read-only helper for status)."""
    result: dict[str, int] = {}
    for table in _TABLES:
        # Table names are module constants, never user input.
        row = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()
        result[table] = int(row[0])
    return result


def unfinished_intents(conn: sqlite3.Connection) -> int:
    """Count unfinished intents (ops rows in a non-terminal state)."""
    placeholders = ", ".join("?" for _ in _UNFINISHED_OP_STATES)
    row = conn.execute(
        f"SELECT COUNT(*) FROM ops WHERE state IN ({placeholders})",
        _UNFINISHED_OP_STATES,
    ).fetchone()
    return int(row[0])


def meta_get(conn: sqlite3.Connection, key: str) -> Optional[str]:
    """Return one meta value or None (read-only helper)."""
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return None if row is None else str(row[0])
