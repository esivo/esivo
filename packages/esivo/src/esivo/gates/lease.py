# SPDX-License-Identifier: Apache-2.0
"""Engine lease: single-holder exclusive work lock in the v8 ledger.

Backed by the frozen v8 ``lease`` table (name PRIMARY KEY, holder,
epoch, acquired_at, renewed_at, expires_at, state) - no DDL change is
needed or allowed in this round; schema v8 stays frozen until
acceptance. One named lease (``engine``) serializes gate work.

Semantics
---------
* ``acquire``: insert a fresh lease (epoch 1) or take over an
  existing row. A live lease held by a different holder refuses with
  ``E-LEASE-HELD``; re-acquisition over any existing row (expired,
  released) bumps ``epoch`` (takeover after expiry - schema comment:
  "epoch increments on each re-acquisition"). Re-acquiring your own
  live lease refreshes it in place without bumping the epoch.
* ``renew``: extend the expiry for the current holder. Refuses with
  ``E-LEASE-EXPIRED`` when no lease exists, the lease is no longer
  active, or the lease already expired; refuses with ``E-LEASE-HELD``
  when a live lease belongs to a different holder.
* ``release``: mark the lease released. A live lease held by someone
  else refuses with ``E-LEASE-HELD``; stale/expired rows may be
  released by anyone (pure cleanup).
* ``validate``: precheck-facing read; raises ``E-LEASE-EXPIRED`` for
  a missing, released, or expired lease (one stable code for the
  "stale/expired lease" refusal family of spec S4.4, distinct
  message per cause) and ``E-LEASE-HELD`` for a live foreign lease.

Expiry is lazy: touching an expired-but-still-'active' row flips it
to 'expired' first (that transition is a legitimate ledger write on
an otherwise-refused path; spec S3's zero-side-effect clause applies
to the five bind rejection cases, not to lease state transitions).

All timestamps are UTC ISO-8601 text ("YYYY-MM-DDTHH:MM:SSZ") per the
schema conventions; comparisons go through parsed datetimes, never
string order.

Pure ledger work: no network, no sockets, no subprocesses.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

from esivo.errors import EsivoError

LEASE_NAME = "engine"
LEASE_TTL_SECONDS = 45 * 60  # 45 minutes
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class LeaseError(EsivoError):
    """Base for lease failures; concrete errors carry stable codes."""


class LeaseHeldError(LeaseError):
    """A live lease is held by a different holder (E-LEASE-HELD)."""

    code = "E-LEASE-HELD"


class LeaseExpiredError(LeaseError):
    """No valid lease for this holder (E-LEASE-EXPIRED).

    Covers every stale case with distinct messages: no lease row at
    all, a released lease, or a lease whose expiry has passed.
    """

    code = "E-LEASE-EXPIRED"


def _now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _fmt(value: datetime) -> str:
    return value.strftime(_TIME_FORMAT)


def _parse(text: str) -> datetime:
    return datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=timezone.utc)


def _require_holder(holder: str) -> str:
    if not holder or not holder.strip():
        raise ValueError("holder must be a non-empty string")
    return holder.strip()


def _fetch_row(
    conn: sqlite3.Connection, name: str) -> Optional[sqlite3.Row]:
    """Fetch the lease row with dict-style column access enabled."""
    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    return cursor.execute(
        "SELECT * FROM lease WHERE name = ?", (name,)).fetchone()


def _row_to_dict(row: sqlite3.Row) -> dict:
    return {
        "name": str(row["name"]),
        "holder": str(row["holder"]),
        "epoch": int(row["epoch"]),
        "acquired_at": str(row["acquired_at"]),
        "renewed_at": str(row["renewed_at"]),
        "expires_at": str(row["expires_at"]),
        "state": str(row["state"]),
    }


def _begin(conn: sqlite3.Connection) -> None:
    conn.execute("BEGIN IMMEDIATE")


def acquire(
    conn: sqlite3.Connection,
    holder: str,
    ttl_seconds: int = LEASE_TTL_SECONDS,
    name: str = LEASE_NAME,
) -> dict:
    """Acquire the named lease (or refresh your own live lease).

    Returns the lease state dict. Raises :class:`LeaseHeldError` when
    a different holder holds a live lease; takeover of an expired or
    released lease bumps ``epoch`` by one.
    """
    holder = _require_holder(holder)
    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be positive")
    now = _now_utc()
    _begin(conn)
    refusal: Optional[EsivoError] = None
    try:
        row = _fetch_row(conn, name)
        epoch = 1
        if row is not None:
            current = _row_to_dict(row)
            live = current["state"] == "active" and _parse(
                current["expires_at"]) > now
            if live and current["holder"] == holder:
                # Own live lease: refresh in place, same epoch.
                conn.execute(
                    "UPDATE lease SET renewed_at = ?, expires_at = ? "
                    "WHERE name = ?",
                    (_fmt(now),
                     _fmt(now + timedelta(seconds=ttl_seconds)), name),
                )
                conn.commit()
                return inspect(conn, holder=holder, name=name)
            if live:
                refusal = LeaseHeldError(
                    f"lease {name!r} is held by {current['holder']!r} "
                    f"until {current['expires_at']}")
                epoch = int(current["epoch"])  # unchanged; refused
            else:
                if current["state"] == "active":
                    # Lazy expiry: flip the stale row before takeover.
                    conn.execute(
                        "UPDATE lease SET state = 'expired' WHERE name = ?",
                        (name,))
                epoch = int(current["epoch"]) + 1
        if refusal is None:
            conn.execute(
                "INSERT OR REPLACE INTO lease "
                "(name, holder, epoch, acquired_at, renewed_at, expires_at,"
                " state) VALUES (?, ?, ?, ?, ?, ?, 'active')",
                (name, holder, epoch, _fmt(now), _fmt(now),
                 _fmt(now + timedelta(seconds=ttl_seconds))),
            )
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    if refusal is not None:
        raise refusal
    return inspect(conn, holder=holder, name=name)


def renew(
    conn: sqlite3.Connection,
    holder: str,
    ttl_seconds: int = LEASE_TTL_SECONDS,
    name: str = LEASE_NAME,
) -> dict:
    """Extend the named lease for its current holder.

    Raises :class:`LeaseExpiredError` when no lease exists, the lease
    is not active, or it already expired; :class:`LeaseHeldError` when
    a live lease belongs to a different holder.
    """
    holder = _require_holder(holder)
    now = _now_utc()
    _begin(conn)
    refusal: Optional[EsivoError] = None
    try:
        row = _fetch_row(conn, name)
        if row is None:
            refusal = LeaseExpiredError(f"no lease named {name!r} to renew")
        else:
            current = _row_to_dict(row)
            if current["state"] == "active" and _parse(
                    current["expires_at"]) <= now:
                conn.execute(
                    "UPDATE lease SET state = 'expired' WHERE name = ?",
                    (name,))
                refusal = LeaseExpiredError(
                    f"lease {name!r} expired at {current['expires_at']}")
            elif current["state"] != "active":
                refusal = LeaseExpiredError(
                    f"lease {name!r} is not active (state="
                    f"{current['state']})")
            elif current["holder"] != holder:
                refusal = LeaseHeldError(
                    f"lease {name!r} is held by {current['holder']!r} "
                    f"until {current['expires_at']}")
            else:
                conn.execute(
                    "UPDATE lease SET renewed_at = ?, expires_at = ? "
                    "WHERE name = ?",
                    (_fmt(now),
                     _fmt(now + timedelta(seconds=ttl_seconds)), name),
                )
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    if refusal is not None:
        raise refusal
    return inspect(conn, holder=holder, name=name)


def release(
    conn: sqlite3.Connection,
    holder: str,
    name: str = LEASE_NAME,
) -> dict:
    """Mark the named lease released (see module docstring rules)."""
    holder = _require_holder(holder)
    now = _now_utc()
    _begin(conn)
    refusal: Optional[EsivoError] = None
    try:
        row = _fetch_row(conn, name)
        if row is None:
            refusal = LeaseExpiredError(f"no lease named {name!r} to release")
        else:
            current = _row_to_dict(row)
            live = current["state"] == "active" and _parse(
                current["expires_at"]) > now
            if live and current["holder"] != holder:
                refusal = LeaseHeldError(
                    f"lease {name!r} is held by {current['holder']!r} "
                    f"until {current['expires_at']}")
            else:
                conn.execute(
                    "UPDATE lease SET state = 'released' WHERE name = ?",
                    (name,))
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    if refusal is not None:
        raise refusal
    row = _fetch_row(conn, name)
    return _row_to_dict(row)


def inspect(
    conn: sqlite3.Connection,
    holder: Optional[str] = None,
    name: str = LEASE_NAME,
) -> dict:
    """Return the stored lease row as a dict (state included)."""
    row = _fetch_row(conn, name)
    if row is None:
        raise LeaseExpiredError(f"no lease named {name!r}")
    state = _row_to_dict(row)
    if holder is not None:
        state["holder_matches"] = state["holder"] == holder.strip()
    return state


def validate(
    conn: sqlite3.Connection,
    holder: str,
    name: str = LEASE_NAME,
) -> dict:
    """Assert a live lease for *holder*; return its state.

    The precheck-facing check (spec S4.1 "lease valid"). Raises
    :class:`LeaseExpiredError` for a missing, released, or expired
    lease and :class:`LeaseHeldError` for a live foreign lease.
    """
    now = _now_utc()
    row = _fetch_row(conn, name)
    if row is None:
        raise LeaseExpiredError(
            f"no active lease named {name!r} for holder {holder.strip()!r}")
    current = _row_to_dict(row)
    if current["state"] == "active" and _parse(current["expires_at"]) <= now:
        # Lazy expiry on the read path; the write happens only here.
        conn.execute(
            "UPDATE lease SET state = 'expired' WHERE name = ?", (name,))
        conn.commit()
        current["state"] = "expired"
    if current["state"] != "active":
        raise LeaseExpiredError(
            f"lease {name!r} is not active (state={current['state']})")
    if current["holder"] != holder.strip():
        raise LeaseHeldError(
            f"lease {name!r} is held by {current['holder']!r} "
            f"until {current['expires_at']}")
    return current
