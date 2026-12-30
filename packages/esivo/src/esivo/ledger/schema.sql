-- SPDX-License-Identifier: Apache-2.0
-- Esivo ledger schema v8 (draft frozen in this implementation round).
--
-- Fresh lineage: this DDL is not derived from any earlier production
-- schema (the v3-v7 lineage and its migration machinery stay outside
-- this tree). Manual runtime only.
--
-- Conventions:
--   * Table names are plural snake_case.
--   * Timestamps are UTC ISO-8601 text ("YYYY-MM-DDTHH:MM:SSZ").
--   * All identifiers and comments are ASCII (gate G-LANGUAGE).
--   * Seed rows (schema_version meta row, manual review channel) live
--     in registry.sql, not here; db.py applies both files in one
--     transaction.
--   * "Unfinished intents" (reported by esivo status) are ops rows in
--     state 'pending' or 'running'; terminal states carry finished_at.

-- Key/value store for ledger-level facts. The "schema_version" key is
-- written by registry.sql and asserted on every open (E-DB-VERSION).
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Controlled work lines (one row per line under management).
CREATE TABLE lines (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    kind         TEXT NOT NULL
                 CHECK (kind IN ('feature', 'fix', 'spec', 'review', 'ops')),
    status       TEXT NOT NULL DEFAULT 'open'
                 CHECK (status IN ('open', 'in_review', 'done', 'cancelled')),
    branch       TEXT,
    baseline_sha TEXT,
    owner        TEXT,
    opened_at    TEXT NOT NULL
                 DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    closed_at    TEXT,
    CHECK ((status IN ('done', 'cancelled')) = (closed_at IS NOT NULL))
);

-- Long-running operations with dedup support (dedup_key is optional
-- but unique when present).
CREATE TABLE ops (
    op_id       TEXT PRIMARY KEY,
    actor       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    target      TEXT,
    state       TEXT NOT NULL DEFAULT 'pending'
                CHECK (state IN ('pending', 'running', 'done', 'failed',
                                 'cancelled')),
    created_at  TEXT NOT NULL
                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    finished_at TEXT,
    dedup_key   TEXT UNIQUE,
    CHECK ((state IN ('done', 'failed', 'cancelled'))
           = (finished_at IS NOT NULL))
);

-- Append-only audit trail of ledger-relevant happenings.
CREATE TABLE events (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL
                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    actor       TEXT NOT NULL,
    kind        TEXT NOT NULL,
    severity    TEXT NOT NULL DEFAULT 'info'
                CHECK (severity IN ('info', 'warning', 'error')),
    subject     TEXT NOT NULL,
    detail_json TEXT  -- JSON object text, or NULL when there is no detail.
);

-- Named leases serializing exclusive work (e.g. gate prechecks).
-- epoch increments on each re-acquisition after expiry or theft.
CREATE TABLE lease (
    name        TEXT PRIMARY KEY,
    holder      TEXT NOT NULL,
    epoch       INTEGER NOT NULL DEFAULT 1 CHECK (epoch >= 1),
    acquired_at TEXT NOT NULL
                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    renewed_at  TEXT NOT NULL
                DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    expires_at  TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'active'
                CHECK (state IN ('active', 'released', 'expired'))
);

-- Review channels usable by the runtime. Lower priority value = higher
-- precedence. The registry seed ships exactly one row: the enabled
-- "manual" channel (agent "human"); personal channels are out of scope in v1
-- of v1 (U-16).
CREATE TABLE review_channels (
    channel  TEXT PRIMARY KEY,
    agent    TEXT NOT NULL,
    host     TEXT NOT NULL DEFAULT '',
    priority INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 0),
    enabled  INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);

CREATE INDEX idx_lines_status ON lines(status);
CREATE INDEX idx_ops_state ON ops(state);
CREATE INDEX idx_events_ts ON events(ts);
CREATE INDEX idx_events_subject ON events(subject);
CREATE INDEX idx_lease_state ON lease(state);
CREATE INDEX idx_review_channels_enabled ON review_channels(enabled);
