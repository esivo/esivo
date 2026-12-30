-- SPDX-License-Identifier: Apache-2.0
-- Registry seed for the esivo ledger schema v8.
--
-- Minimal manual-runtime configuration only (spec S1.6: the wheel
-- ships the v8 schema and registry seed). Applied by db.initialize()
-- in the same transaction as schema.sql; do not add BEGIN/COMMIT here.
--
-- Seed rows:
--   * one enabled "manual" review channel (agent "human", no host,
--     top precedence 0) - the only channel in v1 (U-16);
--   * the schema_version meta row asserted by every ledger open.

INSERT INTO review_channels (channel, agent, host, priority, enabled)
VALUES ('manual', 'human', '', 0, 1);

INSERT INTO meta (key, value)
VALUES ('schema_version', '8');
