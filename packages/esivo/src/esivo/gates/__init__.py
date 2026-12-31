# SPDX-License-Identifier: Apache-2.0
"""Esivo gates: engine lease and controlled PR precheck (S4).

lease.py manages the single-holder engine lease in the v8 ledger
(acquire/renew/release, TTL 45 minutes, epoch increments on
takeover). precheck.py runs the S4 precheck - lease validity,
write-domain, verdict-file match, branch/base sanity - and performs
no network operation and no push; real-network requests are refused
with E-SIMULATED-REQUIRED before any outbound attempt.
"""
