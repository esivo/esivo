# SPDX-License-Identifier: Apache-2.0
"""Esivo lines: controlled work-line management.

``lifecycle.py`` implements the v1 line lifecycle over the v8 ledger
``lines`` table: open (slug id, closed kind set, duplicate refusal),
list, the single prep -> in_flight transition, and evidence-bearing
close (byte-for-byte verdict original document + merge-base ancestry
against the default branch).
"""
