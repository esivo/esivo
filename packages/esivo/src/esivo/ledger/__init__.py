# SPDX-License-Identifier: Apache-2.0
"""Esivo ledger: schema v8 storage, initialization, and read helpers.

The ledger is a single SQLite database with a frozen schema lineage
(version 8, a fresh lineage; nothing imported from v7). The DDL lives
in the packaged ``schema.sql`` resource, the minimal manual seed in
``registry.sql``; ``db.py`` applies both and refuses foreign versions.
"""
