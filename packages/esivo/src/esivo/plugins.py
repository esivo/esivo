# SPDX-License-Identifier: Apache-2.0
"""Declarative plugin metadata enumeration (stub).

Wave 1 ships the declaration surface only: the entry-point group name
and a pure enumeration helper over explicitly supplied metadata.
No dynamic import behavior exists in this round (spec section 8.1).

The plugin-trust negative set (decoy same-name plugins, unknown
capabilities, missing plugins, hostile project config; import only
after user-level approval) is a named deferral tracked by spec
section 9 and must precede any future plugin round.
"""

from __future__ import annotations

from collections.abc import Iterable

PLUGIN_ENTRY_POINT_GROUP = "esivo.plugins"

KNOWN_CAPABILITIES = ("review_channel", "manual_runtime", "gate")


def enumerate_declared_plugins(
    declarations: Iterable[tuple[str, str]],
) -> tuple[tuple[str, str], ...]:
    """Return plugin declarations as a tuple (declarative metadata only).

    *declarations* is an iterable of ``(name, capability)`` pairs
    supplied by the caller; nothing is imported and nothing on disk is
    read. Trust filtering (unknown capabilities, decoy names) is a
    tracked deferral and is deliberately absent from this stub.
    """
    return tuple(declarations)
