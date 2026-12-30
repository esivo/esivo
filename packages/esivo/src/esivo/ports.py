# SPDX-License-Identifier: Apache-2.0
"""Stable port names for the esivo engine's adapter seams.

Ports name the boundaries where adapters plug in (dependency direction:
core -> port <- adapter). Wave 1 fixes the names only; adapter
assembly arrives with later waves.

Per decision D2 the mail relay, terminal delivery, screen waker, and
model closures are outside the open core in v1: PORT_MESSAGE_RELAY
exists as a name only so a future adapter can be refused cleanly; no
relay logic is hosted anywhere in the package in v1.
"""

PORT_LEDGER = "ledger"
PORT_GIT = "git"
PORT_REVIEW_CHANNEL = "review_channel"
PORT_MANUAL_RUNTIME = "manual_runtime"
# Name only in v1; D2 excludes relay logic from the open core.
PORT_MESSAGE_RELAY = "message_relay"

ALL_PORTS = (
    PORT_LEDGER,
    PORT_GIT,
    PORT_REVIEW_CHANNEL,
    PORT_MANUAL_RUNTIME,
    PORT_MESSAGE_RELAY,
)
