# SPDX-License-Identifier: Apache-2.0
"""Shared error hierarchy for the esivo engine.

Every operational error carries a stable machine-readable ``code``
(for example ``E-DB-EXISTS``). Codes are part of the acceptance
contract: harnesses match on the code, not on the prose message.
"""

from __future__ import annotations


class EsivoError(Exception):
    """Base class for all operational errors raised by the esivo engine.

    ``code`` is a stable ASCII identifier (``E-...``) that acceptance
    harnesses match on; ``message`` is human-facing prose.
    """

    code: str = "E-ESIVO"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"
