# SPDX-License-Identifier: Apache-2.0
"""Module entry point: ``python -m esivo`` delegates to the CLI."""

import sys

from esivo.cli import main

if __name__ == "__main__":
    sys.exit(main())
