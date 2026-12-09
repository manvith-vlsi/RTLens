"""Module entrypoint for `python -m rtl_triage`."""

from __future__ import annotations

import sys

from rtl_triage.cli import main

if __name__ == "__main__":
    sys.exit(main())
