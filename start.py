"""Root launcher script for WebMap2 (`python start.py`)."""

from __future__ import annotations

import sys

from backend.app.launcher import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
