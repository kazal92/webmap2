"""Module entry point (`python -m backend.app`)."""

from __future__ import annotations

import sys

from .launcher import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
