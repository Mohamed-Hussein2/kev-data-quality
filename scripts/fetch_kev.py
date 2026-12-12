#!/usr/bin/env python3
"""Download a fresh KEV snapshot into data/.

Thin wrapper around kev_quality.loader.fetch_catalog so refreshing the
data is a single command:  python scripts/fetch_kev.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from kev_quality.loader import fetch_catalog  # noqa: E402


def main() -> int:
    path = fetch_catalog(Path(__file__).resolve().parent.parent / "data")
    print(f"Saved catalog snapshot to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
