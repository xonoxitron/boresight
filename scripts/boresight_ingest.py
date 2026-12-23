#!/usr/bin/env python3.12
"""Standalone CLI entrypoint for Boresight offline corpus ingestion."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from boresight.ingest.runner import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
