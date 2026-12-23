#!/usr/bin/env python3
"""Standalone CLI entrypoint for Boresight's offline corpus pipeline.

Usage:
  PYTHONPATH=backend /usr/bin/python3.12 scripts/boresight_pipeline.py all
  PYTHONPATH=backend /usr/bin/python3.12 scripts/boresight_pipeline.py embed --scopes reports,sections
  PYTHONPATH=backend /usr/bin/python3.12 scripts/boresight_pipeline.py trainset
  PYTHONPATH=backend /usr/bin/python3.12 scripts/boresight_pipeline.py pack --exclude-private
  PYTHONPATH=backend /usr/bin/python3.12 scripts/boresight_pipeline.py verify-pack --pack-dir data/portable/latest
"""

from __future__ import annotations

from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from boresight.pipeline.runner import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
