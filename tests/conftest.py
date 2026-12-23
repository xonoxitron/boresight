"""Shared pytest fixtures for Boresight independent verification suite.

SAFETY RULE: Live `data/boresight.db` is NEVER written to by tests.
Read-only tests open `data/boresight.db` with `mode=ro`; write/API/browser tests
operate on an online SQLite backup snapshot in a temp directory so `h1-fetcher`
Phase B experiences zero lock contention.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
from pathlib import Path
from typing import Iterator

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path("/home/matteo/Development/cyber-asmie")
LIVE_DB = REPO_ROOT / "data" / "boresight.db"
VENV_PYTHON = REPO_ROOT / ".venv" / "bin" / "python"
VENV_CLI = REPO_ROOT / ".venv" / "bin" / "boresight"
FRONTEND_DIST = REPO_ROOT / "frontend" / "dist"
TRAINSET_DIR = REPO_ROOT / "data" / "trainset"
PORTABLE_LATEST = REPO_ROOT / "data" / "portable" / "latest"


def create_online_snapshot(src_db: Path, dst_db: Path) -> Path:
    """Create a consistent standalone copy of a live WAL SQLite DB via online backup."""
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(f"file:{src_db}?mode=ro", uri=True, timeout=30.0)
    dst = sqlite3.connect(str(dst_db), timeout=30.0)
    try:
        src.backup(dst, pages=250)
    finally:
        dst.close()
        src.close()
    # Copy receipt key if present so receipt chain verification matches
    src_key = src_db.parent / ".receipt_key"
    if src_key.exists():
        shutil.copy2(src_key, dst_db.parent / ".receipt_key")
    return dst_db


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def live_db_path() -> Path:
    assert LIVE_DB.exists(), f"Live database missing at {LIVE_DB}"
    return LIVE_DB


@pytest.fixture(scope="session")
def snapshot_db_path(tmp_path_factory: pytest.TempPathFactory, live_db_path: Path) -> Path:
    snap_dir = tmp_path_factory.mktemp("boresight_snap")
    snap_db = snap_dir / "boresight.db"
    return create_online_snapshot(live_db_path, snap_db)


@pytest.fixture(scope="session")
def live_kb_ro(live_db_path: Path):
    from boresight.sdk import BoresightKB

    kb = BoresightKB(live_db_path, readonly=True)
    try:
        yield kb
    finally:
        kb.close()


@pytest.fixture(scope="session")
def api_client(snapshot_db_path: Path) -> Iterator[TestClient]:
    from boresight.config import BoresightSettings
    from boresight.main import create_app

    settings = BoresightSettings.from_env(db_path=snapshot_db_path)
    app = create_app(settings=settings)
    with TestClient(app) as client:
        yield client
