"""PEP 517 build backend shim bundling repository static assets into `boresight/_data/`.

Wraps `setuptools.build_meta` so `python -m build`, `pip install .`,
`pip install --user`, `pip install --target`, `pipx`, and `uv tool` emit true
self-contained wheels with `schema.sql`, `docs/schemas/*.json`, `asmie.py`, and
built `frontend/dist/**` discoverable via `importlib.resources.files("boresight") / "_data"`,
without committing duplicate build artifacts into git.
"""

from __future__ import annotations

import contextlib
import shutil
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from setuptools import build_meta as _orig

DATA_DIR = Path(__file__).resolve().parent
REPO_ROOT = DATA_DIR.parents[2]


@contextlib.contextmanager
def _staged_package_data() -> Iterator[None]:
    """Copy repo-level static assets into `boresight/_data/` for wheel/sdist builds."""
    staged_dirs: List[Path] = []
    try:
        schema_src = REPO_ROOT / "db" / "schema.sql"
        if schema_src.is_file():
            dst_db = DATA_DIR / "db"
            dst_db.mkdir(parents=True, exist_ok=True)
            shutil.copy2(schema_src, dst_db / "schema.sql")
            staged_dirs.append(dst_db)

        schemas_src = REPO_ROOT / "docs" / "schemas"
        if schemas_src.is_dir():
            dst_docs_root = DATA_DIR / "docs"
            dst_schemas = dst_docs_root / "schemas"
            dst_schemas.mkdir(parents=True, exist_ok=True)
            copied_any = False
            for jf in sorted(schemas_src.glob("*.json")):
                if jf.is_file():
                    shutil.copy2(jf, dst_schemas / jf.name)
                    copied_any = True
            if copied_any:
                staged_dirs.append(dst_docs_root)

        asmie_py_src = REPO_ROOT / "asmie" / "bindings" / "python" / "asmie.py"
        if asmie_py_src.is_file():
            dst_asmie_root = DATA_DIR / "asmie"
            dst_asmie = dst_asmie_root / "bindings" / "python"
            dst_asmie.mkdir(parents=True, exist_ok=True)
            shutil.copy2(asmie_py_src, dst_asmie / "asmie.py")
            staged_dirs.append(dst_asmie_root)

        fe_src = REPO_ROOT / "frontend" / "dist"
        if (fe_src / "index.html").is_file():
            dst_fe_root = DATA_DIR / "frontend"
            dst_fe = dst_fe_root / "dist"
            if dst_fe.exists():
                shutil.rmtree(dst_fe)
            dst_fe_root.mkdir(parents=True, exist_ok=True)
            shutil.copytree(fe_src, dst_fe)
            staged_dirs.append(dst_fe_root)

        yield
    finally:
        for d in staged_dirs:
            shutil.rmtree(d, ignore_errors=True)


def get_requires_for_build_wheel(config_settings: Optional[Dict[str, Any]] = None) -> List[str]:
    return _orig.get_requires_for_build_wheel(config_settings)


def get_requires_for_build_sdist(config_settings: Optional[Dict[str, Any]] = None) -> List[str]:
    return _orig.get_requires_for_build_sdist(config_settings)


def get_requires_for_build_editable(config_settings: Optional[Dict[str, Any]] = None) -> List[str]:
    return _orig.get_requires_for_build_editable(config_settings)


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
) -> str:
    return _orig.prepare_metadata_for_build_wheel(metadata_directory, config_settings)


def prepare_metadata_for_build_editable(
    metadata_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
) -> str:
    return _orig.prepare_metadata_for_build_editable(metadata_directory, config_settings)


def build_wheel(
    wheel_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
    metadata_directory: Optional[str] = None,
) -> str:
    with _staged_package_data():
        return _orig.build_wheel(wheel_directory, config_settings, metadata_directory)


def build_sdist(
    sdist_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
) -> str:
    with _staged_package_data():
        return _orig.build_sdist(sdist_directory, config_settings)


def build_editable(
    wheel_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
    metadata_directory: Optional[str] = None,
) -> str:
    return _orig.build_editable(wheel_directory, config_settings, metadata_directory)
