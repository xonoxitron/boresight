"""Canonical offline-verified model registry and explicit CLI provisioning (`boresight models`).

Runtime surfaces (`core/`, `engine/`, `api/`, `sdk.py`) NEVER import this module and
NEVER perform outbound network calls. Outbound downloads happen strictly when a user
explicitly invokes `boresight models pull` or `boresight init`.
"""

from __future__ import annotations

import hashlib
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import __version__
from .config import BoresightSettings, KNOWN_MODEL_SHA256, get_settings

USER_AGENT = f"boresight-models/{__version__}"
CHUNK_SIZE = 1024 * 1024  # 1 MiB


@dataclass(frozen=True)
class ModelArtifact:
    artifact_id: str
    group: str  # "llm" | "minilm" | "bge"
    rel_path: str  # relative to settings.models_dir
    url: str
    sha256: str
    expected_bytes: int
    description: str


MODEL_ARTIFACTS: Tuple[ModelArtifact, ...] = (
    ModelArtifact(
        artifact_id="qwen2.5-coder-3b-instruct-q4_0.gguf",
        group="llm",
        rel_path="llm/qwen2.5-coder-3b-instruct-q4_0.gguf",
        url="https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct-GGUF/resolve/main/qwen2.5-coder-3b-instruct-q4_0.gguf",
        sha256=KNOWN_MODEL_SHA256["qwen2.5-coder-3b-instruct-q4_0.gguf"],
        expected_bytes=1_997_879_744,
        description="Qwen2.5-Coder-3B-Instruct Q4_0 GGUF for ASMIE v0.4.0 bare-metal inference",
    ),
    ModelArtifact(
        artifact_id="qwen2.5-coder-3b-instruct.tokenizer.json",
        group="llm",
        rel_path="llm/qwen2.5-coder-3b-instruct.tokenizer.json",
        url="https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct/resolve/main/tokenizer.json",
        sha256=KNOWN_MODEL_SHA256["qwen2.5-coder-3b-instruct.tokenizer.json"],
        expected_bytes=7_031_645,
        description="HuggingFace Rust tokenizer for Qwen2.5-Coder-3B-Instruct (0.64ms ChatML encoding)",
    ),
    ModelArtifact(
        artifact_id="all-MiniLM-L6-v2/model_int8.onnx",
        group="minilm",
        rel_path="embedders/all-MiniLM-L6-v2/model_int8.onnx",
        url="https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main/onnx/model_quantized.onnx",
        sha256=KNOWN_MODEL_SHA256["all-MiniLM-L6-v2/model_int8.onnx"],
        expected_bytes=22_972_370,
        description="Default 384d INT8 ONNX embedder (all-MiniLM-L6-v2, mean+L2)",
    ),
    ModelArtifact(
        artifact_id="all-MiniLM-L6-v2/tokenizer.json",
        group="minilm",
        rel_path="embedders/all-MiniLM-L6-v2/tokenizer.json",
        url="https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main/tokenizer.json",
        sha256=KNOWN_MODEL_SHA256["all-MiniLM-L6-v2/tokenizer.json"],
        expected_bytes=711_661,
        description="HuggingFace Rust tokenizer for all-MiniLM-L6-v2",
    ),
    ModelArtifact(
        artifact_id="all-MiniLM-L6-v2/config.json",
        group="minilm",
        rel_path="embedders/all-MiniLM-L6-v2/config.json",
        url="https://huggingface.co/Xenova/all-MiniLM-L6-v2/resolve/main/config.json",
        sha256=KNOWN_MODEL_SHA256["all-MiniLM-L6-v2/config.json"],
        expected_bytes=650,
        description="Model config for all-MiniLM-L6-v2",
    ),
    ModelArtifact(
        artifact_id="bge-small-en-v1.5/model_int8.onnx",
        group="bge",
        rel_path="embedders/bge-small-en-v1.5/model_int8.onnx",
        url="https://huggingface.co/Xenova/bge-small-en-v1.5/resolve/main/onnx/model_quantized.onnx",
        sha256=KNOWN_MODEL_SHA256["bge-small-en-v1.5/model_int8.onnx"],
        expected_bytes=33_760_831,
        description="Optional 384d INT8 ONNX embedder (bge-small-en-v1.5, CLS+L2)",
    ),
    ModelArtifact(
        artifact_id="bge-small-en-v1.5/tokenizer.json",
        group="bge",
        rel_path="embedders/bge-small-en-v1.5/tokenizer.json",
        url="https://huggingface.co/Xenova/bge-small-en-v1.5/resolve/main/tokenizer.json",
        sha256=KNOWN_MODEL_SHA256["bge-small-en-v1.5/tokenizer.json"],
        expected_bytes=711_396,
        description="HuggingFace Rust tokenizer for bge-small-en-v1.5",
    ),
    ModelArtifact(
        artifact_id="bge-small-en-v1.5/config.json",
        group="bge",
        rel_path="embedders/bge-small-en-v1.5/config.json",
        url="https://huggingface.co/Xenova/bge-small-en-v1.5/resolve/main/config.json",
        sha256=KNOWN_MODEL_SHA256["bge-small-en-v1.5/config.json"],
        expected_bytes=683,
        description="Model config for bge-small-en-v1.5",
    ),
)

PROFILES: Dict[str, Tuple[str, ...]] = {
    "full": ("llm", "minilm"),
    "embedder-only": ("minilm",),
    "bge": ("bge",),
    "all": ("llm", "minilm", "bge"),
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def artifacts_for_profile(profile: str) -> List[ModelArtifact]:
    key = (profile or "full").strip().lower()
    if key not in PROFILES:
        valid = ", ".join(sorted(PROFILES.keys()))
        raise ValueError(f"Unknown model profile {profile!r}. Expected one of: {valid}")
    groups = set(PROFILES[key])
    return [a for a in MODEL_ARTIFACTS if a.group in groups]


def _artifact_path(settings: BoresightSettings, art: ModelArtifact) -> Path:
    return (settings.models_dir / art.rel_path).resolve()


def list_models(
    settings: Optional[BoresightSettings] = None,
    *,
    profile: str = "all",
) -> Dict[str, Any]:
    """Inspect local model provisioning status without touching the network."""
    cfg = settings or get_settings()
    arts = artifacts_for_profile(profile)
    items: List[Dict[str, Any]] = []
    present_bytes = 0
    total_bytes = 0
    for art in arts:
        p = _artifact_path(cfg, art)
        exists = p.is_file()
        sz = p.stat().st_size if exists else 0
        total_bytes += art.expected_bytes
        present_bytes += sz
        items.append(
            {
                "id": art.artifact_id,
                "group": art.group,
                "path": str(p),
                "url": art.url,
                "sha256": art.sha256,
                "expected_bytes": art.expected_bytes,
                "present": exists,
                "bytes": sz,
                "size_match": exists and sz == art.expected_bytes,
                "description": art.description,
            }
        )
    return {
        "profile": profile,
        "models_dir": str(cfg.models_dir),
        "total_artifacts": len(items),
        "present_artifacts": sum(1 for x in items if x["present"]),
        "total_expected_bytes": total_bytes,
        "present_bytes": present_bytes,
        "artifacts": items,
    }


def verify_models(
    settings: Optional[BoresightSettings] = None,
    *,
    profile: str = "full",
    fast: bool = False,
) -> Dict[str, Any]:
    """Verify presence and SHA-256 checksums of all artifacts in a profile (100% offline)."""
    cfg = settings or get_settings()
    arts = artifacts_for_profile(profile)
    results: List[Dict[str, Any]] = []
    all_ok = True
    for art in arts:
        p = _artifact_path(cfg, art)
        exists = p.is_file()
        sz = p.stat().st_size if exists else 0
        sha_actual: Optional[str] = None
        sha_match: Optional[bool] = None
        if exists:
            if fast and art.expected_bytes > 100_000_000:
                ok = sz == art.expected_bytes
            else:
                sha_actual = sha256_file(p)
                sha_match = sha_actual == art.sha256
                ok = sha_match
        else:
            ok = False
        if not ok:
            all_ok = False
        results.append(
            {
                "id": art.artifact_id,
                "group": art.group,
                "path": str(p),
                "present": exists,
                "bytes": sz,
                "expected_bytes": art.expected_bytes,
                "expected_sha256": art.sha256,
                "actual_sha256": sha_actual,
                "sha256_match": sha_match,
                "ok": ok,
            }
        )
    return {
        "profile": profile,
        "fast": bool(fast),
        "passed": all_ok,
        "models_dir": str(cfg.models_dir),
        "artifacts": results,
    }


def _download_with_resume(
    url: str,
    dest_path: Path,
    expected_sha256: str,
    expected_bytes: int,
    *,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    label: str = "",
) -> Tuple[int, str]:
    """Download URL to `<dest>.part` with HTTP Range resume, verify SHA-256, atomically rename."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = dest_path.with_name(dest_path.name + ".part")

    resume_from = part_path.stat().st_size if part_path.is_file() else 0
    if resume_from > expected_bytes > 0:
        part_path.unlink(missing_ok=True)
        resume_from = 0

    headers = {"User-Agent": USER_AGENT}
    if resume_from > 0:
        headers["Range"] = f"bytes={resume_from}-"

    req = urllib.request.Request(url, headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as exc:
        if exc.code == 416 and part_path.is_file():
            # Range not satisfiable: restart cleanly
            part_path.unlink(missing_ok=True)
            resume_from = 0
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            resp = urllib.request.urlopen(req, timeout=60)
        else:
            raise

    with resp:
        status = getattr(resp, "status", 200)
        mode = "ab" if (status == 206 and resume_from > 0) else "wb"
        downloaded = resume_from if mode == "ab" else 0
        cl_hdr = resp.headers.get("Content-Length")
        total = (downloaded + int(cl_hdr)) if (cl_hdr and cl_hdr.isdigit()) else expected_bytes

        with part_path.open(mode) as out_f:
            while True:
                buf = resp.read(CHUNK_SIZE)
                if not buf:
                    break
                out_f.write(buf)
                downloaded += len(buf)
                if progress_cb is not None:
                    progress_cb(label or dest_path.name, downloaded, total)

    actual_sha = sha256_file(part_path)
    if actual_sha != expected_sha256:
        part_path.unlink(missing_ok=True)
        raise ValueError(
            f"SHA-256 mismatch for {dest_path.name}: expected {expected_sha256}, got {actual_sha}. "
            "Corrupt partial download deleted."
        )

    final_bytes = part_path.stat().st_size
    os.replace(part_path, dest_path)
    return final_bytes, actual_sha


def pull_models(
    settings: Optional[BoresightSettings] = None,
    *,
    profile: str = "full",
    force: bool = False,
    dry_run: bool = False,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
) -> Dict[str, Any]:
    """Explicitly download & SHA-256 verify models for a profile (opt-in online provisioning).

    When `dry_run=True`, performs zero network requests and returns the exact download plan.
    """
    cfg = settings or get_settings()
    arts = artifacts_for_profile(profile)
    actions: List[Dict[str, Any]] = []
    bytes_to_download = 0

    for art in arts:
        dest = _artifact_path(cfg, art)
        exists = dest.is_file()
        already_valid = False
        if exists and not force:
            if dest.stat().st_size == art.expected_bytes:
                already_valid = sha256_file(dest) == art.sha256

        if already_valid:
            actions.append(
                {
                    "id": art.artifact_id,
                    "path": str(dest),
                    "url": art.url,
                    "status": "present_verified",
                    "bytes": art.expected_bytes,
                    "sha256": art.sha256,
                }
            )
            continue

        bytes_to_download += art.expected_bytes
        if dry_run:
            actions.append(
                {
                    "id": art.artifact_id,
                    "path": str(dest),
                    "url": art.url,
                    "status": "would_download",
                    "expected_bytes": art.expected_bytes,
                    "sha256": art.sha256,
                }
            )
            continue

        sz, sha = _download_with_resume(
            art.url,
            dest,
            art.sha256,
            art.expected_bytes,
            progress_cb=progress_cb,
            label=art.artifact_id,
        )
        actions.append(
            {
                "id": art.artifact_id,
                "path": str(dest),
                "url": art.url,
                "status": "downloaded_verified",
                "bytes": sz,
                "sha256": sha,
            }
        )

    return {
        "profile": profile,
        "dry_run": bool(dry_run),
        "models_dir": str(cfg.models_dir),
        "bytes_to_download": bytes_to_download,
        "ok": True,
        "artifacts": actions,
    }
