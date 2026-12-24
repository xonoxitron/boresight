"""Central configuration for Boresight (`BORESIGHT_*` environment variables)."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__

BORESIGHT_VERSION = __version__


def _default_root() -> Path:
    env = os.environ.get("BORESIGHT_ROOT")
    if env:
        return Path(env).expanduser().resolve()
    # backend/boresight/config.py -> parents[2] is repo root
    candidate = Path(__file__).resolve().parents[2]
    if (candidate / "db" / "schema.sql").exists() or (candidate / "asmie").exists():
        return candidate
    return Path.cwd().resolve()


def _resolve_asmie_lib(root: Path) -> Path:
    """Resolve libasmie.{so,dylib,dll} with env override -> CMake -> Make -> system fallback."""
    env_lib = os.environ.get("BORESIGHT_ASMIE_LIB") or os.environ.get("ASMIE_LIB_PATH")
    if env_lib and env_lib.strip():
        return Path(env_lib).expanduser().resolve()

    if sys.platform.startswith("win"):
        lib_names = ("asmie.dll", "libasmie.dll", "libasmie.so", "libasmie.dylib")
    elif sys.platform == "darwin":
        lib_names = ("libasmie.dylib", "libasmie.so", "asmie.dll", "libasmie.dll")
    else:
        lib_names = ("libasmie.so", "libasmie.dylib", "asmie.dll", "libasmie.dll")

    candidates: List[Path] = []
    build_dirs = (
        root / "asmie" / "build",
        root / "asmie" / "build" / "native",
        root / "asmie" / "build" / "Release",
        root / "asmie" / "build" / "bin",
    )
    for bdir in build_dirs:
        for name in lib_names:
            candidates.append(bdir / name)

    sys_dirs: tuple[Path, ...] = (
        (
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "asmie" / "bin",
        )
        if sys.platform.startswith("win")
        else (
            Path("/usr/local/lib"),
            Path("/usr/lib"),
            Path("/usr/lib/x86_64-linux-gnu"),
            Path("/usr/lib/aarch64-linux-gnu"),
            Path("/opt/homebrew/lib"),
        )
    )
    for sys_dir in sys_dirs:
        for name in lib_names:
            candidates.append(sys_dir / name)

    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()

    # Preserve canonical CMake default when ASMIE has not been compiled yet.
    return (root / "asmie" / "build" / lib_names[0]).resolve()


def _parse_bool(val: Optional[str], default: bool) -> bool:
    if val is None or not val.strip():
        return default
    return val.strip().lower() not in ("0", "false", "no", "off")


def _parse_int(val: Optional[str], default: int) -> int:
    if val is None or not val.strip():
        return default
    try:
        return int(val.strip())
    except ValueError:
        return default


def _parse_float(val: Optional[str], default: float) -> float:
    if val is None or not val.strip():
        return default
    try:
        return float(val.strip())
    except ValueError:
        return default


# Verified SHA-256 checksums for provisioned models (used by `boresight doctor` and `boresight models`).
KNOWN_MODEL_SHA256: Dict[str, str] = {
    "qwen2.5-coder-3b-instruct-q4_0.gguf": "282085f05511706c7b59b32ccabfc452f214771076298c29183e595c576417e0",
    "qwen2.5-coder-3b-instruct.tokenizer.json": "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539",
    "all-MiniLM-L6-v2/model_int8.onnx": "afdb6f1a0e45b715d0bb9b11772f032c399babd23bfc31fed1c170afc848bdb1",
    "all-MiniLM-L6-v2/tokenizer.json": "da0e79933b9ed51798a3ae27893d3c5fa4a201126cef75586296df9b4d2c62a0",
    "all-MiniLM-L6-v2/config.json": "7135149f7cffa1a573466c6e4d8423ed73b62fd2332c575bf738a0d033f70df7",
    "bge-small-en-v1.5/model_int8.onnx": "bf64d05457cb391fa88d045faf5927a15ea36d96228ddf23ea970087afdc1197",
    "bge-small-en-v1.5/tokenizer.json": "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66",
    "bge-small-en-v1.5/config.json": "fa73f90bf92c8cace1fbcb709626306f2bdbc9ea3e5b5f94b440df9b6aa56350",
}

EMBEDDER_PRESETS: Dict[str, Dict[str, object]] = {
    "all-MiniLM-L6-v2": {
        "model_id": "all-MiniLM-L6-v2-int8",
        "dim": 384,
        "pooling": "mean",
        "query_prefix": "",
        "max_length": 256,
        "onnx_file": "model_int8.onnx",
        "sha256": KNOWN_MODEL_SHA256["all-MiniLM-L6-v2/model_int8.onnx"],
    },
    "bge-small-en-v1.5": {
        "model_id": "bge-small-en-v1.5-int8",
        "dim": 384,
        "pooling": "cls",
        "query_prefix": "Represent this sentence for searching relevant passages: ",
        "max_length": 512,
        "onnx_file": "model_int8.onnx",
        "sha256": KNOWN_MODEL_SHA256["bge-small-en-v1.5/model_int8.onnx"],
    },
}


@dataclass
class BoresightSettings:
    root_dir: Path
    db_path: Path
    schema_path: Path
    data_dir: Path
    models_dir: Path
    asmie_lib_path: Path
    asmie_py_dir: Path
    llm_model_path: Path
    llm_tokenizer_path: Path
    llm_model_id: str
    lora_path: Optional[Path]
    lora_sha256: Optional[str]
    embedder_name: str
    embedder_dir: Path
    threads: int
    kv_dtype: str
    max_seq_len: int
    max_batch_tokens: int
    kv_sink_len: int
    turboquant_kv: bool
    ctx_pool_size: int
    offline: bool
    host: str
    port: int
    api_token: Optional[str]
    readonly: bool = False
    asmie_pool_timeout_s: float = 120.0
    allowed_origins: List[str] = field(default_factory=list)
    public_url: Optional[str] = None
    rrf_k: int = 60
    rrf_alpha: float = 0.5
    receipt_key_path: Optional[Path] = None
    logos_dir: Optional[Path] = None
    subdomains_dir: Optional[Path] = None
    frontend_dist_dir: Optional[Path] = None
    trainset_dir: Optional[Path] = None
    portable_dir: Optional[Path] = None

    def __post_init__(self) -> None:
        if self.receipt_key_path is None:
            self.receipt_key_path = self.data_dir / ".receipt_key"
        if self.logos_dir is None:
            self.logos_dir = self.data_dir / "logos"
        if self.subdomains_dir is None:
            self.subdomains_dir = self.data_dir / "subdomains"
        if self.frontend_dist_dir is None:
            self.frontend_dist_dir = self.root_dir / "frontend" / "dist"
        if self.trainset_dir is None:
            self.trainset_dir = self.data_dir / "trainset"
        if self.portable_dir is None:
            self.portable_dir = self.data_dir / "portable"

    @classmethod
    def from_env(
        cls,
        *,
        db_path: Optional[str | Path] = None,
        embedder_dir: Optional[str | Path] = None,
        lora_path: Optional[str | Path] = None,
    ) -> "BoresightSettings":
        root = _default_root()
        raw_db = (
            str(db_path)
            if db_path is not None
            else (
                os.environ.get("BORESIGHT_DB")
                or os.environ.get("HEXBRAIN_DB")
                or str(root / "data" / "boresight.db")
            )
        )
        resolved_db = Path(raw_db).expanduser().resolve()
        data_dir = Path(os.environ.get("BORESIGHT_DATA_DIR", str(root / "data"))).expanduser().resolve()
        models_dir = Path(
            os.environ.get("BORESIGHT_MODELS_DIR", str(root / "data" / "models"))
        ).expanduser().resolve()

        asmie_lib = _resolve_asmie_lib(root)
        asmie_py_dir = Path(
            os.environ.get("BORESIGHT_ASMIE_PY_DIR", str(root / "asmie" / "bindings" / "python"))
        ).expanduser().resolve()

        llm_model = Path(
            os.environ.get(
                "BORESIGHT_LLM_PATH",
                str(models_dir / "llm" / "qwen2.5-coder-3b-instruct-q4_0.gguf"),
            )
        ).expanduser().resolve()
        llm_tok = Path(
            os.environ.get(
                "BORESIGHT_LLM_TOKENIZER",
                str(models_dir / "llm" / "qwen2.5-coder-3b-instruct.tokenizer.json"),
            )
        ).expanduser().resolve()

        raw_lora = str(lora_path) if lora_path is not None else os.environ.get("BORESIGHT_LORA_PATH")
        resolved_lora = Path(raw_lora).expanduser().resolve() if raw_lora and raw_lora.strip() else None
        lora_sha = (os.environ.get("BORESIGHT_LORA_SHA256") or "").strip() or None

        emb_name = (os.environ.get("BORESIGHT_EMBEDDER") or "all-MiniLM-L6-v2").strip()
        if embedder_dir is not None:
            resolved_emb_dir = Path(embedder_dir).expanduser().resolve()
            if resolved_emb_dir.name in EMBEDDER_PRESETS:
                emb_name = resolved_emb_dir.name
        else:
            env_emb_dir = os.environ.get("BORESIGHT_EMBEDDER_DIR")
            resolved_emb_dir = (
                Path(env_emb_dir).expanduser().resolve()
                if env_emb_dir
                else (models_dir / "embedders" / emb_name)
            )
            if resolved_emb_dir.name in EMBEDDER_PRESETS:
                emb_name = resolved_emb_dir.name

        origins_raw = ",".join(
            filter(
                None,
                [
                    os.environ.get("BORESIGHT_ALLOWED_ORIGINS", ""),
                    os.environ.get("HEXBRAIN_ALLOWED_ORIGINS", ""),
                ],
            )
        )
        allowed_origins = [o.strip() for o in origins_raw.split(",") if o.strip()]

        raw_key = os.environ.get("BORESIGHT_RECEIPT_KEY")
        receipt_key = Path(raw_key).expanduser().resolve() if raw_key else (data_dir / ".receipt_key")

        # Keep subdomains & logos beside DB when using custom DB dirs if those subdirs exist
        subdomains_dir = resolved_db.parent / "subdomains"
        if not subdomains_dir.exists() and (data_dir / "subdomains").exists():
            subdomains_dir = data_dir / "subdomains"
        logos_dir = resolved_db.parent / "logos"
        if not logos_dir.exists() and (data_dir / "logos").exists():
            logos_dir = data_dir / "logos"

        return cls(
            root_dir=root,
            db_path=resolved_db,
            schema_path=root / "db" / "schema.sql",
            data_dir=data_dir,
            models_dir=models_dir,
            asmie_lib_path=asmie_lib,
            asmie_py_dir=asmie_py_dir,
            llm_model_path=llm_model,
            llm_tokenizer_path=llm_tok,
            llm_model_id=(os.environ.get("BORESIGHT_LLM_ID") or "qwen2.5-coder-3b-instruct").strip(),
            lora_path=resolved_lora,
            lora_sha256=lora_sha,
            embedder_name=emb_name,
            embedder_dir=resolved_emb_dir,
            threads=max(1, _parse_int(os.environ.get("BORESIGHT_THREADS"), 6)),
            kv_dtype=(os.environ.get("BORESIGHT_KV_DTYPE") or "i8").strip().lower(),
            max_seq_len=max(512, _parse_int(os.environ.get("BORESIGHT_MAX_SEQ_LEN"), 4096)),
            max_batch_tokens=max(1, _parse_int(os.environ.get("BORESIGHT_MAX_BATCH_TOKENS"), 64)),
            kv_sink_len=max(0, _parse_int(os.environ.get("BORESIGHT_KV_SINK_LEN"), 4)),
            turboquant_kv=_parse_bool(os.environ.get("BORESIGHT_TURBOQUANT"), False),
            ctx_pool_size=max(1, min(4, _parse_int(os.environ.get("BORESIGHT_CTX_POOL"), 1))),
            offline=_parse_bool(os.environ.get("BORESIGHT_OFFLINE"), True),
            host=(os.environ.get("BORESIGHT_HOST") or "127.0.0.1").strip(),
            port=_parse_int(os.environ.get("BORESIGHT_PORT"), 8787),
            api_token=(os.environ.get("BORESIGHT_API_TOKEN") or "").strip() or None,
            readonly=_parse_bool(os.environ.get("BORESIGHT_READONLY"), False),
            asmie_pool_timeout_s=max(
                1.0, _parse_float(os.environ.get("BORESIGHT_POOL_TIMEOUT"), 120.0)
            ),
            allowed_origins=allowed_origins,
            public_url=(os.environ.get("BORESIGHT_PUBLIC_URL") or "").strip() or None,
            rrf_k=max(1, _parse_int(os.environ.get("BORESIGHT_RRF_K"), 60)),
            rrf_alpha=max(0.0, min(1.0, _parse_float(os.environ.get("BORESIGHT_RRF_ALPHA"), 0.5))),
            receipt_key_path=receipt_key,
            logos_dir=logos_dir,
            subdomains_dir=subdomains_dir,
            frontend_dist_dir=root / "frontend" / "dist",
            trainset_dir=data_dir / "trainset",
            portable_dir=data_dir / "portable",
        )


_DEFAULT_SETTINGS: Optional[BoresightSettings] = None


def get_settings() -> BoresightSettings:
    global _DEFAULT_SETTINGS
    if _DEFAULT_SETTINGS is None:
        _DEFAULT_SETTINGS = BoresightSettings.from_env()
    return _DEFAULT_SETTINGS


def reset_settings(settings: Optional[BoresightSettings] = None) -> BoresightSettings:
    global _DEFAULT_SETTINGS
    _DEFAULT_SETTINGS = settings if settings is not None else BoresightSettings.from_env()
    return _DEFAULT_SETTINGS
