"""PEFT LoRA -> ASMIE v0.4.0 `.asml` hot-swappable adapter tooling & recipe generator.

Generates:
  - `data/trainset/lora_config.json`: portable geometry & hyperparameters matching
    the active base GGUF and ASMIE `.asml` v1 (`include/asmie/asmie_frontier.h`)
  - `data/trainset/train_lora_to_asml.py`: reproducible standalone script for
    TRL `SFTTrainer` (assistant-only completion loss masking, eval-set best-checkpoint
    selection, cosine LR + warmup, gradient checkpointing, optional 4-bit QLoRA, and
    optional `DPOTrainer` preference stage), direct conversion to `.asml` via
    `asmie/tools/convert_to_asmie.py --export-lora --sha256`, and `--dry-run` /
    `--synthesize-smoke-asml` verification on CPU.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
from typing import Any, Dict, Optional, Tuple

from ..config import _resolve_asmie_lib

_DEFAULT_GEOMETRY: Dict[str, Any] = {
    "arch": "qwen2",
    "n_layers": 36,
    "hidden_size": 2048,
    "n_embd": 2048,
    "n_heads": 16,
    "n_kv_heads": 2,
    "head_dim": 128,
    "kv_dim": 256,
    "ffn_dim": 11008,
    "vocab_size": 151936,
    "chat_template": "chatml",
    "stop_token_id": 151645,
    "geometry_source": "default_fallback",
}

_GGUF_SCALAR_FMT: Dict[int, str] = {
    0: "<B",
    1: "<b",
    2: "<H",
    3: "<h",
    4: "<I",
    5: "<i",
    6: "<f",
    7: "<B",
    10: "<Q",
    11: "<q",
    12: "<d",
}


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _calc_asml_payload_bytes(
    n_layers: int,
    rank: int,
    hidden_size: int,
    kv_dim: int,
    ffn_dim: int,
    targets: Tuple[str, ...],
) -> int:
    dims = {
        "wq": (hidden_size, hidden_size),
        "wk": (hidden_size, kv_dim),
        "wv": (hidden_size, kv_dim),
        "wo": (hidden_size, hidden_size),
        "w_gate": (hidden_size, ffn_dim),
        "w_up": (hidden_size, ffn_dim),
        "w_down": (ffn_dim, hidden_size),
    }
    per_layer_elems = 0
    for t in targets:
        in_d, out_d = dims[t]
        per_layer_elems += rank * in_d + out_d * rank
    return n_layers * per_layer_elems * 4  # FP32 LE


def read_gguf_geometry(gguf_path: Path) -> Dict[str, Any]:
    """Stream-read GGUF v2/v3 header KV metadata without loading tensor weights into RAM."""
    with gguf_path.open("rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24 or hdr[:4] != b"GGUF":
            raise ValueError(f"Not a valid GGUF file: {gguf_path}")
        version, n_tensors, n_kv = struct.unpack("<IQQ", hdr[4:24])
        if version not in (2, 3) or n_kv > 1_000_000 or n_tensors > 1_000_000:
            raise ValueError(f"Unsupported GGUF header (ver={version}, n_kv={n_kv})")

        def _rd_exact(n: int) -> bytes:
            data = f.read(n)
            if len(data) != n:
                raise ValueError("Truncated GGUF metadata stream")
            return data

        def _rd_str() -> bytes:
            slen = struct.unpack("<Q", _rd_exact(8))[0]
            if slen > 64 * 1024 * 1024:
                raise ValueError(f"Excessive GGUF string length: {slen}")
            return _rd_exact(slen)

        def _skip_str() -> None:
            slen = struct.unpack("<Q", _rd_exact(8))[0]
            f.seek(slen, 1)

        def _rd_val(vt: int, keep: bool = True, depth: int = 0) -> Any:
            if depth > 16:
                raise ValueError("Excessive GGUF nested array depth")
            if vt in _GGUF_SCALAR_FMT:
                fmt = _GGUF_SCALAR_FMT[vt]
                sz = struct.calcsize(fmt)
                if keep:
                    return struct.unpack(fmt, _rd_exact(sz))[0]
                f.seek(sz, 1)
                return None
            if vt == 8:
                if keep:
                    return _rd_str()
                _skip_str()
                return None
            if vt == 9:
                et, cnt = struct.unpack("<IQ", _rd_exact(12))
                if et in _GGUF_SCALAR_FMT:
                    f.seek(struct.calcsize(_GGUF_SCALAR_FMT[et]) * cnt, 1)
                    return ("__array_len__", int(cnt))
                if et == 8:
                    for _ in range(cnt):
                        _skip_str()
                    return ("__array_len__", int(cnt))
                for _ in range(cnt):
                    _rd_val(et, keep=False, depth=depth + 1)
                return ("__array_len__", int(cnt))
            raise ValueError(f"Unknown GGUF metadata type {vt}")

        kv: Dict[str, Any] = {}
        for _ in range(n_kv):
            key = _rd_str().decode("utf-8", errors="replace")
            vt = struct.unpack("<I", _rd_exact(4))[0]
            keep = not key.startswith("tokenizer.ggml.") or key in (
                "tokenizer.ggml.tokens",
                "tokenizer.ggml.eos_token_id",
                "tokenizer.ggml.bos_token_id",
            )
            kv[key] = _rd_val(vt, keep=keep)

    arch_raw = kv.get("general.architecture", b"qwen2")
    arch = arch_raw.decode("utf-8", errors="replace") if isinstance(arch_raw, (bytes, bytearray)) else str(arch_raw)
    n_layers = int(kv.get(f"{arch}.block_count", 0))
    n_embd = int(kv.get(f"{arch}.embedding_length", 0))
    n_heads = int(kv.get(f"{arch}.attention.head_count", 0))
    n_kv_heads = int(kv.get(f"{arch}.attention.head_count_kv", n_heads))
    ffn_dim = int(kv.get(f"{arch}.feed_forward_length", 0))
    if n_layers <= 0 or n_embd <= 0 or n_heads <= 0 or ffn_dim <= 0:
        raise ValueError(
            f"Incomplete GGUF geometry for arch={arch}: L={n_layers}, H={n_embd}, heads={n_heads}, ffn={ffn_dim}"
        )
    head_dim = int(kv.get(f"{arch}.attention.key_length", n_embd // n_heads))
    kv_dim = n_kv_heads * head_dim

    vocab_size = int(kv.get(f"{arch}.vocab_size", 0))
    if vocab_size <= 0:
        tok_meta = kv.get("tokenizer.ggml.tokens")
        if isinstance(tok_meta, tuple) and len(tok_meta) == 2 and tok_meta[0] == "__array_len__":
            vocab_size = int(tok_meta[1])
    stop_token_id = int(kv.get("tokenizer.ggml.eos_token_id", 151645))

    return {
        "arch": arch,
        "n_layers": n_layers,
        "hidden_size": n_embd,
        "n_embd": n_embd,
        "n_heads": n_heads,
        "n_kv_heads": n_kv_heads,
        "head_dim": head_dim,
        "kv_dim": kv_dim,
        "ffn_dim": ffn_dim,
        "vocab_size": vocab_size or 151936,
        "chat_template": "chatml" if "qwen" in arch.lower() else arch.lower(),
        "stop_token_id": stop_token_id,
        "geometry_source": "gguf_metadata",
    }


def _read_asmie_model_geometry(model_path: Path, repo_root: Path) -> Optional[Dict[str, Any]]:
    """Fallback geometry reader via `AsmieModel.config` using portable `_resolve_asmie_lib()`."""
    lib_path = _resolve_asmie_lib(repo_root)
    py_dir = repo_root / "asmie" / "bindings" / "python"
    if not lib_path.is_file() or not py_dir.is_dir():
        return None
    py_str = str(py_dir)
    if py_str not in sys.path:
        sys.path.insert(0, py_str)
    try:
        import asmie  # type: ignore

        with asmie.AsmieModel(model_path, lib_path=lib_path, use_mmap=True) as model:
            cfg = model.config
            head_dim = int(cfg.head_dim) if int(cfg.head_dim) > 0 else (int(cfg.hidden_size) // max(1, int(cfg.n_heads)))
            n_kv_heads = int(cfg.n_kv_heads) if int(cfg.n_kv_heads) > 0 else int(cfg.n_heads)
            return {
                "arch": str(cfg.arch),
                "n_layers": int(cfg.n_layers),
                "hidden_size": int(cfg.hidden_size),
                "n_embd": int(cfg.hidden_size),
                "n_heads": int(cfg.n_heads),
                "n_kv_heads": n_kv_heads,
                "head_dim": head_dim,
                "kv_dim": n_kv_heads * head_dim,
                "ffn_dim": int(cfg.intermediate_size),
                "vocab_size": int(cfg.vocab_size),
                "chat_template": "chatml",
                "stop_token_id": 151645,
                "geometry_source": "asmie_model_config",
            }
    except Exception:
        return None


def resolve_base_model_geometry(base_path: Path, repo_root: Path) -> Dict[str, Any]:
    """Dynamically inspect base model geometry from GGUF metadata or `AsmieModel.config`."""
    if base_path.is_file():
        try:
            return read_gguf_geometry(base_path)
        except Exception:
            pass
        asmie_geo = _read_asmie_model_geometry(base_path, repo_root)
        if asmie_geo is not None:
            return asmie_geo
    return dict(_DEFAULT_GEOMETRY)


_TRAIN_SCRIPT = '''#!/usr/bin/env python3
"""Reproducible Boresight Security PEFT LoRA -> ASMIE v0.4.0 `.asml` Pipeline.

Modes:
  1. Validate trainsets, base GGUF geometry & converter without GPU:
       python3 data/trainset/train_lora_to_asml.py --dry-run

  2. Synthesize & verify a real SHA-256-attested smoke `.asml` adapter on CPU
     (exercises ASMIE v0.4.0 `AsmieLora` + `ctx.attach_lora` hot-swap end-to-end):
       python3 data/trainset/train_lora_to_asml.py --synthesize-smoke-asml

  3. Convert an existing PEFT `adapter_model.safetensors` into `.asml`:
       python3 data/trainset/train_lora_to_asml.py \\
         --convert-peft ./runs/boresight-lora/adapter_model.safetensors \\
         --out-asml data/models/lora/boresight-sec-r16.asml

  4. Full PEFT SFT LoRA training (TRL SFTTrainer + assistant-only completion loss
     masking, eval best-checkpoint selection, cosine LR, gradient checkpointing,
     optional 4-bit `--qlora`, and optional `--dpo` preference stage):
       python3 data/trainset/train_lora_to_asml.py --train --qlora --dpo \\
         --hf-base-model Qwen/Qwen2.5-Coder-3B-Instruct \\
         --peft-out ./runs/boresight-lora \\
         --out-asml data/models/lora/boresight-sec-r16.asml
"""

from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from typing import Any, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = SCRIPT_DIR / "lora_config.json"

_GGUF_SCALAR_FMT = {
    0: "<B",
    1: "<b",
    2: "<H",
    3: "<h",
    4: "<I",
    5: "<i",
    6: "<f",
    7: "<B",
    10: "<Q",
    11: "<q",
    12: "<d",
}


def load_cfg() -> dict:
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def resolve_repo_root(cfg: dict, cli_repo_root: Optional[str] = None) -> Path:
    """Resolve Boresight repo root portably without relying on hardcoded host paths."""
    if cli_repo_root:
        return Path(cli_repo_root).expanduser().resolve()
    env_root = os.environ.get("BORESIGHT_ROOT")
    if env_root and env_root.strip():
        return Path(env_root).expanduser().resolve()

    marker_rel = Path("asmie") / "tools" / "convert_to_asmie.py"
    for base in (SCRIPT_DIR, Path.cwd().resolve()):
        for cand in (base, *base.parents):
            if (cand / marker_rel).is_file() or (cand / "db" / "schema.sql").is_file():
                return cand.resolve()

    rel_hint = cfg.get("repo_root_rel") or "../.."
    return (SCRIPT_DIR / rel_hint).resolve()


def resolve_asmie_lib(repo_root: Path) -> Path:
    """Resolve ASMIE shared library portably across Linux, macOS, and Windows."""
    backend_dir = repo_root / "backend"
    if backend_dir.is_dir():
        bstr = str(backend_dir)
        if bstr not in sys.path:
            sys.path.insert(0, bstr)
        try:
            from boresight.config import _resolve_asmie_lib  # type: ignore

            return _resolve_asmie_lib(repo_root)
        except Exception:
            pass

    env_lib = os.environ.get("BORESIGHT_ASMIE_LIB") or os.environ.get("ASMIE_LIB_PATH")
    if env_lib and env_lib.strip():
        return Path(env_lib).expanduser().resolve()

    if sys.platform.startswith("win"):
        exts = (".dll", ".so", ".dylib")
        prefixes = ("", "lib")
        sys_dirs = (
            Path(os.environ.get("SystemRoot", r"C:\\Windows")) / "System32",
            Path(os.environ.get("ProgramFiles", r"C:\\Program Files")) / "asmie" / "bin",
        )
    elif sys.platform == "darwin":
        exts = (".dylib", ".so", ".dll")
        prefixes = ("lib", "")
        sys_dirs = (Path("/opt/homebrew/lib"), Path("/usr/local/lib"), Path("/usr/lib"))
    else:
        exts = (".so", ".dylib", ".dll")
        prefixes = ("lib", "")
        sys_dirs = (
            Path("/usr/local/lib"),
            Path("/usr/lib"),
            Path("/usr/lib/x86_64-linux-gnu"),
            Path("/usr/lib/aarch64-linux-gnu"),
        )

    lib_names = tuple(f"{pfx}asmie{ext}" for ext in exts for pfx in prefixes)
    build_dirs = (
        repo_root / "asmie" / "build",
        repo_root / "asmie" / "build" / "native",
        repo_root / "asmie" / "build" / "Release",
        repo_root / "asmie" / "build" / "bin",
    )
    for directory in (*build_dirs, *sys_dirs):
        for name in lib_names:
            cand = directory / name
            if cand.exists():
                return cand.resolve()
    return (repo_root / "asmie" / "build" / lib_names[0]).resolve()


def read_gguf_geometry(gguf_path: Path) -> Dict[str, Any]:
    """Stream-read GGUF v2/v3 metadata to obtain exact model geometry dynamically."""
    with gguf_path.open("rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24 or hdr[:4] != b"GGUF":
            raise ValueError(f"Not a valid GGUF file: {gguf_path}")
        version, n_tensors, n_kv = struct.unpack("<IQQ", hdr[4:24])
        if version not in (2, 3) or n_kv > 1_000_000 or n_tensors > 1_000_000:
            raise ValueError(f"Unsupported GGUF header (ver={version}, n_kv={n_kv})")

        def _rd_exact(n: int) -> bytes:
            data = f.read(n)
            if len(data) != n:
                raise ValueError("Truncated GGUF metadata stream")
            return data

        def _rd_str() -> bytes:
            slen = struct.unpack("<Q", _rd_exact(8))[0]
            return _rd_exact(slen)

        def _skip_str() -> None:
            slen = struct.unpack("<Q", _rd_exact(8))[0]
            f.seek(slen, 1)

        def _rd_val(vt: int, keep: bool = True, depth: int = 0) -> Any:
            if depth > 16:
                raise ValueError("Excessive GGUF nested array depth")
            if vt in _GGUF_SCALAR_FMT:
                fmt = _GGUF_SCALAR_FMT[vt]
                sz = struct.calcsize(fmt)
                if keep:
                    return struct.unpack(fmt, _rd_exact(sz))[0]
                f.seek(sz, 1)
                return None
            if vt == 8:
                if keep:
                    return _rd_str()
                _skip_str()
                return None
            if vt == 9:
                et, cnt = struct.unpack("<IQ", _rd_exact(12))
                if et in _GGUF_SCALAR_FMT:
                    f.seek(struct.calcsize(_GGUF_SCALAR_FMT[et]) * cnt, 1)
                    return ("__array_len__", int(cnt))
                if et == 8:
                    for _ in range(cnt):
                        _skip_str()
                    return ("__array_len__", int(cnt))
                for _ in range(cnt):
                    _rd_val(et, keep=False, depth=depth + 1)
                return ("__array_len__", int(cnt))
            raise ValueError(f"Unknown GGUF value type {vt}")

        kv: Dict[str, Any] = {}
        for _ in range(n_kv):
            key = _rd_str().decode("utf-8", errors="replace")
            vt = struct.unpack("<I", _rd_exact(4))[0]
            keep = not key.startswith("tokenizer.ggml.") or key in (
                "tokenizer.ggml.tokens",
                "tokenizer.ggml.eos_token_id",
            )
            kv[key] = _rd_val(vt, keep=keep)

    arch_raw = kv.get("general.architecture", b"qwen2")
    arch = arch_raw.decode("utf-8", errors="replace") if isinstance(arch_raw, (bytes, bytearray)) else str(arch_raw)
    n_layers = int(kv.get(f"{arch}.block_count", 0))
    n_embd = int(kv.get(f"{arch}.embedding_length", 0))
    n_heads = int(kv.get(f"{arch}.attention.head_count", 0))
    n_kv_heads = int(kv.get(f"{arch}.attention.head_count_kv", n_heads))
    ffn_dim = int(kv.get(f"{arch}.feed_forward_length", 0))
    head_dim = int(kv.get(f"{arch}.attention.key_length", n_embd // max(1, n_heads)))
    kv_dim = n_kv_heads * head_dim
    vocab_size = int(kv.get(f"{arch}.vocab_size", 0))
    if vocab_size <= 0:
        tok_meta = kv.get("tokenizer.ggml.tokens")
        if isinstance(tok_meta, tuple) and len(tok_meta) == 2 and tok_meta[0] == "__array_len__":
            vocab_size = int(tok_meta[1])
    return {
        "arch": arch,
        "n_layers": n_layers,
        "hidden_size": n_embd,
        "n_embd": n_embd,
        "n_heads": n_heads,
        "n_kv_heads": n_kv_heads,
        "head_dim": head_dim,
        "kv_dim": kv_dim,
        "ffn_dim": ffn_dim,
        "vocab_size": vocab_size,
        "stop_token_id": int(kv.get("tokenizer.ggml.eos_token_id", 151645)),
        "geometry_source": "gguf_metadata",
    }


def detect_model_geometry(repo_root: Path, base_gguf: Path, fallback_geo: Dict[str, Any]) -> Dict[str, Any]:
    """Read geometry dynamically from GGUF metadata or `AsmieModel.config`, falling back to config."""
    if base_gguf.is_file():
        try:
            geo = read_gguf_geometry(base_gguf)
            if geo.get("n_layers", 0) > 0 and geo.get("n_embd", 0) > 0:
                return geo
        except Exception:
            pass
        lib_path = resolve_asmie_lib(repo_root)
        py_bindings = repo_root / "asmie" / "bindings" / "python"
        if lib_path.is_file() and py_bindings.is_dir():
            py_str = str(py_bindings)
            if py_str not in sys.path:
                sys.path.insert(0, py_str)
            try:
                import asmie  # type: ignore

                with asmie.AsmieModel(base_gguf, lib_path=lib_path, use_mmap=True) as model:
                    mc = model.config
                    hd = int(mc.head_dim) or (int(mc.hidden_size) // max(1, int(mc.n_heads)))
                    nkvh = int(mc.n_kv_heads) or int(mc.n_heads)
                    return {
                        "arch": str(mc.arch),
                        "n_layers": int(mc.n_layers),
                        "hidden_size": int(mc.hidden_size),
                        "n_embd": int(mc.hidden_size),
                        "n_heads": int(mc.n_heads),
                        "n_kv_heads": nkvh,
                        "head_dim": hd,
                        "kv_dim": nkvh * hd,
                        "ffn_dim": int(mc.intermediate_size),
                        "vocab_size": int(mc.vocab_size),
                        "stop_token_id": int(fallback_geo.get("stop_token_id", 151645)),
                        "geometry_source": "asmie_model_config",
                    }
            except Exception:
                pass
    return dict(fallback_geo)


def render_chatml(messages: List[Dict[str, Any]]) -> str:
    parts = []
    for m in messages:
        role = m.get("role", "user")
        content = m.get("content", "")
        parts.append(f"<|im_start|>{role}\\n{content}<|im_end|>\\n")
    return "".join(parts)


def load_chat_jsonl_records(files: List[str]) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for rel in files:
        p = SCRIPT_DIR / rel
        if not p.is_file():
            continue
        with p.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    obj = json.loads(line)
                    msgs = obj.get("messages") or []
                    if msgs:
                        records.append({"messages": msgs, "text": render_chatml(msgs)})
    return records


def load_dpo_jsonl_records(files: List[str]) -> List[Dict[str, str]]:
    records: List[Dict[str, str]] = []
    for rel in files:
        p = SCRIPT_DIR / rel
        if not p.is_file():
            continue
        with p.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                obj = json.loads(line)
                prompt = str(obj.get("prompt") or "").strip()
                chosen = str(obj.get("chosen") or "").strip()
                rejected = str(obj.get("rejected") or "").strip()
                if not (prompt and chosen and rejected):
                    continue
                if "<|im_start|>" not in prompt:
                    prompt_fmt = f"<|im_start|>user\\n{prompt}<|im_end|>\\n<|im_start|>assistant\\n"
                else:
                    prompt_fmt = prompt
                if not chosen.endswith("<|im_end|>"):
                    chosen = f"{chosen}<|im_end|>"
                if not rejected.endswith("<|im_end|>"):
                    rejected = f"{rejected}<|im_end|>"
                records.append({"prompt": prompt_fmt, "chosen": chosen, "rejected": rejected})
    return records


def _filter_supported_kwargs(fn_or_cls: Any, kwargs: Dict[str, Any]) -> Dict[str, Any]:
    sig = inspect.signature(fn_or_cls)
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
        return dict(kwargs)
    return {k: v for k, v in kwargs.items() if k in sig.parameters}


class AssistantOnlyCompletionCollator:
    """Loss-masking collator computing cross-entropy ONLY on assistant response spans."""

    def __init__(
        self,
        tokenizer: Any,
        *,
        response_template: str = "<|im_start|>assistant\\n",
        end_template: str = "<|im_end|>",
        ignore_index: int = -100,
    ) -> None:
        self.tokenizer = tokenizer
        self.pad_token_id = int(
            tokenizer.pad_token_id if tokenizer.pad_token_id is not None else (tokenizer.eos_token_id or 0)
        )
        self.ignore_index = ignore_index
        self.response_ids = list(tokenizer.encode(response_template, add_special_tokens=False))
        self.end_ids = list(tokenizer.encode(end_template, add_special_tokens=False))

    def _mask_labels(self, input_ids: List[int]) -> List[int]:
        labels = [self.ignore_index] * len(input_ids)
        rlen = len(self.response_ids)
        elen = len(self.end_ids)
        if rlen == 0:
            return list(input_ids)

        i = 0
        n = len(input_ids)
        while i <= n - rlen:
            if input_ids[i : i + rlen] == self.response_ids:
                j = i + rlen
                while j < n:
                    labels[j] = input_ids[j]
                    if elen > 0 and j + 1 >= elen and input_ids[j - elen + 1 : j + 1] == self.end_ids:
                        j += 1
                        break
                    j += 1
                i = j
            else:
                i += 1
        return labels

    def __call__(self, features: List[Dict[str, Any]]) -> Dict[str, Any]:
        import torch  # type: ignore

        max_len = max(len(f["input_ids"]) for f in features)
        batch_ids: List[List[int]] = []
        batch_mask: List[List[int]] = []
        batch_labels: List[List[int]] = []

        for f in features:
            ids = list(f["input_ids"])
            mask = list(f.get("attention_mask") or ([1] * len(ids)))
            labels = self._mask_labels(ids)
            pad_n = max_len - len(ids)
            if pad_n > 0:
                ids.extend([self.pad_token_id] * pad_n)
                mask.extend([0] * pad_n)
                labels.extend([self.ignore_index] * pad_n)
            batch_ids.append(ids)
            batch_mask.append(mask)
            batch_labels.append(labels)

        return {
            "input_ids": torch.tensor(batch_ids, dtype=torch.long),
            "attention_mask": torch.tensor(batch_mask, dtype=torch.long),
            "labels": torch.tensor(batch_labels, dtype=torch.long),
        }


def convert_to_asml(
    repo_root: Path,
    base_gguf: Path,
    out_asml: Path,
    *,
    rank: int,
    alpha: float,
    targets: str,
    peft_safetensors: Path | None = None,
) -> str:
    converter = repo_root / "asmie" / "tools" / "convert_to_asmie.py"
    if not converter.is_file():
        raise FileNotFoundError(f"ASMIE converter not found: {converter}")
    if not base_gguf.is_file():
        raise FileNotFoundError(f"Base GGUF not found: {base_gguf}")
    out_asml.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        str(converter),
        str(base_gguf),
        "--export-lora",
        str(out_asml),
        "--lora-rank",
        str(rank),
        "--lora-alpha",
        str(alpha),
        "--lora-targets",
        targets,
        "--sha256",
    ]
    if peft_safetensors is not None:
        cmd.extend(["--lora-safetensors", str(peft_safetensors)])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"convert_to_asmie.py failed (rc={proc.returncode}):\\n{proc.stdout}\\n{proc.stderr}"
        )
    digest = sha256_file(out_asml)
    print(f"[OK] Exported ASMIE .asml adapter -> {out_asml} ({out_asml.stat().st_size / 1e6:.2f} MB)")
    print(f"     File SHA-256 : {digest}")
    print(f"     Hot-swap env : BORESIGHT_LORA_PATH={out_asml}")
    return digest


def run_dry_run(cfg: dict, repo_root: Path) -> int:
    base_gguf = repo_root / cfg["base_gguf_rel"]
    converter = repo_root / cfg.get("converter_rel", "asmie/tools/convert_to_asmie.py")
    lib_path = resolve_asmie_lib(repo_root)
    geo = detect_model_geometry(repo_root, base_gguf, cfg.get("model_geometry") or {})
    print("=== Boresight LoRA -> ASMIE .asml Dry-Run Check ===")
    print(f"  Repo Root   : {repo_root}")
    print(f"  Base GGUF   : {base_gguf} ({'OK' if base_gguf.is_file() else 'MISSING'})")
    print(f"  ASMIE Lib   : {lib_path} ({'OK' if lib_path.is_file() else 'MISSING'})")
    print(f"  Converter   : {converter} ({'OK' if converter.is_file() else 'MISSING'})")
    print(
        f"  Geometry    : arch={geo.get('arch')} L={geo.get('n_layers')} "
        f"H={geo.get('n_embd', geo.get('hidden_size'))} heads={geo.get('n_heads')} "
        f"kv_heads={geo.get('n_kv_heads')} FFN={geo.get('ffn_dim')} "
        f"(source={geo.get('geometry_source', 'config')})"
    )
    print(
        f"  LoRA Spec   : rank={cfg['lora']['rank']} alpha={cfg['lora']['alpha']} "
        f"targets={cfg['lora']['asmie_targets']} est_asml={cfg['lora']['estimated_asml_bytes']/1e6:.2f} MB"
    )
    ok = base_gguf.is_file() and converter.is_file()
    for split_key in ("train_files", "val_files", "dpo_train_files", "dpo_val_files"):
        for rel in cfg["datasets"].get(split_key, []):
            p = SCRIPT_DIR / rel
            if p.is_file():
                with p.open("r", encoding="utf-8") as f:
                    lines = sum(1 for _ in f)
                print(f"  Dataset     : [{split_key}] {rel} ({lines} examples)")
            else:
                required = split_key == "train_files"
                print(f"  Dataset     : [{split_key}] {rel} ({'MISSING' if required else 'OPTIONAL-MISSING'})")
                if required:
                    ok = False
    return 0 if ok else 1


def run_smoke_asml(cfg: dict, repo_root: Path, out_asml: Path) -> int:
    base_gguf = repo_root / cfg["base_gguf_rel"]
    # Use compact rank=4 wq,wv smoke adapter (~1.3 MB) so verification is instant
    convert_to_asml(
        repo_root,
        base_gguf,
        out_asml,
        rank=4,
        alpha=8.0,
        targets="wq,wv",
        peft_safetensors=None,
    )
    lib_path = resolve_asmie_lib(repo_root)
    py_bindings = repo_root / "asmie" / "bindings" / "python"
    if lib_path.is_file() and py_bindings.is_dir():
        py_str = str(py_bindings)
        if py_str not in sys.path:
            sys.path.insert(0, py_str)
        import asmie  # type: ignore

        with asmie.AsmieLora(out_asml, lib_path=lib_path) as lora:
            print(
                f"[VERIFY] ASMIE loaded .asml cleanly: rank={lora.rank} "
                f"layers={lora.n_layers} sha256={lora.sha256_hex[:16]}..."
            )
    return 0


def _load_hf_base_model(
    hf_base: str,
    *,
    qlora: bool,
    gradient_checkpointing: bool,
) -> Any:
    import torch  # type: ignore
    from transformers import AutoModelForCausalLM  # type: ignore

    model_kwargs: Dict[str, Any] = {
        "device_map": "auto" if torch.cuda.is_available() else None,
    }
    if qlora:
        from transformers import BitsAndBytesConfig  # type: ignore

        compute_dtype = (
            torch.bfloat16
            if (torch.cuda.is_available() and torch.cuda.is_bf16_supported())
            else torch.float16
        )
        model_kwargs["quantization_config"] = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=compute_dtype,
        )
    else:
        model_kwargs["torch_dtype"] = torch.bfloat16 if torch.cuda.is_available() else torch.float32

    model = AutoModelForCausalLM.from_pretrained(hf_base, **model_kwargs)
    if gradient_checkpointing:
        model.config.use_cache = False
    if qlora:
        from peft import prepare_model_for_kbit_training  # type: ignore

        model = prepare_model_for_kbit_training(
            model, use_gradient_checkpointing=gradient_checkpointing
        )
    elif gradient_checkpointing and hasattr(model, "gradient_checkpointing_enable"):
        model.gradient_checkpointing_enable()
    return model


def run_train(
    cfg: dict,
    repo_root: Path,
    *,
    hf_base: str,
    peft_out: Path,
    out_asml: Path,
    epochs: int,
    lr: float,
    max_seq_len: int,
    warmup_ratio: float,
    eval_steps: int,
    qlora: bool,
    gradient_checkpointing: bool,
    run_dpo_after: bool,
    dpo_beta: float,
    dpo_lr: float,
    dpo_epochs: int,
) -> int:
    try:
        import torch  # type: ignore
        from datasets import Dataset  # type: ignore
        from peft import LoraConfig, get_peft_model  # type: ignore
        from transformers import AutoTokenizer, Trainer, TrainingArguments  # type: ignore
    except ImportError as exc:
        print(
            f"[ERROR] Full GPU LoRA training requires torch, transformers, datasets, and peft ({exc}).\\n"
            "Run `--dry-run` or `--convert-peft <adapter_model.safetensors>` on CPU-only hosts.",
            file=sys.stderr,
        )
        return 2

    sft_trainer_cls = None
    sft_config_cls = None
    completion_collator_cls = None
    try:
        import trl  # type: ignore

        sft_trainer_cls = getattr(trl, "SFTTrainer", None)
        sft_config_cls = getattr(trl, "SFTConfig", None)
        completion_collator_cls = getattr(trl, "DataCollatorForCompletionOnlyLM", None)
    except ImportError:
        pass

    train_records = load_chat_jsonl_records(cfg["datasets"]["train_files"])
    val_records = load_chat_jsonl_records(cfg["datasets"].get("val_files", []))
    if not train_records:
        print("[ERROR] No SFT training records found in train_files.", file=sys.stderr)
        return 1

    base_gguf = repo_root / cfg["base_gguf_rel"]
    geo = detect_model_geometry(repo_root, base_gguf, cfg.get("model_geometry") or {})
    print(
        f"[TRAIN] Loaded {len(train_records)} train / {len(val_records)} val examples for {hf_base} "
        f"(L={geo.get('n_layers')} H={geo.get('n_embd', geo.get('hidden_size'))} qlora={qlora})"
    )

    tokenizer = AutoTokenizer.from_pretrained(hf_base)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "right"

    response_template = "<|im_start|>assistant\\n"
    train_ds_raw = Dataset.from_list([{"text": r["text"]} for r in train_records])
    val_ds_raw = Dataset.from_list([{"text": r["text"]} for r in val_records]) if val_records else None

    model = _load_hf_base_model(
        hf_base,
        qlora=qlora,
        gradient_checkpointing=gradient_checkpointing,
    )
    lcfg = LoraConfig(
        r=int(cfg["lora"]["rank"]),
        lora_alpha=float(cfg["lora"]["alpha"]),
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=list(cfg["lora"]["peft_target_modules"]),
    )

    peft_out.mkdir(parents=True, exist_ok=True)
    has_eval = val_ds_raw is not None and len(val_ds_raw) > 0
    arg_cls = sft_config_cls if (sft_trainer_cls is not None and sft_config_cls is not None) else TrainingArguments
    arg_sig = inspect.signature(arg_cls)

    train_kwargs: Dict[str, Any] = {
        "output_dir": str(peft_out),
        "num_train_epochs": epochs,
        "per_device_train_batch_size": 2,
        "per_device_eval_batch_size": 2,
        "gradient_accumulation_steps": 8,
        "learning_rate": lr,
        "lr_scheduler_type": "cosine",
        "warmup_ratio": warmup_ratio,
        "bf16": torch.cuda.is_available() and torch.cuda.is_bf16_supported(),
        "fp16": torch.cuda.is_available() and not torch.cuda.is_bf16_supported(),
        "gradient_checkpointing": gradient_checkpointing,
        "logging_steps": 10,
        "save_total_limit": 2,
        "report_to": [],
    }
    if has_eval:
        eval_key = "eval_strategy" if "eval_strategy" in arg_sig.parameters else "evaluation_strategy"
        train_kwargs[eval_key] = "steps"
        train_kwargs["eval_steps"] = eval_steps
        train_kwargs["save_strategy"] = "steps"
        train_kwargs["save_steps"] = eval_steps
        train_kwargs["load_best_model_at_end"] = True
        train_kwargs["metric_for_best_model"] = "eval_loss"
        train_kwargs["greater_is_better"] = False
    else:
        train_kwargs["save_strategy"] = "epoch"

    if sft_trainer_cls is not None:
        if "dataset_text_field" in arg_sig.parameters:
            train_kwargs["dataset_text_field"] = "text"
        if "max_seq_length" in arg_sig.parameters:
            train_kwargs["max_seq_length"] = max_seq_len
        elif "max_length" in arg_sig.parameters:
            train_kwargs["max_length"] = max_seq_len
        if "packing" in arg_sig.parameters:
            train_kwargs["packing"] = False

        sft_args = arg_cls(**_filter_supported_kwargs(arg_cls, train_kwargs))
        if completion_collator_cls is not None:
            collator: Any = completion_collator_cls(
                response_template=response_template,
                tokenizer=tokenizer,
            )
            print("[TRAIN] Using TRL SFTTrainer + DataCollatorForCompletionOnlyLM (assistant-only loss).")
        else:
            collator = AssistantOnlyCompletionCollator(
                tokenizer,
                response_template=response_template,
            )
            print("[TRAIN] Using TRL SFTTrainer + AssistantOnlyCompletionCollator (assistant-only loss).")

        trainer_sig = inspect.signature(sft_trainer_cls)
        sft_kwargs: Dict[str, Any] = {
            "model": model,
            "args": sft_args,
            "train_dataset": train_ds_raw,
            "eval_dataset": val_ds_raw,
            "peft_config": lcfg,
            "data_collator": collator,
            "dataset_text_field": "text",
            "max_seq_length": max_seq_len,
        }
        if "processing_class" in trainer_sig.parameters:
            sft_kwargs["processing_class"] = tokenizer
        else:
            sft_kwargs["tokenizer"] = tokenizer

        trainer = sft_trainer_cls(**_filter_supported_kwargs(sft_trainer_cls, sft_kwargs))
        trainer.train()
        trainer.save_model(str(peft_out))
    else:
        print(
            "[TRAIN] `trl` not installed; falling back to transformers.Trainer + "
            "AssistantOnlyCompletionCollator (assistant-only completion loss masking)."
        )
        model = get_peft_model(model, lcfg)
        model.print_trainable_parameters()

        def _tok(batch: Dict[str, List[str]]) -> Dict[str, Any]:
            return tokenizer(batch["text"], truncation=True, max_length=max_seq_len)

        tok_train = train_ds_raw.map(_tok, batched=True, remove_columns=["text"])
        tok_val = val_ds_raw.map(_tok, batched=True, remove_columns=["text"]) if val_ds_raw is not None else None
        t_args = TrainingArguments(**_filter_supported_kwargs(TrainingArguments, train_kwargs))
        collator = AssistantOnlyCompletionCollator(tokenizer, response_template=response_template)
        trainer = Trainer(
            model=model,
            args=t_args,
            train_dataset=tok_train,
            eval_dataset=tok_val,
            data_collator=collator,
        )
        trainer.train()
        model.save_pretrained(str(peft_out))

    final_peft_dir = peft_out
    if run_dpo_after:
        dpo_out = peft_out.parent / f"{peft_out.name}-dpo"
        rc = run_dpo(
            cfg,
            repo_root,
            hf_base=hf_base,
            sft_peft_dir=peft_out,
            dpo_out=dpo_out,
            out_asml=out_asml,
            beta=dpo_beta,
            lr=dpo_lr,
            epochs=dpo_epochs,
            max_seq_len=max_seq_len,
            warmup_ratio=warmup_ratio,
            eval_steps=eval_steps,
            qlora=qlora,
            gradient_checkpointing=gradient_checkpointing,
            export_asml=False,
        )
        if rc != 0:
            return rc
        final_peft_dir = dpo_out

    adapter_st = final_peft_dir / "adapter_model.safetensors"
    convert_to_asml(
        repo_root,
        base_gguf,
        out_asml,
        rank=int(cfg["lora"]["rank"]),
        alpha=float(cfg["lora"]["alpha"]),
        targets="auto",
        peft_safetensors=adapter_st,
    )
    return 0


def run_dpo(
    cfg: dict,
    repo_root: Path,
    *,
    hf_base: str,
    sft_peft_dir: Optional[Path],
    dpo_out: Path,
    out_asml: Path,
    beta: float,
    lr: float,
    epochs: int,
    max_seq_len: int,
    warmup_ratio: float,
    eval_steps: int,
    qlora: bool,
    gradient_checkpointing: bool,
    export_asml: bool = True,
) -> int:
    try:
        import torch  # type: ignore
        from datasets import Dataset  # type: ignore
        from peft import LoraConfig, PeftModel  # type: ignore
        from transformers import AutoTokenizer, TrainingArguments  # type: ignore
        import trl  # type: ignore

        dpo_trainer_cls = getattr(trl, "DPOTrainer")
        dpo_config_cls = getattr(trl, "DPOConfig", None)
    except (ImportError, AttributeError) as exc:
        print(
            f"[ERROR] DPO preference stage requires torch, transformers, datasets, peft, and trl.DPOTrainer ({exc}).",
            file=sys.stderr,
        )
        return 2

    dpo_train = load_dpo_jsonl_records(cfg["datasets"].get("dpo_train_files", ["dpo_pairs_train.jsonl"]))
    dpo_val = load_dpo_jsonl_records(cfg["datasets"].get("dpo_val_files", ["dpo_pairs_val.jsonl"]))
    if not dpo_train:
        print("[ERROR] No DPO preference pairs found in dpo_pairs_train.jsonl.", file=sys.stderr)
        return 1

    print(f"[DPO] Loaded {len(dpo_train)} train / {len(dpo_val)} val preference pairs (beta={beta})")
    tokenizer = AutoTokenizer.from_pretrained(hf_base)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    tokenizer.padding_side = "left"

    model = _load_hf_base_model(
        hf_base,
        qlora=qlora,
        gradient_checkpointing=gradient_checkpointing,
    )
    peft_cfg: Any = None
    if sft_peft_dir is not None and (sft_peft_dir / "adapter_config.json").is_file():
        print(f"[DPO] Initializing from SFT LoRA adapter: {sft_peft_dir}")
        model = PeftModel.from_pretrained(model, str(sft_peft_dir), is_trainable=True)
    else:
        peft_cfg = LoraConfig(
            r=int(cfg["lora"]["rank"]),
            lora_alpha=float(cfg["lora"]["alpha"]),
            lora_dropout=0.05,
            bias="none",
            task_type="CAUSAL_LM",
            target_modules=list(cfg["lora"]["peft_target_modules"]),
        )

    dpo_out.mkdir(parents=True, exist_ok=True)
    arg_cls = dpo_config_cls if dpo_config_cls is not None else TrainingArguments
    arg_sig = inspect.signature(arg_cls)
    has_eval = len(dpo_val) > 0
    dpo_arg_kwargs: Dict[str, Any] = {
        "output_dir": str(dpo_out),
        "num_train_epochs": epochs,
        "per_device_train_batch_size": 1,
        "per_device_eval_batch_size": 1,
        "gradient_accumulation_steps": 8,
        "learning_rate": lr,
        "lr_scheduler_type": "cosine",
        "warmup_ratio": warmup_ratio,
        "beta": beta,
        "max_length": max_seq_len,
        "max_prompt_length": max_seq_len // 2,
        "bf16": torch.cuda.is_available() and torch.cuda.is_bf16_supported(),
        "fp16": torch.cuda.is_available() and not torch.cuda.is_bf16_supported(),
        "gradient_checkpointing": gradient_checkpointing,
        "logging_steps": 10,
        "save_total_limit": 2,
        "report_to": [],
    }
    if has_eval:
        eval_key = "eval_strategy" if "eval_strategy" in arg_sig.parameters else "evaluation_strategy"
        dpo_arg_kwargs[eval_key] = "steps"
        dpo_arg_kwargs["eval_steps"] = eval_steps
        dpo_arg_kwargs["save_strategy"] = "steps"
        dpo_arg_kwargs["save_steps"] = eval_steps
        dpo_arg_kwargs["load_best_model_at_end"] = True
        dpo_arg_kwargs["metric_for_best_model"] = "eval_loss"
        dpo_arg_kwargs["greater_is_better"] = False
    else:
        dpo_arg_kwargs["save_strategy"] = "epoch"

    dpo_args = arg_cls(**_filter_supported_kwargs(arg_cls, dpo_arg_kwargs))
    train_ds = Dataset.from_list(dpo_train)
    val_ds = Dataset.from_list(dpo_val) if has_eval else None

    trainer_sig = inspect.signature(dpo_trainer_cls)
    dpo_kwargs: Dict[str, Any] = {
        "model": model,
        "ref_model": None,
        "args": dpo_args,
        "beta": beta,
        "train_dataset": train_ds,
        "eval_dataset": val_ds,
        "peft_config": peft_cfg,
        "max_length": max_seq_len,
        "max_prompt_length": max_seq_len // 2,
    }
    if "processing_class" in trainer_sig.parameters:
        dpo_kwargs["processing_class"] = tokenizer
    else:
        dpo_kwargs["tokenizer"] = tokenizer

    trainer = dpo_trainer_cls(**_filter_supported_kwargs(dpo_trainer_cls, dpo_kwargs))
    trainer.train()
    trainer.save_model(str(dpo_out))

    if export_asml:
        adapter_st = dpo_out / "adapter_model.safetensors"
        convert_to_asml(
            repo_root,
            repo_root / cfg["base_gguf_rel"],
            out_asml,
            rank=int(cfg["lora"]["rank"]),
            alpha=float(cfg["lora"]["alpha"]),
            targets="auto",
            peft_safetensors=adapter_st,
        )
    return 0


def main() -> int:
    cfg = load_cfg()
    ap = argparse.ArgumentParser(description="Boresight PEFT LoRA -> ASMIE .asml toolchain")
    ap.add_argument("--dry-run", action="store_true", help="Verify datasets, base GGUF geometry & converter")
    ap.add_argument("--synthesize-smoke-asml", action="store_true", help="Emit & load a small smoke .asml on CPU")
    ap.add_argument("--convert-peft", default=None, help="Path to PEFT adapter_model.safetensors")
    ap.add_argument("--train", action="store_true", help="Run full PEFT SFT LoRA fine-tuning (GPU recommended)")
    ap.add_argument("--dpo", action="store_true", help="Run TRL DPOTrainer stage on dpo_pairs_{train,val}.jsonl")
    ap.add_argument("--qlora", action="store_true", help="Enable 4-bit NF4 QLoRA quantization during training")
    ap.add_argument(
        "--gradient-checkpointing",
        dest="gradient_checkpointing",
        action="store_true",
        default=True,
        help="Enable gradient checkpointing (default: enabled)",
    )
    ap.add_argument(
        "--no-gradient-checkpointing",
        dest="gradient_checkpointing",
        action="store_false",
        help="Disable gradient checkpointing",
    )
    ap.add_argument("--repo-root", default=None, help="Override Boresight repository root path")
    ap.add_argument("--hf-base-model", default=cfg["hf_base_model"])
    ap.add_argument("--peft-out", default="./runs/boresight-lora")
    ap.add_argument("--out-asml", default=cfg["default_out_asml"])
    ap.add_argument("--rank", type=int, default=int(cfg["lora"]["rank"]))
    ap.add_argument("--alpha", type=float, default=float(cfg["lora"]["alpha"]))
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--warmup-ratio", type=float, default=0.05)
    ap.add_argument("--eval-steps", type=int, default=100)
    ap.add_argument("--max-seq-len", type=int, default=2048)
    ap.add_argument("--dpo-beta", type=float, default=0.1)
    ap.add_argument("--dpo-lr", type=float, default=5e-5)
    ap.add_argument("--dpo-epochs", type=int, default=1)
    args = ap.parse_args()

    repo_root = resolve_repo_root(cfg, args.repo_root)
    out_asml = Path(args.out_asml)
    if not out_asml.is_absolute():
        out_asml = repo_root / out_asml

    if args.dry_run:
        return run_dry_run(cfg, repo_root)
    if args.synthesize_smoke_asml:
        return run_smoke_asml(cfg, repo_root, out_asml)
    if args.convert_peft:
        convert_to_asml(
            repo_root,
            repo_root / cfg["base_gguf_rel"],
            out_asml,
            rank=args.rank,
            alpha=args.alpha,
            targets="auto",
            peft_safetensors=Path(args.convert_peft),
        )
        return 0
    if args.train:
        return run_train(
            cfg,
            repo_root,
            hf_base=args.hf_base_model,
            peft_out=Path(args.peft_out),
            out_asml=out_asml,
            epochs=args.epochs,
            lr=args.lr,
            max_seq_len=args.max_seq_len,
            warmup_ratio=args.warmup_ratio,
            eval_steps=args.eval_steps,
            qlora=args.qlora,
            gradient_checkpointing=args.gradient_checkpointing,
            run_dpo_after=args.dpo,
            dpo_beta=args.dpo_beta,
            dpo_lr=args.dpo_lr,
            dpo_epochs=args.dpo_epochs,
        )
    if args.dpo:
        peft_dir = Path(args.peft_out)
        return run_dpo(
            cfg,
            repo_root,
            hf_base=args.hf_base_model,
            sft_peft_dir=peft_dir if (peft_dir / "adapter_config.json").is_file() else None,
            dpo_out=peft_dir.parent / f"{peft_dir.name}-dpo",
            out_asml=out_asml,
            beta=args.dpo_beta,
            lr=args.dpo_lr,
            epochs=args.dpo_epochs,
            max_seq_len=args.max_seq_len,
            warmup_ratio=args.warmup_ratio,
            eval_steps=args.eval_steps,
            qlora=args.qlora,
            gradient_checkpointing=args.gradient_checkpointing,
            export_asml=True,
        )

    return run_dry_run(cfg, repo_root)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def generate_lora_artifacts(
    out_dir: Path | str,
    *,
    base_model_rel: str = "data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf",
    hf_base_model: str = "Qwen/Qwen2.5-Coder-3B-Instruct",
    rank: int = 16,
    alpha: float = 32.0,
    asmie_targets: Tuple[str, ...] = ("wq", "wk", "wv", "wo", "w_gate", "w_up", "w_down"),
) -> Dict[str, Any]:
    """Write portable `lora_config.json` and executable `train_lora_to_asml.py` into `out_dir`."""
    repo_root = _repo_root()
    out_p = Path(out_dir).resolve()
    out_p.mkdir(parents=True, exist_ok=True)

    # Compute strictly portable relative path from out_dir to repo_root (never emit absolute host paths)
    try:
        rel_parts = out_p.relative_to(repo_root).parts
        repo_root_rel = "/".join([".."] * len(rel_parts)) if rel_parts else "."
    except ValueError:
        repo_root_rel = "."

    base_path = repo_root / base_model_rel
    if not base_path.is_file():
        env_models = (os.environ.get("BORESIGHT_MODELS_DIR") or "").strip()
        env_data = (os.environ.get("BORESIGHT_DATA_DIR") or "").strip()
        for alt_dir in (
            Path(env_models).expanduser().resolve() if env_models else None,
            (Path(env_data).expanduser().resolve() / "models") if env_data else None,
        ):
            if alt_dir is not None:
                cand = alt_dir / "llm" / Path(base_model_rel).name
                if cand.is_file():
                    base_path = cand
                    break
    geo = resolve_base_model_geometry(base_path, repo_root)

    n_layers = int(geo["n_layers"])
    hidden_size = int(geo["hidden_size"])
    kv_dim = int(geo["kv_dim"])
    ffn_dim = int(geo["ffn_dim"])

    peft_map = {
        "wq": "q_proj",
        "wk": "k_proj",
        "wv": "v_proj",
        "wo": "o_proj",
        "w_gate": "gate_proj",
        "w_up": "up_proj",
        "w_down": "down_proj",
    }
    peft_targets = [peft_map[t] for t in asmie_targets]
    payload_bytes = _calc_asml_payload_bytes(
        n_layers, rank, hidden_size, kv_dim, ffn_dim, asmie_targets
    )
    # 48B header + payload + 32B trailing SHA-256
    asml_total_bytes = 48 + payload_bytes + 32

    cfg: Dict[str, Any] = {
        "schema": "boresight-asml-lora-recipe-v2",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "repo_root_rel": repo_root_rel,
        "converter_rel": "asmie/tools/convert_to_asmie.py",
        "asmie_py_rel": "asmie/bindings/python",
        "hf_base_model": hf_base_model,
        "base_gguf_rel": base_model_rel,
        "base_gguf_sha256": _sha256_file(base_path) if base_path.is_file() else None,
        "default_out_asml": f"data/models/lora/boresight-sec-r{rank}.asml",
        "model_geometry": geo,
        "lora": {
            "rank": rank,
            "alpha": alpha,
            "scale": alpha / float(rank),
            "asmie_targets": ",".join(asmie_targets),
            "peft_target_modules": peft_targets,
            "asml_header_bytes": 48,
            "asml_payload_bytes": payload_bytes,
            "asml_sha256_trailer_bytes": 32,
            "estimated_asml_bytes": asml_total_bytes,
        },
        "training": {
            "trainer": "trl.SFTTrainer",
            "completion_only_loss": True,
            "response_template": "<|im_start|>assistant\n",
            "lr_scheduler_type": "cosine",
            "warmup_ratio": 0.05,
            "gradient_checkpointing": True,
            "eval_strategy": "steps",
            "load_best_model_at_end": True,
            "qlora_supported": True,
            "dpo_supported": True,
            "dpo_beta": 0.1,
        },
        "datasets": {
            "train_files": ["sft_chat_train.jsonl", "tool_use_sft_train.jsonl"],
            "val_files": ["sft_chat_val.jsonl", "tool_use_sft_val.jsonl"],
            "test_files": ["sft_chat_test.jsonl", "tool_use_sft_test.jsonl"],
            "dpo_train_files": ["dpo_pairs_train.jsonl"],
            "dpo_val_files": ["dpo_pairs_val.jsonl"],
        },
        "convert_command": (
            f"python3 asmie/tools/convert_to_asmie.py {base_model_rel} "
            f"--export-lora data/models/lora/boresight-sec-r{rank}.asml "
            f"--lora-safetensors ./runs/boresight-lora/adapter_model.safetensors "
            f"--lora-rank {rank} --lora-alpha {alpha:g} --lora-targets auto --sha256"
        ),
        "runtime_env": {
            "BORESIGHT_LORA_PATH": f"data/models/lora/boresight-sec-r{rank}.asml",
            "BORESIGHT_LORA_SHA256": "<printed-sha256-digest>",
        },
    }

    cfg_path = out_p / "lora_config.json"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    script_path = out_p / "train_lora_to_asml.py"
    script_path.write_text(_TRAIN_SCRIPT, encoding="utf-8")
    script_path.chmod(0o755)

    return {
        "config_path": str(cfg_path),
        "script_path": str(script_path),
        "estimated_asml_bytes": asml_total_bytes,
        "geometry_source": geo.get("geometry_source"),
    }
