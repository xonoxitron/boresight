"""Central configuration for Boresight (`BORESIGHT_*` environment variables)."""

from __future__ import annotations

import hashlib
import importlib.resources as importlib_resources
import json
import math
import os
import re
import site
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from . import __version__

BORESIGHT_VERSION = __version__

_ALL_TOKEN_SCOPES: Tuple[str, ...] = ("read", "write", "llm", "admin")
_VALID_TOKEN_SCOPES: FrozenSet[str] = frozenset((*_ALL_TOKEN_SCOPES, "private", "metrics"))
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")


@dataclass(frozen=True)
class ApiTokenEntry:
    """Canonical parsed API bearer token entry with collision-free SHA-256 fingerprint."""

    token_bytes: bytes
    scopes: FrozenSet[str]
    token_id: str
    token_fingerprint: str
    expires_ts: Optional[float] = None


def token_fingerprint(token: bytes | str) -> str:
    """Return collision-free 64-char SHA-256 hex digest of a raw bearer token."""
    tb = token.encode("utf-8") if isinstance(token, str) else bytes(token)
    return hashlib.sha256(tb).hexdigest()


def _default_threads() -> int:
    """Dynamic physical-core default: min(6, max(1, cpu_count // 2))."""
    return min(6, max(1, (os.cpu_count() or 2) // 2))


def _resolve_packaged_resource(rel_parts: Tuple[str, ...], fallback: Path) -> Path:
    """Locate a wheel-packaged or repository resource across venv, --user, --target, and checkout layouts."""
    search_variants: List[Tuple[str, ...]] = [rel_parts]
    if len(rel_parts) >= 2:
        search_variants.append((rel_parts[-1],))
    if rel_parts[:2] == ("asmie", "bindings"):
        search_variants.extend([("asmie",), ("_vendor", "asmie"), ("_vendor",)])

    # 1. Wheel package-data under `boresight/_data/...` first, then `boresight/...`
    try:
        pkg_root = importlib_resources.files("boresight")
        data_root = pkg_root.joinpath("_data")
        for variant in search_variants:
            node = data_root
            for part in variant:
                node = node.joinpath(part)
            try:
                cand = Path(str(node))
                if cand.exists():
                    return cand.resolve()
            except Exception:
                continue
        for variant in search_variants:
            node = pkg_root
            for part in variant:
                node = node.joinpath(part)
            try:
                cand = Path(str(node))
                if cand.exists():
                    return cand.resolve()
            except Exception:
                continue
    except Exception:
        pass

    # 2. User-site (`pip install --user`), `--target`, and `sys.prefix` share directories
    pkg_dir = Path(__file__).resolve().parent
    extra_roots: List[Path] = []
    try:
        user_base = site.getuserbase()
        if user_base:
            extra_roots.append(Path(user_base) / "share" / "boresight")
    except Exception:
        pass
    extra_roots.extend(
        [
            pkg_dir.parent / "share" / "boresight",
            pkg_dir.parent.parent / "share" / "boresight",
            Path(sys.prefix) / "share" / "boresight",
            Path(sys.prefix) / "boresight",
            pkg_dir / "_data",
            pkg_dir,
            pkg_dir.parent,
        ]
    )
    for base in extra_roots:
        for variant in search_variants:
            cand = base.joinpath(*variant)
            if cand.exists():
                return cand.resolve()

    # 3. Repository checkout fallback
    if fallback.exists():
        return fallback.resolve()
    return fallback.resolve()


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
    """Resolve libasmie.{so,dylib,dll} with env override -> CMake -> Make -> package -> system fallback."""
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
    pkg_dir = Path(__file__).resolve().parent
    build_dirs: List[Path] = [
        root / "asmie" / "build",
        root / "asmie" / "build" / "native",
        root / "asmie" / "build" / "Release",
        root / "asmie" / "build" / "bin",
        pkg_dir / "native",
        pkg_dir / "_vendor",
        pkg_dir / "asmie",
        pkg_dir.parent / "lib",
        Path(sys.prefix) / "lib",
        Path(sys.prefix) / "share" / "boresight" / "lib",
    ]
    try:
        user_base = site.getuserbase()
        if user_base:
            build_dirs.append(Path(user_base) / "lib")
            build_dirs.append(Path(user_base) / "share" / "boresight" / "lib")
    except Exception:
        pass
    for bdir in build_dirs:
        for name in lib_names:
            candidates.append(bdir / name)

    sys_dirs: Tuple[Path, ...] = (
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


def _looks_like_token_path(spec: str) -> bool:
    """Return True when a `BORESIGHT_API_TOKENS` value looks like a filesystem path or .json file."""
    if not spec:
        return False
    if spec.startswith(("/", "./", "../", "~")):
        return True
    if _WIN_DRIVE_RE.match(spec):
        return True
    if spec.lower().endswith(".json"):
        return True
    return False


def _parse_iso_expiry_strict(raw: Any) -> Optional[float]:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        raise RuntimeError(f"Invalid expires_at value in BORESIGHT_API_TOKENS: {raw!r}")
    if isinstance(raw, (int, float)):
        val = float(raw)
        if not math.isfinite(val):
            raise RuntimeError(f"Non-finite expires_at value in BORESIGHT_API_TOKENS: {raw!r}")
        return val
    s = str(raw).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except ValueError as exc:
        raise RuntimeError(f"Invalid ISO-8601 expires_at timestamp in BORESIGHT_API_TOKENS: {raw!r}") from exc


def _normalize_scopes(raw_scopes: Any, *, strict: bool = False) -> List[str]:
    if raw_scopes is None:
        return list(_ALL_TOKEN_SCOPES)
    if isinstance(raw_scopes, str):
        parts = [p.strip().lower() for p in re.split(r"[,+\s]+", raw_scopes) if p.strip()]
    elif isinstance(raw_scopes, (list, tuple, set, frozenset)):
        parts = [str(p).strip().lower() for p in raw_scopes if str(p).strip()]
    else:
        if strict:
            raise RuntimeError(f"Invalid scopes type in BORESIGHT_API_TOKENS: {type(raw_scopes).__name__}")
        return list(_ALL_TOKEN_SCOPES)
    clean: List[str] = []
    unknown: List[str] = []
    for p in parts:
        if p in ("*", "all"):
            return list(_ALL_TOKEN_SCOPES)
        if p in _VALID_TOKEN_SCOPES:
            if p not in clean:
                clean.append(p)
        else:
            unknown.append(p)
    if strict and unknown:
        raise RuntimeError(
            f"Unknown API token scope(s) in BORESIGHT_API_TOKENS: {', '.join(unknown)}. "
            f"Valid scopes: {', '.join(sorted(_VALID_TOKEN_SCOPES))}, *, all."
        )
    return clean or ["read"]


def _parse_api_token_entries_strict(
    raw: Optional[str],
    *,
    legacy_token: Optional[str] = None,
    extra_token_map: Optional[Dict[str, Sequence[str]]] = None,
) -> List[ApiTokenEntry]:
    """Fail-closed parser for `BORESIGHT_API_TOKEN` + `BORESIGHT_API_TOKENS`.

    Raises `RuntimeError` if `raw`:
    - looks like a filesystem path (starts with `/`, `./`, `../`, `~`, drive letter, or ends in `.json`)
      and cannot be read or contains empty/invalid JSON, OR
    - starts with `[` or `{` and fails `json.loads` or violates the token schema.
    """
    entries: List[ApiTokenEntry] = []
    seen_tokens: set[bytes] = set()

    def _add(
        tok: str,
        scopes: Sequence[str],
        *,
        token_id: str = "",
        expires_ts: Optional[float] = None,
    ) -> None:
        t = (tok or "").strip()
        if not t:
            return
        tb = t.encode("utf-8")
        if tb in seen_tokens:
            return
        seen_tokens.add(tb)
        fp = token_fingerprint(tb)
        tid = (token_id or "").strip() or f"tok-{fp[:8]}"
        entries.append(
            ApiTokenEntry(
                token_bytes=tb,
                scopes=frozenset(scopes),
                token_id=tid,
                token_fingerprint=fp,
                expires_ts=expires_ts,
            )
        )

    if legacy_token and legacy_token.strip():
        _add(legacy_token.strip(), _ALL_TOKEN_SCOPES, token_id="legacy")

    spec = (raw or "").strip()
    if spec:
        payload_text = spec
        from_file = False
        if not spec.startswith(("{", "[")):
            if _looks_like_token_path(spec):
                cand = Path(spec).expanduser()
                if not cand.is_file():
                    raise RuntimeError(
                        f"BORESIGHT_API_TOKENS points to missing or unreadable token file: {spec!r}"
                    )
                try:
                    payload_text = cand.read_text(encoding="utf-8").strip()
                except (OSError, UnicodeDecodeError) as exc:
                    raise RuntimeError(
                        f"Failed to read BORESIGHT_API_TOKENS file {spec!r}: {exc}"
                    ) from exc
                if not payload_text:
                    raise RuntimeError(f"BORESIGHT_API_TOKENS file is empty: {spec!r}")
                from_file = True
                if spec.lower().endswith(".json") and not payload_text.startswith(("{", "[")):
                    raise RuntimeError(
                        f"BORESIGHT_API_TOKENS JSON file {spec!r} must contain a JSON object or array."
                    )
            else:
                try:
                    cand = Path(spec).expanduser()
                    if cand.is_file():
                        payload_text = cand.read_text(encoding="utf-8").strip()
                        from_file = True
                        if not payload_text:
                            raise RuntimeError(f"BORESIGHT_API_TOKENS file is empty: {spec!r}")
                except OSError as exc:
                    raise RuntimeError(
                        f"Failed to read BORESIGHT_API_TOKENS file {spec!r}: {exc}"
                    ) from exc

        if payload_text.startswith(("{", "[")):
            try:
                parsed = json.loads(payload_text)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Malformed JSON in BORESIGHT_API_TOKENS: {exc}") from exc

            added_from_json = 0
            if isinstance(parsed, dict):
                container: Any = parsed
                if "tokens" in parsed:
                    container = parsed["tokens"]
                    if not isinstance(container, (list, dict)):
                        raise RuntimeError(
                            "Invalid BORESIGHT_API_TOKENS JSON: 'tokens' must be a list or object."
                        )
                if isinstance(container, dict):
                    for tok, meta in container.items():
                        t = str(tok or "").strip()
                        if not t:
                            raise RuntimeError("Invalid BORESIGHT_API_TOKENS JSON: empty token key.")
                        if isinstance(meta, dict):
                            sc = _normalize_scopes(meta.get("scopes"), strict=True)
                            tid = str(meta.get("id") or "").strip()
                            exp = _parse_iso_expiry_strict(meta.get("expires_at"))
                            _add(t, sc, token_id=tid, expires_ts=exp)
                        else:
                            sc = _normalize_scopes(meta, strict=True)
                            _add(t, sc)
                        added_from_json += 1
                else:
                    parsed = container

            if isinstance(parsed, list):
                for idx, entry in enumerate(parsed):
                    if isinstance(entry, str):
                        t = entry.strip()
                        if not t:
                            raise RuntimeError(
                                f"Invalid BORESIGHT_API_TOKENS JSON: empty token string at index {idx}."
                            )
                        _add(t, _ALL_TOKEN_SCOPES)
                        added_from_json += 1
                    elif isinstance(entry, dict):
                        raw_tok = entry.get("token")
                        t = str(raw_tok or "").strip() if isinstance(raw_tok, str) else ""
                        if not t:
                            raise RuntimeError(
                                f"Invalid BORESIGHT_API_TOKENS JSON: missing non-empty 'token' at index {idx}."
                            )
                        sc = _normalize_scopes(entry.get("scopes"), strict=True)
                        tid = str(entry.get("id") or "").strip()
                        exp = _parse_iso_expiry_strict(entry.get("expires_at"))
                        _add(t, sc, token_id=tid, expires_ts=exp)
                        added_from_json += 1
                    else:
                        raise RuntimeError(
                            f"Invalid BORESIGHT_API_TOKENS JSON entry at index {idx}: expected string or object."
                        )
            elif not isinstance(parsed, dict):
                raise RuntimeError("Invalid BORESIGHT_API_TOKENS JSON: top-level value must be array or object.")

            if added_from_json == 0:
                raise RuntimeError("BORESIGHT_API_TOKENS JSON defines zero tokens.")
        else:
            if from_file and not payload_text:
                raise RuntimeError(f"BORESIGHT_API_TOKENS file is empty: {spec!r}")
            # Comma-separated shorthand: `tok1:read+llm,tok2:admin,tok3:*,tok4`
            for chunk in payload_text.split(","):
                item = chunk.strip()
                if not item:
                    continue
                if ":" in item:
                    tok_part, scope_part = item.rsplit(":", 1)
                    tok = tok_part.strip()
                    cand_parts = [p.strip().lower() for p in re.split(r"[+\s]+", scope_part) if p.strip()]
                    if tok and cand_parts and all(
                        (p in _VALID_TOKEN_SCOPES or p in ("*", "all")) for p in cand_parts
                    ):
                        _add(tok, _normalize_scopes(cand_parts, strict=True))
                        continue
                _add(item, _ALL_TOKEN_SCOPES)

    if extra_token_map:
        for tok, sc_val in extra_token_map.items():
            t = str(tok or "").strip()
            if t:
                _add(t, _normalize_scopes(sc_val, strict=False))

    return entries


def parse_api_tokens(
    raw: Optional[str],
    *,
    legacy_token: Optional[str] = None,
) -> Dict[str, List[str]]:
    """Fail-closed parser returning `{token: [scopes]}` for `BORESIGHT_API_TOKENS` + legacy token."""
    entries = _parse_api_token_entries_strict(raw, legacy_token=legacy_token)
    ordered_all = (*_ALL_TOKEN_SCOPES, "private", "metrics")
    out: Dict[str, List[str]] = {}
    for entry in entries:
        tok = entry.token_bytes.decode("utf-8")
        out[tok] = [s for s in ordered_all if s in entry.scopes]
    return out


def load_api_tokens_strict(
    cfg: Optional["BoresightSettings"] = None,
    *,
    raw: Optional[str] = None,
    legacy_token: Optional[str] = None,
) -> List[ApiTokenEntry]:
    """Canonical fail-closed multi-token loader shared by `config.py` and `main.py`.

    Preserves `token_id`, `expires_ts`, normalized `scopes` (including `*`/`all`/`private`),
    and collision-free SHA-256 `token_fingerprint` without double-parsing `api_tokens_raw` and `api_tokens`.
    """
    eff_legacy = legacy_token if legacy_token is not None else (cfg.api_token if cfg is not None else None)
    eff_raw = raw
    extra_map: Optional[Dict[str, Sequence[str]]] = None

    if eff_raw is None and cfg is not None:
        cfg_raw = getattr(cfg, "api_tokens_raw", None)
        cfg_map = getattr(cfg, "api_tokens", None) or {}
        if cfg_raw:
            eff_raw = cfg_raw
            # Only merge tokens programmatically added to cfg.api_tokens that are not already in cfg_raw
            extra_map = cfg_map if cfg_map else None
        elif cfg_map:
            extra_map = cfg_map
        else:
            env_raw = (os.environ.get("BORESIGHT_API_TOKENS") or "").strip() or None
            if env_raw:
                eff_raw = env_raw

    return _parse_api_token_entries_strict(
        eff_raw,
        legacy_token=eff_legacy,
        extra_token_map=extra_map,
    )


def _infer_llm_template(model_id: str, model_path: Path) -> str:
    low = f"{model_id} {model_path.name}".lower()
    if "qwen3" in low:
        return "qwen3"
    if "llama-3" in low or "llama3" in low or "llama-4" in low or "llama4" in low:
        return "llama3"
    if "gemma-3" in low or "gemma3" in low or "gemma-2" in low:
        return "gemma3"
    if "phi-4" in low or "phi4" in low or "phi-3" in low:
        return "phi4"
    return "chatml"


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

RERANKER_PRESETS: Dict[str, Dict[str, object]] = {
    "ms-marco-MiniLM-L-6-v2": {
        "model_id": "ms-marco-MiniLM-L-6-v2-int8",
        "max_length": 512,
        "onnx_file": "model_int8.onnx",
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
    # Wave 1 extended operational & runtime configuration
    state_db_path: Optional[Path] = None
    api_tokens: Dict[str, List[str]] = field(default_factory=dict)
    api_tokens_raw: Optional[str] = None
    rate_limit_rpm: int = 0
    asmie_sandbox: bool = False
    reranker_enabled: bool = False
    reranker_dir: Optional[Path] = None
    metrics_enabled: bool = True
    aspx_disk_cache: bool = True
    aspx_cache_dir: Optional[Path] = None
    aspx_disk_max_mb: int = 512
    asmie_max_waiters: int = 8
    llm_template: str = "chatml"
    trusted_proxies: List[str] = field(default_factory=list)
    audit_sink: Optional[str] = None
    work_dir: Optional[Path] = None
    dev_cors: bool = False
    # ASMIE v0.5.0 acceleration & MCP profile settings
    tokenizer_backend: str = "auto"
    spec_tree_mode: str = "auto"
    spec_draft_len: int = 5
    spec_tree_width: int = 16
    repack_weights: bool = True
    flash_attn_v2: bool = True
    adaptive_kv: str = "auto"
    prefix_cache_max_bytes: int = 256 * 1024 * 1024
    dry_multiplier: float = 0.8
    mcp_profile: str = "full"

    def __post_init__(self) -> None:
        if self.receipt_key_path is None:
            self.receipt_key_path = self.data_dir / ".receipt_key"
        if self.logos_dir is None:
            self.logos_dir = self.data_dir / "logos"
        if self.subdomains_dir is None:
            self.subdomains_dir = self.data_dir / "subdomains"
        if self.frontend_dist_dir is None:
            self.frontend_dist_dir = _resolve_packaged_resource(
                ("frontend", "dist"), self.root_dir / "frontend" / "dist"
            )
        if self.trainset_dir is None:
            self.trainset_dir = self.data_dir / "trainset"
        if self.portable_dir is None:
            self.portable_dir = self.data_dir / "portable"
        if self.reranker_dir is None:
            self.reranker_dir = self.models_dir / "rerankers" / "ms-marco-MiniLM-L-6-v2"
        if self.aspx_cache_dir is None:
            self.aspx_cache_dir = self.data_dir / ".aspx_cache"
        if self.api_token and self.api_token not in self.api_tokens:
            self.api_tokens = {**self.api_tokens, self.api_token: list(_ALL_TOKEN_SCOPES)}

    @classmethod
    def from_env(
        cls,
        *,
        db_path: Optional[str | Path] = None,
        state_db_path: Optional[str | Path] = None,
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

        raw_state_db = (
            str(state_db_path)
            if state_db_path is not None
            else (os.environ.get("BORESIGHT_STATE_DB") or "").strip()
        )
        resolved_state_db = Path(raw_state_db).expanduser().resolve() if raw_state_db else None

        data_dir = Path(os.environ.get("BORESIGHT_DATA_DIR", str(root / "data"))).expanduser().resolve()
        models_dir = Path(
            os.environ.get("BORESIGHT_MODELS_DIR", str(data_dir / "models"))
        ).expanduser().resolve()

        schema_path = _resolve_packaged_resource(("db", "schema.sql"), root / "db" / "schema.sql")
        frontend_dist_dir = _resolve_packaged_resource(
            ("frontend", "dist"), root / "frontend" / "dist"
        )

        asmie_lib = _resolve_asmie_lib(root)
        env_asmie_py = os.environ.get("BORESIGHT_ASMIE_PY_DIR")
        if env_asmie_py and env_asmie_py.strip():
            asmie_py_dir = Path(env_asmie_py).expanduser().resolve()
        else:
            asmie_py_dir = _resolve_packaged_resource(
                ("asmie", "bindings", "python"),
                root / "asmie" / "bindings" / "python",
            )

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
        llm_model_id = (os.environ.get("BORESIGHT_LLM_ID") or "qwen2.5-coder-3b-instruct").strip()
        llm_template_env = (os.environ.get("BORESIGHT_LLM_TEMPLATE") or "").strip().lower()
        llm_template = llm_template_env or _infer_llm_template(llm_model_id, llm_model)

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

        raw_reranker_dir = (os.environ.get("BORESIGHT_RERANKER_DIR") or "").strip()
        resolved_reranker_dir = (
            Path(raw_reranker_dir).expanduser().resolve()
            if raw_reranker_dir
            else (models_dir / "rerankers" / "ms-marco-MiniLM-L-6-v2")
        )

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

        api_token = (os.environ.get("BORESIGHT_API_TOKEN") or "").strip() or None
        api_tokens_raw = (os.environ.get("BORESIGHT_API_TOKENS") or "").strip() or None
        api_tokens = parse_api_tokens(api_tokens_raw, legacy_token=api_token)

        raw_sandbox = os.environ.get("BORESIGHT_ASMIE_SANDBOX")
        if raw_sandbox is None:
            raw_sandbox = os.environ.get("BORESIGHT_SANDBOX")

        raw_aspx_dir = (os.environ.get("BORESIGHT_ASPX_CACHE_DIR") or "").strip()
        aspx_cache_dir = (
            Path(raw_aspx_dir).expanduser().resolve() if raw_aspx_dir else (data_dir / ".aspx_cache")
        )
        raw_aspx_max_mb = (
            os.environ.get("BORESIGHT_ASPX_DISK_MAX_MB")
            or os.environ.get("BORESIGHT_ASPX_CACHE_MAX_MB")
        )
        aspx_disk_max_mb = max(16, _parse_int(raw_aspx_max_mb, 512))

        proxies_raw = os.environ.get("BORESIGHT_TRUSTED_PROXIES", "")
        trusted_proxies = [p.strip() for p in proxies_raw.split(",") if p.strip()]
        audit_sink = (os.environ.get("BORESIGHT_AUDIT_SINK") or "").strip() or None
        raw_work_dir = (os.environ.get("BORESIGHT_WORK_DIR") or "").strip()
        work_dir = Path(raw_work_dir).expanduser().resolve() if raw_work_dir else None
        dev_cors = _parse_bool(os.environ.get("BORESIGHT_DEV_CORS"), False)

        tok_backend = (os.environ.get("BORESIGHT_TOKENIZER_BACKEND") or "auto").strip().lower()
        if tok_backend not in ("auto", "asmie", "hf"):
            tok_backend = "auto"
        spec_tree_mode = (os.environ.get("BORESIGHT_SPEC_TREE") or "auto").strip().lower()
        if spec_tree_mode not in ("auto", "on", "off"):
            spec_tree_mode = "auto"
        spec_draft_len = max(1, min(16, _parse_int(os.environ.get("BORESIGHT_SPEC_DRAFT_LEN"), 5)))
        spec_tree_width = max(1, min(16, _parse_int(os.environ.get("BORESIGHT_SPEC_TREE_WIDTH"), 16)))
        repack_weights = _parse_bool(os.environ.get("BORESIGHT_REPACK_WEIGHTS"), True)
        flash_attn_v2 = _parse_bool(os.environ.get("BORESIGHT_FLASH_ATTN_V2"), True)
        adaptive_kv = (os.environ.get("BORESIGHT_ADAPTIVE_KV") or "auto").strip().lower()
        if adaptive_kv not in ("auto", "on", "off"):
            adaptive_kv = "auto"
        prefix_cache_max_mb = max(16, _parse_int(os.environ.get("BORESIGHT_PREFIX_CACHE_MAX_MB"), 256))
        dry_multiplier = max(0.0, min(4.0, _parse_float(os.environ.get("BORESIGHT_DRY_MULTIPLIER"), 0.8)))
        mcp_profile = (os.environ.get("BORESIGHT_MCP_PROFILE") or "full").strip().lower()
        if mcp_profile not in ("core", "full"):
            mcp_profile = "full"

        return cls(
            root_dir=root,
            db_path=resolved_db,
            schema_path=schema_path,
            data_dir=data_dir,
            models_dir=models_dir,
            asmie_lib_path=asmie_lib,
            asmie_py_dir=asmie_py_dir,
            llm_model_path=llm_model,
            llm_tokenizer_path=llm_tok,
            llm_model_id=llm_model_id,
            lora_path=resolved_lora,
            lora_sha256=lora_sha,
            embedder_name=emb_name,
            embedder_dir=resolved_emb_dir,
            threads=max(1, _parse_int(os.environ.get("BORESIGHT_THREADS"), _default_threads())),
            kv_dtype=(os.environ.get("BORESIGHT_KV_DTYPE") or "i8").strip().lower(),
            max_seq_len=max(512, _parse_int(os.environ.get("BORESIGHT_MAX_SEQ_LEN"), 4096)),
            max_batch_tokens=max(1, _parse_int(os.environ.get("BORESIGHT_MAX_BATCH_TOKENS"), 64)),
            kv_sink_len=max(0, _parse_int(os.environ.get("BORESIGHT_KV_SINK_LEN"), 4)),
            turboquant_kv=_parse_bool(os.environ.get("BORESIGHT_TURBOQUANT"), False),
            ctx_pool_size=max(1, min(4, _parse_int(os.environ.get("BORESIGHT_CTX_POOL"), 1))),
            offline=_parse_bool(os.environ.get("BORESIGHT_OFFLINE"), True),
            host=(os.environ.get("BORESIGHT_HOST") or "127.0.0.1").strip(),
            port=_parse_int(os.environ.get("BORESIGHT_PORT"), 8787),
            api_token=api_token,
            readonly=_parse_bool(os.environ.get("BORESIGHT_READONLY"), False),
            asmie_pool_timeout_s=max(
                0.5, _parse_float(os.environ.get("BORESIGHT_POOL_TIMEOUT"), 120.0)
            ),
            allowed_origins=allowed_origins,
            public_url=(os.environ.get("BORESIGHT_PUBLIC_URL") or "").strip() or None,
            rrf_k=max(1, _parse_int(os.environ.get("BORESIGHT_RRF_K"), 60)),
            rrf_alpha=max(0.0, min(1.0, _parse_float(os.environ.get("BORESIGHT_RRF_ALPHA"), 0.5))),
            receipt_key_path=receipt_key,
            logos_dir=logos_dir,
            subdomains_dir=subdomains_dir,
            frontend_dist_dir=frontend_dist_dir,
            trainset_dir=data_dir / "trainset",
            portable_dir=data_dir / "portable",
            state_db_path=resolved_state_db,
            api_tokens=api_tokens,
            api_tokens_raw=api_tokens_raw,
            rate_limit_rpm=max(0, _parse_int(os.environ.get("BORESIGHT_RATE_LIMIT_RPM"), 0)),
            asmie_sandbox=_parse_bool(raw_sandbox, False),
            reranker_enabled=_parse_bool(os.environ.get("BORESIGHT_RERANKER"), False),
            reranker_dir=resolved_reranker_dir,
            metrics_enabled=_parse_bool(os.environ.get("BORESIGHT_METRICS"), True),
            aspx_disk_cache=_parse_bool(os.environ.get("BORESIGHT_ASPX_DISK_CACHE"), True),
            aspx_cache_dir=aspx_cache_dir,
            aspx_disk_max_mb=aspx_disk_max_mb,
            asmie_max_waiters=max(1, min(64, _parse_int(os.environ.get("BORESIGHT_CTX_MAX_WAITERS"), 8))),
            llm_template=llm_template,
            trusted_proxies=trusted_proxies,
            audit_sink=audit_sink,
            work_dir=work_dir,
            dev_cors=dev_cors,
            tokenizer_backend=tok_backend,
            spec_tree_mode=spec_tree_mode,
            spec_draft_len=spec_draft_len,
            spec_tree_width=spec_tree_width,
            repack_weights=repack_weights,
            flash_attn_v2=flash_attn_v2,
            adaptive_kv=adaptive_kv,
            prefix_cache_max_bytes=prefix_cache_max_mb * 1024 * 1024,
            dry_multiplier=dry_multiplier,
            mcp_profile=mcp_profile,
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
