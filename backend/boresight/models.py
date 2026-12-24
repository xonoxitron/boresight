"""Canonical offline-verified model registry, multi-tier chat templates, and explicit CLI provisioning.

Runtime surfaces (`core/`, `engine/`, `api/`, `sdk.py`) NEVER perform outbound network calls.
Outbound downloads happen strictly when a user explicitly invokes `boresight models pull`,
`boresight pack pull`, or `boresight init`.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .config import BoresightSettings, KNOWN_MODEL_SHA256, get_settings

USER_AGENT = f"boresight-models/{__version__}"
CHUNK_SIZE = 1024 * 1024  # 1 MiB
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Strict HTTPS host allowlist for model & portable-pack downloads and HTTP redirects.
DEFAULT_ALLOWED_DOWNLOAD_HOSTS: Tuple[str, ...] = (
    "huggingface.co",
    "hf.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs-us-1.huggingface.co",
    "cdn-lfs-eu-1.huggingface.co",
    "cas-bridge.xethub.hf.co",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "releases.githubusercontent.com",
    "raw.githubusercontent.com",
)
DEFAULT_ALLOWED_DOWNLOAD_SUFFIXES: Tuple[str, ...] = (
    ".huggingface.co",
    ".hf.co",
    ".xethub.hf.co",
    ".githubusercontent.com",
)


# ---------------------------------------------------------------------------
# 1. Multi-Tier Chat Template Descriptors (`chatml`, `qwen3`, `llama3`, `gemma3`, `phi4`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChatTemplateSpec:
    name: str
    bos: str
    turn_start: str
    role_sep: str
    turn_end: str
    gen_prefix: str
    stop_tokens: Tuple[str, ...]
    default_stop_token_id: int
    assistant_role_alias: str = "assistant"
    fold_system_into_user: bool = False
    control_token_pattern: str = r"<\|([^|>\n]{1,48})\|>"


CHAT_TEMPLATES: Dict[str, ChatTemplateSpec] = {
    "chatml": ChatTemplateSpec(
        name="chatml",
        bos="",
        turn_start="<|im_start|>",
        role_sep="\n",
        turn_end="<|im_end|>\n",
        gen_prefix="<|im_start|>assistant\n",
        stop_tokens=("<|im_end|>", "<|endoftext|>"),
        default_stop_token_id=151645,
        control_token_pattern=r"<\|([^|>\n]{1,48})\|>",
    ),
    "qwen3": ChatTemplateSpec(
        name="qwen3",
        bos="",
        turn_start="<|im_start|>",
        role_sep="\n",
        turn_end="<|im_end|>\n",
        gen_prefix="<|im_start|>assistant\n",
        stop_tokens=("<|im_end|>", "<|endoftext|>"),
        default_stop_token_id=151645,
        control_token_pattern=r"<\|([^|>\n]{1,48})\|>",
    ),
    "llama3": ChatTemplateSpec(
        name="llama3",
        bos="<|begin_of_text|>",
        turn_start="<|start_header_id|>",
        role_sep="<|end_header_id|>\n\n",
        turn_end="<|eot_id|>",
        gen_prefix="<|start_header_id|>assistant<|end_header_id|>\n\n",
        stop_tokens=("<|eot_id|>", "<|end_of_text|>"),
        default_stop_token_id=128009,
        control_token_pattern=r"<\|([^|>\n]{1,48})\|>",
    ),
    "gemma3": ChatTemplateSpec(
        name="gemma3",
        bos="<bos>",
        turn_start="<start_of_turn>",
        role_sep="\n",
        turn_end="<end_of_turn>\n",
        gen_prefix="<start_of_turn>model\n",
        stop_tokens=("<end_of_turn>", "<eos>"),
        default_stop_token_id=106,
        assistant_role_alias="model",
        fold_system_into_user=True,
        control_token_pattern=r"(?:<\|[^|>\n]{1,48}\|>|<(?:start_of_turn|end_of_turn|bos|eos)>)",
    ),
    "phi4": ChatTemplateSpec(
        name="phi4",
        bos="",
        turn_start="<|",
        role_sep="|>\n",
        turn_end="<|end|>\n",
        gen_prefix="<|assistant|>\n",
        stop_tokens=("<|end|>", "<|endoftext|>"),
        default_stop_token_id=200020,
        control_token_pattern=r"<\|([^|>\n]{1,48})\|>",
    ),
}

_INVISIBLE_UNICODE_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f"
    r"\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u3164\ufe00-\ufe0f\ufeff\uffa0"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)

_ALL_CONTROL_TOKEN_RE = re.compile(
    r"<\s*\|([^|>\n]{1,48})\|\s*>"
    r"|<\s*(/?)\s*(start_of_turn|end_of_turn|bos|eos|think|tool_call|tool_response|s)\s*>"
    r"|\[\s*(/?)\s*(INST)\s*\]",
    re.IGNORECASE,
)


def neutralize_template_tokens(text: str) -> str:
    """Iteratively strip invisible Unicode/control chars and neutralize ChatML/Qwen3/Llama3/Gemma3/Phi4 control tokens."""
    cleaned = text or ""

    def _repl(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return f"[|{m.group(1)}|]"
        if m.group(3) is not None:
            slash = m.group(2) or ""
            return f"[{slash}{m.group(3)}]"
        slash = m.group(4) or ""
        return f"({slash}{m.group(5)})"

    for _ in range(8):
        nxt = _INVISIBLE_UNICODE_RE.sub("", cleaned)
        nxt = _ALL_CONTROL_TOKEN_RE.sub(_repl, nxt)
        if nxt == cleaned:
            break
        cleaned = nxt
    return cleaned


def infer_chat_template(model_id_or_path: str) -> str:
    low = (model_id_or_path or "").strip().lower()
    if low in CHAT_TEMPLATES:
        return low
    if "qwen3" in low:
        return "qwen3"
    if "llama-3" in low or "llama3" in low or "llama-4" in low or "llama4" in low:
        return "llama3"
    if "gemma-3" in low or "gemma3" in low or "gemma-2" in low:
        return "gemma3"
    if "phi-4" in low or "phi4" in low or "phi-3" in low:
        return "phi4"
    return "chatml"


def get_chat_template(name_or_model: str = "chatml") -> ChatTemplateSpec:
    key = infer_chat_template(name_or_model)
    return CHAT_TEMPLATES.get(key, CHAT_TEMPLATES["chatml"])


def format_messages_for_template(
    messages: Sequence[Dict[str, str]],
    *,
    template: str = "chatml",
    add_generation_prompt: bool = True,
) -> str:
    """Render OpenAI-style messages into the target model's chat template with token neutralization."""
    spec = get_chat_template(template)
    parts: List[str] = [spec.bos] if spec.bos else []
    folded_sys: List[str] = []

    for m in messages:
        raw_role = neutralize_template_tokens(str(m.get("role", "user"))).strip().lower() or "user"
        content = neutralize_template_tokens(str(m.get("content", "")))
        if spec.fold_system_into_user and raw_role == "system":
            if content:
                folded_sys.append(content)
            continue
        role = spec.assistant_role_alias if raw_role == "assistant" else raw_role
        if folded_sys and role == "user":
            content = "\n\n".join(folded_sys) + ("\n\n" + content if content else "")
            folded_sys.clear()
        parts.append(f"{spec.turn_start}{role}{spec.role_sep}{content}{spec.turn_end}")

    if folded_sys:
        parts.append(f"{spec.turn_start}user{spec.role_sep}{chr(10).join(folded_sys)}{spec.turn_end}")

    if add_generation_prompt:
        parts.append(spec.gen_prefix)
    return "".join(parts)


# ---------------------------------------------------------------------------
# 2. Canonical Model Artifact Registry & Multi-Tier Verified Profiles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModelArtifact:
    artifact_id: str
    group: str  # "llm" | "minilm" | "bge" | "llm-edge" | "llm-7b" | "reranker"
    rel_path: str  # relative to settings.models_dir
    url: str
    sha256: str
    expected_bytes: int
    description: str
    chat_template: Optional[str] = None
    tier: str = "default"


MODEL_ARTIFACTS: Tuple[ModelArtifact, ...] = (
    ModelArtifact(
        artifact_id="qwen2.5-coder-3b-instruct-q4_0.gguf",
        group="llm",
        rel_path="llm/qwen2.5-coder-3b-instruct-q4_0.gguf",
        url="https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct-GGUF/resolve/main/qwen2.5-coder-3b-instruct-q4_0.gguf",
        sha256=KNOWN_MODEL_SHA256["qwen2.5-coder-3b-instruct-q4_0.gguf"],
        expected_bytes=1_997_879_744,
        description="Qwen2.5-Coder-3B-Instruct Q4_0 GGUF for ASMIE v0.4.0 bare-metal inference",
        chat_template="chatml",
        tier="default-3b",
    ),
    ModelArtifact(
        artifact_id="qwen2.5-coder-3b-instruct.tokenizer.json",
        group="llm",
        rel_path="llm/qwen2.5-coder-3b-instruct.tokenizer.json",
        url="https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct/resolve/main/tokenizer.json",
        sha256=KNOWN_MODEL_SHA256["qwen2.5-coder-3b-instruct.tokenizer.json"],
        expected_bytes=7_031_645,
        description="HuggingFace Rust tokenizer for Qwen2.5-Coder-3B-Instruct (0.64ms ChatML encoding)",
        chat_template="chatml",
        tier="default-3b",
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

# Optional hardware-tiered & reranker artifacts (opt-in via `edge`, `workstation-7b`, `reranker-minilm`)
EXTENDED_MODEL_ARTIFACTS: Tuple[ModelArtifact, ...] = (
    ModelArtifact(
        artifact_id="qwen3-0.6b-q4_k_m.gguf",
        group="llm-edge",
        rel_path="llm/qwen3-0.6b-q4_k_m.gguf",
        url="https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/main/Qwen3-0.6B-Q4_K_M.gguf",
        sha256="",
        expected_bytes=550_000_000,
        description="Edge-tier Qwen3-0.6B Q4_K_M GGUF (520 MiB RAM, QK-Norm, 32K context)",
        chat_template="qwen3",
        tier="edge",
    ),
    ModelArtifact(
        artifact_id="qwen3-0.6b.tokenizer.json",
        group="llm-edge",
        rel_path="llm/qwen3-0.6b.tokenizer.json",
        url="https://huggingface.co/Qwen/Qwen3-0.6B/resolve/main/tokenizer.json",
        sha256="",
        expected_bytes=12_000_000,
        description="HuggingFace Rust tokenizer for Qwen3-0.6B",
        chat_template="qwen3",
        tier="edge",
    ),
    ModelArtifact(
        artifact_id="qwen2.5-coder-7b-instruct-q4_k_m.gguf",
        group="llm-7b",
        rel_path="llm/qwen2.5-coder-7b-instruct-q4_k_m.gguf",
        url="https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/main/qwen2.5-coder-7b-instruct-q4_k_m.gguf",
        sha256="",
        expected_bytes=5_100_000_000,
        description="Workstation-tier Qwen2.5-Coder-7B-Instruct Q4_K_M GGUF (16 GB+ hosts, 32K context)",
        chat_template="chatml",
        tier="workstation-7b",
    ),
    ModelArtifact(
        artifact_id="qwen2.5-coder-7b-instruct.tokenizer.json",
        group="llm-7b",
        rel_path="llm/qwen2.5-coder-7b-instruct.tokenizer.json",
        url="https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct/resolve/main/tokenizer.json",
        sha256=KNOWN_MODEL_SHA256["qwen2.5-coder-3b-instruct.tokenizer.json"],
        expected_bytes=7_031_645,
        description="HuggingFace Rust tokenizer for Qwen2.5-Coder-7B-Instruct (shared Qwen2.5 vocab)",
        chat_template="chatml",
        tier="workstation-7b",
    ),
    ModelArtifact(
        artifact_id="ms-marco-MiniLM-L-6-v2/model_int8.onnx",
        group="reranker",
        rel_path="rerankers/ms-marco-MiniLM-L-6-v2/model_int8.onnx",
        url="https://huggingface.co/Xenova/ms-marco-MiniLM-L-6-v2/resolve/main/onnx/model_quantized.onnx",
        sha256="",
        expected_bytes=30_000_000,
        description="Optional offline INT8 ONNX cross-encoder reranker (ms-marco-MiniLM-L-6-v2)",
        tier="reranker-minilm",
    ),
    ModelArtifact(
        artifact_id="ms-marco-MiniLM-L-6-v2/tokenizer.json",
        group="reranker",
        rel_path="rerankers/ms-marco-MiniLM-L-6-v2/tokenizer.json",
        url="https://huggingface.co/Xenova/ms-marco-MiniLM-L-6-v2/resolve/main/tokenizer.json",
        sha256="",
        expected_bytes=1_500_000,
        description="HuggingFace Rust tokenizer for ms-marco-MiniLM-L-6-v2 reranker",
        tier="reranker-minilm",
    ),
)

ALL_MODEL_ARTIFACTS: Tuple[ModelArtifact, ...] = MODEL_ARTIFACTS + EXTENDED_MODEL_ARTIFACTS

PROFILES: Dict[str, Tuple[str, ...]] = {
    "full": ("llm", "minilm"),
    "default-3b": ("llm", "minilm"),
    "embedder-only": ("minilm",),
    "bge": ("bge",),
    "all": ("llm", "minilm", "bge"),
    "edge": ("llm-edge", "minilm"),
    "workstation-7b": ("llm-7b", "minilm"),
    "reranker-minilm": ("reranker",),
}

MODEL_PROFILES: Dict[str, Dict[str, Any]] = {
    "edge": {
        "name": "edge",
        "groups": PROFILES["edge"],
        "chat_template": "qwen3",
        "min_ram_gb": 1,
        "recommended_max_seq_len": 4096,
        "kv_dtype": "i8",
        "turboquant_recommended": False,
        "description": "Compact SBC/laptop edge tier (Qwen3-0.6B Q4_K_M + MiniLM INT8 embedder)",
    },
    "default-3b": {
        "name": "default-3b",
        "groups": PROFILES["default-3b"],
        "chat_template": "chatml",
        "min_ram_gb": 4,
        "recommended_max_seq_len": 4096,
        "kv_dtype": "i8",
        "turboquant_recommended": False,
        "description": "Verified default tier (Qwen2.5-Coder-3B-Instruct Q4_0 + MiniLM INT8, SHA-256 pinned)",
    },
    "workstation-7b": {
        "name": "workstation-7b",
        "groups": PROFILES["workstation-7b"],
        "chat_template": "chatml",
        "min_ram_gb": 16,
        "recommended_max_seq_len": 16384,
        "kv_dtype": "i8",
        "turboquant_recommended": True,
        "description": "High-accuracy workstation tier (Qwen2.5-Coder-7B-Instruct Q4_K_M + MiniLM INT8)",
    },
    "reranker-minilm": {
        "name": "reranker-minilm",
        "groups": PROFILES["reranker-minilm"],
        "chat_template": None,
        "min_ram_gb": 1,
        "recommended_max_seq_len": 512,
        "kv_dtype": None,
        "turboquant_recommended": False,
        "description": "Optional offline INT8 cross-encoder reranker (ms-marco-MiniLM-L-6-v2)",
    },
    "embedder-only": {
        "name": "embedder-only",
        "groups": PROFILES["embedder-only"],
        "chat_template": None,
        "min_ram_gb": 1,
        "recommended_max_seq_len": 256,
        "kv_dtype": None,
        "turboquant_recommended": False,
        "description": "Ultra-light 22 MiB retrieval-only tier (all-MiniLM-L6-v2 INT8, SHA-256 pinned)",
    },
    "full": {
        "name": "full",
        "groups": PROFILES["full"],
        "chat_template": "chatml",
        "min_ram_gb": 4,
        "recommended_max_seq_len": 4096,
        "kv_dtype": "i8",
        "turboquant_recommended": False,
        "description": "Default full local profile (alias of default-3b, SHA-256 pinned)",
    },
}


# ---------------------------------------------------------------------------
# 3. Safe HTTPS Download Helpers (Allowlist + Redirect Guard + Mid-Stream Cap)
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _validate_download_url(
    url: str,
    *,
    allowed_hosts: Optional[Sequence[str]] = None,
    allow_insecure_localhost: bool = False,
) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()

    if not host:
        raise ValueError(f"Invalid download URL (missing host): {url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Download URL must not embed credentials.")

    if allow_insecure_localhost and scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return parsed

    if scheme != "https":
        raise ValueError(f"Refusing non-HTTPS download URL: {url!r}")

    if allowed_hosts is not None:
        allow_set = {h.strip().lower() for h in allowed_hosts if h and h.strip()}
        if host in allow_set:
            return parsed
        raise ValueError(f"Download host {host!r} is not in the allowed host list.")

    if host in DEFAULT_ALLOWED_DOWNLOAD_HOSTS:
        return parsed
    if any(host.endswith(sfx) for sfx in DEFAULT_ALLOWED_DOWNLOAD_SUFFIXES):
        return parsed
    raise ValueError(
        f"Refusing download from non-allowlisted host {host!r}. "
        "Pass explicit allowed_hosts to permit an internal mirror."
    )


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS + host allowlist on every HTTP 3xx redirect hop."""

    def __init__(
        self,
        *,
        allowed_hosts: Optional[Sequence[str]] = None,
        allow_insecure_localhost: bool = False,
    ) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts
        self._allow_insecure_localhost = allow_insecure_localhost

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_download_url(
            resolved,
            allowed_hosts=self._allowed_hosts,
            allow_insecure_localhost=self._allow_insecure_localhost,
        )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _open_verified_url(
    req: urllib.request.Request,
    *,
    allowed_hosts: Optional[Sequence[str]] = None,
    allow_insecure_localhost: bool = False,
    timeout: int = 60,
) -> Any:
    _validate_download_url(
        req.full_url,
        allowed_hosts=allowed_hosts,
        allow_insecure_localhost=allow_insecure_localhost,
    )
    opener = urllib.request.build_opener(
        _SafeHttpsRedirectHandler(
            allowed_hosts=allowed_hosts,
            allow_insecure_localhost=allow_insecure_localhost,
        )
    )
    resp = opener.open(req, timeout=timeout)
    final_url = getattr(resp, "geturl", lambda: req.full_url)()
    _validate_download_url(
        final_url,
        allowed_hosts=allowed_hosts,
        allow_insecure_localhost=allow_insecure_localhost,
    )
    return resp


def artifacts_for_profile(profile: str) -> List[ModelArtifact]:
    key = (profile or "full").strip().lower()
    if key not in PROFILES:
        valid = ", ".join(sorted(PROFILES.keys()))
        raise ValueError(f"Unknown model profile {profile!r}. Expected one of: {valid}")
    groups = set(PROFILES[key])
    return [a for a in ALL_MODEL_ARTIFACTS if a.group in groups]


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
                "tier": art.tier,
                "chat_template": art.chat_template,
                "path": str(p),
                "url": art.url,
                "sha256": art.sha256,
                "sha256_pinned": bool(art.sha256),
                "expected_bytes": art.expected_bytes,
                "present": exists,
                "bytes": sz,
                "size_match": exists and (sz == art.expected_bytes if art.sha256 else sz <= art.expected_bytes),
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
        "profiles": sorted(PROFILES.keys()),
        "chat_templates": sorted(CHAT_TEMPLATES.keys()),
        "artifacts": items,
    }


def verify_models(
    settings: Optional[BoresightSettings] = None,
    *,
    profile: str = "full",
    fast: bool = False,
    allow_unpinned: bool = False,
) -> Dict[str, Any]:
    """Verify presence and SHA-256 checksums of all artifacts in a profile (100% offline).

    Unpinned artifacts (`sha256 == ""`) are explicitly marked `unpinned: True` and NEVER
    reported as cryptographically verified `ok: True` unless `allow_unpinned=True`.
    """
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
        is_unpinned = not bool(art.sha256)
        reason: Optional[str] = None
        if exists:
            if is_unpinned:
                sha_actual = None if fast else sha256_file(p)
                sha_match = None
                size_ok = sz > 0 and (art.expected_bytes <= 0 or sz <= art.expected_bytes)
                ok = bool(allow_unpinned and size_ok)
                if not allow_unpinned:
                    reason = "unpinned_sha256"
                elif not size_ok:
                    reason = "size_out_of_bounds"
            elif fast and art.expected_bytes > 100_000_000:
                ok = sz == art.expected_bytes
                if not ok:
                    reason = "size_mismatch"
            else:
                sha_actual = sha256_file(p)
                sha_match = hmac.compare_digest(sha_actual, art.sha256)
                ok = sha_match
                if not ok:
                    reason = "sha256_mismatch"
        else:
            ok = False
            reason = "missing"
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
                "unpinned": is_unpinned,
                "reason": reason,
                "ok": ok,
            }
        )
    return {
        "profile": profile,
        "fast": bool(fast),
        "allow_unpinned": bool(allow_unpinned),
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
    exact_size: bool = False,
    allowed_hosts: Optional[Sequence[str]] = None,
    allow_insecure_localhost: bool = False,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    label: str = "",
) -> Tuple[int, str]:
    """Download URL to `<dest>.part` with HTTPS redirect allowlist, mid-stream byte cap, Range resume, and SHA-256."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    part_path = dest_path.with_name(dest_path.name + ".part")

    _validate_download_url(
        url,
        allowed_hosts=allowed_hosts,
        allow_insecure_localhost=allow_insecure_localhost,
    )

    clean_sha = (expected_sha256 or "").strip().lower()
    if clean_sha and not _HEX64_RE.match(clean_sha):
        raise ValueError(f"Invalid expected_sha256 digest: {expected_sha256!r}")

    resume_from = part_path.stat().st_size if part_path.is_file() else 0
    if expected_bytes > 0 and resume_from > expected_bytes:
        part_path.unlink(missing_ok=True)
        resume_from = 0

    headers = {"User-Agent": USER_AGENT}
    if resume_from > 0:
        headers["Range"] = f"bytes={resume_from}-"

    req = urllib.request.Request(url, headers=headers)
    try:
        resp = _open_verified_url(
            req,
            allowed_hosts=allowed_hosts,
            allow_insecure_localhost=allow_insecure_localhost,
            timeout=60,
        )
    except urllib.error.HTTPError as exc:
        if exc.code == 416 and part_path.is_file():
            part_path.unlink(missing_ok=True)
            resume_from = 0
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            resp = _open_verified_url(
                req,
                allowed_hosts=allowed_hosts,
                allow_insecure_localhost=allow_insecure_localhost,
                timeout=60,
            )
        else:
            raise

    with resp:
        status = getattr(resp, "status", 200)
        mode = "ab" if (status == 206 and resume_from > 0) else "wb"
        downloaded = resume_from if mode == "ab" else 0
        cl_hdr = resp.headers.get("Content-Length")
        cl_int = int(cl_hdr) if (cl_hdr and cl_hdr.isdigit()) else None

        if expected_bytes > 0 and cl_int is not None and (downloaded + cl_int) > expected_bytes:
            part_path.unlink(missing_ok=True)
            raise ValueError(
                f"Remote Content-Length ({downloaded + cl_int:,} B) exceeds expected_bytes cap "
                f"({expected_bytes:,} B) for {dest_path.name}."
            )

        total = (downloaded + cl_int) if cl_int is not None else expected_bytes

        try:
            with part_path.open(mode) as out_f:
                while True:
                    buf = resp.read(CHUNK_SIZE)
                    if not buf:
                        break
                    # Mid-stream hard cap BEFORE writing overflow bytes to disk
                    if expected_bytes > 0 and (downloaded + len(buf)) > expected_bytes:
                        raise ValueError(
                            f"Download stream for {dest_path.name} exceeded expected_bytes cap "
                            f"({downloaded + len(buf):,} > {expected_bytes:,} B)."
                        )
                    out_f.write(buf)
                    downloaded += len(buf)
                    if progress_cb is not None:
                        progress_cb(label or dest_path.name, downloaded, total)
        except ValueError:
            part_path.unlink(missing_ok=True)
            raise
        except Exception:
            if expected_bytes > 0 and part_path.is_file() and part_path.stat().st_size > expected_bytes:
                part_path.unlink(missing_ok=True)
            raise

    final_bytes = part_path.stat().st_size
    if exact_size and expected_bytes > 0 and final_bytes != expected_bytes:
        part_path.unlink(missing_ok=True)
        raise ValueError(
            f"Byte length mismatch for {dest_path.name}: expected {expected_bytes:,}, got {final_bytes:,}."
        )

    actual_sha = sha256_file(part_path)
    if clean_sha and not hmac.compare_digest(actual_sha, clean_sha):
        part_path.unlink(missing_ok=True)
        raise ValueError(
            f"SHA-256 mismatch for {dest_path.name}: expected {clean_sha}, got {actual_sha}. "
            "Corrupt partial download deleted."
        )

    os.replace(part_path, dest_path)
    return final_bytes, actual_sha


def pull_models(
    settings: Optional[BoresightSettings] = None,
    *,
    profile: str = "full",
    force: bool = False,
    dry_run: bool = False,
    expected_sha256_overrides: Optional[Dict[str, str]] = None,
    allow_unpinned: bool = False,
    allowed_hosts: Optional[Sequence[str]] = None,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
) -> Dict[str, Any]:
    """Explicitly download & SHA-256 verify models for a profile (opt-in online provisioning).

    When `dry_run=True`, performs zero network requests and returns the exact download plan.
    """
    cfg = settings or get_settings()
    arts = artifacts_for_profile(profile)
    overrides = expected_sha256_overrides or {}
    actions: List[Dict[str, Any]] = []
    bytes_to_download = 0

    for art in arts:
        dest = _artifact_path(cfg, art)
        eff_sha = (overrides.get(art.artifact_id) or art.sha256 or "").strip().lower()
        exists = dest.is_file()
        already_valid = False
        if exists and not force:
            if eff_sha:
                if (art.expected_bytes <= 0 or dest.stat().st_size == art.expected_bytes):
                    already_valid = hmac.compare_digest(sha256_file(dest), eff_sha)
            elif allow_unpinned and dest.stat().st_size > 0:
                already_valid = True

        if already_valid:
            actions.append(
                {
                    "id": art.artifact_id,
                    "path": str(dest),
                    "url": art.url,
                    "status": "present_verified",
                    "bytes": dest.stat().st_size,
                    "sha256": eff_sha or sha256_file(dest),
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
                    "sha256": eff_sha,
                    "sha256_pinned": bool(eff_sha),
                }
            )
            continue

        if not eff_sha and not allow_unpinned:
            raise ValueError(
                f"Artifact {art.artifact_id!r} does not have a pinned SHA-256 digest. "
                "Supply expected_sha256_overrides or pass allow_unpinned=True to opt in."
            )

        sz, sha = _download_with_resume(
            art.url,
            dest,
            eff_sha,
            art.expected_bytes,
            exact_size=bool(eff_sha and art.expected_bytes > 0),
            allowed_hosts=allowed_hosts,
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


_SHA256SUMS_MAX_BYTES = 1024 * 1024  # 1 MiB cap for SHA256SUMS manifest fetches
_SHA256SUMS_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")


def resolve_sha256_from_sums(sums_text: str, filename: str) -> Optional[str]:
    """Parse a standard `SHA256SUMS` document and return the lowercase 64-hex digest matching `filename`."""
    target_name = Path((filename or "").strip()).name
    if not target_name:
        return None
    for line in (sums_text or "").splitlines():
        ln = line.strip()
        if not ln or ln.startswith("#"):
            continue
        m = _SHA256SUMS_LINE_RE.match(ln)
        if not m:
            continue
        digest = m.group(1).lower()
        cand_raw = m.group(2).strip().lstrip("./")
        cand_name = Path(cand_raw).name
        if cand_raw == target_name or cand_name == target_name:
            return digest if _HEX64_RE.match(digest) else None
    return None


def fetch_sha256_from_sums_url(
    sha256sums_url: str,
    filename: str,
    *,
    allowed_hosts: Optional[Sequence[str]] = None,
    allow_insecure_localhost: bool = False,
) -> str:
    """Fetch a verified-host `SHA256SUMS` file and resolve the 64-hex SHA-256 digest for `filename`."""
    req = urllib.request.Request(sha256sums_url, headers={"User-Agent": USER_AGENT})
    with _open_verified_url(
        req,
        allowed_hosts=allowed_hosts,
        allow_insecure_localhost=allow_insecure_localhost,
        timeout=30,
    ) as resp:
        raw = resp.read(_SHA256SUMS_MAX_BYTES + 1)
        if len(raw) > _SHA256SUMS_MAX_BYTES:
            raise ValueError(
                f"SHA256SUMS response from {sha256sums_url!r} exceeds {_SHA256SUMS_MAX_BYTES:,} byte cap."
            )
    text = raw.decode("utf-8", errors="replace")
    digest = resolve_sha256_from_sums(text, filename)
    if not digest or not _HEX64_RE.match(digest):
        raise ValueError(
            f"SHA256SUMS at {sha256sums_url!r} does not contain a valid 64-character hex digest for {filename!r}."
        )
    return digest


def pull_portable_pack(
    url: str,
    dest_dir: Optional[Path | str] = None,
    *,
    expected_sha256: str = "",
    sha256sums_url: Optional[str] = None,
    expected_bytes: int = 0,
    filename: Optional[str] = None,
    allowed_hosts: Optional[Sequence[str]] = None,
    allow_insecure_localhost: bool = False,
    dry_run: bool = False,
    force: bool = False,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
    settings: Optional[BoresightSettings] = None,
) -> Dict[str, Any]:
    """Download a Portable Knowledge Pack archive with HTTPS allowlist, Range resume, atomic .part, & strict SHA-256.

    Accepts either an explicit 64-hex `expected_sha256` or an HTTPS `sha256sums_url` (e.g. official
    release `SHA256SUMS`), failing closed if neither yields a valid 64-hex digest.
    """
    cfg = settings or get_settings()
    parsed = _validate_download_url(
        url,
        allowed_hosts=allowed_hosts,
        allow_insecure_localhost=allow_insecure_localhost,
    )
    raw_name = (filename or Path(urllib.parse.unquote(parsed.path)).name or "boresight-pack.tar.gz").strip()
    safe_name = Path(raw_name).name
    if not safe_name or safe_name in (".", "..") or "/" in raw_name or "\\" in raw_name or "\x00" in raw_name:
        raise ValueError(f"Invalid portable pack filename: {raw_name!r}")

    clean_sha = (expected_sha256 or "").strip().lower()
    clean_sums_url = (sha256sums_url or "").strip() or None
    if clean_sha:
        if not _HEX64_RE.match(clean_sha):
            raise ValueError(
                "pull_portable_pack requires a valid 64-character lowercase hex expected_sha256 digest."
            )
    elif clean_sums_url:
        _validate_download_url(
            clean_sums_url,
            allowed_hosts=allowed_hosts,
            allow_insecure_localhost=allow_insecure_localhost,
        )
        if not dry_run:
            clean_sha = fetch_sha256_from_sums_url(
                clean_sums_url,
                safe_name,
                allowed_hosts=allowed_hosts,
                allow_insecure_localhost=allow_insecure_localhost,
            )
    else:
        raise ValueError(
            "pull_portable_pack requires a valid 64-character lowercase hex expected_sha256 digest "
            "(or a verified sha256sums_url)."
        )

    out_dir = Path(dest_dir).expanduser().resolve() if dest_dir is not None else (
        (cfg.portable_dir or (cfg.data_dir / "portable")).resolve()
    )
    dest_path = (out_dir / safe_name).resolve()
    try:
        dest_path.relative_to(out_dir)
    except ValueError as exc:
        raise ValueError(f"Destination path escapes target directory: {dest_path}") from exc

    if clean_sha and dest_path.is_file() and not force:
        actual = sha256_file(dest_path)
        if hmac.compare_digest(actual, clean_sha):
            return {
                "ok": True,
                "dry_run": bool(dry_run),
                "url": url,
                "path": str(dest_path),
                "bytes": dest_path.stat().st_size,
                "sha256": actual,
                "sha256sums_url": clean_sums_url,
                "status": "present_verified",
            }

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "url": url,
            "path": str(dest_path),
            "bytes": int(expected_bytes),
            "sha256": clean_sha,
            "sha256sums_url": clean_sums_url,
            "status": "would_download",
        }

    if not _HEX64_RE.match(clean_sha):
        raise ValueError(
            "pull_portable_pack failed closed: neither expected_sha256 nor sha256sums_url yielded a 64-hex digest."
        )

    sz, sha = _download_with_resume(
        url,
        dest_path,
        clean_sha,
        int(expected_bytes or 0),
        exact_size=bool(expected_bytes and expected_bytes > 0),
        allowed_hosts=allowed_hosts,
        allow_insecure_localhost=allow_insecure_localhost,
        progress_cb=progress_cb,
        label=safe_name,
    )
    return {
        "ok": True,
        "dry_run": False,
        "url": url,
        "path": str(dest_path),
        "bytes": sz,
        "sha256": sha,
        "sha256sums_url": clean_sums_url,
        "status": "downloaded_verified",
    }
