"""Ollama-compatible 100% local API (`/api/tags`, `/api/show`, `/api/embed`, `/api/embeddings`, `/api/generate`, `/api/chat`).

Allows Ollama clients (Open WebUI, Continue.dev, Aider, Obsidian Copilot, LangChain
`ChatOllama`, LlamaIndex) to connect directly to Boresight on `http://127.0.0.1:8787`
with zero outbound network calls (`BORESIGHT_OFFLINE=1`), including two-frame streaming
tool calls (`done: False` tool_calls + final `done: True` telemetry), `truncate=False`
context checks, real WordPiece token counts & `load_duration` ns, strict 404 on unknown
embedder models, bounded tool/message schemas, thread-safe embedder cache, event-loop
offloading, and clean disconnect cancellation.
"""

from __future__ import annotations

import asyncio
import functools
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Sequence, Tuple, Union

import numpy as np
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from .. import __version__
from ..config import EMBEDDER_PRESETS, KNOWN_MODEL_SHA256
from ..engine.agent import prepare_openai_messages, prepare_prompt_messages
from ..engine.asmie_runtime import AsmiePoolTimeoutError, AsmieRuntime, GenerationResult
from ..engine.embeddings import HybridSearchEngine, OnnxEmbedder

_MAX_PROMPT_CHARS = 32_768
_MAX_EMBED_ITEMS = 256
_MAX_EMBED_CHARS = 8_192
_MAX_MESSAGES = 64
_MAX_TOOLS = 32
_MAX_TOOLS_BYTES = 32 * 1024

_QWEN_CHATML_TEMPLATE = (
    "{{- if .System }}<|im_start|>system\n{{ .System }}<|im_end|>\n{{- end }}"
    "<|im_start|>user\n{{ .Prompt }}<|im_end|>\n<|im_start|>assistant\n"
)


async def _run_read(request: Request, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    loop = asyncio.get_running_loop()
    executor = getattr(request.app.state, "read_executor", None)
    return await loop.run_in_executor(executor, functools.partial(fn, *args, **kwargs))


def _iso_mtime(path: Optional[Path]) -> str:
    if path is not None and path.exists():
        ts = path.stat().st_mtime
    else:
        ts = time.time()
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _file_size(path: Optional[Path], fallback: int) -> int:
    if path is not None and path.exists():
        try:
            return int(path.stat().st_size)
        except OSError:
            pass
    return fallback


async def _watch_disconnect(request: Request, cancel: threading.Event) -> None:
    try:
        while not cancel.is_set():
            if await request.is_disconnected():
                cancel.set()
                return
            await asyncio.sleep(0.15)
    except asyncio.CancelledError:
        return
    except Exception:
        return


def _validate_tools_bound(tools: Optional[List[Dict[str, Any]]]) -> None:
    if not tools:
        return
    if len(tools) > _MAX_TOOLS:
        raise HTTPException(status_code=400, detail=f"tools exceeds maximum of {_MAX_TOOLS} items.")
    raw_sz = len(json.dumps(tools, ensure_ascii=False).encode("utf-8"))
    if raw_sz > _MAX_TOOLS_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"tools serialized payload ({raw_sz} bytes) exceeds maximum of {_MAX_TOOLS_BYTES} bytes.",
        )


def _apply_format_schema(
    msgs: List[Dict[str, str]],
    fmt: Optional[Union[str, Dict[str, Any]]],
) -> Tuple[List[Dict[str, str]], bool]:
    if fmt == "json":
        return msgs, True
    if isinstance(fmt, dict):
        schema_str = json.dumps(fmt, ensure_ascii=False)[:4096]
        note = f"Output ONLY a valid JSON object matching this JSON Schema (no markdown fences):\n{schema_str}"
        patched = list(msgs)
        if patched and patched[0]["role"] == "system":
            patched[0] = {"role": "system", "content": f"{patched[0]['content']}\n\n{note}"}
        else:
            patched.insert(0, {"role": "system", "content": note})
        return patched, True
    return msgs, False


def _encode_ollama_embeddings(
    embedder: OnnxEmbedder,
    texts: Sequence[str],
    *,
    truncate: bool,
) -> Tuple[np.ndarray, int, int]:
    """Encode texts, enforcing `truncate=False`, returning `(vectors, token_count, load_duration_ns)`."""
    was_loaded = embedder.loaded
    t_load0 = time.perf_counter_ns()
    embedder._ensure_loaded()
    load_ns = (time.perf_counter_ns() - t_load0) if not was_loaded else 0

    ewc = getattr(embedder, "encode_with_counts", None)
    if callable(ewc):
        try:
            res = ewc(texts, is_query=False, truncate=truncate)
            if isinstance(res, tuple) and len(res) >= 2:
                vecs, counts = res[0], res[1]
                total_toks = int(sum(counts)) if isinstance(counts, (list, tuple)) else int(counts)
                return np.asarray(vecs, dtype=np.float32), max(1, total_toks), load_ns
        except TypeError:
            pass

    tok = getattr(embedder, "_tokenizer", None)
    exact_tokens: Optional[int] = None
    if tok is not None:
        if not truncate:
            # Check raw un-truncated token length against embedder.max_length
            with embedder._lock:
                tok.no_truncation()
                try:
                    raw_encs = tok.encode_batch(list(texts))
                    for e in raw_encs:
                        real_len = int(sum(e.attention_mask))
                        if real_len > embedder.max_length:
                            raise ValueError(
                                f"input length ({real_len} tokens) exceeds context length "
                                f"({embedder.max_length}) and truncate is false"
                            )
                    exact_tokens = sum(int(sum(e.attention_mask)) for e in raw_encs)
                finally:
                    tok.enable_truncation(max_length=embedder.max_length)
        else:
            with embedder._lock:
                encs = tok.encode_batch(list(texts))
                exact_tokens = sum(int(sum(e.attention_mask)) for e in encs)

    vecs = embedder.encode(texts, is_query=False)
    if exact_tokens is None:
        exact_tokens = sum(max(1, len((t or "").split())) for t in texts)
    return vecs, max(1, exact_tokens), load_ns


def _catalog_entries(settings: Any) -> List[Dict[str, Any]]:
    llm_path = settings.llm_model_path
    llm_size = _file_size(llm_path, 1_997_879_744)
    llm_digest = KNOWN_MODEL_SHA256.get(
        "qwen2.5-coder-3b-instruct-q4_0.gguf",
        "282085f05511706c7b59b32ccabfc452f214771076298c29183e595c576417e0",
    )
    llm_mtime = _iso_mtime(llm_path)

    minilm_path = settings.models_dir / "embedders" / "all-MiniLM-L6-v2" / "model_int8.onnx"
    bge_path = settings.models_dir / "embedders" / "bge-small-en-v1.5" / "model_int8.onnx"

    return [
        {
            "name": "boresight-analyst:latest",
            "model": "boresight-analyst:latest",
            "modified_at": llm_mtime,
            "size": llm_size,
            "digest": llm_digest,
            "details": {
                "parent_model": "qwen2.5-coder:3b-q4_0",
                "format": "gguf",
                "family": "qwen2",
                "families": ["qwen2"],
                "parameter_size": "3.1B",
                "quantization_level": "Q4_0",
            },
            "_aliases": {"boresight-analyst:latest", "boresight-analyst", "boresight:latest", "boresight"},
            "_rag": True,
            "_kind": "llm",
            "_param_count": 3_090_000_000,
        },
        {
            "name": "qwen2.5-coder:3b-q4_0",
            "model": "qwen2.5-coder:3b-q4_0",
            "modified_at": llm_mtime,
            "size": llm_size,
            "digest": llm_digest,
            "details": {
                "parent_model": "",
                "format": "gguf",
                "family": "qwen2",
                "families": ["qwen2"],
                "parameter_size": "3.1B",
                "quantization_level": "Q4_0",
            },
            "_aliases": {
                "qwen2.5-coder:3b-q4_0",
                "qwen2.5-coder:3b",
                "qwen2.5-coder-3b-instruct",
                "qwen2.5-coder-3b-instruct:latest",
                settings.llm_model_id.lower(),
            },
            "_rag": False,
            "_kind": "llm",
            "_param_count": 3_090_000_000,
        },
        {
            "name": "all-minilm-l6-v2:int8",
            "model": "all-minilm-l6-v2:int8",
            "modified_at": _iso_mtime(minilm_path),
            "size": _file_size(minilm_path, 23_000_000),
            "digest": KNOWN_MODEL_SHA256["all-MiniLM-L6-v2/model_int8.onnx"],
            "details": {
                "parent_model": "",
                "format": "onnx",
                "family": "bert",
                "families": ["bert"],
                "parameter_size": "22.7M",
                "quantization_level": "INT8",
            },
            "_aliases": {
                "all-minilm-l6-v2:int8",
                "all-minilm-l6-v2:latest",
                "all-minilm-l6-v2",
                "all-minilm-l6-v2-int8",
            },
            "_rag": False,
            "_kind": "embedder",
            "_preset": "all-MiniLM-L6-v2",
            "_param_count": 22_700_000,
        },
        {
            "name": "bge-small-en-v1.5:int8",
            "model": "bge-small-en-v1.5:int8",
            "modified_at": _iso_mtime(bge_path),
            "size": _file_size(bge_path, 34_000_000),
            "digest": KNOWN_MODEL_SHA256["bge-small-en-v1.5/model_int8.onnx"],
            "details": {
                "parent_model": "",
                "format": "onnx",
                "family": "bert",
                "families": ["bert"],
                "parameter_size": "33.4M",
                "quantization_level": "INT8",
            },
            "_aliases": {
                "bge-small-en-v1.5:int8",
                "bge-small-en-v1.5:latest",
                "bge-small-en-v1.5",
                "bge-small-en-v1.5-int8",
            },
            "_rag": False,
            "_kind": "embedder",
            "_preset": "bge-small-en-v1.5",
            "_param_count": 33_400_000,
        },
    ]


def _public_tag(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in entry.items() if not k.startswith("_")}


def _find_catalog_entry(settings: Any, name: str) -> Optional[Dict[str, Any]]:
    needle = (name or "").strip().lower()
    if not needle:
        return None
    for entry in _catalog_entries(settings):
        if needle == entry["name"].lower() or needle in entry["_aliases"]:
            return entry
    return None


def _resolve_embedder_preset(req_model: str) -> Optional[str]:
    low = (req_model or "").strip().lower()
    if not low:
        return None
    if low in ("all-minilm-l6-v2", "all-minilm-l6-v2:int8", "all-minilm-l6-v2:latest", "all-minilm-l6-v2-int8"):
        return "all-MiniLM-L6-v2"
    if low in ("bge-small-en-v1.5", "bge-small-en-v1.5:int8", "bge-small-en-v1.5:latest", "bge-small-en-v1.5-int8"):
        return "bge-small-en-v1.5"
    for preset_name, meta in EMBEDDER_PRESETS.items():
        if low in (preset_name.lower(), str(meta["model_id"]).lower()):
            return preset_name
    return None


def _extract_options(
    options: Optional[Dict[str, Any]],
    default_max_tokens: int = 512,
) -> Tuple[int, float, float, int, int, float, Optional[List[str]]]:
    opts = options if isinstance(options, dict) else {}

    def _f(key: str, dflt: float, lo: float, hi: float) -> float:
        v = opts.get(key)
        if v is None or isinstance(v, bool):
            return dflt
        try:
            f = float(v)
        except (TypeError, ValueError):
            return dflt
        return max(lo, min(hi, f))

    def _i(key: str, dflt: int, lo: int, hi: int) -> int:
        v = opts.get(key)
        if v is None or isinstance(v, bool):
            return dflt
        try:
            n = int(v)
        except (TypeError, ValueError):
            return dflt
        if n <= 0:
            return dflt
        return max(lo, min(hi, n))

    max_tokens = _i("num_predict", default_max_tokens, 1, 4096)
    temperature = _f("temperature", 0.15, 0.0, 2.0)
    top_p = _f("top_p", 0.9, 0.05, 1.0)
    top_k = _i("top_k", 40, 1, 200)
    seed = _i("seed", 42, 0, 2_147_483_647)
    repeat_penalty = _f("repeat_penalty", 1.08, 0.5, 2.0)
    raw_stop = opts.get("stop")
    stop_seqs: Optional[List[str]] = None
    if isinstance(raw_stop, str) and raw_stop:
        stop_seqs = [raw_stop]
    elif isinstance(raw_stop, list):
        cleaned = [str(s) for s in raw_stop if isinstance(s, str) and s]
        stop_seqs = cleaned[:16] if cleaned else None
    return max_tokens, temperature, top_p, top_k, seed, repeat_penalty, stop_seqs


def _done_reason(finish_reason: str) -> str:
    if finish_reason == "length":
        return "length"
    return "stop"


class OllamaShowRequest(BaseModel):
    name: Optional[str] = None
    model: Optional[str] = None
    verbose: bool = False


class OllamaEmbedRequest(BaseModel):
    model: str = "all-minilm-l6-v2:int8"
    input: Union[str, List[str]]
    truncate: bool = True


class OllamaLegacyEmbeddingsRequest(BaseModel):
    model: str = "all-minilm-l6-v2:int8"
    prompt: str


class OllamaGenerateRequest(BaseModel):
    model: str = "boresight-analyst:latest"
    prompt: str
    system: Optional[str] = None
    stream: bool = True
    format: Optional[Union[str, Dict[str, Any]]] = None
    options: Optional[Dict[str, Any]] = None


class OllamaChatMessage(BaseModel):
    role: str
    content: Optional[Union[str, List[Dict[str, Any]]]] = ""
    tool_calls: Optional[List[Dict[str, Any]]] = None
    tool_call_id: Optional[str] = None
    name: Optional[str] = None


class OllamaChatRequest(BaseModel):
    model: str = "boresight-analyst:latest"
    messages: List[OllamaChatMessage]
    stream: bool = True
    format: Optional[Union[str, Dict[str, Any]]] = None
    options: Optional[Dict[str, Any]] = None
    tools: Optional[List[Dict[str, Any]]] = None


def build_ollama_router() -> APIRouter:
    router = APIRouter(prefix="/api", tags=["ollama-compat"])
    _extra_embedders: Dict[str, OnnxEmbedder] = {}
    _extra_embedders_lock = threading.Lock()

    def _get_embedder(request: Request, req_model: str) -> Tuple[OnnxEmbedder, str]:
        search_engine: HybridSearchEngine = request.app.state.search_engine
        settings = request.app.state.settings
        clean_req = (req_model or "").strip()
        if any(bad in clean_req for bad in ("..", "/", "\\", "\x00")):
            raise HTTPException(status_code=400, detail="Invalid embedding model name.")

        preset_name = _resolve_embedder_preset(clean_req)
        if preset_name is None:
            raise HTTPException(status_code=404, detail=f"model '{clean_req}' not found")

        embedder = search_engine.embedder
        if preset_name != embedder.name:
            embedders_root = (settings.models_dir / "embedders").resolve()
            alt_dir = (embedders_root / preset_name).resolve()
            try:
                alt_dir.relative_to(embedders_root)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid embedding model name.") from exc
            if not alt_dir.exists():
                raise HTTPException(status_code=404, detail=f"model '{clean_req}' not found")
            with _extra_embedders_lock:
                cached = _extra_embedders.get(preset_name)
                if cached is None:
                    cached = OnnxEmbedder(alt_dir, threads=min(6, settings.threads))
                    _extra_embedders[preset_name] = cached
                embedder = cached

        if not embedder.available:
            raise HTTPException(
                status_code=503,
                detail=f"Offline ONNX embedder not found at {embedder.embedder_dir}",
            )
        tag = f"{embedder.name.lower()}:int8"
        return embedder, tag

    @router.get("/version")
    async def ollama_version() -> Dict[str, str]:
        return {"version": __version__}

    @router.get("/tags")
    async def ollama_tags(request: Request) -> Dict[str, Any]:
        settings = request.app.state.settings
        return {"models": [_public_tag(e) for e in _catalog_entries(settings)]}

    @router.get("/ps")
    async def ollama_ps(request: Request) -> Dict[str, Any]:
        llm: AsmieRuntime = request.app.state.llm
        settings = request.app.state.settings
        if not llm.loaded:
            return {"models": []}
        entry = _catalog_entries(settings)[0]
        pub = _public_tag(entry)
        return {
            "models": [
                {
                    "name": pub["name"],
                    "model": pub["model"],
                    "size": pub["size"],
                    "digest": pub["digest"],
                    "details": pub["details"],
                    "size_vram": 0,
                }
            ]
        }

    @router.post("/show")
    async def ollama_show(body: OllamaShowRequest, request: Request) -> Dict[str, Any]:
        settings = request.app.state.settings
        target = (body.model or body.name or "").strip()
        if not target:
            raise HTTPException(status_code=400, detail="model or name is required.")
        entry = _find_catalog_entry(settings, target)
        if entry is None:
            raise HTTPException(status_code=404, detail=f"model '{target}' not found")

        is_embed = entry["_kind"] == "embedder"
        if is_embed:
            preset_name = entry["_preset"]
            preset = EMBEDDER_PRESETS[preset_name]
            return {
                "modelfile": f"FROM {preset['onnx_file']}",
                "parameters": f"dim {preset['dim']}\npooling {preset['pooling']}\nmax_length {preset['max_length']}",
                "template": "",
                "license": "Apache-2.0 / MIT (Boresight local ONNX INT8 embedder)",
                "details": entry["details"],
                "model_info": {
                    "general.architecture": "bert",
                    "general.parameter_count": entry["_param_count"],
                    "bert.embedding_length": preset["dim"],
                    "bert.context_length": preset["max_length"],
                    "boresight.runtime": "ONNX Runtime INT8",
                    "boresight.offline": settings.offline,
                    "boresight.version": __version__,
                },
                "capabilities": ["embedding"],
            }

        return {
            "modelfile": (
                f"FROM {settings.llm_model_path.name}\n"
                f'TEMPLATE """{_QWEN_CHATML_TEMPLATE}"""\n'
                f"PARAMETER temperature 0.15\n"
                f"PARAMETER top_p 0.9\n"
                f"PARAMETER num_ctx {settings.max_seq_len}\n"
                'PARAMETER stop "<|im_end|>"'
            ),
            "parameters": (
                f"temperature 0.15\ntop_p 0.9\nnum_ctx {settings.max_seq_len}\n"
                f'threads {settings.threads}\nkv_dtype {settings.kv_dtype}\nstop "<|im_end|>"'
            ),
            "template": _QWEN_CHATML_TEMPLATE,
            "license": "Apache-2.0 / MIT (Qwen2.5-Coder-3B-Instruct via ASMIE v0.4.0 local runtime)",
            "details": entry["details"],
            "model_info": {
                "general.architecture": "qwen2",
                "general.parameter_count": entry["_param_count"],
                "qwen2.context_length": settings.max_seq_len,
                "boresight.runtime": "ASMIE v0.4.0",
                "boresight.rag_grounded": bool(entry["_rag"]),
                "boresight.offline": settings.offline,
                "boresight.version": __version__,
            },
            "capabilities": ["completion", "chat", "tools"],
        }

    @router.post("/embed")
    async def ollama_embed(body: OllamaEmbedRequest, request: Request) -> Dict[str, Any]:
        t0 = time.perf_counter_ns()
        texts = [body.input] if isinstance(body.input, str) else list(body.input)
        if not texts or all(not (t or "").strip() for t in texts):
            raise HTTPException(status_code=400, detail="input must be non-empty.")
        if len(texts) > _MAX_EMBED_ITEMS:
            raise HTTPException(status_code=400, detail=f"input batch exceeds maximum of {_MAX_EMBED_ITEMS} items.")
        if any(len(t or "") > _MAX_EMBED_CHARS for t in texts):
            raise HTTPException(status_code=400, detail=f"input text exceeds maximum of {_MAX_EMBED_CHARS} characters.")

        embedder, model_tag = _get_embedder(request, body.model)
        try:
            vecs, exact_tokens, load_ns = await _run_read(
                request,
                _encode_ollama_embeddings,
                embedder,
                texts,
                truncate=body.truncate,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        embeddings = [[float(x) for x in vecs[i].tolist()] for i in range(len(texts))]
        total_ns = max(1, time.perf_counter_ns() - t0)
        return {
            "model": model_tag,
            "embeddings": embeddings,
            "total_duration": total_ns,
            "load_duration": int(load_ns),
            "prompt_eval_count": int(exact_tokens),
        }

    @router.post("/embeddings")
    async def ollama_embeddings_legacy(body: OllamaLegacyEmbeddingsRequest, request: Request) -> Dict[str, Any]:
        if not (body.prompt or "").strip():
            raise HTTPException(status_code=400, detail="prompt must be non-empty.")
        if len(body.prompt) > _MAX_EMBED_CHARS:
            raise HTTPException(status_code=400, detail=f"prompt exceeds maximum of {_MAX_EMBED_CHARS} characters.")
        embedder, _tag = _get_embedder(request, body.model)
        vecs, _toks, _load_ns = await _run_read(
            request,
            _encode_ollama_embeddings,
            embedder,
            [body.prompt],
            truncate=True,
        )
        return {"embedding": [float(x) for x in vecs[0].tolist()]}

    @router.post("/generate")
    async def ollama_generate(body: OllamaGenerateRequest, request: Request) -> Any:
        llm: AsmieRuntime = request.app.state.llm
        rt = request.app.state.tools
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")
        prompt_text = (body.prompt or "").strip()
        if not prompt_text:
            raise HTTPException(status_code=400, detail="prompt must be non-empty.")
        if len(prompt_text) > _MAX_PROMPT_CHARS:
            raise HTTPException(status_code=400, detail=f"prompt exceeds maximum length of {_MAX_PROMPT_CHARS} characters.")

        msgs = await _run_read(request, prepare_prompt_messages, rt, body.model, prompt_text, system=body.system)
        msgs, json_mode = _apply_format_schema(msgs, body.format)
        max_tokens, temperature, top_p, top_k, seed, repeat_penalty, stop_seqs = _extract_options(body.options)
        was_loaded = llm.loaded

        if body.stream:
            async def _ndjson() -> AsyncIterator[str]:
                cancel = threading.Event()
                watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                t0 = time.perf_counter_ns()
                try:
                    async for ev in llm.generate_stream(
                        msgs,
                        max_tokens=max_tokens,
                        temperature=temperature,
                        top_p=top_p,
                        top_k=top_k,
                        repeat_penalty=repeat_penalty,
                        seed=seed,
                        json_mode=json_mode,
                        stop_sequences=stop_seqs,
                        cancel_event=cancel,
                    ):
                        if cancel.is_set():
                            break
                        if ev["type"] == "token":
                            chunk = {
                                "model": body.model,
                                "created_at": _now_iso(),
                                "response": ev["text"],
                                "done": False,
                            }
                            yield json.dumps(chunk, ensure_ascii=False) + "\n"
                        elif ev["type"] == "done":
                            gen: GenerationResult = ev["result"]
                            total_ns = max(1, time.perf_counter_ns() - t0)
                            load_ns = int(getattr(llm, "_load_time_s", 0.0) * 1e9) if not was_loaded else 0
                            end = {
                                "model": body.model,
                                "created_at": _now_iso(),
                                "response": "",
                                "done": True,
                                "done_reason": _done_reason(gen.finish_reason),
                                "context": [],
                                "total_duration": total_ns,
                                "load_duration": load_ns,
                                "prompt_eval_count": gen.prompt_tokens,
                                "prompt_eval_duration": int(gen.prompt_tokens / max(gen.prefill_tok_per_sec, 0.1) * 1e9) if gen.prefill_tok_per_sec > 0 else 0,
                                "eval_count": gen.completion_tokens,
                                "eval_duration": int(gen.completion_tokens / max(gen.decode_tok_per_sec, 0.1) * 1e9) if gen.decode_tok_per_sec > 0 else total_ns,
                            }
                            yield json.dumps(end, ensure_ascii=False) + "\n"
                        elif ev["type"] == "error":
                            yield json.dumps({"error": ev["error"]}, ensure_ascii=False) + "\n"
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_ndjson(), media_type="application/x-ndjson")

        cancel = threading.Event()
        watcher = asyncio.create_task(_watch_disconnect(request, cancel))
        t0 = time.perf_counter_ns()
        try:
            gen = await llm.generate_async(
                msgs,
                max_tokens=max_tokens,
                temperature=temperature,
                top_p=top_p,
                top_k=top_k,
                repeat_penalty=repeat_penalty,
                seed=seed,
                json_mode=json_mode,
                stop_sequences=stop_seqs,
                cancel_event=cancel,
            )
        except AsmiePoolTimeoutError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        finally:
            cancel.set()
            watcher.cancel()

        total_ns = max(1, time.perf_counter_ns() - t0)
        load_ns = int(getattr(llm, "_load_time_s", 0.0) * 1e9) if not was_loaded else 0
        return JSONResponse(
            {
                "model": body.model,
                "created_at": _now_iso(),
                "response": gen.text,
                "done": True,
                "done_reason": _done_reason(gen.finish_reason),
                "context": [],
                "total_duration": total_ns,
                "load_duration": load_ns,
                "prompt_eval_count": gen.prompt_tokens,
                "prompt_eval_duration": int(gen.prompt_tokens / max(gen.prefill_tok_per_sec, 0.1) * 1e9) if gen.prefill_tok_per_sec > 0 else 0,
                "eval_count": gen.completion_tokens,
                "eval_duration": int(gen.completion_tokens / max(gen.decode_tok_per_sec, 0.1) * 1e9) if gen.decode_tok_per_sec > 0 else total_ns,
            }
        )

    @router.post("/chat")
    async def ollama_chat(body: OllamaChatRequest, request: Request) -> Any:
        llm: AsmieRuntime = request.app.state.llm
        rt = request.app.state.tools
        if not llm.available:
            raise HTTPException(status_code=503, detail="Local ASMIE LLM model files are not available.")
        if not body.messages:
            raise HTTPException(status_code=400, detail="messages must be non-empty.")
        if len(body.messages) > _MAX_MESSAGES:
            raise HTTPException(status_code=400, detail=f"messages exceeds maximum of {_MAX_MESSAGES} items.")
        _validate_tools_bound(body.tools)

        raw_msgs = [m.model_dump() for m in body.messages]
        msgs = await _run_read(request, prepare_openai_messages, rt, body.model, raw_msgs)
        if not any(m["content"].strip() for m in msgs):
            raise HTTPException(status_code=400, detail="messages must contain non-empty content.")
        if sum(len(m["content"]) for m in msgs) > _MAX_PROMPT_CHARS:
            raise HTTPException(status_code=400, detail=f"messages exceed maximum length of {_MAX_PROMPT_CHARS} characters.")

        msgs, json_mode = _apply_format_schema(msgs, body.format)
        max_tokens, temperature, top_p, top_k, seed, repeat_penalty, stop_seqs = _extract_options(body.options)
        was_loaded = llm.loaded

        if body.tools:
            if body.stream:
                async def _ndjson_tc() -> AsyncIterator[str]:
                    cancel = threading.Event()
                    watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                    t0 = time.perf_counter_ns()
                    loop = asyncio.get_running_loop()
                    try:
                        tc_res = await loop.run_in_executor(
                            None,
                            lambda: llm.generate_tool_call_sync(
                                msgs,
                                body.tools or [],
                                tool_choice="auto",
                                max_tokens=max_tokens,
                                temperature=temperature,
                                top_p=top_p,
                                top_k=top_k,
                                repeat_penalty=repeat_penalty,
                                seed=seed,
                                stop_sequences=stop_seqs,
                                cancel_event=cancel,
                            ),
                        )
                        if cancel.is_set():
                            return
                        gen_tc: GenerationResult = tc_res["gen"]
                        total_ns = max(1, time.perf_counter_ns() - t0)
                        load_ns = int(getattr(llm, "_load_time_s", 0.0) * 1e9) if not was_loaded else 0

                        if tc_res["kind"] == "tool_calls" and tc_res["tool_calls"]:
                            msg_obj: Dict[str, Any] = {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [
                                    {"function": {"name": tc["name"], "arguments": tc.get("arguments") or {}}}
                                    for tc in tc_res["tool_calls"]
                                ],
                            }
                        else:
                            msg_obj = {"role": "assistant", "content": tc_res.get("content") or gen_tc.text}

                        # Spec-compliant two-frame Ollama streaming: done:False with tool_calls/content, then done:True telemetry
                        frame1 = {
                            "model": body.model,
                            "created_at": _now_iso(),
                            "message": msg_obj,
                            "done": False,
                        }
                        yield json.dumps(frame1, ensure_ascii=False) + "\n"

                        frame2 = {
                            "model": body.model,
                            "created_at": _now_iso(),
                            "message": {"role": "assistant", "content": ""},
                            "done": True,
                            "done_reason": _done_reason(gen_tc.finish_reason),
                            "total_duration": total_ns,
                            "load_duration": load_ns,
                            "prompt_eval_count": gen_tc.prompt_tokens,
                            "prompt_eval_duration": int(gen_tc.prompt_tokens / max(gen_tc.prefill_tok_per_sec, 0.1) * 1e9) if gen_tc.prefill_tok_per_sec > 0 else 0,
                            "eval_count": gen_tc.completion_tokens,
                            "eval_duration": int(gen_tc.completion_tokens / max(gen_tc.decode_tok_per_sec, 0.1) * 1e9) if gen_tc.decode_tok_per_sec > 0 else total_ns,
                        }
                        yield json.dumps(frame2, ensure_ascii=False) + "\n"
                    except AsmiePoolTimeoutError as exc:
                        yield json.dumps({"error": str(exc)}, ensure_ascii=False) + "\n"
                    finally:
                        cancel.set()
                        watcher.cancel()

                return StreamingResponse(_ndjson_tc(), media_type="application/x-ndjson")

            cancel = threading.Event()
            watcher = asyncio.create_task(_watch_disconnect(request, cancel))
            t0 = time.perf_counter_ns()
            loop = asyncio.get_running_loop()
            try:
                tc_res = await loop.run_in_executor(
                    None,
                    lambda: llm.generate_tool_call_sync(
                        msgs,
                        body.tools or [],
                        tool_choice="auto",
                        max_tokens=max_tokens,
                        temperature=temperature,
                        top_p=top_p,
                        top_k=top_k,
                        repeat_penalty=repeat_penalty,
                        seed=seed,
                        stop_sequences=stop_seqs,
                        cancel_event=cancel,
                    ),
                )
            except AsmiePoolTimeoutError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            finally:
                cancel.set()
                watcher.cancel()

            gen_tc = tc_res["gen"]
            total_ns = max(1, time.perf_counter_ns() - t0)
            load_ns = int(getattr(llm, "_load_time_s", 0.0) * 1e9) if not was_loaded else 0
            if tc_res["kind"] == "tool_calls" and tc_res["tool_calls"]:
                msg_obj = {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": tc["name"], "arguments": tc.get("arguments") or {}}}
                        for tc in tc_res["tool_calls"]
                    ],
                }
            else:
                msg_obj = {"role": "assistant", "content": tc_res.get("content") or gen_tc.text}

            return JSONResponse(
                {
                    "model": body.model,
                    "created_at": _now_iso(),
                    "message": msg_obj,
                    "done": True,
                    "done_reason": _done_reason(gen_tc.finish_reason),
                    "total_duration": total_ns,
                    "load_duration": load_ns,
                    "prompt_eval_count": gen_tc.prompt_tokens,
                    "prompt_eval_duration": int(gen_tc.prompt_tokens / max(gen_tc.prefill_tok_per_sec, 0.1) * 1e9) if gen_tc.prefill_tok_per_sec > 0 else 0,
                    "eval_count": gen_tc.completion_tokens,
                    "eval_duration": int(gen_tc.completion_tokens / max(gen_tc.decode_tok_per_sec, 0.1) * 1e9) if gen_tc.decode_tok_per_sec > 0 else total_ns,
                }
            )

        if body.stream:
            async def _ndjson() -> AsyncIterator[str]:
                cancel = threading.Event()
                watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                t0 = time.perf_counter_ns()
                try:
                    async for ev in llm.generate_stream(
                        msgs,
                        max_tokens=max_tokens,
                        temperature=temperature,
                        top_p=top_p,
                        top_k=top_k,
                        repeat_penalty=repeat_penalty,
                        seed=seed,
                        json_mode=json_mode,
                        stop_sequences=stop_seqs,
                        cancel_event=cancel,
                    ):
                        if cancel.is_set():
                            break
                        if ev["type"] == "token":
                            chunk = {
                                "model": body.model,
                                "created_at": _now_iso(),
                                "message": {"role": "assistant", "content": ev["text"]},
                                "done": False,
                            }
                            yield json.dumps(chunk, ensure_ascii=False) + "\n"
                        elif ev["type"] == "done":
                            gen: GenerationResult = ev["result"]
                            total_ns = max(1, time.perf_counter_ns() - t0)
                            load_ns = int(getattr(llm, "_load_time_s", 0.0) * 1e9) if not was_loaded else 0
                            end = {
                                "model": body.model,
                                "created_at": _now_iso(),
                                "message": {"role": "assistant", "content": ""},
                                "done": True,
                                "done_reason": _done_reason(gen.finish_reason),
                                "total_duration": total_ns,
                                "load_duration": load_ns,
                                "prompt_eval_count": gen.prompt_tokens,
                                "prompt_eval_duration": int(gen.prompt_tokens / max(gen.prefill_tok_per_sec, 0.1) * 1e9) if gen.prefill_tok_per_sec > 0 else 0,
                                "eval_count": gen.completion_tokens,
                                "eval_duration": int(gen.completion_tokens / max(gen.decode_tok_per_sec, 0.1) * 1e9) if gen.decode_tok_per_sec > 0 else total_ns,
                            }
                            yield json.dumps(end, ensure_ascii=False) + "\n"
                        elif ev["type"] == "error":
                            yield json.dumps({"error": ev["error"]}, ensure_ascii=False) + "\n"
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_ndjson(), media_type="application/x-ndjson")

        cancel = threading.Event()
        watcher = asyncio.create_task(_watch_disconnect(request, cancel))
        t0 = time.perf_counter_ns()
        try:
            gen = await llm.generate_async(
                msgs,
                max_tokens=max_tokens,
                temperature=temperature,
                top_p=top_p,
                top_k=top_k,
                repeat_penalty=repeat_penalty,
                seed=seed,
                json_mode=json_mode,
                stop_sequences=stop_seqs,
                cancel_event=cancel,
            )
        except AsmiePoolTimeoutError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        finally:
            cancel.set()
            watcher.cancel()

        total_ns = max(1, time.perf_counter_ns() - t0)
        load_ns = int(getattr(llm, "_load_time_s", 0.0) * 1e9) if not was_loaded else 0
        return JSONResponse(
            {
                "model": body.model,
                "created_at": _now_iso(),
                "message": {"role": "assistant", "content": gen.text},
                "done": True,
                "done_reason": _done_reason(gen.finish_reason),
                "total_duration": total_ns,
                "load_duration": load_ns,
                "prompt_eval_count": gen.prompt_tokens,
                "prompt_eval_duration": int(gen.prompt_tokens / max(gen.prefill_tok_per_sec, 0.1) * 1e9) if gen.prefill_tok_per_sec > 0 else 0,
                "eval_count": gen.completion_tokens,
                "eval_duration": int(gen.completion_tokens / max(gen.decode_tok_per_sec, 0.1) * 1e9) if gen.decode_tok_per_sec > 0 else total_ns,
            }
        )

    return router
