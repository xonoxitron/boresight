"""OpenAI-compatible 100% local API (`/v1/models`, `/v1/chat/completions`, `/v1/embeddings`).

Supports function/tool calling (`tools`, `tool_choice`, incremental streaming `tool_calls` deltas,
`role="tool"`), `response_format` (`json_object` & `json_schema`), `max_completion_tokens`,
`stop` sequences, trailing `stream_options.include_usage` chunk (`choices: []`),
`encoding_format="base64"` embeddings with exact WordPiece token counts and strict 404 on unknown
models, thread-safe embedder caching, event-loop offloading, and clean SSE disconnect cancellation.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import inspect
import json
import threading
import time
import uuid
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Sequence, Tuple, Union

import numpy as np
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..config import EMBEDDER_PRESETS
from ..engine.agent import prepare_openai_messages
from ..engine.asmie_runtime import (
    AsmiePoolTimeoutError,
    AsmieRuntime,
    GenerationResult,
    validate_json_schema,
)
from ..engine.embeddings import HybridSearchEngine, OnnxEmbedder

_MAX_EMBED_ITEMS = 256
_MAX_EMBED_CHARS = 8_192
_MAX_PROMPT_CHARS = 32_768
_MAX_MESSAGES = 64
_MAX_TOOLS = 32
_MAX_TOOLS_BYTES = 32 * 1024


async def _run_read(request: Request, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    loop = asyncio.get_running_loop()
    executor = getattr(request.app.state, "read_executor", None)
    return await loop.run_in_executor(executor, functools.partial(fn, *args, **kwargs))


def _resolve_embedder_preset(req_model: str) -> Optional[str]:
    low = (req_model or "").strip().lower()
    if not low:
        return None
    for preset_name, meta in EMBEDDER_PRESETS.items():
        if low in (
            preset_name.lower(),
            f"{preset_name.lower()}:int8",
            f"{preset_name.lower()}:latest",
            str(meta["model_id"]).lower(),
        ):
            return preset_name
    return None


def _norm_stop(stop: Optional[Union[str, List[str]]]) -> Optional[List[str]]:
    if stop is None:
        return None
    if isinstance(stop, str):
        return [stop] if stop else None
    out = [str(s) for s in stop if isinstance(s, str) and s]
    return out[:16] if out else None


def _openai_finish_reason(fr: str) -> str:
    if fr == "length":
        return "length"
    if fr == "tool_calls":
        return "tool_calls"
    return "stop"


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


def _apply_response_format(
    msgs: List[Dict[str, str]],
    response_format: Optional[Dict[str, Any]],
) -> Tuple[List[Dict[str, str]], bool, Optional[Dict[str, Any]]]:
    """Handle OpenAI `response_format` (`text` | `json_object` | `json_schema`)."""
    if not response_format:
        return msgs, False, None
    rf_type = str(response_format.get("type") or "text").strip().lower()
    if rf_type == "text":
        return msgs, False, None
    if rf_type == "json_object":
        patched = list(msgs)
        note = "Return ONLY a valid RFC 8259 JSON object with no markdown code fences."
        if patched and patched[0]["role"] == "system":
            if "json" not in patched[0]["content"].lower():
                patched[0] = {"role": "system", "content": f"{patched[0]['content']}\n\n{note}"}
        else:
            patched.insert(0, {"role": "system", "content": note})
        return patched, True, None
    if rf_type == "json_schema":
        js_spec = response_format.get("json_schema")
        if not isinstance(js_spec, dict) or not isinstance(js_spec.get("schema"), dict):
            raise HTTPException(
                status_code=400,
                detail="response_format.json_schema.schema must be a JSON Schema object.",
            )
        schema = js_spec["schema"]
        schema_str = json.dumps(schema, ensure_ascii=False)[:4096]
        note = (
            "Output ONLY a single valid JSON object conforming strictly to this JSON Schema "
            f"(no markdown fences):\n{schema_str}"
        )
        patched = list(msgs)
        if patched and patched[0]["role"] == "system":
            patched[0] = {"role": "system", "content": f"{patched[0]['content']}\n\n{note}"}
        else:
            patched.insert(0, {"role": "system", "content": note})
        return patched, True, schema
    raise HTTPException(
        status_code=400,
        detail=f"Unsupported response_format.type '{rf_type}'. Expected 'text', 'json_object', or 'json_schema'.",
    )


def _encode_with_exact_counts(embedder: OnnxEmbedder, texts: Sequence[str]) -> Tuple[np.ndarray, int]:
    """Encode texts and compute exact WordPiece token counts via encode_with_counts() or tokenizer."""
    ewc = getattr(embedder, "encode_with_counts", None)
    if callable(ewc):
        res = ewc(texts, is_query=False)
        if isinstance(res, tuple) and len(res) >= 2:
            vecs, counts = res[0], res[1]
            total_toks = int(sum(counts)) if isinstance(counts, (list, tuple)) else int(counts)
            return np.asarray(vecs, dtype=np.float32), max(1, total_toks)
    vecs = embedder.encode(texts, is_query=False)
    tok = getattr(embedder, "_tokenizer", None)
    if tok is not None:
        try:
            with embedder._lock:
                encs = tok.encode_batch(list(texts))
            total_toks = sum(int(sum(e.attention_mask)) for e in encs)
            return vecs, max(1, total_toks)
        except Exception:
            pass
    approx = sum(max(1, len((t or "").split())) for t in texts)
    return vecs, approx


def _chunk_str(text: str, step: int = 24) -> List[str]:
    if not text:
        return []
    return [text[i : i + step] for i in range(0, len(text), step)]


def _record_pool_timeout(request: Request) -> None:
    metrics = getattr(request.app.state, "metrics", None)
    inc_fn = getattr(metrics, "inc_asmie_pool_timeout", None)
    if callable(inc_fn):
        inc_fn()


def _parse_and_validate_schema(raw_text: str, schema: Dict[str, Any]) -> Tuple[bool, List[str], Any]:
    s = (raw_text or "").strip()
    parsed: Any = None
    try:
        parsed = json.loads(s)
    except Exception:
        start = s.find("{")
        end = s.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(s[start : end + 1])
            except Exception:
                return False, ["Output is not valid JSON."], None
        else:
            return False, ["Output is not valid JSON."], None
    ok, errs = validate_json_schema(parsed, schema)
    return ok, errs, parsed


def _generate_schema_validated_sync(
    llm: AsmieRuntime,
    msgs: Sequence[Dict[str, str]],
    schema: Dict[str, Any],
    *,
    max_tokens: int,
    temperature: float,
    top_p: float,
    seed: int,
    stop_sequences: Optional[Sequence[str]],
    cancel_event: Optional[threading.Event],
) -> Tuple[bool, List[str], GenerationResult]:
    """Generate JSON output and enforce `validate_json_schema()` with 1 structured repair retry."""
    gen_json_fn = getattr(llm, "generate_json_sync", None)

    def _run_once(cur_msgs: Sequence[Dict[str, str]], temp: float) -> Tuple[Any, GenerationResult]:
        if callable(gen_json_fn):
            return gen_json_fn(
                cur_msgs,
                max_tokens=max_tokens,
                temperature=temp,
                top_p=top_p,
                seed=seed,
                stop_sequences=stop_sequences,
                json_schema=schema,
                cancel_event=cancel_event,
            )
        gen = llm.generate_sync(
            cur_msgs,
            max_tokens=max_tokens,
            temperature=temp,
            top_p=top_p,
            seed=seed,
            json_mode=True,
            stop_sequences=stop_sequences,
            cancel_event=cancel_event,
        )
        return None, gen

    parsed, gen = _run_once(msgs, temperature)
    if parsed is not None:
        ok, errs = validate_json_schema(parsed, schema)
    else:
        ok, errs, _ = _parse_and_validate_schema(gen.text, schema)
    if ok or (cancel_event is not None and cancel_event.is_set()):
        return ok, errs, gen

    repair_note = (
        "Your previous JSON failed JSON Schema validation with errors: "
        f"{'; '.join(errs[:5])}. Return ONLY a corrected valid JSON object matching the required schema."
    )
    retry_msgs = list(msgs) + [
        {"role": "assistant", "content": (gen.text or "")[:1024]},
        {"role": "user", "content": repair_note},
    ]
    parsed2, gen2 = _run_once(retry_msgs, 0.0)
    if parsed2 is not None:
        ok2, errs2 = validate_json_schema(parsed2, schema)
    else:
        ok2, errs2, _ = _parse_and_validate_schema(gen2.text, schema)
    return ok2, errs2, gen2


class ChatMessage(BaseModel):
    role: str
    content: Optional[Union[str, List[Dict[str, Any]]]] = ""
    name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_calls: Optional[List[Dict[str, Any]]] = None


def _extract_sampler_ext(body: Any) -> Optional[Dict[str, Any]]:
    ext: Dict[str, Any] = {}
    for key in (
        "dry_multiplier",
        "dry_base",
        "dry_allowed_length",
        "top_nsigma",
        "xtc_probability",
        "xtc_threshold",
        "dynatemp_range",
        "dynatemp_exponent",
        "mirostat_tau",
        "mirostat_eta",
        "dola_early_layer",
        "dola_layers",
    ):
        val = getattr(body, key, None)
        if val is not None:
            ext[key] = val
    return ext or None


def _optional_sampler_kw(fn: Any, sampler_ext: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not sampler_ext:
        return {}
    try:
        params = inspect.signature(fn).parameters
        if "sampler_ext" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return {"sampler_ext": sampler_ext}
    except (TypeError, ValueError):
        pass
    return {}


class ChatCompletionRequest(BaseModel):
    model: str = "qwen2.5-coder-3b-instruct"
    messages: List[ChatMessage]
    temperature: float = Field(default=0.15, ge=0.0, le=2.0)
    top_p: float = Field(default=0.9, gt=0.0, le=1.0)
    max_tokens: Optional[int] = Field(default=None, ge=1, le=4096)
    max_completion_tokens: Optional[int] = Field(default=None, ge=1, le=4096)
    stream: bool = False
    seed: int = 42
    stop: Optional[Union[str, List[str]]] = None
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Union[str, Dict[str, Any]]] = None
    parallel_tool_calls: Optional[bool] = None
    response_format: Optional[Dict[str, Any]] = None
    stream_options: Optional[Dict[str, Any]] = None
    # ASMIE v0.5.0 SamplerExt optional knobs
    dry_multiplier: Optional[float] = Field(default=None, ge=0.0, le=4.0)
    top_nsigma: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    xtc_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    xtc_threshold: Optional[float] = Field(default=None, ge=0.0, le=0.5)
    dynatemp_range: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    mirostat_tau: Optional[float] = Field(default=None, ge=0.0, le=20.0)
    dola_early_layer: Optional[int] = Field(default=None, ge=0, le=128)
    dola_layers: Optional[List[int]] = None


class EmbeddingsRequest(BaseModel):
    model: str = "all-MiniLM-L6-v2"
    input: Union[str, List[str]]
    encoding_format: str = "float"
    dimensions: Optional[int] = Field(default=None, ge=1, le=4096)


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


def build_openai_router() -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["openai-compat"])
    _extra_embedders: Dict[str, OnnxEmbedder] = {}
    _extra_embedders_lock = threading.Lock()

    @router.get("/models")
    async def list_models(request: Request) -> Dict[str, Any]:
        settings = request.app.state.settings
        now = int(time.time())
        models = [
            {
                "id": settings.llm_model_id,
                "object": "model",
                "created": now,
                "owned_by": "boresight-asmie-local",
            },
            {
                "id": "boresight-analyst",
                "object": "model",
                "created": now,
                "owned_by": "boresight-asmie-rag",
            },
            {
                "id": "all-MiniLM-L6-v2",
                "object": "model",
                "created": now,
                "owned_by": "boresight-onnx-int8",
            },
            {
                "id": "bge-small-en-v1.5",
                "object": "model",
                "created": now,
                "owned_by": "boresight-onnx-int8",
            },
        ]
        return {"object": "list", "data": models}

    @router.post("/chat/completions")
    async def chat_completions(body: ChatCompletionRequest, request: Request) -> Any:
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

        msgs, json_mode, json_schema = _apply_response_format(msgs, body.response_format)

        comp_id = f"chatcmpl-{uuid.uuid4().hex[:20]}"
        created = int(time.time())
        max_tok = body.max_completion_tokens or body.max_tokens or 512
        stop_seqs = _norm_stop(body.stop)
        include_usage = bool(isinstance(body.stream_options, dict) and body.stream_options.get("include_usage"))
        sampler_ext = _extract_sampler_ext(body)

        # Tool-calling branch (OpenAI `tools` + `tool_choice` via ASMIE JSON-mode decoding)
        use_tools = bool(body.tools) and body.tool_choice != "none"
        if use_tools:
            tc_choice = body.tool_choice if body.tool_choice is not None else "auto"
            tc_stream_fn = getattr(llm, "generate_tool_call_stream", None)

            if body.stream:
                async def _sse_tc() -> AsyncIterator[str]:
                    cancel = threading.Event()
                    watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                    usage_final: Optional[Dict[str, int]] = None
                    finish_r = "tool_calls"
                    try:
                        if callable(tc_stream_fn):
                            emitted_any = False
                            kw_stream: Dict[str, Any] = {
                                "tool_choice": tc_choice,
                                "max_tokens": max_tok,
                                "temperature": body.temperature,
                                "top_p": body.top_p,
                                "seed": body.seed,
                                "cancel_event": cancel,
                            }
                            try:
                                tc_sig = inspect.signature(tc_stream_fn).parameters
                                has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in tc_sig.values())
                                if "stop_sequences" in tc_sig or has_varkw:
                                    kw_stream["stop_sequences"] = stop_seqs
                                if (
                                    "parallel_tool_calls" in tc_sig or has_varkw
                                ) and body.parallel_tool_calls is not None:
                                    kw_stream["parallel_tool_calls"] = bool(body.parallel_tool_calls)
                            except Exception:
                                pass

                            call_ids: Dict[int, str] = {}
                            args_emitted: Dict[int, bool] = {}
                            sent_role = False
                            async for ev in tc_stream_fn(msgs, body.tools or [], **kw_stream):
                                if cancel.is_set():
                                    break
                                etype = ev.get("type")
                                if etype == "tool_call_start":
                                    idx = int(ev.get("index", 0))
                                    cid = str(ev.get("id") or f"call_{uuid.uuid4().hex[:16]}")
                                    call_ids[idx] = cid
                                    args_emitted.setdefault(idx, False)
                                    emitted_any = True
                                    delta_obj: Dict[str, Any] = {
                                        "tool_calls": [
                                            {
                                                "index": idx,
                                                "id": cid,
                                                "type": "function",
                                                "function": {"name": str(ev.get("name") or ""), "arguments": ""},
                                            }
                                        ]
                                    }
                                    if not sent_role:
                                        delta_obj["role"] = "assistant"
                                        delta_obj["content"] = None
                                        sent_role = True
                                    chunk = {
                                        "id": comp_id,
                                        "object": "chat.completion.chunk",
                                        "created": created,
                                        "model": body.model,
                                        "choices": [{"index": 0, "delta": delta_obj, "finish_reason": None}],
                                    }
                                    yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                                elif etype in ("tool_call_args_delta", "tool_call_delta", "arguments_delta"):
                                    idx = int(ev.get("index", 0))
                                    piece = str(ev.get("delta") or ev.get("arguments") or ev.get("partial_json") or "")
                                    if piece:
                                        emitted_any = True
                                        args_emitted[idx] = True
                                        chunk = {
                                            "id": comp_id,
                                            "object": "chat.completion.chunk",
                                            "created": created,
                                            "model": body.model,
                                            "choices": [
                                                {
                                                    "index": 0,
                                                    "delta": {
                                                        "tool_calls": [{"index": idx, "function": {"arguments": piece}}]
                                                    },
                                                    "finish_reason": None,
                                                }
                                            ],
                                        }
                                        yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                                elif etype in ("text_delta", "token"):
                                    txt = str(ev.get("text") or "")
                                    if txt:
                                        emitted_any = True
                                        delta_obj = {"content": txt}
                                        if not sent_role:
                                            delta_obj["role"] = "assistant"
                                            sent_role = True
                                        finish_r = "stop"
                                        chunk = {
                                            "id": comp_id,
                                            "object": "chat.completion.chunk",
                                            "created": created,
                                            "model": body.model,
                                            "choices": [{"index": 0, "delta": delta_obj, "finish_reason": None}],
                                        }
                                        yield f"data: {json.dumps(chunk, ensure_ascii=False)}\n\n"
                                elif etype == "done":
                                    res_obj = ev.get("result")
                                    if isinstance(res_obj, dict) and "gen" in res_obj:
                                        gen_d: GenerationResult = res_obj["gen"]
                                        if res_obj.get("kind") == "tool_calls" and res_obj.get("tool_calls"):
                                            for idx, tc in enumerate(res_obj["tool_calls"]):
                                                if idx not in call_ids:
                                                    cid = f"call_{uuid.uuid4().hex[:16]}"
                                                    call_ids[idx] = cid
                                                    hdr_delta: Dict[str, Any] = {
                                                        "tool_calls": [
                                                            {
                                                                "index": idx,
                                                                "id": cid,
                                                                "type": "function",
                                                                "function": {"name": tc["name"], "arguments": ""},
                                                            }
                                                        ]
                                                    }
                                                    if not sent_role:
                                                        hdr_delta["role"] = "assistant"
                                                        hdr_delta["content"] = None
                                                        sent_role = True
                                                    yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': hdr_delta, 'finish_reason': None}]}, ensure_ascii=False)}\n\n"
                                                if not args_emitted.get(idx):
                                                    arg_str = json.dumps(tc.get("arguments") or {}, ensure_ascii=False)
                                                    for piece in _chunk_str(arg_str):
                                                        yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': {'tool_calls': [{'index': idx, 'function': {'arguments': piece}}]}, 'finish_reason': None}]}, ensure_ascii=False)}\n\n"
                                                    args_emitted[idx] = True
                                            finish_r = "tool_calls"
                                        elif not emitted_any:
                                            txt = str(res_obj.get("content") or gen_d.text or "")
                                            yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': {'role': 'assistant', 'content': txt}, 'finish_reason': None}]}, ensure_ascii=False)}\n\n"
                                            finish_r = _openai_finish_reason(gen_d.finish_reason)
                                        else:
                                            finish_r = "tool_calls" if res_obj.get("kind") == "tool_calls" else _openai_finish_reason(gen_d.finish_reason)
                                        usage_final = {
                                            "prompt_tokens": gen_d.prompt_tokens,
                                            "completion_tokens": gen_d.completion_tokens,
                                            "total_tokens": gen_d.prompt_tokens + gen_d.completion_tokens,
                                        }
                                    elif isinstance(res_obj, GenerationResult):
                                        usage_final = {
                                            "prompt_tokens": res_obj.prompt_tokens,
                                            "completion_tokens": res_obj.completion_tokens,
                                            "total_tokens": res_obj.prompt_tokens + res_obj.completion_tokens,
                                        }
                                        if not call_ids:
                                            finish_r = _openai_finish_reason(res_obj.finish_reason)
                                elif etype == "error":
                                    yield f"data: {json.dumps({'error': {'message': str(ev.get('error') or 'Inference error'), 'type': 'server_error'}}, ensure_ascii=False)}\n\n"
                                    return
                        else:
                            loop = asyncio.get_running_loop()
                            tc_sync_kw: Dict[str, Any] = {
                                "tool_choice": tc_choice,
                                "max_tokens": max_tok,
                                "temperature": body.temperature,
                                "top_p": body.top_p,
                                "seed": body.seed,
                                "cancel_event": cancel,
                            }
                            if body.parallel_tool_calls is not None:
                                tc_sync_kw["parallel_tool_calls"] = bool(body.parallel_tool_calls)
                            tc_res = await loop.run_in_executor(
                                llm.executor,
                                functools.partial(
                                    llm.generate_tool_call_sync,
                                    msgs,
                                    body.tools or [],
                                    **tc_sync_kw,
                                ),
                            )
                            if cancel.is_set():
                                return
                            gen_s: GenerationResult = tc_res["gen"]
                            usage_final = {
                                "prompt_tokens": gen_s.prompt_tokens,
                                "completion_tokens": gen_s.completion_tokens,
                                "total_tokens": gen_s.prompt_tokens + gen_s.completion_tokens,
                            }
                            if tc_res["kind"] == "tool_calls" and tc_res["tool_calls"]:
                                finish_r = "tool_calls"
                                for idx, tc in enumerate(tc_res["tool_calls"]):
                                    cid = f"call_{uuid.uuid4().hex[:16]}"
                                    hdr_delta: Dict[str, Any] = {
                                        "tool_calls": [
                                            {
                                                "index": idx,
                                                "id": cid,
                                                "type": "function",
                                                "function": {"name": tc["name"], "arguments": ""},
                                            }
                                        ]
                                    }
                                    if idx == 0:
                                        hdr_delta["role"] = "assistant"
                                        hdr_delta["content"] = None
                                    yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': hdr_delta, 'finish_reason': None}]}, ensure_ascii=False)}\n\n"
                                    arg_str = json.dumps(tc.get("arguments") or {}, ensure_ascii=False)
                                    for piece in _chunk_str(arg_str):
                                        if cancel.is_set():
                                            return
                                        yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': {'tool_calls': [{'index': idx, 'function': {'arguments': piece}}]}, 'finish_reason': None}]}, ensure_ascii=False)}\n\n"
                            else:
                                finish_r = _openai_finish_reason(gen_s.finish_reason)
                                msg_text = tc_res.get("content") or gen_s.text
                                yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': {'role': 'assistant', 'content': msg_text}, 'finish_reason': None}]}, ensure_ascii=False)}\n\n"

                        if not cancel.is_set():
                            end_chunk = {
                                "id": comp_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": body.model,
                                "choices": [{"index": 0, "delta": {}, "finish_reason": finish_r}],
                            }
                            yield f"data: {json.dumps(end_chunk, ensure_ascii=False)}\n\n"
                            if include_usage and usage_final is not None:
                                usage_chunk = {
                                    "id": comp_id,
                                    "object": "chat.completion.chunk",
                                    "created": created,
                                    "model": body.model,
                                    "choices": [],
                                    "usage": usage_final,
                                }
                                yield f"data: {json.dumps(usage_chunk, ensure_ascii=False)}\n\n"
                            yield "data: [DONE]\n\n"
                    except AsmiePoolTimeoutError as exc:
                        _record_pool_timeout(request)
                        yield f"data: {json.dumps({'error': {'message': str(exc), 'type': 'server_error', 'code': 'service_unavailable'}}, ensure_ascii=False)}\n\n"
                    finally:
                        cancel.set()
                        watcher.cancel()

                return StreamingResponse(_sse_tc(), media_type="text/event-stream")

            cancel = threading.Event()
            watcher = asyncio.create_task(_watch_disconnect(request, cancel))
            loop = asyncio.get_running_loop()
            tc_sync_kw_ns: Dict[str, Any] = {
                "tool_choice": tc_choice,
                "max_tokens": max_tok,
                "temperature": body.temperature,
                "top_p": body.top_p,
                "seed": body.seed,
                "cancel_event": cancel,
            }
            if body.parallel_tool_calls is not None:
                tc_sync_kw_ns["parallel_tool_calls"] = bool(body.parallel_tool_calls)
            try:
                tc_res = await loop.run_in_executor(
                    llm.executor,
                    functools.partial(
                        llm.generate_tool_call_sync,
                        msgs,
                        body.tools or [],
                        **tc_sync_kw_ns,
                    ),
                )
            except AsmiePoolTimeoutError as exc:
                _record_pool_timeout(request)
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            finally:
                cancel.set()
                watcher.cancel()

            gen: GenerationResult = tc_res["gen"]
            usage = {
                "prompt_tokens": gen.prompt_tokens,
                "completion_tokens": gen.completion_tokens,
                "total_tokens": gen.prompt_tokens + gen.completion_tokens,
            }
            if tc_res["kind"] == "tool_calls" and tc_res["tool_calls"]:
                formatted_calls = [
                    {
                        "id": f"call_{uuid.uuid4().hex[:16]}",
                        "type": "function",
                        "function": {
                            "name": tc["name"],
                            "arguments": json.dumps(tc.get("arguments") or {}, ensure_ascii=False),
                        },
                    }
                    for tc in tc_res["tool_calls"]
                ]
                return JSONResponse(
                    {
                        "id": comp_id,
                        "object": "chat.completion",
                        "created": created,
                        "model": body.model,
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": None,
                                    "tool_calls": formatted_calls,
                                },
                                "finish_reason": "tool_calls",
                            }
                        ],
                        "usage": usage,
                    }
                )

            msg_text = tc_res.get("content") or gen.text
            return JSONResponse(
                {
                    "id": comp_id,
                    "object": "chat.completion",
                    "created": created,
                    "model": body.model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": msg_text},
                            "finish_reason": _openai_finish_reason(gen.finish_reason),
                        }
                    ],
                    "usage": usage,
                }
            )

        if body.stream:
            if json_schema is not None:
                async def _sse_schema() -> AsyncIterator[str]:
                    cancel = threading.Event()
                    watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                    loop = asyncio.get_running_loop()
                    try:
                        ok, errs, gen_done = await loop.run_in_executor(
                            llm.executor,
                            functools.partial(
                                _generate_schema_validated_sync,
                                llm,
                                msgs,
                                json_schema,
                                max_tokens=max_tok,
                                temperature=body.temperature,
                                top_p=body.top_p,
                                seed=body.seed,
                                stop_sequences=stop_seqs,
                                cancel_event=cancel,
                            ),
                        )
                        if cancel.is_set():
                            return
                        if not ok:
                            err_msg = f"Model output failed response_format json_schema validation: {'; '.join(errs[:5])}"
                            yield f"data: {json.dumps({'error': {'message': err_msg, 'type': 'invalid_request_error', 'code': 'schema_validation_failed'}}, ensure_ascii=False)}\n\n"
                            return
                        first = {
                            "id": comp_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": body.model,
                            "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
                        }
                        yield f"data: {json.dumps(first, ensure_ascii=False)}\n\n"
                        for piece in _chunk_str(gen_done.text or ""):
                            if cancel.is_set():
                                return
                            yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': {'content': piece}, 'finish_reason': None}]}, ensure_ascii=False)}\n\n"
                        yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [{'index': 0, 'delta': {}, 'finish_reason': _openai_finish_reason(gen_done.finish_reason)}]}, ensure_ascii=False)}\n\n"
                        if include_usage:
                            yield f"data: {json.dumps({'id': comp_id, 'object': 'chat.completion.chunk', 'created': created, 'model': body.model, 'choices': [], 'usage': {'prompt_tokens': gen_done.prompt_tokens, 'completion_tokens': gen_done.completion_tokens, 'total_tokens': gen_done.prompt_tokens + gen_done.completion_tokens}}, ensure_ascii=False)}\n\n"
                        yield "data: [DONE]\n\n"
                    except AsmiePoolTimeoutError as exc:
                        _record_pool_timeout(request)
                        yield f"data: {json.dumps({'error': {'message': str(exc), 'type': 'server_error', 'code': 'service_unavailable'}}, ensure_ascii=False)}\n\n"
                    finally:
                        cancel.set()
                        watcher.cancel()

                return StreamingResponse(_sse_schema(), media_type="text/event-stream")

            async def _sse() -> AsyncIterator[str]:
                cancel = threading.Event()
                watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                try:
                    first = {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": body.model,
                        "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(first)}\n\n"
                    async for ev in llm.generate_stream(
                        msgs,
                        max_tokens=max_tok,
                        temperature=body.temperature,
                        top_p=body.top_p,
                        seed=body.seed,
                        json_mode=json_mode,
                        stop_sequences=stop_seqs,
                        cancel_event=cancel,
                        **_optional_sampler_kw(llm.generate_stream, sampler_ext),
                    ):
                        if cancel.is_set():
                            break
                        if ev["type"] == "token":
                            chunk = {
                                "id": comp_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": body.model,
                                "choices": [{"index": 0, "delta": {"content": ev["text"]}, "finish_reason": None}],
                            }
                            yield f"data: {json.dumps(chunk)}\n\n"
                        elif ev["type"] == "done":
                            gen_done: GenerationResult = ev["result"]
                            end_chunk: Dict[str, Any] = {
                                "id": comp_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": body.model,
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {},
                                        "finish_reason": _openai_finish_reason(gen_done.finish_reason),
                                    }
                                ],
                            }
                            yield f"data: {json.dumps(end_chunk)}\n\n"
                            if include_usage:
                                usage_chunk = {
                                    "id": comp_id,
                                    "object": "chat.completion.chunk",
                                    "created": created,
                                    "model": body.model,
                                    "choices": [],
                                    "usage": {
                                        "prompt_tokens": gen_done.prompt_tokens,
                                        "completion_tokens": gen_done.completion_tokens,
                                        "total_tokens": gen_done.prompt_tokens + gen_done.completion_tokens,
                                    },
                                }
                                yield f"data: {json.dumps(usage_chunk)}\n\n"
                        elif ev["type"] == "error":
                            if ev.get("code") == "pool_timeout":
                                _record_pool_timeout(request)
                            yield f"data: {json.dumps({'error': {'message': ev['error'], 'type': 'server_error'}})}\n\n"
                    if not cancel.is_set():
                        yield "data: [DONE]\n\n"
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_sse(), media_type="text/event-stream")

        cancel = threading.Event()
        watcher = asyncio.create_task(_watch_disconnect(request, cancel))
        try:
            if json_schema is not None:
                loop = asyncio.get_running_loop()
                ok, errs, gen = await loop.run_in_executor(
                    llm.executor,
                    functools.partial(
                        _generate_schema_validated_sync,
                        llm,
                        msgs,
                        json_schema,
                        max_tokens=max_tok,
                        temperature=body.temperature,
                        top_p=body.top_p,
                        seed=body.seed,
                        stop_sequences=stop_seqs,
                        cancel_event=cancel,
                    ),
                )
                if not ok:
                    raise HTTPException(
                        status_code=422,
                        detail=f"Model output failed response_format json_schema validation: {'; '.join(errs[:5])}",
                    )
            else:
                gen = await llm.generate_async(
                    msgs,
                    max_tokens=max_tok,
                    temperature=body.temperature,
                    top_p=body.top_p,
                    seed=body.seed,
                    json_mode=json_mode,
                    stop_sequences=stop_seqs,
                    cancel_event=cancel,
                    **_optional_sampler_kw(llm.generate_sync, sampler_ext),
                )
        except AsmiePoolTimeoutError as exc:
            _record_pool_timeout(request)
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        finally:
            cancel.set()
            watcher.cancel()

        return JSONResponse(
            {
                "id": comp_id,
                "object": "chat.completion",
                "created": created,
                "model": body.model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": gen.text},
                        "finish_reason": _openai_finish_reason(gen.finish_reason),
                    }
                ],
                "usage": {
                    "prompt_tokens": gen.prompt_tokens,
                    "completion_tokens": gen.completion_tokens,
                    "total_tokens": gen.prompt_tokens + gen.completion_tokens,
                },
            }
        )

    @router.post("/embeddings")
    async def create_embeddings(body: EmbeddingsRequest, request: Request) -> Dict[str, Any]:
        search_engine: HybridSearchEngine = request.app.state.search_engine
        settings = request.app.state.settings
        texts = [body.input] if isinstance(body.input, str) else list(body.input)
        if not texts or all(not (t or "").strip() for t in texts):
            raise HTTPException(status_code=400, detail="input must be non-empty.")
        if len(texts) > _MAX_EMBED_ITEMS:
            raise HTTPException(status_code=400, detail=f"input batch exceeds maximum of {_MAX_EMBED_ITEMS} items.")
        if any(len(t or "") > _MAX_EMBED_CHARS for t in texts):
            raise HTTPException(status_code=400, detail=f"input text exceeds maximum of {_MAX_EMBED_CHARS} characters.")

        enc_fmt = (body.encoding_format or "float").strip().lower()
        if enc_fmt not in ("float", "base64"):
            raise HTTPException(status_code=400, detail="encoding_format must be 'float' or 'base64'.")

        req_model = (body.model or settings.embedder_name).strip()
        if any(bad in req_model for bad in ("..", "/", "\\", "\x00")):
            raise HTTPException(status_code=400, detail="Invalid embedding model name.")

        preset_name = _resolve_embedder_preset(req_model)
        if preset_name is None:
            raise HTTPException(status_code=404, detail=f"The model '{req_model}' does not exist.")

        embedder = search_engine.embedder
        if preset_name != embedder.name:
            embedders_root = (settings.models_dir / "embedders").resolve()
            alt_dir = (embedders_root / preset_name).resolve()
            try:
                alt_dir.relative_to(embedders_root)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid embedding model name.") from exc
            if not alt_dir.exists():
                raise HTTPException(status_code=404, detail=f"Embedding model '{req_model}' is not provisioned locally.")
            with _extra_embedders_lock:
                cached_emb = _extra_embedders.get(preset_name)
                if cached_emb is None:
                    cached_emb = OnnxEmbedder(alt_dir, threads=min(6, settings.threads))
                    _extra_embedders[preset_name] = cached_emb
                embedder = cached_emb

        if not embedder.available:
            raise HTTPException(status_code=503, detail=f"Offline ONNX embedder not found at {embedder.embedder_dir}")

        if body.dimensions is not None and body.dimensions > embedder.dim:
            raise HTTPException(
                status_code=400,
                detail=f"Requested dimensions ({body.dimensions}) exceed model dimension ({embedder.dim}).",
            )

        vecs, total_tokens = await _run_read(request, _encode_with_exact_counts, embedder, texts)

        data: List[Dict[str, Any]] = []
        for i in range(len(texts)):
            vec = np.asarray(vecs[i], dtype="<f4")
            if body.dimensions is not None and body.dimensions < vec.shape[0]:
                vec = vec[: body.dimensions]
                norm = float(np.linalg.norm(vec))
                if norm > 1e-12:
                    vec = (vec / norm).astype("<f4")
            if enc_fmt == "base64":
                emb_val: Any = base64.b64encode(vec.tobytes()).decode("ascii")
            else:
                emb_val = [float(x) for x in vec.tolist()]
            data.append({"object": "embedding", "index": i, "embedding": emb_val})

        return {
            "object": "list",
            "data": data,
            "model": embedder.name,
            "usage": {"prompt_tokens": total_tokens, "total_tokens": total_tokens},
        }

    return router
