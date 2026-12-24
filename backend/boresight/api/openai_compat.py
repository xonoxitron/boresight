"""OpenAI-compatible 100% local API (`/v1/models`, `/v1/chat/completions`, `/v1/embeddings`).

Supports function/tool calling (`tools`, `tool_choice`, `tool_calls`, `role="tool"`),
`stop` sequences, `stream_options.include_usage`, and clean SSE disconnect cancellation.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from typing import Any, AsyncIterator, Dict, List, Optional, Union

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..config import EMBEDDER_PRESETS
from ..engine.agent import prepare_openai_messages
from ..engine.asmie_runtime import AsmiePoolTimeoutError, AsmieRuntime, GenerationResult
from ..engine.embeddings import HybridSearchEngine, OnnxEmbedder

_MAX_EMBED_ITEMS = 256
_MAX_EMBED_CHARS = 8_192
_MAX_PROMPT_CHARS = 32_768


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


class ChatMessage(BaseModel):
    role: str
    content: Optional[Union[str, List[Dict[str, Any]]]] = ""
    name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_calls: Optional[List[Dict[str, Any]]] = None


class ChatCompletionRequest(BaseModel):
    model: str = "qwen2.5-coder-3b-instruct"
    messages: List[ChatMessage]
    temperature: float = Field(default=0.15, ge=0.0, le=2.0)
    top_p: float = Field(default=0.9, gt=0.0, le=1.0)
    max_tokens: Optional[int] = Field(default=512, ge=1, le=4096)
    stream: bool = False
    seed: int = 42
    stop: Optional[Union[str, List[str]]] = None
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Union[str, Dict[str, Any]]] = None
    stream_options: Optional[Dict[str, Any]] = None


class EmbeddingsRequest(BaseModel):
    model: str = "all-MiniLM-L6-v2"
    input: Union[str, List[str]]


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

        raw_msgs = [m.model_dump() for m in body.messages]
        msgs = prepare_openai_messages(rt, body.model, raw_msgs)
        if not any(m["content"].strip() for m in msgs):
            raise HTTPException(status_code=400, detail="messages must contain non-empty content.")
        if sum(len(m["content"]) for m in msgs) > _MAX_PROMPT_CHARS:
            raise HTTPException(status_code=400, detail=f"messages exceed maximum length of {_MAX_PROMPT_CHARS} characters.")
        comp_id = f"chatcmpl-{uuid.uuid4().hex[:20]}"
        created = int(time.time())
        max_tok = body.max_tokens or 512
        stop_seqs = _norm_stop(body.stop)
        include_usage = True
        if isinstance(body.stream_options, dict) and "include_usage" in body.stream_options:
            include_usage = bool(body.stream_options["include_usage"])

        # Tool-calling branch (OpenAI `tools` + `tool_choice` via ASMIE JSON-mode decoding)
        use_tools = bool(body.tools) and body.tool_choice != "none"
        if use_tools:
            loop = asyncio.get_running_loop()
            try:
                tc_res = await loop.run_in_executor(
                    None,
                    lambda: llm.generate_tool_call_sync(
                        msgs,
                        body.tools or [],
                        tool_choice=body.tool_choice if body.tool_choice is not None else "auto",
                        max_tokens=max_tok,
                        temperature=body.temperature,
                        top_p=body.top_p,
                        seed=body.seed,
                    ),
                )
            except AsmiePoolTimeoutError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc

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
                if body.stream:
                    async def _sse_tc() -> AsyncIterator[str]:
                        first = {
                            "id": comp_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": body.model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {
                                        "role": "assistant",
                                        "content": None,
                                        "tool_calls": [
                                            {"index": i, **call} for i, call in enumerate(formatted_calls)
                                        ],
                                    },
                                    "finish_reason": None,
                                }
                            ],
                        }
                        yield f"data: {json.dumps(first, ensure_ascii=False)}\n\n"
                        end_chunk: Dict[str, Any] = {
                            "id": comp_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": body.model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                        }
                        if include_usage:
                            end_chunk["usage"] = usage
                        yield f"data: {json.dumps(end_chunk, ensure_ascii=False)}\n\n"
                        yield "data: [DONE]\n\n"

                    return StreamingResponse(_sse_tc(), media_type="text/event-stream")

                return JSONResponse({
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
                })

            # Model chose a direct text answer despite tools being available
            msg_text = tc_res.get("content") or gen.text
            if body.stream:
                async def _sse_direct() -> AsyncIterator[str]:
                    c1 = {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": body.model,
                        "choices": [{"index": 0, "delta": {"role": "assistant", "content": msg_text}, "finish_reason": None}],
                    }
                    yield f"data: {json.dumps(c1, ensure_ascii=False)}\n\n"
                    end_c: Dict[str, Any] = {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": body.model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": _openai_finish_reason(gen.finish_reason)}],
                    }
                    if include_usage:
                        end_c["usage"] = usage
                    yield f"data: {json.dumps(end_c, ensure_ascii=False)}\n\n"
                    yield "data: [DONE]\n\n"

                return StreamingResponse(_sse_direct(), media_type="text/event-stream")

            return JSONResponse({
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
            })

        if body.stream:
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
                        stop_sequences=stop_seqs,
                        cancel_event=cancel,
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
                            if include_usage:
                                end_chunk["usage"] = {
                                    "prompt_tokens": gen_done.prompt_tokens,
                                    "completion_tokens": gen_done.completion_tokens,
                                    "total_tokens": gen_done.prompt_tokens + gen_done.completion_tokens,
                                }
                            yield f"data: {json.dumps(end_chunk)}\n\n"
                        elif ev["type"] == "error":
                            yield f"data: {json.dumps({'error': {'message': ev['error']}})}\n\n"
                    if not cancel.is_set():
                        yield "data: [DONE]\n\n"
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_sse(), media_type="text/event-stream")

        try:
            gen = await llm.generate_async(
                msgs,
                max_tokens=max_tok,
                temperature=body.temperature,
                top_p=body.top_p,
                seed=body.seed,
                stop_sequences=stop_seqs,
            )
        except AsmiePoolTimeoutError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

        return JSONResponse({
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
        })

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

        req_model = (body.model or settings.embedder_name).strip()
        if any(bad in req_model for bad in ("..", "/", "\\", "\x00")):
            raise HTTPException(status_code=400, detail="Invalid embedding model name.")

        embedder = search_engine.embedder
        preset_name = _resolve_embedder_preset(req_model)
        if preset_name and preset_name != embedder.name:
            embedders_root = (settings.models_dir / "embedders").resolve()
            alt_dir = (embedders_root / preset_name).resolve()
            try:
                alt_dir.relative_to(embedders_root)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid embedding model name.") from exc
            if alt_dir.exists():
                if preset_name not in _extra_embedders:
                    _extra_embedders[preset_name] = OnnxEmbedder(alt_dir, threads=min(6, settings.threads))
                embedder = _extra_embedders[preset_name]

        if not embedder.available:
            raise HTTPException(status_code=503, detail=f"Offline ONNX embedder not found at {embedder.embedder_dir}")

        vecs = embedder.encode(texts, is_query=False)
        data = [
            {"object": "embedding", "index": i, "embedding": [float(x) for x in vecs[i].tolist()]}
            for i in range(len(texts))
        ]
        approx_tokens = sum(max(1, len(t.split())) for t in texts)
        return {
            "object": "list",
            "data": data,
            "model": embedder.name,
            "usage": {"prompt_tokens": approx_tokens, "total_tokens": approx_tokens},
        }

    return router
