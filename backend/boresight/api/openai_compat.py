"""OpenAI-compatible 100% local API (`/v1/models`, `/v1/chat/completions`, `/v1/embeddings`)."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any, AsyncIterator, Dict, List, Optional, Union

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..config import EMBEDDER_PRESETS
from ..engine.agent import prepare_openai_messages
from ..engine.asmie_runtime import AsmieRuntime, GenerationResult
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


class ChatMessage(BaseModel):
    role: str
    content: Union[str, List[Dict[str, Any]]]


class ChatCompletionRequest(BaseModel):
    model: str = "qwen2.5-coder-3b-instruct"
    messages: List[ChatMessage]
    temperature: float = Field(default=0.15, ge=0.0, le=2.0)
    top_p: float = Field(default=0.9, gt=0.0, le=1.0)
    max_tokens: Optional[int] = Field(default=512, ge=1, le=4096)
    stream: bool = False
    seed: int = 42


class EmbeddingsRequest(BaseModel):
    model: str = "all-MiniLM-L6-v2"
    input: Union[str, List[str]]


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

        if body.stream:
            async def _sse() -> AsyncIterator[str]:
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
                ):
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
                        gen: GenerationResult = ev["result"]
                        end_chunk = {
                            "id": comp_id,
                            "object": "chat.completion.chunk",
                            "created": created,
                            "model": body.model,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": gen.finish_reason}],
                            "usage": {
                                "prompt_tokens": gen.prompt_tokens,
                                "completion_tokens": gen.completion_tokens,
                                "total_tokens": gen.prompt_tokens + gen.completion_tokens,
                            },
                        }
                        yield f"data: {json.dumps(end_chunk)}\n\n"
                    elif ev["type"] == "error":
                        yield f"data: {json.dumps({'error': {'message': ev['error']}})}\n\n"
                yield "data: [DONE]\n\n"

            return StreamingResponse(_sse(), media_type="text/event-stream")

        gen = await llm.generate_async(
            msgs,
            max_tokens=max_tok,
            temperature=body.temperature,
            top_p=body.top_p,
            seed=body.seed,
        )
        return JSONResponse({
            "id": comp_id,
            "object": "chat.completion",
            "created": created,
            "model": body.model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": gen.text},
                    "finish_reason": gen.finish_reason,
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
