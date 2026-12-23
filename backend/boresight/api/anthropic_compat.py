"""Anthropic Messages API 100% local compatibility (`POST /v1/messages`).

Allows Anthropic SDK clients (`ANTHROPIC_BASE_URL=http://127.0.0.1:8787`) and
compatible tools to query Boresight's local ASMIE v0.4.0 runtime with zero
outbound network calls (`BORESIGHT_OFFLINE=1`).
"""

from __future__ import annotations

import json
import uuid
from typing import Any, AsyncIterator, Dict, List, Optional, Union

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..engine.agent import prepare_openai_messages
from ..engine.asmie_runtime import AsmieRuntime, GenerationResult

_MAX_PROMPT_CHARS = 32_768


def _anthropic_error(status_code: int, err_type: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"type": "error", "error": {"type": err_type, "message": message}},
        status_code=status_code,
    )


def _flatten_system(system: Optional[Union[str, List[Dict[str, Any]]]]) -> Optional[str]:
    if system is None:
        return None
    if isinstance(system, str):
        return system.strip() or None
    parts: List[str] = []
    for blk in system:
        if isinstance(blk, dict) and blk.get("type") == "text":
            parts.append(str(blk.get("text", "")))
        elif isinstance(blk, str):
            parts.append(blk)
    joined = "\n".join(p for p in parts if p).strip()
    return joined or None


def _stop_reason(finish_reason: str) -> str:
    if finish_reason == "length":
        return "max_tokens"
    return "end_turn"


def _sse(event_type: str, payload: Dict[str, Any]) -> str:
    return f"event: {event_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


class AnthropicMessage(BaseModel):
    role: str
    content: Union[str, List[Dict[str, Any]]]


class AnthropicMessagesRequest(BaseModel):
    model: str = "boresight-analyst"
    messages: List[AnthropicMessage]
    system: Optional[Union[str, List[Dict[str, Any]]]] = None
    max_tokens: int = Field(default=512, ge=1, le=4096)
    temperature: float = Field(default=0.15, ge=0.0, le=2.0)
    top_p: float = Field(default=0.9, gt=0.0, le=1.0)
    top_k: int = Field(default=40, ge=1, le=200)
    stream: bool = False
    stop_sequences: Optional[List[str]] = None
    metadata: Optional[Dict[str, Any]] = None


def build_anthropic_router() -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["anthropic-compat"])

    @router.post("/messages")
    async def create_message(body: AnthropicMessagesRequest, request: Request) -> Any:
        llm: AsmieRuntime = request.app.state.llm
        rt = request.app.state.tools
        if not llm.available:
            return _anthropic_error(
                503,
                "overloaded_error",
                "Local ASMIE LLM model files are not available.",
            )
        if not body.messages:
            return _anthropic_error(400, "invalid_request_error", "messages must be non-empty.")

        sys_text = _flatten_system(body.system)
        raw_msgs = [m.model_dump() for m in body.messages]
        msgs = prepare_openai_messages(rt, body.model, raw_msgs, system_override=sys_text)
        if not any(m["role"] != "system" and m["content"].strip() for m in msgs):
            return _anthropic_error(400, "invalid_request_error", "messages must contain non-empty text.")
        if sum(len(m["content"]) for m in msgs) > _MAX_PROMPT_CHARS:
            return _anthropic_error(
                400,
                "invalid_request_error",
                f"messages exceed maximum length of {_MAX_PROMPT_CHARS} characters.",
            )

        msg_id = f"msg_{uuid.uuid4().hex[:24]}"
        headers: Dict[str, str] = {}
        req_ver = request.headers.get("anthropic-version")
        if req_ver:
            headers["anthropic-version"] = req_ver[:32]

        if body.stream:
            async def _stream() -> AsyncIterator[str]:
                yield _sse(
                    "message_start",
                    {
                        "type": "message_start",
                        "message": {
                            "id": msg_id,
                            "type": "message",
                            "role": "assistant",
                            "model": body.model,
                            "content": [],
                            "stop_reason": None,
                            "stop_sequence": None,
                            "usage": {"input_tokens": 0, "output_tokens": 0},
                        },
                    },
                )
                yield _sse(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": 0,
                        "content_block": {"type": "text", "text": ""},
                    },
                )

                stop_res = "end_turn"
                out_tokens = 0
                had_error = False

                async for ev in llm.generate_stream(
                    msgs,
                    max_tokens=body.max_tokens,
                    temperature=body.temperature,
                    top_p=body.top_p,
                    top_k=body.top_k,
                ):
                    if ev["type"] == "token":
                        yield _sse(
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": 0,
                                "delta": {"type": "text_delta", "text": ev["text"]},
                            },
                        )
                    elif ev["type"] == "done":
                        gen: GenerationResult = ev["result"]
                        stop_res = _stop_reason(gen.finish_reason)
                        out_tokens = gen.completion_tokens
                    elif ev["type"] == "error":
                        had_error = True
                        yield _sse(
                            "error",
                            {
                                "type": "error",
                                "error": {"type": "api_error", "message": ev["error"]},
                            },
                        )
                        break

                if not had_error:
                    yield _sse("content_block_stop", {"type": "content_block_stop", "index": 0})
                    yield _sse(
                        "message_delta",
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": stop_res, "stop_sequence": None},
                            "usage": {"output_tokens": out_tokens},
                        },
                    )
                    yield _sse("message_stop", {"type": "message_stop"})

            return StreamingResponse(_stream(), media_type="text/event-stream", headers=headers)

        gen = await llm.generate_async(
            msgs,
            max_tokens=body.max_tokens,
            temperature=body.temperature,
            top_p=body.top_p,
            top_k=body.top_k,
        )
        return JSONResponse(
            {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": body.model,
                "content": [{"type": "text", "text": gen.text}],
                "stop_reason": _stop_reason(gen.finish_reason),
                "stop_sequence": None,
                "usage": {
                    "input_tokens": gen.prompt_tokens,
                    "output_tokens": gen.completion_tokens,
                },
            },
            headers=headers,
        )

    return router
