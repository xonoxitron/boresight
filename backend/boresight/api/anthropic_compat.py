"""Anthropic Messages API 100% local compatibility (`POST /v1/messages`, `POST /v1/messages/count_tokens`).

Allows Anthropic SDK clients (`ANTHROPIC_BASE_URL=http://127.0.0.1:8787`) and
compatible tools to query Boresight's local ASMIE v0.4.0 runtime with tool-calling
(`tools`, `tool_choice`, `tool_use`, `tool_result`), `stop_sequences`, accurate
`input_tokens`, and clean disconnect cancellation at zero outbound calls.
"""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from typing import Any, AsyncIterator, Dict, List, Optional, Union

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..engine.agent import prepare_openai_messages
from ..engine.asmie_runtime import AsmiePoolTimeoutError, AsmieRuntime, GenerationResult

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
    if finish_reason == "stop_sequence":
        return "stop_sequence"
    if finish_reason == "tool_use":
        return "tool_use"
    return "end_turn"


def _sse(event_type: str, payload: Dict[str, Any]) -> str:
    return f"event: {event_type}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"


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
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None


class AnthropicCountTokensRequest(BaseModel):
    model: str = "boresight-analyst"
    messages: List[AnthropicMessage]
    system: Optional[Union[str, List[Dict[str, Any]]]] = None
    tools: Optional[List[Dict[str, Any]]] = None


def build_anthropic_router() -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["anthropic-compat"])

    @router.post("/messages/count_tokens")
    async def count_tokens(body: AnthropicCountTokensRequest, request: Request) -> Any:
        llm: AsmieRuntime = request.app.state.llm
        rt = request.app.state.tools
        if not body.messages:
            return _anthropic_error(400, "invalid_request_error", "messages must be non-empty.")
        sys_text = _flatten_system(body.system)
        raw_msgs = [m.model_dump() for m in body.messages]
        msgs = prepare_openai_messages(rt, body.model, raw_msgs, system_override=sys_text)
        total = llm.count_messages_tokens(msgs)
        if body.tools:
            total += llm.count_tokens(json.dumps(body.tools, ensure_ascii=False))
        headers: Dict[str, str] = {}
        req_ver = request.headers.get("anthropic-version")
        if req_ver:
            headers["anthropic-version"] = req_ver[:32]
        return JSONResponse({"input_tokens": int(total)}, headers=headers)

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

        tc_type = (body.tool_choice or {}).get("type") if isinstance(body.tool_choice, dict) else None
        use_tools = bool(body.tools) and tc_type != "none"
        if use_tools:
            loop = asyncio.get_running_loop()
            try:
                tc_res = await loop.run_in_executor(
                    None,
                    lambda: llm.generate_tool_call_sync(
                        msgs,
                        body.tools or [],
                        tool_choice=body.tool_choice if body.tool_choice is not None else "auto",
                        max_tokens=body.max_tokens,
                        temperature=body.temperature,
                        top_p=body.top_p,
                        top_k=body.top_k,
                    ),
                )
            except AsmiePoolTimeoutError as exc:
                return _anthropic_error(503, "overloaded_error", str(exc))

            gen_tc: GenerationResult = tc_res["gen"]
            if tc_res["kind"] == "tool_calls" and tc_res["tool_calls"]:
                blocks = [
                    {
                        "type": "tool_use",
                        "id": f"toolu_{uuid.uuid4().hex[:20]}",
                        "name": tc["name"],
                        "input": tc.get("arguments") or {},
                    }
                    for tc in tc_res["tool_calls"]
                ]
                if body.stream:
                    async def _stream_tc() -> AsyncIterator[str]:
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
                                    "usage": {"input_tokens": gen_tc.prompt_tokens, "output_tokens": 0},
                                },
                            },
                        )
                        for idx, blk in enumerate(blocks):
                            yield _sse(
                                "content_block_start",
                                {
                                    "type": "content_block_start",
                                    "index": idx,
                                    "content_block": {
                                        "type": "tool_use",
                                        "id": blk["id"],
                                        "name": blk["name"],
                                        "input": {},
                                    },
                                },
                            )
                            yield _sse(
                                "content_block_delta",
                                {
                                    "type": "content_block_delta",
                                    "index": idx,
                                    "delta": {
                                        "type": "input_json_delta",
                                        "partial_json": json.dumps(blk["input"], ensure_ascii=False),
                                    },
                                },
                            )
                            yield _sse("content_block_stop", {"type": "content_block_stop", "index": idx})
                        yield _sse(
                            "message_delta",
                            {
                                "type": "message_delta",
                                "delta": {"stop_reason": "tool_use", "stop_sequence": None},
                                "usage": {"output_tokens": gen_tc.completion_tokens},
                            },
                        )
                        yield _sse("message_stop", {"type": "message_stop"})

                    return StreamingResponse(_stream_tc(), media_type="text/event-stream", headers=headers)

                return JSONResponse(
                    {
                        "id": msg_id,
                        "type": "message",
                        "role": "assistant",
                        "model": body.model,
                        "content": blocks,
                        "stop_reason": "tool_use",
                        "stop_sequence": None,
                        "usage": {
                            "input_tokens": gen_tc.prompt_tokens,
                            "output_tokens": gen_tc.completion_tokens,
                        },
                    },
                    headers=headers,
                )

            # Direct text response when tools were provided but not invoked
            msg_text = tc_res.get("content") or gen_tc.text
            if body.stream:
                async def _stream_direct() -> AsyncIterator[str]:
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
                                "usage": {"input_tokens": gen_tc.prompt_tokens, "output_tokens": 0},
                            },
                        },
                    )
                    yield _sse(
                        "content_block_start",
                        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                    )
                    yield _sse(
                        "content_block_delta",
                        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": msg_text}},
                    )
                    yield _sse("content_block_stop", {"type": "content_block_stop", "index": 0})
                    yield _sse(
                        "message_delta",
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": _stop_reason(gen_tc.finish_reason), "stop_sequence": None},
                            "usage": {"output_tokens": gen_tc.completion_tokens},
                        },
                    )
                    yield _sse("message_stop", {"type": "message_stop"})

                return StreamingResponse(_stream_direct(), media_type="text/event-stream", headers=headers)

            return JSONResponse(
                {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "model": body.model,
                    "content": [{"type": "text", "text": msg_text}],
                    "stop_reason": _stop_reason(gen_tc.finish_reason),
                    "stop_sequence": None,
                    "usage": {
                        "input_tokens": gen_tc.prompt_tokens,
                        "output_tokens": gen_tc.completion_tokens,
                    },
                },
                headers=headers,
            )

        est_in_tokens = llm.count_messages_tokens(msgs)

        if body.stream:
            async def _stream() -> AsyncIterator[str]:
                cancel = threading.Event()
                watcher = asyncio.create_task(_watch_disconnect(request, cancel))
                try:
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
                                "usage": {"input_tokens": est_in_tokens, "output_tokens": 0},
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
                    matched_stop_seq: Optional[str] = None
                    out_tokens = 0
                    had_error = False

                    async for ev in llm.generate_stream(
                        msgs,
                        max_tokens=body.max_tokens,
                        temperature=body.temperature,
                        top_p=body.top_p,
                        top_k=body.top_k,
                        stop_sequences=body.stop_sequences,
                        cancel_event=cancel,
                    ):
                        if cancel.is_set():
                            break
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
                            gen_done: GenerationResult = ev["result"]
                            stop_res = _stop_reason(gen_done.finish_reason)
                            matched_stop_seq = gen_done.stop_sequence
                            out_tokens = gen_done.completion_tokens
                        elif ev["type"] == "error":
                            had_error = True
                            err_t = "overloaded_error" if ev.get("code") == "pool_timeout" else "api_error"
                            yield _sse(
                                "error",
                                {
                                    "type": "error",
                                    "error": {"type": err_t, "message": ev["error"]},
                                },
                            )
                            break

                    if not had_error and not cancel.is_set():
                        yield _sse("content_block_stop", {"type": "content_block_stop", "index": 0})
                        yield _sse(
                            "message_delta",
                            {
                                "type": "message_delta",
                                "delta": {"stop_reason": stop_res, "stop_sequence": matched_stop_seq},
                                "usage": {"output_tokens": out_tokens},
                            },
                        )
                        yield _sse("message_stop", {"type": "message_stop"})
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_stream(), media_type="text/event-stream", headers=headers)

        try:
            gen = await llm.generate_async(
                msgs,
                max_tokens=body.max_tokens,
                temperature=body.temperature,
                top_p=body.top_p,
                top_k=body.top_k,
                stop_sequences=body.stop_sequences,
            )
        except AsmiePoolTimeoutError as exc:
            return _anthropic_error(503, "overloaded_error", str(exc))

        return JSONResponse(
            {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": body.model,
                "content": [{"type": "text", "text": gen.text}],
                "stop_reason": _stop_reason(gen.finish_reason),
                "stop_sequence": gen.stop_sequence,
                "usage": {
                    "input_tokens": gen.prompt_tokens,
                    "output_tokens": gen.completion_tokens,
                },
            },
            headers=headers,
        )

    return router
