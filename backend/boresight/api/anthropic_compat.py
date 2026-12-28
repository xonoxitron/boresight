"""Anthropic Messages API 100% local compatibility (`POST /v1/messages`, `POST /v1/messages/count_tokens`).

Supports incremental streaming `tool_use` (`content_block_start` -> `input_json_delta` ->
`content_block_stop`), shared prompt builder with `/v1/messages/count_tokens`, ASPX prefix
cache telemetry (`cache_read_input_tokens` / `cache_creation_input_tokens`), grounded
Anthropic `citations` blocks for `boresight*` models, `stop_sequences`, bounded tool/message
schemas, event-loop offloading, and clean disconnect cancellation at zero outbound calls.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import threading
import uuid
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Sequence, Tuple, Union

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..engine.agent import extract_citations, prepare_openai_messages
from ..engine.asmie_runtime import (
    AsmiePoolTimeoutError,
    AsmieRuntime,
    GenerationResult,
    format_chatml_system_prefix,
)

_MAX_PROMPT_CHARS = 32_768
_MAX_MESSAGES = 64
_MAX_TOOLS = 32
_MAX_TOOLS_BYTES = 32 * 1024


async def _run_read(request: Request, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    loop = asyncio.get_running_loop()
    executor = getattr(request.app.state, "read_executor", None)
    return await loop.run_in_executor(executor, functools.partial(fn, *args, **kwargs))


def _anthropic_error(status_code: int, err_type: str, message: str) -> JSONResponse:
    return JSONResponse(
        {"type": "error", "error": {"type": err_type, "message": message}},
        status_code=status_code,
    )


def _flatten_system(system: Optional[Union[str, List[Dict[str, Any]]]]) -> Tuple[Optional[str], bool]:
    """Flatten system blocks and report whether any block carried `cache_control`."""
    if system is None:
        return None, False
    if isinstance(system, str):
        return system.strip() or None, False
    parts: List[str] = []
    has_cache_ctl = False
    for blk in system:
        if isinstance(blk, dict):
            if blk.get("cache_control"):
                has_cache_ctl = True
            if blk.get("type") == "text":
                parts.append(str(blk.get("text", "")))
        elif isinstance(blk, str):
            parts.append(blk)
    joined = "\n".join(p for p in parts if p).strip()
    return (joined or None), has_cache_ctl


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


def _chunk_str(text: str, step: int = 24) -> List[str]:
    if not text:
        return []
    return [text[i : i + step] for i in range(0, len(text), step)]


def _record_pool_timeout(request: Request) -> None:
    metrics = getattr(request.app.state, "metrics", None)
    inc_fn = getattr(metrics, "inc_asmie_pool_timeout", None)
    if callable(inc_fn):
        inc_fn()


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


def _validate_tools_bound(tools: Optional[List[Dict[str, Any]]]) -> Optional[JSONResponse]:
    if not tools:
        return None
    if len(tools) > _MAX_TOOLS:
        return _anthropic_error(400, "invalid_request_error", f"tools exceeds maximum of {_MAX_TOOLS} items.")
    raw_sz = len(json.dumps(tools, ensure_ascii=False).encode("utf-8"))
    if raw_sz > _MAX_TOOLS_BYTES:
        return _anthropic_error(
            400,
            "invalid_request_error",
            f"tools serialized payload ({raw_sz} bytes) exceeds maximum of {_MAX_TOOLS_BYTES} bytes.",
        )
    return None


def _build_anthropic_prompt(
    rt: Any,
    llm: AsmieRuntime,
    *,
    model: str,
    raw_messages: Sequence[Dict[str, Any]],
    system: Optional[Union[str, List[Dict[str, Any]]]],
    tools: Optional[Sequence[Dict[str, Any]]] = None,
    tool_choice: Optional[Dict[str, Any]] = None,
    parallel_tool_calls: Optional[bool] = None,
    collect_evidence: bool = False,
) -> Tuple[List[Dict[str, str]], List[Dict[str, Any]], List[Dict[str, str]], bool]:
    """Shared prompt builder used by both `/v1/messages` and `/v1/messages/count_tokens`.

    Returns `(base_messages, retrieved_hits, counting_messages, has_cache_control)`.
    """
    sys_text, has_cache_ctl = _flatten_system(system)
    msgs = prepare_openai_messages(rt, model, raw_messages, system_override=sys_text)

    hits: List[Dict[str, Any]] = []
    if collect_evidence and (model or "").lower().startswith("boresight"):
        last_user = next(
            (m["content"] for m in reversed(msgs) if m["role"] == "user" and m["content"].strip()),
            "",
        )
        # Extract the user question prefix before any injected context marker
        q_clean = last_user.split("\n\nRetrieved Boresight Context:", 1)[0].strip()[:300]
        if q_clean:
            try:
                hits = rt.search_engine.hybrid_search(q_clean, scope="all", mode="hybrid", limit=4).get("results", [])
            except Exception:
                hits = []

    tc_type = (tool_choice or {}).get("type") if isinstance(tool_choice, dict) else None
    use_tools = bool(tools) and tc_type != "none"
    count_msgs = list(msgs)
    if use_tools and tools:
        builder_fn = getattr(llm, "build_tool_call_messages", None)
        if callable(builder_fn):
            try:
                bkw: Dict[str, Any] = {"tool_choice": tool_choice if tool_choice is not None else "auto"}
                if parallel_tool_calls is not None and "parallel_tool_calls" in inspect.signature(builder_fn).parameters:
                    bkw["parallel_tool_calls"] = bool(parallel_tool_calls)
                built = builder_fn(msgs, tools, **bkw)
                if isinstance(built, tuple) and built and isinstance(built[0], list):
                    count_msgs = built[0]
                elif isinstance(built, list) and built:
                    count_msgs = built
            except Exception:
                pass
        else:
            tool_spec_str = json.dumps(list(tools), ensure_ascii=False)
            count_msgs = list(msgs) + [{"role": "user", "content": f"Available tools: {tool_spec_str}"}]

    return msgs, hits, count_msgs, has_cache_ctl


def _build_grounded_citations(answer_text: str, hits: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build Anthropic-spec `char_location` citation blocks grounded strictly in retrieved hits."""
    if not hits:
        return []

    raw_cites = extract_citations(answer_text or "")
    cited_reports = {int(c["id"]) for c in raw_cites if c.get("type") == "report"}
    cited_cves = {str(c["id"]).upper() for c in raw_cites if c.get("type") == "cve"}

    matched_indices: List[int] = []
    for idx, h in enumerate(hits):
        sc = h.get("scope", "reports")
        if sc in ("reports", "sections"):
            rid = h.get("report_id", h.get("id"))
            if rid is not None and int(rid) in cited_reports:
                matched_indices.append(idx)
        elif sc == "cves":
            cid = str(h.get("id") or "").upper()
            if cid and cid in cited_cves:
                matched_indices.append(idx)

    # If the model grounded its prose in top retrieved evidence without an explicit `#id`, surface top retrieved docs
    selected = matched_indices if matched_indices else list(range(min(2, len(hits))))
    out: List[Dict[str, Any]] = []
    for doc_idx in selected:
        h = hits[doc_idx]
        sc = h.get("scope", "reports")
        if sc in ("reports", "sections"):
            rid = h.get("report_id", h.get("id"))
            doc_title = f"#{rid} {h.get('title') or ''}".strip()
        elif sc == "cves":
            doc_title = f"{h.get('id')} {h.get('title') or ''}".strip()
        else:
            doc_title = f"[{h.get('source') or sc}] {h.get('title') or h.get('slug') or h.get('id')}".strip()
        snippet = (h.get("snippet") or h.get("title") or "").strip()[:240]
        out.append(
            {
                "type": "char_location",
                "cited_text": snippet,
                "document_index": doc_idx,
                "document_title": doc_title[:160],
                "start_char_index": 0,
                "end_char_index": len(snippet),
            }
        )
    return out


def _usage_with_aspx(
    gen: GenerationResult,
    msgs: Sequence[Dict[str, str]],
    llm: AsmieRuntime,
) -> Dict[str, int]:
    """Map ASMIE ASPX prefix cache hit/miss telemetry onto Anthropic usage fields."""
    cached_tok = int(getattr(gen, "prefix_cache_tokens", 0) or 0)
    created_tok = int(getattr(gen, "prefix_cache_created_tokens", 0) or 0)

    if cached_tok > 0 or created_tok > 0:
        cache_read = max(0, min(cached_tok, int(gen.prompt_tokens))) if gen.prefix_cache_hit else 0
        cache_create = max(0, min(created_tok, int(gen.prompt_tokens)))
    else:
        prefix_tokens = getattr(gen, "prefix_tokens", None)
        if prefix_tokens is None:
            if msgs and msgs[0].get("role") == "system" and len(msgs[0].get("content", "")) >= 120:
                prefix_tokens = llm.count_tokens(format_chatml_system_prefix(msgs[0]["content"]))
            else:
                prefix_tokens = 0
        prefix_tokens = max(0, min(int(prefix_tokens), int(gen.prompt_tokens)))

        if gen.prefix_cache_hit and prefix_tokens > 0:
            cache_read = prefix_tokens
            cache_create = 0
        elif prefix_tokens > 0:
            cache_read = 0
            cache_create = prefix_tokens
        else:
            cache_read = 0
            cache_create = 0

    return {
        "input_tokens": int(gen.prompt_tokens),
        "output_tokens": int(gen.completion_tokens),
        "cache_creation_input_tokens": cache_create,
        "cache_read_input_tokens": cache_read,
    }


class AnthropicMessage(BaseModel):
    role: str
    content: Union[str, List[Dict[str, Any]]]


def _extract_sampler_ext(body: Any) -> Optional[Dict[str, Any]]:
    ext: Dict[str, Any] = {}
    for key in (
        "dry_multiplier",
        "top_nsigma",
        "xtc_probability",
        "dynatemp_range",
        "mirostat_tau",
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
    parallel_tool_calls: Optional[bool] = None
    metadata: Optional[Dict[str, Any]] = None
    # ASMIE v0.5.0 SamplerExt optional knobs
    dry_multiplier: Optional[float] = Field(default=None, ge=0.0, le=4.0)
    top_nsigma: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    xtc_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    dynatemp_range: Optional[float] = Field(default=None, ge=0.0, le=2.0)
    mirostat_tau: Optional[float] = Field(default=None, ge=0.0, le=20.0)
    dola_early_layer: Optional[int] = Field(default=None, ge=0, le=128)
    dola_layers: Optional[List[int]] = None


class AnthropicCountTokensRequest(BaseModel):
    model: str = "boresight-analyst"
    messages: List[AnthropicMessage]
    system: Optional[Union[str, List[Dict[str, Any]]]] = None
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Dict[str, Any]] = None


def build_anthropic_router() -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["anthropic-compat"])

    @router.post("/messages/count_tokens")
    async def count_tokens(body: AnthropicCountTokensRequest, request: Request) -> Any:
        llm: AsmieRuntime = request.app.state.llm
        rt = request.app.state.tools
        if not body.messages:
            return _anthropic_error(400, "invalid_request_error", "messages must be non-empty.")
        if len(body.messages) > _MAX_MESSAGES:
            return _anthropic_error(400, "invalid_request_error", f"messages exceeds maximum of {_MAX_MESSAGES} items.")
        tool_err = _validate_tools_bound(body.tools)
        if tool_err is not None:
            return tool_err

        raw_msgs = [m.model_dump() for m in body.messages]

        def _count() -> int:
            _base, _hits, count_msgs, _cc = _build_anthropic_prompt(
                rt,
                llm,
                model=body.model,
                raw_messages=raw_msgs,
                system=body.system,
                tools=body.tools,
                tool_choice=body.tool_choice,
                collect_evidence=False,
            )
            return int(llm.count_messages_tokens(count_msgs))

        total = await _run_read(request, _count)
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
        if len(body.messages) > _MAX_MESSAGES:
            return _anthropic_error(400, "invalid_request_error", f"messages exceeds maximum of {_MAX_MESSAGES} items.")
        tool_err = _validate_tools_bound(body.tools)
        if tool_err is not None:
            return tool_err

        raw_msgs = [m.model_dump() for m in body.messages]
        is_boresight_model = (body.model or "").lower().startswith("boresight")
        disable_parallel = bool(
            isinstance(body.tool_choice, dict) and body.tool_choice.get("disable_parallel_tool_use")
        )
        if body.parallel_tool_calls is not None:
            parallel_tc = bool(body.parallel_tool_calls) and not disable_parallel
        else:
            parallel_tc = not disable_parallel

        msgs, evidence_hits, count_msgs, _has_cc = await _run_read(
            request,
            _build_anthropic_prompt,
            rt,
            llm,
            model=body.model,
            raw_messages=raw_msgs,
            system=body.system,
            tools=body.tools,
            tool_choice=body.tool_choice,
            parallel_tool_calls=parallel_tc,
            collect_evidence=is_boresight_model,
        )

        if not any(m["role"] != "system" and m["content"].strip() for m in msgs):
            return _anthropic_error(400, "invalid_request_error", "messages must contain non-empty text.")
        if sum(len(m["content"]) for m in msgs) > _MAX_PROMPT_CHARS:
            return _anthropic_error(
                400,
                "invalid_request_error",
                f"messages exceed maximum length of {_MAX_PROMPT_CHARS} characters.",
            )

        msg_id = f"msg_{uuid.uuid4().hex[:24]}"
        sampler_ext = _extract_sampler_ext(body)
        headers: Dict[str, str] = {}
        req_ver = request.headers.get("anthropic-version")
        if req_ver:
            headers["anthropic-version"] = req_ver[:32]

        tc_type = (body.tool_choice or {}).get("type") if isinstance(body.tool_choice, dict) else None
        use_tools = bool(body.tools) and tc_type != "none"
        est_in_tokens = await _run_read(request, llm.count_messages_tokens, count_msgs)

        if use_tools:
            tc_choice = body.tool_choice if body.tool_choice is not None else "auto"
            tc_stream_fn = getattr(llm, "generate_tool_call_stream", None)

            if body.stream:
                async def _stream_tc() -> AsyncIterator[str]:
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
                                    "usage": {
                                        "input_tokens": est_in_tokens,
                                        "output_tokens": 0,
                                        "cache_creation_input_tokens": 0,
                                        "cache_read_input_tokens": 0,
                                    },
                                },
                            },
                        )

                        usage_final: Dict[str, int] = {
                            "input_tokens": int(est_in_tokens),
                            "output_tokens": 0,
                            "cache_creation_input_tokens": 0,
                            "cache_read_input_tokens": 0,
                        }
                        final_stop_reason = "tool_use"
                        if callable(tc_stream_fn):
                            next_block_idx = 0
                            open_idx: Optional[int] = None
                            open_kind: Optional[str] = None
                            emitted_blocks = False
                            tool_to_block: Dict[int, int] = {}
                            emitted_args_tools: set[int] = set()
                            kw_stream: Dict[str, Any] = {
                                "tool_choice": tc_choice,
                                "max_tokens": body.max_tokens,
                                "temperature": body.temperature,
                                "top_p": body.top_p,
                                "top_k": body.top_k,
                                "cancel_event": cancel,
                            }
                            try:
                                tc_sig = inspect.signature(tc_stream_fn).parameters
                                has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in tc_sig.values())
                                if "stop_sequences" in tc_sig or has_varkw:
                                    kw_stream["stop_sequences"] = body.stop_sequences
                                if "parallel_tool_calls" in tc_sig or has_varkw:
                                    kw_stream["parallel_tool_calls"] = parallel_tc
                            except Exception:
                                pass

                            async for ev in tc_stream_fn(msgs, body.tools or [], **kw_stream):
                                if cancel.is_set():
                                    break
                                etype = ev.get("type")
                                if etype == "tool_call_start":
                                    if open_idx is not None:
                                        yield _sse("content_block_stop", {"type": "content_block_stop", "index": open_idx})
                                    logical_idx = int(ev.get("index", len(tool_to_block)))
                                    block_idx = next_block_idx
                                    next_block_idx += 1
                                    tool_to_block[logical_idx] = block_idx
                                    open_idx = block_idx
                                    open_kind = "tool_use"
                                    emitted_blocks = True
                                    tid = f"toolu_{uuid.uuid4().hex[:20]}"
                                    yield _sse(
                                        "content_block_start",
                                        {
                                            "type": "content_block_start",
                                            "index": block_idx,
                                            "content_block": {
                                                "type": "tool_use",
                                                "id": tid,
                                                "name": str(ev.get("name") or ""),
                                                "input": {},
                                            },
                                        },
                                    )
                                elif etype in ("tool_call_args_delta", "tool_call_delta", "arguments_delta"):
                                    logical_idx = int(ev.get("index", 0))
                                    block_idx = tool_to_block.get(logical_idx, open_idx if open_idx is not None else 0)
                                    piece = str(ev.get("delta") or ev.get("arguments") or ev.get("partial_json") or "")
                                    if piece:
                                        emitted_blocks = True
                                        emitted_args_tools.add(logical_idx)
                                        yield _sse(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": block_idx,
                                                "delta": {"type": "input_json_delta", "partial_json": piece},
                                            },
                                        )
                                elif etype == "tool_call_end":
                                    logical_idx = int(ev.get("index", 0))
                                    block_idx = tool_to_block.get(logical_idx, open_idx if open_idx is not None else 0)
                                    if logical_idx not in emitted_args_tools:
                                        fallback_json = json.dumps(ev.get("arguments") or {}, ensure_ascii=False)
                                        yield _sse(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": block_idx,
                                                "delta": {"type": "input_json_delta", "partial_json": fallback_json},
                                            },
                                        )
                                        emitted_args_tools.add(logical_idx)
                                    if open_idx == block_idx:
                                        yield _sse("content_block_stop", {"type": "content_block_stop", "index": block_idx})
                                        open_idx = None
                                        open_kind = None
                                elif etype in ("text_delta", "token"):
                                    txt = str(ev.get("text") or "")
                                    if txt:
                                        if open_kind != "text":
                                            if open_idx is not None:
                                                yield _sse("content_block_stop", {"type": "content_block_stop", "index": open_idx})
                                            open_idx = next_block_idx
                                            next_block_idx += 1
                                            open_kind = "text"
                                            yield _sse(
                                                "content_block_start",
                                                {"type": "content_block_start", "index": open_idx, "content_block": {"type": "text", "text": ""}},
                                            )
                                        emitted_blocks = True
                                        final_stop_reason = "end_turn"
                                        yield _sse(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": open_idx,
                                                "delta": {"type": "text_delta", "text": txt},
                                            },
                                        )
                                elif etype == "done":
                                    res_obj = ev.get("result")
                                    if isinstance(res_obj, dict) and "gen" in res_obj:
                                        gen_tc: GenerationResult = res_obj["gen"]
                                        usage_final = _usage_with_aspx(gen_tc, count_msgs, llm)
                                        if res_obj.get("kind") == "tool_calls" and res_obj.get("tool_calls"):
                                            for logical_idx, tc in enumerate(res_obj["tool_calls"]):
                                                if logical_idx not in tool_to_block:
                                                    if open_idx is not None:
                                                        yield _sse("content_block_stop", {"type": "content_block_stop", "index": open_idx})
                                                        open_idx = None
                                                        open_kind = None
                                                    block_idx = next_block_idx
                                                    next_block_idx += 1
                                                    tool_to_block[logical_idx] = block_idx
                                                    tid = f"toolu_{uuid.uuid4().hex[:20]}"
                                                    yield _sse(
                                                        "content_block_start",
                                                        {
                                                            "type": "content_block_start",
                                                            "index": block_idx,
                                                            "content_block": {"type": "tool_use", "id": tid, "name": tc["name"], "input": {}},
                                                        },
                                                    )
                                                    open_idx = block_idx
                                                    open_kind = "tool_use"
                                                block_idx = tool_to_block[logical_idx]
                                                if logical_idx not in emitted_args_tools:
                                                    for piece in _chunk_str(json.dumps(tc.get("arguments") or {}, ensure_ascii=False)):
                                                        yield _sse(
                                                            "content_block_delta",
                                                            {
                                                                "type": "content_block_delta",
                                                                "index": block_idx,
                                                                "delta": {"type": "input_json_delta", "partial_json": piece},
                                                            },
                                                        )
                                                    emitted_args_tools.add(logical_idx)
                                                if open_idx == block_idx:
                                                    yield _sse("content_block_stop", {"type": "content_block_stop", "index": block_idx})
                                                    open_idx = None
                                                    open_kind = None
                                            final_stop_reason = "tool_use"
                                        elif not emitted_blocks:
                                            txt = str(res_obj.get("content") or gen_tc.text or "")
                                            block_idx = next_block_idx
                                            next_block_idx += 1
                                            yield _sse("content_block_start", {"type": "content_block_start", "index": block_idx, "content_block": {"type": "text", "text": ""}})
                                            yield _sse("content_block_delta", {"type": "content_block_delta", "index": block_idx, "delta": {"type": "text_delta", "text": txt}})
                                            yield _sse("content_block_stop", {"type": "content_block_stop", "index": block_idx})
                                            open_idx = None
                                            open_kind = None
                                            final_stop_reason = _stop_reason(gen_tc.finish_reason)
                                        else:
                                            final_stop_reason = "tool_use" if res_obj.get("kind") == "tool_calls" else _stop_reason(gen_tc.finish_reason)
                                    elif isinstance(res_obj, GenerationResult):
                                        usage_final = _usage_with_aspx(res_obj, count_msgs, llm)
                                        if open_kind != "tool_use":
                                            final_stop_reason = _stop_reason(res_obj.finish_reason)
                                elif etype == "error":
                                    if ev.get("code") == "pool_timeout":
                                        _record_pool_timeout(request)
                                    err_t = "overloaded_error" if ev.get("code") == "pool_timeout" else "api_error"
                                    yield _sse("error", {"type": "error", "error": {"type": err_t, "message": str(ev.get("error") or "Error")}})
                                    return
                            if open_idx is not None and not cancel.is_set():
                                yield _sse("content_block_stop", {"type": "content_block_stop", "index": open_idx})
                        else:
                            loop = asyncio.get_running_loop()
                            tc_sync_kw: Dict[str, Any] = {
                                "tool_choice": tc_choice,
                                "max_tokens": body.max_tokens,
                                "temperature": body.temperature,
                                "top_p": body.top_p,
                                "top_k": body.top_k,
                                "cancel_event": cancel,
                            }
                            sync_params = inspect.signature(llm.generate_tool_call_sync).parameters
                            if "parallel_tool_calls" in sync_params or any(
                                p.kind == inspect.Parameter.VAR_KEYWORD for p in sync_params.values()
                            ):
                                tc_sync_kw["parallel_tool_calls"] = parallel_tc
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
                            gen_tc = tc_res["gen"]
                            usage_final = _usage_with_aspx(gen_tc, count_msgs, llm)
                            if tc_res["kind"] == "tool_calls" and tc_res["tool_calls"]:
                                final_stop_reason = "tool_use"
                                for idx, tc in enumerate(tc_res["tool_calls"]):
                                    tid = f"toolu_{uuid.uuid4().hex[:20]}"
                                    yield _sse(
                                        "content_block_start",
                                        {
                                            "type": "content_block_start",
                                            "index": idx,
                                            "content_block": {
                                                "type": "tool_use",
                                                "id": tid,
                                                "name": tc["name"],
                                                "input": {},
                                            },
                                        },
                                    )
                                    for piece in _chunk_str(json.dumps(tc.get("arguments") or {}, ensure_ascii=False)):
                                        if cancel.is_set():
                                            return
                                        yield _sse(
                                            "content_block_delta",
                                            {
                                                "type": "content_block_delta",
                                                "index": idx,
                                                "delta": {"type": "input_json_delta", "partial_json": piece},
                                            },
                                        )
                                    yield _sse("content_block_stop", {"type": "content_block_stop", "index": idx})
                            else:
                                final_stop_reason = _stop_reason(gen_tc.finish_reason)
                                msg_text = tc_res.get("content") or gen_tc.text
                                yield _sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
                                yield _sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": msg_text}})
                                yield _sse("content_block_stop", {"type": "content_block_stop", "index": 0})

                        if not cancel.is_set():
                            yield _sse(
                                "message_delta",
                                {
                                    "type": "message_delta",
                                    "delta": {"stop_reason": final_stop_reason, "stop_sequence": None},
                                    "usage": usage_final,
                                },
                            )
                            yield _sse("message_stop", {"type": "message_stop"})
                    except AsmiePoolTimeoutError as exc:
                        _record_pool_timeout(request)
                        yield _sse("error", {"type": "error", "error": {"type": "overloaded_error", "message": str(exc)}})
                    finally:
                        cancel.set()
                        watcher.cancel()

                return StreamingResponse(_stream_tc(), media_type="text/event-stream", headers=headers)

            cancel = threading.Event()
            watcher = asyncio.create_task(_watch_disconnect(request, cancel))
            loop = asyncio.get_running_loop()
            tc_sync_kw_ns: Dict[str, Any] = {
                "tool_choice": tc_choice,
                "max_tokens": body.max_tokens,
                "temperature": body.temperature,
                "top_p": body.top_p,
                "top_k": body.top_k,
                "cancel_event": cancel,
            }
            sync_params_ns = inspect.signature(llm.generate_tool_call_sync).parameters
            if "parallel_tool_calls" in sync_params_ns or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sync_params_ns.values()
            ):
                tc_sync_kw_ns["parallel_tool_calls"] = parallel_tc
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
                return _anthropic_error(503, "overloaded_error", str(exc))
            finally:
                cancel.set()
                watcher.cancel()

            gen_tc = tc_res["gen"]
            usage_obj = _usage_with_aspx(gen_tc, msgs, llm)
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
                return JSONResponse(
                    {
                        "id": msg_id,
                        "type": "message",
                        "role": "assistant",
                        "model": body.model,
                        "content": blocks,
                        "stop_reason": "tool_use",
                        "stop_sequence": None,
                        "usage": usage_obj,
                    },
                    headers=headers,
                )

            msg_text = tc_res.get("content") or gen_tc.text
            text_block: Dict[str, Any] = {"type": "text", "text": msg_text}
            if is_boresight_model and evidence_hits:
                cites = _build_grounded_citations(msg_text, evidence_hits)
                if cites:
                    text_block["citations"] = cites
            return JSONResponse(
                {
                    "id": msg_id,
                    "type": "message",
                    "role": "assistant",
                    "model": body.model,
                    "content": [text_block],
                    "stop_reason": _stop_reason(gen_tc.finish_reason),
                    "stop_sequence": None,
                    "usage": usage_obj,
                },
                headers=headers,
            )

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
                                "usage": {
                                    "input_tokens": est_in_tokens,
                                    "output_tokens": 0,
                                    "cache_creation_input_tokens": 0,
                                    "cache_read_input_tokens": 0,
                                },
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
                    in_tokens = int(est_in_tokens)
                    out_tokens = 0
                    cache_read = 0
                    cache_create = 0
                    collected_chunks: List[str] = []
                    had_error = False

                    async for ev in llm.generate_stream(
                        msgs,
                        max_tokens=body.max_tokens,
                        temperature=body.temperature,
                        top_p=body.top_p,
                        top_k=body.top_k,
                        stop_sequences=body.stop_sequences,
                        cancel_event=cancel,
                        **_optional_sampler_kw(llm.generate_stream, sampler_ext),
                    ):
                        if cancel.is_set():
                            break
                        if ev["type"] == "token":
                            collected_chunks.append(ev["text"])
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
                            usage_done = _usage_with_aspx(gen_done, msgs, llm)
                            in_tokens = usage_done["input_tokens"]
                            out_tokens = usage_done["output_tokens"]
                            cache_read = usage_done["cache_read_input_tokens"]
                            cache_create = usage_done["cache_creation_input_tokens"]
                        elif ev["type"] == "error":
                            had_error = True
                            if ev.get("code") == "pool_timeout":
                                _record_pool_timeout(request)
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
                        msg_delta: Dict[str, Any] = {
                            "type": "message_delta",
                            "delta": {"stop_reason": stop_res, "stop_sequence": matched_stop_seq},
                            "usage": {
                                "input_tokens": in_tokens,
                                "output_tokens": out_tokens,
                                "cache_creation_input_tokens": cache_create,
                                "cache_read_input_tokens": cache_read,
                            },
                        }
                        if is_boresight_model and evidence_hits:
                            cites = _build_grounded_citations("".join(collected_chunks), evidence_hits)
                            if cites:
                                msg_delta["citations"] = cites
                        yield _sse("message_delta", msg_delta)
                        yield _sse("message_stop", {"type": "message_stop"})
                finally:
                    cancel.set()
                    watcher.cancel()

            return StreamingResponse(_stream(), media_type="text/event-stream", headers=headers)

        cancel = threading.Event()
        watcher = asyncio.create_task(_watch_disconnect(request, cancel))
        try:
            gen = await llm.generate_async(
                msgs,
                max_tokens=body.max_tokens,
                temperature=body.temperature,
                top_p=body.top_p,
                top_k=body.top_k,
                stop_sequences=body.stop_sequences,
                cancel_event=cancel,
                **_optional_sampler_kw(llm.generate_sync, sampler_ext),
            )
        except AsmiePoolTimeoutError as exc:
            _record_pool_timeout(request)
            return _anthropic_error(503, "overloaded_error", str(exc))
        finally:
            cancel.set()
            watcher.cancel()

        text_blk: Dict[str, Any] = {"type": "text", "text": gen.text}
        if is_boresight_model and evidence_hits:
            cites = _build_grounded_citations(gen.text, evidence_hits)
            if cites:
                text_blk["citations"] = cites

        return JSONResponse(
            {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "model": body.model,
                "content": [text_blk],
                "stop_reason": _stop_reason(gen.finish_reason),
                "stop_sequence": gen.stop_sequence,
                "usage": _usage_with_aspx(gen, msgs, llm),
            },
            headers=headers,
        )

    return router
