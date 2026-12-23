#!/usr/bin/env python3
"""10 / Anthropic Messages API (`/v1/messages`) Client for Boresight.

Verifies Boresight's 100% offline Anthropic Messages API compatibility using only
`httpx` (zero `anthropic` package required):
  1. Non-stream JSON (`stream: false`) with `x-api-key` + `anthropic-version` headers
  2. Anthropic SSE streaming (`stream: true`) asserting the full event sequence:
     `message_start` -> `content_block_start` -> `content_block_delta` ->
     `content_block_stop` -> `message_delta` -> `message_stop`

Equivalent drop-in snippet using the official `anthropic` Python SDK:

    import anthropic

    client = anthropic.Anthropic(
        base_url="http://127.0.0.1:8787",
        api_key="local",
    )
    msg = client.messages.create(
        model="boresight-analyst",  # auto-grounds via local hybrid RAG
        max_tokens=160,
        temperature=0.15,
        system="You are an offline AppSec triage engineer. Cite HackerOne #report_id references.",
        messages=[
            {"role": "user", "content": "How can a webhook fetcher block SSRF to AWS metadata?"}
        ],
    )
    print(msg.content[0].text)

Run:
    .venv/bin/python examples/10_broad_compatibility/02_anthropic_messages_client.py
    .venv/bin/python examples/10_broad_compatibility/02_anthropic_messages_client.py --fast
    .venv/bin/python examples/10_broad_compatibility/02_anthropic_messages_client.py --max-tokens 64
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, List, Optional, Sequence

import httpx

ANTHROPIC_VERSION = "2023-06-01"


def _headers(api_key: str) -> Dict[str, str]:
    return {
        "Content-Type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": ANTHROPIC_VERSION,
    }


def check_non_stream(
    client: httpx.Client,
    base: str,
    hdrs: Dict[str, str],
    *,
    model: str,
    max_tokens: int,
    temperature: float,
) -> None:
    print(f"--- [1/2] POST {base}/v1/messages (stream=false, model={model}, max_tokens={max_tokens}) ---")
    payload: Dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "system": "You are an offline AppSec analyst. Give concise, actionable engineering answers.",
        "messages": [
            {
                "role": "user",
                "content": "List 2 ways to defend a webhook URL fetcher against SSRF metadata access.",
            }
        ],
        "stream": False,
    }

    t0 = time.perf_counter()
    resp = client.post(f"{base}/v1/messages", headers=hdrs, json=payload)
    resp.raise_for_status()
    elapsed = time.perf_counter() - t0
    body = resp.json()

    assert body.get("type") == "message", f"unexpected type: {body.get('type')}"
    assert body.get("role") == "assistant", f"unexpected role: {body.get('role')}"
    blocks = body.get("content") or []
    assert blocks and blocks[0].get("type") == "text", f"unexpected content blocks: {blocks}"
    text = (blocks[0].get("text") or "").strip()
    assert text, "empty non-stream assistant text"
    assert body.get("stop_reason") in ("end_turn", "max_tokens"), f"unexpected stop_reason: {body.get('stop_reason')}"
    usage = body.get("usage") or {}
    assert int(usage.get("input_tokens") or 0) > 0, "expected positive input_tokens"
    assert int(usage.get("output_tokens") or 0) > 0, "expected positive output_tokens"
    echoed_ver = resp.headers.get("anthropic-version")
    assert echoed_ver == ANTHROPIC_VERSION, f"expected echoed anthropic-version={ANTHROPIC_VERSION}, got {echoed_ver}"

    print(
        f"  id={body['id']} | stop_reason={body['stop_reason']} | "
        f"input_tokens={usage['input_tokens']} | output_tokens={usage['output_tokens']} | "
        f"anthropic-version={echoed_ver} | {elapsed:.2f}s"
    )
    print(f"  {text}")


def check_sse_stream(
    client: httpx.Client,
    base: str,
    hdrs: Dict[str, str],
    *,
    model: str,
    max_tokens: int,
    temperature: float,
) -> None:
    print(f"\n--- [2/2] POST {base}/v1/messages (stream=true SSE, model={model}, max_tokens={max_tokens}) ---")
    payload: Dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "temperature": temperature,
        "system": "You are an offline AppSec analyst. Be concise.",
        "messages": [
            {
                "role": "user",
                "content": "Summarize one common OAuth redirect_uri validation flaw and its fix.",
            }
        ],
        "stream": True,
    }

    events_seen: List[str] = []
    text_chunks: List[str] = []
    msg_id: Optional[str] = None
    stop_reason: Optional[str] = None
    out_tokens = 0
    current_event: Optional[str] = None

    t0 = time.perf_counter()
    with client.stream("POST", f"{base}/v1/messages", headers=hdrs, json=payload) as resp:
        resp.raise_for_status()
        for raw_line in resp.iter_lines():
            line = raw_line.strip()
            if not line:
                continue
            if line.startswith("event:"):
                current_event = line[6:].strip()
                continue
            if line.startswith("data:"):
                data = json.loads(line[5:].strip())
                ev_type = str(data.get("type") or current_event or "")
                events_seen.append(ev_type)
                if ev_type == "error":
                    raise RuntimeError(f"Anthropic SSE error: {data}")
                if ev_type == "message_start":
                    msg_id = (data.get("message") or {}).get("id")
                elif ev_type == "content_block_delta":
                    delta = data.get("delta") or {}
                    if delta.get("type") == "text_delta" and delta.get("text"):
                        text_chunks.append(str(delta["text"]))
                elif ev_type == "message_delta":
                    stop_reason = (data.get("delta") or {}).get("stop_reason")
                    out_tokens = int((data.get("usage") or {}).get("output_tokens") or 0)
    elapsed = time.perf_counter() - t0

    streamed_text = "".join(text_chunks).strip()
    required = [
        "message_start",
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "message_delta",
        "message_stop",
    ]
    for req in required:
        assert req in events_seen, f"missing SSE event '{req}' in sequence {events_seen[:12]}"
    assert events_seen[0] == "message_start", f"first event must be message_start, got {events_seen[0]}"
    assert events_seen[-1] == "message_stop", f"last event must be message_stop, got {events_seen[-1]}"
    assert streamed_text, "empty SSE streamed text"

    print(
        f"  id={msg_id} | delta_chunks={len(text_chunks)} | stop_reason={stop_reason} | "
        f"output_tokens={out_tokens} | {elapsed:.2f}s"
    )
    print(f"  SSE lifecycle : {events_seen[0]} -> {events_seen[1]} -> content_block_delta(x{len(text_chunks)}) -> {events_seen[-3]} -> {events_seen[-2]} -> {events_seen[-1]}")
    print(f"  {streamed_text}")


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Verify Boresight Anthropic Messages API (/v1/messages) locally.")
    p.add_argument("--base-url", default=os.environ.get("ANTHROPIC_BASE_URL", os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787")))
    p.add_argument(
        "--model",
        default="boresight-analyst",
        help="Model ID (`boresight-analyst` auto-grounds via RAG; `qwen2.5-coder-3b-instruct` decodes raw)",
    )
    p.add_argument("--max-tokens", type=int, default=48, help="Max output tokens (default: 48)")
    p.add_argument(
        "--fast",
        action="store_true",
        help="Quick deterministic check (caps output to 20 tokens at temperature=0.0)",
    )
    p.add_argument(
        "--api-key",
        default=os.environ.get("BORESIGHT_API_TOKEN") or os.environ.get("ANTHROPIC_API_KEY") or "local",
        help="Value sent in x-api-key header (default: 'local')",
    )
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()
    base = args.base_url.rstrip("/")
    hdrs = _headers(args.api_key)
    max_tokens = min(args.max_tokens, 20) if args.fast else args.max_tokens
    temperature = 0.0 if args.fast else 0.15

    print("=" * 78)
    print(f"  BORESIGHT Anthropic Messages API Client -> {base}/v1/messages (fast={args.fast}, max_tokens={max_tokens})")
    print("=" * 78)

    try:
        with httpx.Client(timeout=httpx.Timeout(180.0, connect=10.0)) as client:
            check_non_stream(
                client,
                base,
                hdrs,
                model=args.model,
                max_tokens=max_tokens,
                temperature=temperature,
            )
            check_sse_stream(
                client,
                base,
                hdrs,
                model=args.model,
                max_tokens=max_tokens,
                temperature=temperature,
            )
    except httpx.ConnectError as exc:
        print(
            f"[error] Cannot connect to {base}. Start Boresight first:\n"
            f"  BORESIGHT_OFFLINE=1 .venv/bin/boresight serve --host 127.0.0.1 --port 8787\n({exc})",
            file=sys.stderr,
        )
        return 1

    print("\n[PASS] Both Anthropic Messages API checks succeeded (non-stream JSON + full SSE lifecycle).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
