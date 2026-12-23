#!/usr/bin/env python3
"""Drop-in OpenAI-compatible `/v1/models` & `/v1/chat/completions` client for Boresight.

Uses `httpx` directly so zero `openai` package installation is required.

Equivalent snippet if you already use the official `openai` Python SDK:

    from openai import OpenAI

    client = OpenAI(base_url="http://127.0.0.1:8787/v1", api_key="local-offline")
    resp = client.chat.completions.create(
        model="boresight-analyst",  # or "qwen2.5-coder-3b-instruct" for raw LLM
        messages=[{"role": "user", "content": "Top SSRF filter bypasses in H1 reports?"}],
        max_tokens=200,
        temperature=0.15,
        stream=False,
    )
    print(resp.choices[0].message.content)

Run:
    .venv/bin/python examples/05_openai_and_rest/01_openai_chat_and_rag.py
    .venv/bin/python examples/05_openai_and_rest/01_openai_chat_and_rag.py --stream --max-tokens 120
    .venv/bin/python examples/05_openai_and_rest/01_openai_chat_and_rag.py --model qwen2.5-coder-3b-instruct --max-tokens 96
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, Optional

import httpx


def _headers(token: Optional[str]) -> Dict[str, str]:
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    else:
        # OpenAI clients normally send a dummy Bearer key; Boresight ignores it unless BORESIGHT_API_TOKEN is set.
        h["Authorization"] = "Bearer local-offline"
    return h


def main() -> int:
    parser = argparse.ArgumentParser(description="Boresight OpenAI-compatible /v1/chat/completions demo")
    parser.add_argument("--base-url", default=os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787"))
    parser.add_argument(
        "--model",
        default="boresight-analyst",
        choices=["boresight-analyst", "qwen2.5-coder-3b-instruct"],
        help="`boresight-analyst` auto-injects local hybrid RAG context; `qwen2.5-coder-3b-instruct` decodes raw.",
    )
    parser.add_argument(
        "--prompt",
        default="Summarize 3 real SSRF IP/allowlist bypass techniques backed by disclosed HackerOne reports.",
        help="User prompt to send to /v1/chat/completions",
    )
    parser.add_argument("--max-tokens", type=int, default=160, help="Completion token cap (default: 160)")
    parser.add_argument("--temperature", type=float, default=0.15)
    parser.add_argument("--stream", action="store_true", help="Stream OpenAI SSE chunks (`stream: true`)")
    parser.add_argument("--token", default=os.environ.get("BORESIGHT_API_TOKEN"))
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    hdrs = _headers(args.token)

    try:
        with httpx.Client(timeout=httpx.Timeout(180.0, connect=10.0)) as client:
            # 1. List available local models via GET /v1/models
            m_resp = client.get(f"{base}/v1/models", headers=hdrs)
            m_resp.raise_for_status()
            models_data = m_resp.json()["data"]
            print(f"GET {base}/v1/models -> {len(models_data)} local models:")
            for m in models_data:
                print(f"  - {m['id']:<28} owned_by={m['owned_by']}")

            payload: Dict[str, Any] = {
                "model": args.model,
                "messages": [{"role": "user", "content": args.prompt}],
                "temperature": args.temperature,
                "top_p": 0.9,
                "max_tokens": args.max_tokens,
                "stream": args.stream,
                "seed": 42,
            }

            print(f"\nPOST {base}/v1/chat/completions (model={args.model}, stream={args.stream}, max_tokens={args.max_tokens})")
            print("-" * 78)
            t0 = time.perf_counter()

            if args.stream:
                usage: Dict[str, Any] = {}
                finish_reason: Optional[str] = None
                chunks = 0
                with client.stream("POST", f"{base}/v1/chat/completions", headers=hdrs, json=payload) as resp:
                    resp.raise_for_status()
                    for raw_line in resp.iter_lines():
                        if not raw_line or not raw_line.startswith("data:"):
                            continue
                        data_str = raw_line[5:].strip()
                        if data_str == "[DONE]":
                            break
                        ev = json.loads(data_str)
                        if "error" in ev:
                            raise RuntimeError(f"Stream error: {ev['error']}")
                        if ev.get("usage"):
                            usage = ev["usage"]
                        choices = ev.get("choices") or []
                        if choices:
                            delta = choices[0].get("delta") or {}
                            text = delta.get("content") or ""
                            if text:
                                sys.stdout.write(text)
                                sys.stdout.flush()
                                chunks += 1
                            if choices[0].get("finish_reason"):
                                finish_reason = choices[0]["finish_reason"]
                elapsed = time.perf_counter() - t0
                print("\n" + "-" * 78)
                ctok = int(usage.get("completion_tokens") or 0)
                ptok = int(usage.get("prompt_tokens") or 0)
                tps = (ctok / elapsed) if elapsed > 0 and ctok > 0 else 0.0
                print(
                    f"[stream done] chunks={chunks} finish_reason={finish_reason} "
                    f"prompt_tokens={ptok} completion_tokens={ctok} elapsed={elapsed:.2f}s (~{tps:.1f} tok/s wall)"
                )
            else:
                resp = client.post(f"{base}/v1/chat/completions", headers=hdrs, json=payload)
                resp.raise_for_status()
                body = resp.json()
                elapsed = time.perf_counter() - t0
                choice = body["choices"][0]
                usage = body.get("usage") or {}
                print(choice["message"]["content"])
                print("-" * 78)
                ctok = int(usage.get("completion_tokens") or 0)
                ptok = int(usage.get("prompt_tokens") or 0)
                tps = (ctok / elapsed) if elapsed > 0 and ctok > 0 else 0.0
                print(
                    f"[ok] id={body['id']} finish_reason={choice['finish_reason']} "
                    f"prompt_tokens={ptok} completion_tokens={ctok} elapsed={elapsed:.2f}s (~{tps:.1f} tok/s wall)"
                )

    except httpx.ConnectError as exc:
        print(
            f"[error] Cannot connect to {base}. Start Boresight first:\n"
            f"  .venv/bin/boresight serve --host 127.0.0.1 --port 8787\n({exc})",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
