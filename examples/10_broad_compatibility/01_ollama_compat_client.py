#!/usr/bin/env python3
"""10 / Ollama-Compatible Client Verifying All Boresight Local `/api/*` Endpoints.

Verifies Boresight's 100% offline Ollama compatibility layer with zero external
dependencies beyond `httpx`:
  1. `GET  /api/version` & `GET /api/tags` -> local model catalog
  2. `POST /api/show`                      -> model template, parameters & capabilities
  3. `POST /api/embed`                     -> 384-dim ONNX INT8 cosine similarity ranking
  4. `POST /api/generate`                  -> non-stream JSON & NDJSON (`stream: true`)
  5. `POST /api/chat`                      -> RAG-grounded `boresight-analyst:latest`

Start Boresight first (or point `--base-url` at a running local instance):
    BORESIGHT_OFFLINE=1 .venv/bin/boresight serve --host 127.0.0.1 --port 8787

Run:
    .venv/bin/python examples/10_broad_compatibility/01_ollama_compat_client.py
    .venv/bin/python examples/10_broad_compatibility/01_ollama_compat_client.py --fast
    .venv/bin/python examples/10_broad_compatibility/01_ollama_compat_client.py --max-tokens 64
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx


EMBED_QUERY = "Bypassing SSRF IPv4 allowlist via HTTP 302 redirect to AWS metadata endpoint 169.254.169.254"

EMBED_CANDIDATES: List[Tuple[str, str]] = [
    (
        "SSRF-IMDS-Redirect",
        "Webhook URL fetcher checks initial hostname against RFC1918 blocklist, then follows an HTTP 302 "
        "redirect to http://169.254.169.254/latest/meta-data/iam/security-credentials/.",
    ),
    (
        "SSRF-DNS-Rebinding",
        "PDF export service resolves hostnames twice (TOCTOU DNS rebinding), letting an attacker reach "
        "internal cloud metadata services past the SSRF egress filter.",
    ),
    (
        "OAuth-Redirect-URI",
        "OAuth 2.0 authorization endpoint uses lax prefix matching on redirect_uri, leaking authorization "
        "codes to an untrusted subdomain.",
    ),
    (
        "SQLi-OrderBy",
        "Unparameterized sort_column parameter in a REST reporting endpoint permits boolean-based "
        "PostgreSQL SQL injection.",
    ),
    (
        "Stored-XSS-Markdown",
        "Markdown comment sanitizer fails to block javascript: URIs inside nested reference links, "
        "resulting in stored XSS in the admin moderation dashboard.",
    ),
]


def _headers(token: Optional[str]) -> Dict[str, str]:
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    return dot / (na * nb)


def check_tags_and_show(client: httpx.Client, base: str, hdrs: Dict[str, str]) -> None:
    print("--- [1/5] GET /api/version & GET /api/tags ---")
    v_resp = client.get(f"{base}/api/version", headers=hdrs)
    v_resp.raise_for_status()
    version = v_resp.json().get("version", "unknown")

    t_resp = client.get(f"{base}/api/tags", headers=hdrs)
    t_resp.raise_for_status()
    models = t_resp.json().get("models") or []
    names = [m["name"] for m in models]
    assert "boresight-analyst:latest" in names, f"missing boresight-analyst:latest in {names}"
    assert "all-minilm-l6-v2:int8" in names, f"missing all-minilm-l6-v2:int8 in {names}"
    print(f"  Server version : {version}")
    print(f"  Local models   : {len(models)}")
    for m in models:
        det = m.get("details") or {}
        size_mb = float(m.get("size") or 0) / (1024 * 1024)
        print(
            f"    - {m['name']:<26} family={det.get('family', '-'):<6} "
            f"quant={det.get('quantization_level', '-'):<5} size={size_mb:7.1f} MiB"
        )

    print("\n--- [2/5] POST /api/show ---")
    for model_name in ("boresight-analyst:latest", "all-minilm-l6-v2:int8"):
        s_resp = client.post(f"{base}/api/show", headers=hdrs, json={"model": model_name})
        s_resp.raise_for_status()
        info = s_resp.json()
        caps = info.get("capabilities") or []
        mi = info.get("model_info") or {}
        assert caps, f"empty capabilities for {model_name}"
        print(
            f"  {model_name:<26} runtime={mi.get('boresight.runtime', '-'):<18} "
            f"offline={mi.get('boresight.offline')} caps={caps}"
        )


def check_embed(client: httpx.Client, base: str, hdrs: Dict[str, str], embed_model: str) -> None:
    print(f"\n--- [3/5] POST /api/embed ({embed_model}, 384d cosine ranking) ---")
    texts = [EMBED_QUERY] + [desc for _, desc in EMBED_CANDIDATES]
    t0 = time.perf_counter()
    resp = client.post(
        f"{base}/api/embed",
        headers=hdrs,
        json={"model": embed_model, "input": texts},
    )
    resp.raise_for_status()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    body = resp.json()
    vecs = body.get("embeddings") or []
    assert len(vecs) == len(texts), f"expected {len(texts)} vectors, got {len(vecs)}"
    dim = len(vecs[0])
    assert dim == 384, f"expected 384d embedding, got {dim}"

    q_vec = vecs[0]
    scored = sorted(
        [(lbl, _cosine(q_vec, vecs[i + 1])) for i, (lbl, _) in enumerate(EMBED_CANDIDATES)],
        key=lambda x: x[1],
        reverse=True,
    )
    assert scored[0][0].startswith("SSRF"), f"expected SSRF candidate at rank 1, got {scored[0]}"

    print(f"  Model={body.get('model')} | dim={dim} | batch={len(texts)} texts in {elapsed_ms:.1f} ms")
    for rank, (lbl, sim) in enumerate(scored, 1):
        bar = "#" * max(0, int(round(sim * 24)))
        print(f"    {rank}. {lbl:<22} cos={sim:+.4f}  |{bar}")


def check_generate(
    client: httpx.Client,
    base: str,
    hdrs: Dict[str, str],
    *,
    model: str,
    max_tokens: int,
    temperature: float,
) -> None:
    options = {"num_predict": max_tokens, "temperature": temperature, "seed": 42}
    prompt = "List two concise defenses against Server-Side Request Forgery (SSRF) in webhook fetchers."

    print(f"\n--- [4a/5] POST /api/generate (stream=false, model={model}, num_predict={max_tokens}) ---")
    t0 = time.perf_counter()
    resp = client.post(
        f"{base}/api/generate",
        headers=hdrs,
        json={"model": model, "prompt": prompt, "stream": False, "options": options},
    )
    resp.raise_for_status()
    body = resp.json()
    elapsed = time.perf_counter() - t0
    text = (body.get("response") or "").strip()
    assert body.get("done") is True, "expected done=true"
    assert text, "empty /api/generate response"
    print(f"  Response ({body.get('eval_count', 0)} tok in {elapsed:.2f}s, done_reason={body.get('done_reason')}):")
    print(f"  {text}")

    print(f"\n--- [4b/5] POST /api/generate (stream=true NDJSON, model={model}, num_predict={max_tokens}) ---")
    t0 = time.perf_counter()
    chunks: List[str] = []
    done_obj: Dict[str, Any] = {}
    ndjson_lines = 0
    with client.stream(
        "POST",
        f"{base}/api/generate",
        headers=hdrs,
        json={"model": model, "prompt": prompt, "stream": True, "options": options},
    ) as s_resp:
        s_resp.raise_for_status()
        for raw_line in s_resp.iter_lines():
            if not raw_line:
                continue
            ndjson_lines += 1
            ev = json.loads(raw_line)
            if "error" in ev:
                raise RuntimeError(f"NDJSON stream error: {ev['error']}")
            if ev.get("response"):
                chunks.append(ev["response"])
            if ev.get("done"):
                done_obj = ev
                break

    elapsed = time.perf_counter() - t0
    streamed = "".join(chunks).strip()
    assert done_obj.get("done") is True, "NDJSON stream missing terminal done=true frame"
    assert streamed, "NDJSON stream produced empty response"
    print(
        f"  Streamed {ndjson_lines} NDJSON frames | eval_count={done_obj.get('eval_count', 0)} "
        f"| done_reason={done_obj.get('done_reason')} | {elapsed:.2f}s"
    )
    print(f"  {streamed}")


def check_grounded_chat(
    client: httpx.Client,
    base: str,
    hdrs: Dict[str, str],
    *,
    max_tokens: int,
    temperature: float,
) -> None:
    model = "boresight-analyst:latest"
    options = {"num_predict": max_tokens, "temperature": temperature, "seed": 42}
    messages = [
        {
            "role": "user",
            "content": "Give a concise summary of SSRF bypass vectors targeting cloud metadata backed by HackerOne reports.",
        }
    ]

    print(f"\n--- [5/5] POST /api/chat (grounded RAG {model}, stream=true NDJSON, num_predict={max_tokens}) ---")
    t0 = time.perf_counter()
    chunks: List[str] = []
    done_obj: Dict[str, Any] = {}
    frames = 0
    with client.stream(
        "POST",
        f"{base}/api/chat",
        headers=hdrs,
        json={"model": model, "messages": messages, "stream": True, "options": options},
    ) as resp:
        resp.raise_for_status()
        for raw_line in resp.iter_lines():
            if not raw_line:
                continue
            frames += 1
            ev = json.loads(raw_line)
            if "error" in ev:
                raise RuntimeError(f"Chat NDJSON error: {ev['error']}")
            msg = ev.get("message") or {}
            if msg.get("content"):
                chunks.append(msg["content"])
            if ev.get("done"):
                done_obj = ev
                break

    elapsed = time.perf_counter() - t0
    answer = "".join(chunks).strip()
    assert done_obj.get("done") is True, "chat stream missing done=true"
    assert answer, "grounded chat produced empty content"
    print(
        f"  Grounded chat: {frames} NDJSON frames | prompt_eval={done_obj.get('prompt_eval_count', 0)} "
        f"| eval_count={done_obj.get('eval_count', 0)} | {elapsed:.2f}s"
    )
    print(f"  {answer}")


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Verify Boresight Ollama-compatible /api/* endpoints locally.")
    p.add_argument("--base-url", default=os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787"))
    p.add_argument("--generate-model", default="qwen2.5-coder:3b-q4_0", help="Model for /api/generate test")
    p.add_argument("--embed-model", default="all-minilm-l6-v2:int8", help="Model for /api/embed test")
    p.add_argument("--max-tokens", type=int, default=48, help="Token budget per generation call (default: 48)")
    p.add_argument(
        "--fast",
        action="store_true",
        help="Quick deterministic verification (caps generation to 20 tokens at temperature=0.0)",
    )
    p.add_argument("--token", default=os.environ.get("BORESIGHT_API_TOKEN"))
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()
    base = args.base_url.rstrip("/")
    hdrs = _headers(args.token)
    max_tokens = min(args.max_tokens, 20) if args.fast else args.max_tokens
    temperature = 0.0 if args.fast else 0.15

    print("=" * 78)
    print(f"  BORESIGHT Ollama Compatibility Client -> {base} (fast={args.fast}, max_tokens={max_tokens})")
    print("=" * 78)

    try:
        with httpx.Client(timeout=httpx.Timeout(180.0, connect=10.0)) as client:
            check_tags_and_show(client, base, hdrs)
            check_embed(client, base, hdrs, args.embed_model)
            check_generate(
                client,
                base,
                hdrs,
                model=args.generate_model,
                max_tokens=max_tokens,
                temperature=temperature,
            )
            check_grounded_chat(
                client,
                base,
                hdrs,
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

    print("\n[PASS] All 5 Ollama compatibility checks succeeded (tags, show, embed, generate, chat).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
