#!/usr/bin/env python3
"""Drop-in OpenAI-compatible `/v1/embeddings` client comparing both local ONNX INT8 models.

Calls `POST /v1/embeddings` with `all-MiniLM-L6-v2` and `bge-small-en-v1.5`
(both 384-dim offline ONNX INT8 models), computes exact cosine similarity
between a security query and candidate vulnerability write-ups, and prints
a side-by-side ranking & latency comparison.

Equivalent `openai` SDK snippet:

    from openai import OpenAI
    client = OpenAI(base_url="http://127.0.0.1:8787/v1", api_key="local-offline")
    vecs = client.embeddings.create(
        model="all-MiniLM-L6-v2",
        input=["SSRF via 302 redirect to AWS IMDSv1 169.254.169.254"],
    )

Run:
    .venv/bin/python examples/05_openai_and_rest/02_openai_embeddings.py
    .venv/bin/python examples/05_openai_and_rest/02_openai_embeddings.py --base-url http://127.0.0.1:8787
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import Dict, List, Optional, Tuple

import httpx
import numpy as np


DEFAULT_QUERY = "Bypassing SSRF IPv4 allowlist via HTTP 302 redirect to AWS metadata endpoint 169.254.169.254"

CANDIDATE_WRITEUPS: List[Tuple[str, str]] = [
    (
        "SSRF-IMDS-Redirect",
        "Webhook URL validator checks initial hostname DNS against RFC1918 blocklist, but follows an attacker "
        "HTTP 302 redirect to http://169.254.169.254/latest/meta-data/iam/security-credentials/.",
    ),
    (
        "SSRF-DNS-Rebinding",
        "Server-side PDF generator resolves domain twice (TOCTOU DNS rebinding), allowing internal metadata "
        "service exfiltration past the SSRF egress filter.",
    ),
    (
        "OAuth-Redirect-URI",
        "OAuth 2.0 authorization endpoint uses lax prefix matching on redirect_uri, enabling authorization code "
        "leakage to an attacker-controlled subdomain via open redirect chaining.",
    ),
    (
        "Stored-XSS-Markdown",
        "Sanitizer fails to strip javascript: URIs inside nested Markdown reference links, yielding stored XSS "
        "in the admin comment moderation dashboard.",
    ),
    (
        "SQLi-OrderBy",
        "Unparameterized sort_column query parameter in REST reporting endpoint enables blind boolean-based "
        "PostgreSQL injection and password hash extraction.",
    ),
    (
        "IDOR-GraphQL-Invoice",
        "GraphQL invoice(id:) resolver lacks tenant ownership verification, allowing any authenticated user "
        "to download another organization's billing PDFs.",
    ),
]


def fetch_embeddings(
    client: httpx.Client,
    base_url: str,
    model: str,
    texts: List[str],
    headers: Dict[str, str],
) -> Tuple[np.ndarray, float, str]:
    t0 = time.perf_counter()
    resp = client.post(
        f"{base_url}/v1/embeddings",
        headers=headers,
        json={"model": model, "input": texts},
    )
    resp.raise_for_status()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    body = resp.json()
    rows = sorted(body["data"], key=lambda x: x["index"])
    mat = np.asarray([r["embedding"] for r in rows], dtype=np.float32)
    return mat, elapsed_ms, str(body.get("model", model))


def cosine_scores(query_vec: np.ndarray, doc_mat: np.ndarray) -> np.ndarray:
    q = query_vec / max(float(np.linalg.norm(query_vec)), 1e-12)
    norms = np.maximum(np.linalg.norm(doc_mat, axis=1, keepdims=True), 1e-12)
    d = doc_mat / norms
    return d @ q


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare Boresight /v1/embeddings ONNX INT8 models")
    parser.add_argument("--base-url", default=os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787"))
    parser.add_argument("--query", default=DEFAULT_QUERY)
    parser.add_argument("--models", default="all-MiniLM-L6-v2,bge-small-en-v1.5")
    parser.add_argument("--token", default=os.environ.get("BORESIGHT_API_TOKEN"))
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    headers = {"Content-Type": "application/json"}
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    texts = [args.query] + [desc for _, desc in CANDIDATE_WRITEUPS]

    print(f"Endpoint: {base}/v1/embeddings")
    print(f"Query:    {args.query}\n")

    try:
        with httpx.Client(timeout=60.0) as client:
            for model in models:
                mat, elapsed_ms, actual_model = fetch_embeddings(client, base, model, texts, headers)
                dim = mat.shape[1]
                scores = cosine_scores(mat[0], mat[1:])
                ranked = sorted(
                    zip([lbl for lbl, _ in CANDIDATE_WRITEUPS], scores.tolist()),
                    key=lambda x: x[1],
                    reverse=True,
                )
                top1 = ranked[0][1]
                low_non_ssrf = float(np.mean([s for lbl, s in ranked if not lbl.startswith("SSRF")]))
                margin = top1 - low_non_ssrf

                print("=" * 78)
                print(
                    f"Model: {actual_model} (requested={model}) | dim={dim} | "
                    f"batch={len(texts)} texts in {elapsed_ms:.1f} ms | "
                    f"top1-vs-distractor margin={margin:+.4f}"
                )
                print("-" * 78)
                for rank, (label, sim) in enumerate(ranked, 1):
                    bar = "#" * max(0, int(round(sim * 28)))
                    print(f"  {rank}. {label:<22} cos={sim:+.4f}  |{bar}")
                print()

    except httpx.ConnectError as exc:
        print(
            f"[error] Cannot connect to {base}. Start Boresight first:\n"
            f"  .venv/bin/boresight serve --host 127.0.0.1 --port 8787\n({exc})",
            file=sys.stderr,
        )
        return 1

    print("[OK] Embedding ranking comparison complete.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
