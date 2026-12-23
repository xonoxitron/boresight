#!/usr/bin/env python3
"""Live SSE client for `/api/v1/ask` and `/api/v1/agent/run` + HMAC-SHA256 receipt verification.

Demonstrates:
  - `--mode ask`: streams `context`, `token`, and `done` SSE events from `POST /api/v1/ask`,
    printing inline citations, ASMIE `decode_tok_per_sec`, `prefix_cache_hit`, and receipt HMAC.
  - `--mode agent`: streams `session`, `status`, `tool_call`, `tool_result`, `token`, and `done`
    from `POST /api/v1/agent/run`, then fetches `GET /api/v1/agent/sessions/{sid}` to verify the
    persisted hash-chained `HMAC-SHA256` receipt chain (`chain_verification.chain_valid == True`).
  - `--mode both`: runs both sequentially.

Run:
    .venv/bin/python examples/05_openai_and_rest/03_local_ask_and_react_agent.py --mode ask --max-tokens 140
    .venv/bin/python examples/05_openai_and_rest/03_local_ask_and_react_agent.py --mode agent --max-steps 1 --max-tokens 140 --program Shopify
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, Iterator, Optional, Tuple

import httpx


def iter_sse_events(resp: httpx.Response) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """Parse `event: <name>` + `data: <json>` Server-Sent Event frames."""
    event_name = "message"
    data_lines: list[str] = []
    for raw_line in resp.iter_lines():
        line = raw_line.rstrip("\r")
        if not line:
            if data_lines:
                raw_data = "\n".join(data_lines)
                try:
                    parsed = json.loads(raw_data)
                except json.JSONDecodeError:
                    parsed = {"raw": raw_data}
                yield event_name, parsed
            event_name = "message"
            data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].strip())
    if data_lines:
        yield event_name, json.loads("\n".join(data_lines))


def _headers(token: Optional[str]) -> Dict[str, str]:
    h = {"Content-Type": "application/json", "Accept": "text/event-stream"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def run_ask(
    client: httpx.Client,
    base_url: str,
    *,
    question: str,
    program: Optional[str],
    max_tokens: int,
    token: Optional[str],
) -> None:
    print("=" * 78)
    print(f"POST {base_url}/api/v1/ask (SSE streaming, max_tokens={max_tokens})")
    print("=" * 78)
    payload: Dict[str, Any] = {
        "question": question,
        "scope": "all",
        "mode": "hybrid",
        "limit": 5,
        "max_tokens": max_tokens,
        "temperature": 0.15,
        "stream": True,
    }
    if program:
        payload["program"] = program

    with client.stream("POST", f"{base_url}/api/v1/ask", headers=_headers(token), json=payload) as resp:
        resp.raise_for_status()
        for event, data in iter_sse_events(resp):
            if event == "context":
                hits = data.get("hits") or []
                rcpt = data.get("receipt") or {}
                print(
                    f"[context] mode={data.get('mode')} hits={len(hits)} "
                    f"receipt={rcpt.get('receipt_id')} ({str(rcpt.get('receipt_hmac', ''))[:16]}...)"
                )
                for h in hits[:3]:
                    ident = f"#{h.get('report_id', h.get('id'))}" if h.get("scope") in ("reports", "sections") else str(h.get("id"))
                    print(f"  - [{h.get('scope')}] {ident} {str(h.get('title', ''))[:66]}")
                print("\n--- ASMIE Streaming Answer ---")
            elif event == "token":
                sys.stdout.write(data.get("text", ""))
                sys.stdout.flush()
            elif event == "error":
                raise RuntimeError(f"/api/v1/ask error: {data.get('error')}")
            elif event == "done":
                tel = data.get("telemetry") or {}
                cites = data.get("citations") or []
                print("\n--- End of Answer ---")
                print(
                    f"[done] model={tel.get('model')} "
                    f"prefill={tel.get('prefill_tok_per_sec')} tok/s "
                    f"decode={tel.get('decode_tok_per_sec')} tok/s "
                    f"latency={tel.get('latency_ms')} ms "
                    f"prefix_cache_hit={tel.get('prefix_cache_hit')}"
                )
                print(f"[citations] {cites}")
                print(f"[receipt]   {data.get('receipt_id')} hmac={str(data.get('receipt_hmac', ''))[:24]}...")


def run_agent(
    client: httpx.Client,
    base_url: str,
    *,
    prompt: str,
    program: Optional[str],
    max_steps: int,
    max_tokens: int,
    token: Optional[str],
    cleanup: bool,
) -> None:
    print("\n" + "=" * 78)
    print(f"POST {base_url}/api/v1/agent/run (ReAct SSE, max_steps={max_steps}, max_tokens={max_tokens})")
    print("=" * 78)
    payload: Dict[str, Any] = {
        "prompt": prompt,
        "mode": "agent",
        "max_steps": max_steps,
        "max_tokens": max_tokens,
        "temperature": 0.15,
        "stream": True,
    }
    if program:
        payload["program"] = program

    session_id: Optional[str] = None
    in_tokens = False

    with client.stream("POST", f"{base_url}/api/v1/agent/run", headers=_headers(token), json=payload) as resp:
        resp.raise_for_status()
        for event, data in iter_sse_events(resp):
            if event == "session":
                session_id = data.get("session_id")
                print(f"[session] id={session_id} model={data.get('model')} program={data.get('program')}")
            elif event == "status":
                phase = data.get("phase")
                if phase == "planning":
                    print(f"[status]  planning step {data.get('step')}/{data.get('max_steps')} (ASMIE json_mode=True)...")
                elif phase == "synthesizing":
                    print(f"[status]  synthesizing final brief after {data.get('steps_completed')} tool step(s)...")
            elif event == "tool_call":
                print(
                    f"[tool_call #{data.get('step')}] {data.get('tool')}({json.dumps(data.get('arguments', {}))}) "
                    f" -  rationale: {data.get('rationale')}"
                )
            elif event == "tool_result":
                rcpt = data.get("receipt") or {}
                print(
                    f"[tool_result #{data.get('step')}] {data.get('tool')} error={data.get('is_error')} "
                    f"receipt={rcpt.get('receipt_id')} prev={str(rcpt.get('prev_receipt_hmac'))[:12]} "
                    f"hmac={str(rcpt.get('receipt_hmac', ''))[:16]}..."
                )
            elif event == "token":
                if not in_tokens:
                    print("\n--- ReAct Agent Streaming Synthesis ---")
                    in_tokens = True
                sys.stdout.write(data.get("text", ""))
                sys.stdout.flush()
            elif event == "error":
                raise RuntimeError(f"/api/v1/agent/run error: {data.get('error')}")
            elif event == "done":
                if in_tokens:
                    print("\n--- End of Synthesis ---")
                tel = data.get("telemetry") or {}
                chain = data.get("chain_verification") or {}
                print(
                    f"[done] steps={data.get('steps')} decode={tel.get('decode_tok_per_sec')} tok/s "
                    f"in={tel.get('total_tokens_in')} out={tel.get('total_tokens_out')} "
                    f"backend={tel.get('backend')} prefix_cache_hit={tel.get('prefix_cache_hit')}"
                )
                print(f"[stream chain_verification] {chain}")

    if not session_id:
        raise RuntimeError("No session_id received from /api/v1/agent/run")

    # Fetch persisted session + verify HMAC-SHA256 hash chain via GET /api/v1/agent/sessions/{sid}
    print(f"\nGET {base_url}/api/v1/agent/sessions/{session_id}")
    req_hdrs = {"Authorization": f"Bearer {token}"} if token else {}
    s_resp = client.get(f"{base_url}/api/v1/agent/sessions/{session_id}", headers=req_hdrs)
    s_resp.raise_for_status()
    detail = s_resp.json()
    chain = detail["chain_verification"]
    receipts = detail["receipts"]
    print(
        f"[verified] messages={len(detail['messages'])} receipts={len(receipts)} "
        f"chain_valid={chain['chain_valid']} broken={chain['broken']}"
    )
    for r in receipts:
        print(
            f"  - {r['receipt_id']} tool={r['tool_name']} "
            f"prev={(r.get('prev_receipt_hmac') or 'GENESIS')[:14]} -> hmac={r['receipt_hmac'][:14]}..."
        )
    assert chain["chain_valid"] is True, f"Receipt HMAC chain invalid: {chain}"

    if cleanup:
        d_resp = client.delete(f"{base_url}/api/v1/agent/sessions/{session_id}", headers=req_hdrs)
        d_resp.raise_for_status()
        print(f"[cleanup] Deleted demo session {session_id}: {d_resp.json()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Live SSE client for Boresight /api/v1/ask & /api/v1/agent/run")
    parser.add_argument("--base-url", default=os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787"))
    parser.add_argument("--mode", default="agent", choices=["ask", "agent", "both"])
    parser.add_argument(
        "--prompt",
        default="What SSRF bypasses or high-impact web bugs have been disclosed on Shopify? Give concise actionable checks.",
    )
    parser.add_argument("--program", default="Shopify")
    parser.add_argument("--max-steps", type=int, default=1, help="Max ReAct tool steps (default: 1 for fast demo)")
    parser.add_argument("--max-tokens", type=int, default=140, help="Max completion tokens")
    parser.add_argument("--token", default=os.environ.get("BORESIGHT_API_TOKEN"))
    parser.add_argument("--cleanup", action="store_true", help="Delete the created agent session after verification")
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    try:
        with httpx.Client(timeout=httpx.Timeout(240.0, connect=10.0)) as client:
            if args.mode in ("ask", "both"):
                run_ask(
                    client,
                    base,
                    question=args.prompt,
                    program=args.program,
                    max_tokens=args.max_tokens,
                    token=args.token,
                )
            if args.mode in ("agent", "both"):
                run_agent(
                    client,
                    base,
                    prompt=args.prompt,
                    program=args.program,
                    max_steps=args.max_steps,
                    max_tokens=args.max_tokens,
                    token=args.token,
                    cleanup=args.cleanup,
                )
    except httpx.ConnectError as exc:
        print(
            f"[error] Cannot connect to {base}. Start Boresight first:\n"
            f"  .venv/bin/boresight serve --host 127.0.0.1 --port 8787\n({exc})",
            file=sys.stderr,
        )
        return 1

    print("\n[OK] SSE session & HMAC receipt verification completed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
