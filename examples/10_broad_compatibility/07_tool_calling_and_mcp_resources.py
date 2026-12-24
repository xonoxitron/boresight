#!/usr/bin/env python3
"""10 / Boresight v0.3.0 Protocol Parity & Operator Workflow Verifier.

Verifies every new `v0.3.0` local HTTP protocol and operator workflow surface
against a running Boresight server (100% offline, zero external packages beyond
`httpx`):
  1. OpenAI `POST /v1/chat/completions` with `tools` / `tool_choice` / `tool_calls`
     and `role="tool"` multi-turn follow-up
  2. Anthropic `POST /v1/messages/count_tokens` + `POST /v1/messages` with
     `tools` / `tool_choice` / `tool_use` content blocks
  3. Ollama `POST /api/show` (`"tools"` capability) + `POST /api/chat` with `tools`
  4. Streamable HTTP MCP (`POST /api/mcp`): `resources` capability, 16 tools,
     `resources/list`, `resources/templates/list`, and `resources/read`
     (`boresight://stats`, `boresight://report/341876`, `boresight://cve/CVE-2021-41773`)
  5. `POST /api/v1/hunt` (1-command Target Attack Dossier with HMAC receipt)
  6. `POST /api/v1/enrich` across all 5 scanner/SBOM formats (Nuclei JSONL,
     Burp XML, SARIF 2.1.0, Nmap XML, CycloneDX JSON SBOM) + XXE DTD/ENTITY 400 guard

Start Boresight first (or pass `--base-url http://127.0.0.1:18791`):
    BORESIGHT_OFFLINE=1 .venv/bin/boresight serve --host 127.0.0.1 --port 8787

Run:
    .venv/bin/python examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py
    .venv/bin/python examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py --fast
    .venv/bin/python examples/10_broad_compatibility/07_tool_calling_and_mcp_resources.py --skip-llm
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse

import httpx

ANTHROPIC_VERSION = "2023-06-01"

OPENAI_TOOL_DEF: List[Dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "lookup_cve",
            "description": "Retrieve offline CISA KEV, EPSS, CVSS, and Nuclei details for a CVE ID.",
            "parameters": {
                "type": "object",
                "properties": {
                    "cve_id": {
                        "type": "string",
                        "description": "CVE identifier such as CVE-2021-41773",
                    }
                },
                "required": ["cve_id"],
            },
        },
    }
]

ANTHROPIC_TOOL_DEF: List[Dict[str, Any]] = [
    {
        "name": "lookup_cve",
        "description": "Retrieve offline CISA KEV, EPSS, CVSS, and Nuclei details for a CVE ID.",
        "input_schema": {
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "description": "CVE identifier such as CVE-2021-41773",
                }
            },
            "required": ["cve_id"],
        },
    }
]

SAMPLE_NUCLEI_JSONL = json.dumps(
    {
        "template-id": "CVE-2021-41773",
        "matched-at": "https://edge.example.internal/cgi-bin/.%2e/%2e%2e/etc/passwd",
        "host": "https://edge.example.internal",
        "info": {
            "name": "Apache HTTP Server 2.4.49 Path Traversal and RCE",
            "severity": "critical",
            "classification": {
                "cve-id": ["CVE-2021-41773"],
                "cwe-id": ["CWE-22"],
            },
        },
    }
)

SAMPLE_BURP_XML = """<?xml version="1.0"?>
<issues burpVersion="2025.1">
  <issue>
    <type>1049088</type>
    <name>Server-Side Request Forgery (SSRF) via webhook callback</name>
    <host>https://hooks.example.internal</host>
    <path>/api/v1/webhooks/preview</path>
    <severity>High</severity>
    <issueDetail>Webhook URL parameter reached http://169.254.169.254/latest/meta-data/ (CWE-918).</issueDetail>
  </issue>
</issues>
"""

SAMPLE_SARIF_JSON = json.dumps(
    {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "semgrep-local", "rules": []}},
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.sqli",
                        "level": "error",
                        "message": {"text": "SQL Injection in order_by clause (CWE-89) allows arbitrary query execution."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/api/reports.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
)

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 10.0.0.15">
  <host>
    <address addr="10.0.0.15" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="http" product="Apache httpd" version="2.4.49"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

SAMPLE_CYCLONEDX_SBOM = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {"type": "library", "name": "apache", "version": "2.4.49", "purl": "pkg:generic/apache@2.4.49"},
            {"type": "library", "name": "grafana", "version": "8.3.0", "purl": "pkg:generic/grafana@8.3.0"},
        ],
    }
)

XXE_ATTACK_PAYLOAD = (
    '<?xml version="1.0"?>'
    '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    "<issues><issue><name>&xxe;</name></issue></issues>"
)


def _origin_for(base_url: str) -> str:
    parsed = urlparse(base_url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _auth_headers(token: Optional[str], *, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    h: Dict[str, str] = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = f"Bearer {token}"
    if extra:
        h.update(extra)
    return h


def check_openai_tool_calling(
    client: httpx.Client,
    base: str,
    token: Optional[str],
    *,
    max_tokens: int,
    temperature: float,
) -> None:
    print("--- [1/6] OpenAI POST /v1/chat/completions (tools + tool_calls + role='tool') ---")
    hdrs = _auth_headers(token)
    t0 = time.perf_counter()
    resp = client.post(
        f"{base}/v1/chat/completions",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [
                {"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}
            ],
            "tools": OPENAI_TOOL_DEF,
            "tool_choice": {"type": "function", "function": {"name": "lookup_cve"}},
            "temperature": temperature,
            "max_tokens": max_tokens,
            "seed": 42,
            "stream": False,
        },
    )
    resp.raise_for_status()
    body = resp.json()
    elapsed = time.perf_counter() - t0

    choice = body["choices"][0]
    assert choice["finish_reason"] == "tool_calls", f"expected finish_reason='tool_calls', got {choice}"
    tcs = choice["message"].get("tool_calls") or []
    assert tcs, "expected non-empty OpenAI tool_calls"
    tc0 = tcs[0]
    assert tc0["type"] == "function", f"unexpected tool_call type: {tc0}"
    assert tc0["function"]["name"] == "lookup_cve", f"unexpected function name: {tc0}"
    parsed_args = json.loads(tc0["function"]["arguments"])
    assert isinstance(parsed_args, dict), f"expected JSON object arguments, got {parsed_args!r}"
    print(
        f"  tool_call id={tc0['id']} | fn={tc0['function']['name']}({parsed_args}) | "
        f"finish_reason={choice['finish_reason']} | {elapsed:.2f}s"
    )

    # Multi-turn follow-up supplying role="tool" + tool_call_id
    t1 = time.perf_counter()
    followup = client.post(
        f"{base}/v1/chat/completions",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [
                {"role": "user", "content": "Summarize CVE-2021-41773 in one sentence."},
                choice["message"],
                {
                    "role": "tool",
                    "tool_call_id": tc0["id"],
                    "name": "lookup_cve",
                    "content": json.dumps({"id": "CVE-2021-41773", "kev": True, "severity": "critical"}),
                },
            ],
            "tool_choice": "none",
            "temperature": 0.0,
            "max_tokens": min(max_tokens, 32),
            "seed": 42,
            "stream": False,
        },
    )
    followup.raise_for_status()
    fb = followup.json()
    reply = (fb["choices"][0]["message"].get("content") or "").strip()
    assert reply, "expected non-empty assistant follow-up after role='tool'"
    print(f"  role='tool' follow-up ({time.perf_counter() - t1:.2f}s): {reply[:110]}")


def check_anthropic_tools_and_count_tokens(
    client: httpx.Client,
    base: str,
    api_key: str,
    *,
    max_tokens: int,
    temperature: float,
) -> None:
    print("\n--- [2/6] Anthropic POST /v1/messages/count_tokens + /v1/messages (tools / tool_use) ---")
    hdrs = {
        "Content-Type": "application/json",
        "x-api-key": api_key,
        "anthropic-version": ANTHROPIC_VERSION,
    }
    count_resp = client.post(
        f"{base}/v1/messages/count_tokens",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "system": "You are an offline CVE triage assistant.",
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
            "tools": ANTHROPIC_TOOL_DEF,
        },
    )
    count_resp.raise_for_status()
    cnt_body = count_resp.json()
    input_tokens = int(cnt_body.get("input_tokens") or 0)
    assert input_tokens > 0, f"expected positive input_tokens from count_tokens, got {cnt_body}"
    assert count_resp.headers.get("anthropic-version") == ANTHROPIC_VERSION
    print(f"  /v1/messages/count_tokens -> input_tokens={input_tokens} (anthropic-version={ANTHROPIC_VERSION})")

    t0 = time.perf_counter()
    msg_resp = client.post(
        f"{base}/v1/messages",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
            "tools": ANTHROPIC_TOOL_DEF,
            "tool_choice": {"type": "tool", "name": "lookup_cve"},
            "stream": False,
        },
    )
    msg_resp.raise_for_status()
    mbody = msg_resp.json()
    elapsed = time.perf_counter() - t0

    assert mbody.get("stop_reason") == "tool_use", f"expected stop_reason='tool_use', got {mbody}"
    tool_blocks = [b for b in (mbody.get("content") or []) if b.get("type") == "tool_use"]
    assert tool_blocks, f"expected tool_use content block, got {mbody.get('content')}"
    tb = tool_blocks[0]
    assert tb["name"] == "lookup_cve", f"unexpected tool_use name: {tb}"
    assert isinstance(tb.get("input"), dict), f"expected dict input, got {tb}"
    print(
        f"  /v1/messages tool_use id={tb['id']} | name={tb['name']} | input={tb['input']} | "
        f"stop_reason={mbody['stop_reason']} | {elapsed:.2f}s"
    )


def check_ollama_tool_calling(
    client: httpx.Client,
    base: str,
    token: Optional[str],
    *,
    max_tokens: int,
    temperature: float,
) -> None:
    print("\n--- [3/6] Ollama POST /api/show + POST /api/chat (tools) ---")
    hdrs = _auth_headers(token)
    show_resp = client.post(f"{base}/api/show", headers=hdrs, json={"model": "qwen2.5-coder:3b-q4_0"})
    show_resp.raise_for_status()
    caps = show_resp.json().get("capabilities") or []
    assert "tools" in caps, f"expected 'tools' capability in /api/show, got {caps}"
    print(f"  /api/show capabilities={caps}")

    t0 = time.perf_counter()
    chat_resp = client.post(
        f"{base}/api/chat",
        headers=hdrs,
        json={
            "model": "qwen2.5-coder:3b-q4_0",
            "messages": [
                {
                    "role": "user",
                    "content": "Invoke the lookup_cve tool with cve_id set to CVE-2021-41773.",
                }
            ],
            "tools": OPENAI_TOOL_DEF,
            "stream": False,
            "options": {"num_predict": max_tokens, "temperature": temperature, "seed": 42},
        },
    )
    chat_resp.raise_for_status()
    cbody = chat_resp.json()
    elapsed = time.perf_counter() - t0
    assert cbody.get("done") is True, f"expected done=true, got {cbody}"
    msg = cbody.get("message") or {}
    tcs = msg.get("tool_calls") or []
    assert tcs, f"expected Ollama message.tool_calls, got {msg}"
    fn = (tcs[0] or {}).get("function") or {}
    assert fn.get("name") == "lookup_cve", f"unexpected Ollama tool_call function: {fn}"
    print(
        f"  /api/chat tool_calls -> fn={fn.get('name')} args={fn.get('arguments')} | "
        f"eval_count={cbody.get('eval_count', 0)} | {elapsed:.2f}s"
    )


def check_mcp_resources(client: httpx.Client, base: str, token: Optional[str]) -> None:
    print("\n--- [4/6] MCP resources/list, resources/templates/list & resources/read ---")
    endpoint = f"{base}/api/mcp"
    hdrs = _auth_headers(token, extra={"Accept": "application/json", "Origin": _origin_for(base)})
    req_id = 1

    def _rpc(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        nonlocal req_id
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        req_id += 1
        if params is not None:
            payload["params"] = params
        r = client.post(endpoint, headers=hdrs, json=payload)
        r.raise_for_status()
        data = r.json()
        if "error" in data:
            raise RuntimeError(f"MCP error on {method}: {data['error']}")
        return data["result"]

    init = _rpc(
        "initialize",
        {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "boresight-v03-example", "version": "0.3.0"},
        },
    )
    assert "resources" in (init.get("capabilities") or {}), f"MCP initialize missing resources capability: {init}"

    tools_res = _rpc("tools/list")
    tool_names = [t["name"] for t in tools_res.get("tools") or []]
    assert len(tool_names) >= 16, f"expected >= 16 MCP tools, got {len(tool_names)}"
    assert "boresight_hunt_target" in tool_names, "missing boresight_hunt_target tool"
    assert "boresight_enrich_findings" in tool_names, "missing boresight_enrich_findings tool"

    res_list = _rpc("resources/list")
    uris = [r["uri"] for r in res_list.get("resources") or []]
    assert "boresight://stats" in uris, f"missing boresight://stats in {uris}"
    assert "boresight://classes" in uris, f"missing boresight://classes in {uris}"

    tmpl_list = _rpc("resources/templates/list")
    tmpls = [t["uriTemplate"] for t in tmpl_list.get("resourceTemplates") or []]
    for expected in ("boresight://report/{id}", "boresight://cve/{id}", "boresight://program/{name}"):
        assert expected in tmpls, f"missing template {expected} in {tmpls}"

    print(f"  MCP tools={len(tool_names)} | static resources={uris} | templates={tmpls}")

    for uri, check_key in (
        ("boresight://stats", "version"),
        ("boresight://report/341876", "id"),
        ("boresight://cve/CVE-2021-41773", "id"),
    ):
        rd = _rpc("resources/read", {"uri": uri})
        contents = rd.get("contents") or []
        assert contents and contents[0].get("mimeType") == "application/json", f"bad resource read for {uri}: {rd}"
        parsed = json.loads(contents[0]["text"])
        assert check_key in parsed, f"missing {check_key} in {uri} payload"
        if uri == "boresight://stats":
            assert int(parsed.get("tools_count") or 0) >= 16
            print(f"  read {uri:<34} -> v{parsed['version']}, tools={parsed['tools_count']}, reports={parsed['corpus']['reports']['total']}")
        elif uri == "boresight://report/341876":
            assert int(parsed["id"]) == 341876
            print(f"  read {uri:<34} -> #{parsed['id']} ({parsed.get('program')}) {str(parsed.get('title') or '')[:46]}")
        elif uri == "boresight://cve/CVE-2021-41773":
            assert str(parsed["id"]).upper() == "CVE-2021-41773"
            assert parsed.get("exploited_in_the_wild") is True, f"expected KEV true for CVE-2021-41773: {parsed}"
            print(
                f"  read {uri:<34} -> {parsed['id']} kev={parsed.get('exploited_in_the_wild')} "
                f"epss={parsed.get('exploit_likelihood_percent')}% cvss={parsed.get('cvss')}"
            )


def check_hunt_endpoint(client: httpx.Client, base: str, token: Optional[str]) -> None:
    print("\n--- [5/6] POST /api/v1/hunt (Target Attack Dossier) ---")
    hdrs = _auth_headers(token)
    t0 = time.perf_counter()
    resp = client.post(
        f"{base}/api/v1/hunt",
        headers=hdrs,
        json={
            "target": "Shopify",
            "focus": "webhook SSRF",
            "technologies": ["apache 2.4.49", "nginx 1.24"],
            "limit": 5,
        },
    )
    resp.raise_for_status()
    body = resp.json()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    summ = body.get("summary") or {}
    assert int(summ.get("total_reports") or 0) > 0, f"expected Shopify reports in hunt summary: {summ}"
    assert int(summ.get("stack_cves") or 0) > 0, f"expected stack CVEs in hunt summary: {summ}"
    assert len(body.get("dossier_md") or "") > 200, "expected substantive Markdown dossier_md"
    rcpt = body.get("receipt") or {}
    assert rcpt.get("receipt_id"), f"missing HMAC receipt in hunt response: {rcpt}"
    print(
        f"  target={body.get('matched_program')} | reports={summ['total_reports']} | "
        f"stack_cves={summ['stack_cves']} (KEV={summ['kev_cves']}) | "
        f"dossier={len(body['dossier_md'])} chars | receipt={rcpt['receipt_id']} | {elapsed_ms:.1f} ms"
    )


def check_enrich_endpoint(client: httpx.Client, base: str, token: Optional[str]) -> None:
    print("\n--- [6/6] POST /api/v1/enrich (Nuclei, Burp, SARIF, Nmap, CycloneDX SBOM + XXE Guard) ---")
    hdrs = _auth_headers(token)
    cases = [
        ("nuclei", SAMPLE_NUCLEI_JSONL, True),
        ("burp", SAMPLE_BURP_XML, False),
        ("sarif", SAMPLE_SARIF_JSON, False),
        ("nmap", SAMPLE_NMAP_XML, True),
        ("sbom", SAMPLE_CYCLONEDX_SBOM, True),
    ]
    for expected_fmt, content, expect_kev in cases:
        t0 = time.perf_counter()
        resp = client.post(
            f"{base}/api/v1/enrich",
            headers=hdrs,
            json={"content": content, "format": "auto", "fail_on": "none", "limit": 2},
        )
        resp.raise_for_status()
        body = resp.json()
        dt_ms = (time.perf_counter() - t0) * 1000.0
        summ = body.get("summary") or {}
        det = str(body.get("format_detected") or "")
        assert det == expected_fmt, f"expected format_detected={expected_fmt!r}, got {det!r}"
        assert int(summ.get("total_findings") or 0) >= 1, f"no findings enriched for {expected_fmt}: {summ}"
        if expect_kev:
            assert int(summ.get("kev_matches") or 0) >= 1, f"expected KEV match for {expected_fmt}: {summ}"
        assert body.get("markdown"), f"missing markdown for {expected_fmt}"
        assert isinstance(body.get("sarif"), dict) and body["sarif"].get("version") == "2.1.0"
        assert (body.get("receipt") or {}).get("receipt_id")
        print(
            f"  fmt={det:<8} findings={summ['total_findings']} | P0-KEV={summ['p0_kev']} "
            f"| KEV={summ['kev_matches']} | nuclei_ready={summ['nuclei_ready']} | {dt_ms:.1f} ms"
        )

    # Verify strict XXE DTD/ENTITY rejection -> HTTP 400
    xxe_resp = client.post(
        f"{base}/api/v1/enrich",
        headers=hdrs,
        json={"content": XXE_ATTACK_PAYLOAD, "format": "burp"},
    )
    assert xxe_resp.status_code == 400, f"expected HTTP 400 on XXE DOCTYPE/ENTITY, got {xxe_resp.status_code}"
    print(f"  [Guard] XXE DTD/ENTITY payload rejected cleanly -> HTTP {xxe_resp.status_code}")


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Verify Boresight v0.3.0 tool calling, MCP resources, /api/v1/hunt, and /api/v1/enrich."
    )
    p.add_argument("--base-url", default=os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787"))
    p.add_argument("--token", default=os.environ.get("BORESIGHT_API_TOKEN"))
    p.add_argument(
        "--api-key",
        default=os.environ.get("BORESIGHT_API_TOKEN") or os.environ.get("ANTHROPIC_API_KEY") or "local",
    )
    p.add_argument("--max-tokens", type=int, default=64, help="Token budget for tool-calling tests (default: 64)")
    p.add_argument("--fast", action="store_true", help="Deterministic fast mode (temperature=0.0, capped tokens)")
    p.add_argument(
        "--skip-llm",
        action="store_true",
        help="Skip OpenAI/Anthropic/Ollama LLM tool-calling checks (useful in embedder-only mode)",
    )
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    base = args.base_url.rstrip("/")
    max_tokens = min(args.max_tokens, 48) if args.fast else args.max_tokens
    temperature = 0.0 if args.fast else 0.1

    print("=" * 80)
    print(
        f"  BORESIGHT v0.3.0 Protocol Parity & Workflow Verifier -> {base} "
        f"(fast={args.fast}, skip_llm={args.skip_llm})"
    )
    print("=" * 80)

    try:
        with httpx.Client(timeout=httpx.Timeout(180.0, connect=10.0)) as client:
            if not args.skip_llm:
                check_openai_tool_calling(
                    client, base, args.token, max_tokens=max_tokens, temperature=temperature
                )
                check_anthropic_tools_and_count_tokens(
                    client, base, args.api_key, max_tokens=max_tokens, temperature=temperature
                )
                check_ollama_tool_calling(
                    client, base, args.token, max_tokens=max_tokens, temperature=temperature
                )
            else:
                print("--- [1-3/6] Skipping LLM tool-calling checks (--skip-llm) ---")

            check_mcp_resources(client, base, args.token)
            check_hunt_endpoint(client, base, args.token)
            check_enrich_endpoint(client, base, args.token)
    except httpx.ConnectError as exc:
        print(
            f"[error] Cannot connect to {base}. Start Boresight first:\n"
            f"  BORESIGHT_OFFLINE=1 .venv/bin/boresight serve --host 127.0.0.1 --port 8787\n({exc})",
            file=sys.stderr,
        )
        return 1

    print("\n[PASS] All Boresight v0.3.0 protocol parity & workflow checks succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
