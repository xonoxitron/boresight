#!/usr/bin/env python3
"""Streamable HTTP JSON-RPC 2.0 MCP client for Boresight (`POST /api/mcp`).

Demonstrates every Streamable HTTP MCP feature exposed by `boresight serve`:
  1. Proper `Origin` matching the server host + `initialize` + `notifications/initialized` (HTTP 202)
  2. JSON-RPC 2.0 batching (`[ping, tools/list, prompts/list, resources/list]` in one POST)
  3. Inspects `outputSchema` across all 16 tools and reads `boresight://*` MCP Resources
  4. Tool calls (`boresight_plan_tests`, lateral `source="SigmaHQ"` semantic search,
     and `hexbrain_find_cves` alias) with `_receipt` HMAC-SHA256 inspection
  5. Built-in prompt retrieval (`prompts/get` -> `check_finding`)
  6. Built-in HTTP MCP security guards:
     - Disallowed `Origin` header -> HTTP 403 (`-32000`)
     - `GET /api/mcp` -> HTTP 405 (`Allow: POST`)
     - Oversized batch (>10 messages) -> HTTP 400 (`-32600`)
     - Unknown tool name -> JSON-RPC error `-32602`

Start the server first (or pass `--base-url http://127.0.0.1:18787`):
    .venv/bin/boresight serve --host 127.0.0.1 --port 8787
    .venv/bin/python examples/04_mcp_clients/http_mcp_client.py --base-url http://127.0.0.1:8787
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx


def _section(title: str) -> None:
    print(f"\n{'=' * 78}\n{title}\n{'=' * 78}")


def _origin_for(base_url: str) -> str:
    parsed = urlparse(base_url)
    return f"{parsed.scheme}://{parsed.netloc}"


class HttpMCPClient:
    """Thin Streamable HTTP MCP client over `POST /api/mcp`."""

    def __init__(self, base_url: str, *, token: Optional[str] = None, timeout: float = 60.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.endpoint = f"{self.base_url}/api/mcp"
        self.origin = _origin_for(self.base_url)
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Origin": self.origin,
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.client = httpx.Client(headers=headers, timeout=timeout)
        self._next_id = 1

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> "HttpMCPClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _id(self) -> int:
        val = self._next_id
        self._next_id += 1
        return val

    def post_raw(self, payload: Any, *, extra_headers: Optional[Dict[str, str]] = None) -> httpx.Response:
        return self.client.post(self.endpoint, json=payload, headers=extra_headers)

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> int:
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        r = self.post_raw(msg)
        return r.status_code

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        req_id = self._id()
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        r = self.post_raw(msg)
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            raise RuntimeError(f"JSON-RPC error {body['error']['code']}: {body['error']['message']}")
        return body["result"]

    def batch(self, calls: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        payload = [{"jsonrpc": "2.0", "id": self._id(), **c} for c in calls]
        r = self.post_raw(payload)
        r.raise_for_status()
        return r.json()


def main() -> int:
    parser = argparse.ArgumentParser(description="Boresight Streamable HTTP MCP client")
    parser.add_argument(
        "--base-url",
        default=os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787"),
        help="Running Boresight server base URL (default: http://127.0.0.1:8787)",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("BORESIGHT_API_TOKEN"),
        help="Optional Bearer token if BORESIGHT_API_TOKEN is enabled",
    )
    args = parser.parse_args()

    print(f"Connecting to Streamable HTTP MCP: {args.base_url.rstrip('/')}/api/mcp")

    try:
        with HttpMCPClient(args.base_url, token=args.token) as mcp:
            # 1. Initialize + 202 notification
            _section("1. Initialize + notifications/initialized (HTTP 202)")
            init = mcp.request(
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "boresight-http-example", "version": "1.0.0"},
                },
            )
            notif_status = mcp.notify("notifications/initialized")
            srv = init["serverInfo"]
            print(f"Server:        {srv['title']} v{srv['version']} (protocol {init['protocolVersion']})")
            print(f"Origin sent:   {mcp.origin}")
            print(f"Notification:  HTTP {notif_status} (expected 202 Accepted)")
            assert notif_status == 202, f"Expected 202 for notification, got {notif_status}"

            # 2. JSON-RPC 2.0 batch call
            _section("2. JSON-RPC 2.0 Batch Call ([ping, tools/list, prompts/list, resources/list])")
            batch_res = mcp.batch([
                {"method": "ping"},
                {"method": "tools/list"},
                {"method": "prompts/list"},
                {"method": "resources/list"},
            ])
            ping_r = batch_res[0]["result"]
            tools_r = batch_res[1]["result"]
            prompts_r = batch_res[2]["result"]
            resources_r = batch_res[3]["result"]
            n_out_schema = sum(1 for t in tools_r["tools"] if isinstance(t.get("outputSchema"), dict))
            print(f"Batch responses: {len(batch_res)}")
            print(f"  [0] ping           -> {ping_r}")
            print(f"  [1] tools/list     -> {len(tools_r['tools'])} tools (outputSchema: {n_out_schema})")
            print(f"  [2] prompts/list   -> {[p['name'] for p in prompts_r['prompts']]}")
            print(f"  [3] resources/list -> {[r['uri'] for r in resources_r['resources']]}")

            # 2b. MCP Resources templates & read
            _section("2b. MCP Resources (resources/templates/list + resources/read)")
            tpls_r = mcp.request("resources/templates/list")["resourceTemplates"]
            print(f"Resource templates ({len(tpls_r)}): {[t['uriTemplate'] for t in tpls_r]}")
            for uri in ("boresight://stats", "boresight://cve/CVE-2021-41773"):
                rr = mcp.request("resources/read", {"uri": uri})
                print(f"  - {uri:<32} -> {len(rr['contents'][0]['text']):,} chars")

            # 3. Tool calls (canonical, lateral source-filtered, legacy hexbrain_* alias)
            _section("3. Tool Calls (plan_tests + SigmaHQ semantic search + hexbrain_find_cves)")
            plan = mcp.request(
                "tools/call",
                {"name": "boresight_plan_tests", "arguments": {"feature": "webhook URL configuration", "limit": 3}},
            )
            pdata = plan["structuredContent"]
            print(f"boresight_plan_tests('webhook URL configuration') -> {pdata['total_reports']} matching reports:")
            for c in pdata["classes"]:
                print(f"  - {c['vuln_class']}: {c['reports']} reports ({c['share']}%, lift={c['vs_usual']}x)")
            print(f"  receipt: {pdata['_receipt']['receipt_id']} ({pdata['_receipt']['receipt_hmac'][:16]}...)")

            sigma = mcp.request(
                "tools/call",
                {
                    "name": "boresight_semantic_search",
                    "arguments": {
                        "query": "web shell command execution detection rule",
                        "scope": "techniques",
                        "source": "SigmaHQ",
                        "limit": 3,
                    },
                },
            )
            sdata = sigma["structuredContent"]
            print(f"\nboresight_semantic_search(source='SigmaHQ') -> {len(sdata['results'])} hits ({sdata['elapsed_ms']} ms):")
            for h in sdata["results"]:
                print(f"  - [{h.get('source')}] {h['title']} (rrf={h['rrf_score']:.4f})")
            print(f"  receipt: {sdata['_receipt']['receipt_id']} ({sdata['_receipt']['receipt_hmac'][:16]}...)")

            cves = mcp.request(
                "tools/call",
                {
                    "name": "hexbrain_find_cves",
                    "arguments": {"technologies": ["apache 2.4.49", "grafana 8.3.0"], "limit": 2},
                },
            )
            cdata = cves["structuredContent"]
            print("\nhexbrain_find_cves(['apache 2.4.49', 'grafana 8.3.0']):")
            for grp in cdata["results"]:
                ids = ", ".join(c["id"] for c in grp["cves"])
                print(f"  - {grp['technology']}: {grp['found']} known ({ids or 'none'})")
            print(f"  receipt: {cdata['_receipt']['receipt_id']} ({cdata['_receipt']['receipt_hmac'][:16]}...)")

            # 4. Prompts/get check_finding
            _section("4. prompts/get (`check_finding`)")
            pget = mcp.request(
                "prompts/get",
                {
                    "name": "check_finding",
                    "arguments": {
                        "finding": "PDF generator renders iframe pointing at AWS IMDSv1 169.254.169.254",
                        "program": "Shopify",
                    },
                },
            )
            print(pget["messages"][0]["content"]["text"])

            # 5. Security guards demo
            _section("5. Streamable HTTP MCP Security Guards Verification")

            # 5a. Disallowed Origin -> 403
            r_origin = mcp.post_raw(
                {"jsonrpc": "2.0", "id": 901, "method": "ping"},
                extra_headers={"Origin": "https://evil-attacker.example"},
            )
            print(f"[Guard 1] Cross-origin POST -> HTTP {r_origin.status_code}: {r_origin.json()['error']}")
            assert r_origin.status_code == 403

            # 5b. GET /api/mcp -> 405 Allow: POST
            r_get = mcp.client.get(mcp.endpoint)
            print(f"[Guard 2] GET /api/mcp      -> HTTP {r_get.status_code}, Allow={r_get.headers.get('allow')}")
            assert r_get.status_code == 405

            # 5c. Oversized batch (>10) -> 400
            r_big = mcp.post_raw([{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(11)])
            print(f"[Guard 3] Batch of 11       -> HTTP {r_big.status_code}: {r_big.json()['error']}")
            assert r_big.status_code == 400

            # 5d. Unknown tool -> JSON-RPC -32602
            r_unk = mcp.post_raw({
                "jsonrpc": "2.0",
                "id": 902,
                "method": "tools/call",
                "params": {"name": "boresight_nonexistent_tool", "arguments": {}},
            })
            err = r_unk.json()["error"]
            print(f"[Guard 4] Unknown tool      -> HTTP {r_unk.status_code}, JSON-RPC {err['code']}: {err['message'][:70]}...")
            assert err["code"] == -32602

    except httpx.ConnectError as exc:
        print(
            f"[error] Could not connect to {args.base_url}. Start Boresight first:\n"
            f"  .venv/bin/boresight serve --host 127.0.0.1 --port 8787\n({exc})",
            file=sys.stderr,
        )
        return 1

    print("\n[OK] All Streamable HTTP MCP operations and security guards verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
