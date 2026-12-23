#!/usr/bin/env python3
"""Zero-external-dependency Stdio MCP client for Boresight.

Spawns `.venv/bin/boresight mcp-stdio --readonly` over stdin/stdout (zero TCP
ports, 100% offline) and walks through the complete MCP JSON-RPC 2.0 lifecycle:
  1. `initialize` + `notifications/initialized` + `ping`
  2. `tools/list` (verifies all 14 read-only `boresight_*` tools)
  3. `tools/call` on canonical `boresight_list_classes` & `boresight_get_program_history`
  4. `tools/call` via transparent `hexbrain_*` alias (`hexbrain_find_bypasses`)
  5. `tools/call` on source-filtered lateral infosec queries (`MITRE-ATTACK`,
     `OWASP-CheatSheets`, `GTFOBins`) via `boresight_semantic_search` & `boresight_find_payloads`
  6. `prompts/list` & `prompts/get` (`hunt_program`)
  7. Inspects tamper-evident HMAC-SHA256 receipts attached to every tool call.

Run:
    python3 examples/04_mcp_clients/stdio_mcp_client.py
    python3 examples/04_mcp_clients/stdio_mcp_client.py --program GitLab --focus OAuth
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BIN = REPO_ROOT / ".venv" / "bin" / "boresight"
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"


class StdioMCPClient:
    """Minimal JSON-RPC 2.0 Stdio client using Python stdlib only."""

    def __init__(self, boresight_bin: Path, db_path: Path, *, readonly: bool = True) -> None:
        self.boresight_bin = boresight_bin
        self.db_path = db_path
        self.readonly = readonly
        self._next_id = 1
        self._proc: Optional[subprocess.Popen[str]] = None

    def __enter__(self) -> "StdioMCPClient":
        cmd = [str(self.boresight_bin), "mcp-stdio"]
        if self.readonly:
            cmd.append("--readonly")
        env = {
            **os.environ,
            "BORESIGHT_DB": str(self.db_path),
            "BORESIGHT_OFFLINE": "1",
        }
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is None:
            return
        if self._proc.stdin and not self._proc.stdin.closed:
            self._proc.stdin.close()
        try:
            self._proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=5)

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        assert self._proc and self._proc.stdin
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self._proc.stdin.flush()

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        assert self._proc and self._proc.stdin and self._proc.stdout and self._proc.stderr
        req_id = self._next_id
        self._next_id += 1
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self._proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self._proc.stdin.flush()

        line = self._proc.stdout.readline()
        if not line:
            stderr_out = self._proc.stderr.read()
            raise RuntimeError(f"Boresight stdio MCP terminated unexpectedly. stderr:\n{stderr_out}")
        resp = json.loads(line)
        if resp.get("id") != req_id:
            raise RuntimeError(f"Mismatched JSON-RPC id: expected {req_id}, got {resp.get('id')}")
        if "error" in resp:
            raise RuntimeError(f"JSON-RPC error {resp['error']['code']}: {resp['error']['message']}")
        return resp["result"]

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        res = self.request("tools/call", {"name": name, "arguments": arguments or {}})
        if res.get("isError"):
            text = (res.get("content") or [{}])[0].get("text", "unknown tool error")
            raise RuntimeError(f"Tool {name} returned isError=True: {text}")
        return res


def _section(title: str) -> None:
    print(f"\n{'=' * 78}\n{title}\n{'=' * 78}")


def _print_receipt(res: Dict[str, Any]) -> None:
    rcpt = (res.get("structuredContent") or {}).get("_receipt") or {}
    if rcpt:
        print(f"  receipt: id={rcpt.get('receipt_id')} hmac={str(rcpt.get('receipt_hmac', ''))[:20]}...")


def main() -> int:
    parser = argparse.ArgumentParser(description="Boresight Stdio MCP end-to-end client (zero external deps)")
    parser.add_argument("--bin", dest="boresight_bin", default=str(DEFAULT_BIN), help="Path to boresight binary")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="Path to boresight.db")
    parser.add_argument("--program", default="Shopify", help="Program for history & hunt_program prompt")
    parser.add_argument("--focus", default="SSRF", help="Focus topic for hunt_program prompt")
    args = parser.parse_args()

    boresight_bin = Path(args.boresight_bin).expanduser().resolve()
    db_path = Path(args.db).expanduser().resolve()
    if not boresight_bin.exists():
        print(f"[error] boresight binary not found at {boresight_bin}", file=sys.stderr)
        return 1
    if not db_path.exists():
        print(f"[error] database not found at {db_path}", file=sys.stderr)
        return 1

    print(f"Spawning Stdio MCP: {boresight_bin} mcp-stdio --readonly")
    print(f"Database:           {db_path} (BORESIGHT_OFFLINE=1)")

    with StdioMCPClient(boresight_bin, db_path, readonly=True) as mcp:
        # 1. Initialize & ping
        _section("1. MCP Handshake (initialize + notifications/initialized + ping)")
        init = mcp.request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "boresight-stdio-example", "version": "1.0.0"},
            },
        )
        mcp.notify("notifications/initialized")
        pong = mcp.request("ping")
        srv = init["serverInfo"]
        print(f"Server:   {srv['title']} v{srv['version']} (name={srv['name']})")
        print(f"Protocol: {init['protocolVersion']}")
        print(f"Ping:     {pong}")

        # 2. List all 14 tools
        _section("2. tools/list (14 Canonical Read-Only Tools)")
        tools_res = mcp.request("tools/list")
        tools: List[Dict[str, Any]] = tools_res["tools"]
        print(f"Advertised {len(tools)} tools:")
        for t in tools:
            ro = t.get("annotations", {}).get("readOnlyHint")
            print(f"  - {t['name']:<32} readOnly={ro}  | {t['title']}")

        # 3. Canonical boresight_* calls
        _section(f"3. Canonical boresight_* Calls (classes + {args.program} history)")
        cls_res = mcp.call_tool("boresight_list_classes")
        cls_data = cls_res["structuredContent"]
        print(
            f"Corpus: {cls_data['total_reports']:,} reports ({cls_data['with_body']:,} with full write-up), "
            f"{cls_data['programs']} programs, {len(cls_data['classes'])} classes."
        )
        _print_receipt(cls_res)

        hist_res = mcp.call_tool("boresight_get_program_history", {"program": args.program, "limit": 3})
        hist = hist_res["structuredContent"]
        top_classes = ", ".join(f"{c['vuln_class']} ({c['reports']})" for c in hist["by_class"][:5])
        print(f"Program: {hist['program']} - {hist['total_reports']} reports, ${hist['bounties_usd']:,} paid")
        print(f"Top classes: {top_classes}")
        print(f"Known Chaos subdomains: {hist['known_subdomains']:,}")
        _print_receipt(hist_res)

        # 4. Transparent hexbrain_* compatibility alias
        _section("4. Legacy hexbrain_* Alias Call (hexbrain_find_bypasses)")
        bypass_res = mcp.call_tool(
            "hexbrain_find_bypasses",
            {"protection": "ssrf", "blocked_by": "localhost allowlist", "limit": 3},
        )
        bdata = bypass_res["structuredContent"]
        print(f"Matched {bdata['total_reports']} SSRF bypass reports; top {len(bdata['results'])}:")
        for r in bdata["results"]:
            print(f"  - #{r['id']} {r['title']} ({r.get('program') or 'n/a'}, {r.get('severity') or 'n/a'})")
        _print_receipt(bypass_res)

        # 5. Lateral source-filtered boresight_semantic_search & boresight_find_payloads
        _section("5. Source-Filtered Lateral Infosec Retrieval (MITRE-ATTACK, OWASP-CheatSheets, GTFOBins)")
        for src, query in [
            ("MITRE-ATTACK", "credential dumping lsass memory"),
            ("OWASP-CheatSheets", "SSRF prevention allowlist egress filtering"),
        ]:
            sem_res = mcp.call_tool(
                "boresight_semantic_search",
                {"query": query, "scope": "techniques", "source": src, "mode": "hybrid", "limit": 3},
            )
            sdata = sem_res["structuredContent"]
            print(f"\n[{src}] mode={sdata['effective_mode']} elapsed={sdata['elapsed_ms']}ms hits={len(sdata['results'])}:")
            for h in sdata["results"]:
                print(f"  - {h['title']} (rrf={h['rrf_score']:.4f}, source={h.get('source')})")
            _print_receipt(sem_res)

        gtfo_res = mcp.call_tool(
            "boresight_find_payloads",
            {"need": "sudo python shell breakout", "source": "GTFOBins", "limit": 2},
        )
        gdata = gtfo_res["structuredContent"]
        print(f"\n[GTFOBins via boresight_find_payloads] hits={len(gdata['results'])}:")
        for item in gdata["results"]:
            print(f"  - [{item.get('source')}] {item['topic']} > {item['section']}")
        _print_receipt(gtfo_res)

        # 6. Prompts list & prompts/get hunt_program
        _section(f"6. Built-in Prompts (prompts/list + prompts/get hunt_program)")
        plist = mcp.request("prompts/list")["prompts"]
        print("Available prompts:", ", ".join(p["name"] for p in plist))
        prompt_res = mcp.request(
            "prompts/get",
            {"name": "hunt_program", "arguments": {"program": args.program, "focus": args.focus}},
        )
        rendered = prompt_res["messages"][0]["content"]["text"]
        print(f"Rendered `hunt_program` prompt ({len(rendered)} chars):\n")
        print(rendered)

    print("\n[OK] Stdio MCP session closed cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
