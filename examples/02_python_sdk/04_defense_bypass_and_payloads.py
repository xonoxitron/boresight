#!/usr/bin/env python3
"""04 — Defense Bypass Research & Offensive Payloads / Living-Off-The-Land (Python SDK).

Demonstrates Boresight's 18-category defense-bypass index combined with ready-to-use
payloads and post-exploitation references across 4 offensive lateral corpora:
  1. Full catalog of all 18 defense categories (`kb.find_bypasses()`)
  2. Targeted bypass extraction (`ssrf`, `waf`, `2fa`) with quoted payloads & ref chains
  3. Source-scoped payload & tradecraft lookup across:
     - `PayloadsAllTheThings`
     - `HackTricks`
     - `GTFOBins`
     - `LOLBAS`

Copy-paste run commands (from repository root):
    .venv/bin/python examples/02_python_sdk/04_defense_bypass_and_payloads.py
    .venv/bin/python examples/02_python_sdk/04_defense_bypass_and_payloads.py --protection csp --blocked-by "nonce script-src jsonp"
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"


def section(title: str) -> None:
    print(f"\n{'=' * 80}\n  {title}\n{'=' * 80}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Explore 18 defense-bypass categories plus PATT/HackTricks/GTFOBins/LOLBAS.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (readonly=True)")
    p.add_argument("--protection", default="ssrf", help="Primary protection category to deep-dive (default: ssrf)")
    p.add_argument("--blocked-by", default="localhost allowlist 169.254 redirect", help="Blocker description")
    p.add_argument("--limit", type=int, default=3, help="Bypass reports per query")
    return p.parse_args()


def main() -> int:
    args = parse_args()

    with BoresightKB(args.db, readonly=True) as kb:
        # 1. Catalog of all 18 protection categories
        section("1. All 18 Indexed Protection Categories (`kb.find_bypasses()`)")
        catalog = kb.find_bypasses()
        prots = catalog["protections"]
        total_tags = sum(p["reports"] for p in prots)
        print(f"  {len(prots)} defense categories | {total_tags:,} total protection-bypass tags:\n")
        for p in prots:
            print(f"    {p['protection']:<10} ({p['reports']:>3} reports) — {p['name']}: {p['covers']}")

        # 2. Primary protection deep-dive + secondary WAF & 2FA examples
        queries = [
            (args.protection, args.blocked_by),
            ("waf", "cloudflare xss script tag"),
            ("2fa", "otp brute force rate limit bypass"),
        ]
        section("2. Targeted Bypass Extraction from Disclosed HackerOne Reports")
        for prot, blocker in queries:
            res = kb.find_bypasses(protection=prot, blocked_by=blocker, limit=args.limit, excerpt_chars=360)
            print(f"\n  >>> protection='{prot}' | blocked_by='{blocker}' ({res['total_reports']} total reports)")
            for r in res["results"]:
                bounty = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "n/a"
                print(
                    f"    - #{r['id']} [{r['program']} | {r['severity'] or 'n/a'} | {bounty}] {r['title']}"
                )
                print(f"      Got past   : {', '.join(r['got_past'])}")
                if r["bypasses_earlier_report"]:
                    refs = ", ".join(f"#{x['id']}" for x in r["bypasses_earlier_report"])
                    print(f"      Bypasses   : earlier fix for {refs}")
                if r["payloads"]:
                    first_pl = r["payloads"][0].replace("\n", " ")[:120]
                    print(f"      Payload    : {first_pl}")
            if res["reference_payloads"]:
                ref = res["reference_payloads"][0]
                print(f"    Reference match: [{ref['source']}] {ref['topic']} > {ref['section']}")

        # 3. Cross-reference PayloadsAllTheThings, HackTricks, GTFOBins, LOLBAS
        section("3. Offensive Payloads & Post-Exploitation Primitives (4 Lateral Sources)")
        lookups = [
            ("PayloadsAllTheThings", "Server Side Request Forgery", "localhost 127.0.0.1 bypass ipv6"),
            ("HackTricks", None, "SSRF cloud metadata AWS GCP"),
            ("GTFOBins", None, "sudo python shell escape"),
            ("LOLBAS", None, "certutil download execute"),
        ]
        for source, topic, need in lookups:
            out = kb.find_payloads(topic=topic, need=need, source=source, limit=2, excerpt_chars=360)
            print(f"\n  --- Source: {source} (need='{need}') ---")
            for item in out["results"]:
                print(f"    * {item['topic']} > {item['section']}")
                if item["payloads"]:
                    pl = item["payloads"][0].replace("\n", " | ")[:140]
                    print(f"      Code/Cmd : {pl}")
                else:
                    txt = item["text"].replace("\n", " ")[:160]
                    print(f"      Guidance : {txt}...")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
