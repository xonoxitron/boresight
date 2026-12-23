#!/usr/bin/env python3
"""02 — Hybrid Semantic Search, RRF Tuning & All 11 Lateral Sources (Python SDK).

Demonstrates Boresight's offline ONNX INT8 + SQLite FTS5 BM25 retrieval engine:
  1. Side-by-side comparison of `lexical` vs. `semantic` vs. `hybrid` retrieval
  2. Sensitivity sweep across tunable RRF parameters (`alpha` & `rrf_k`)
  3. Complete inventory & source-scoped queries across ALL 11 lateral corpora:
     Exploit-DB, HackTricks, PayloadsAllTheThings, OWASP-CheatSheets, MITRE-CWE,
     MITRE-ATTACK, OWASP-WSTG, MITRE-CAPEC, GTFOBins, SigmaHQ, LOLBAS

Copy-paste run commands (from repository root):
    .venv/bin/python examples/02_python_sdk/02_hybrid_semantic_search.py
    .venv/bin/python examples/02_python_sdk/02_hybrid_semantic_search.py --query "OAuth redirect_uri parser differential token theft"
    .venv/bin/python examples/02_python_sdk/02_hybrid_semantic_search.py --scope reports --limit 6
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import List, Tuple

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"

# Tailored domain queries covering all 11 lateral infosec knowledge sources
LATERAL_QUERIES: List[Tuple[str, str]] = [
    ("Exploit-DB", "Apache HTTP Server path traversal remote code execution"),
    ("HackTricks", "JWT algorithm confusion RS256 HS256 public key"),
    ("PayloadsAllTheThings", "SSRF bypass localhost 127.0.0.1 IPv6 decimal encoding"),
    ("OWASP-CheatSheets", "SSRF prevention allowlist DNS validation"),
    ("MITRE-CWE", "server-side request forgery CWE-918 improper URL validation"),
    ("MITRE-ATTACK", "cloud instance metadata service credential access"),
    ("OWASP-WSTG", "testing for server-side request forgery input validation"),
    ("MITRE-CAPEC", "HTTP request smuggling cache poisoning attack pattern"),
    ("GTFOBins", "sudo python spawn interactive shell privilege escalation"),
    ("SigmaHQ", "web shell suspicious command shell spawned by web server"),
    ("LOLBAS", "certutil download file execute payload Windows"),
]


def section(title: str) -> None:
    print(f"\n{'=' * 80}\n  {title}\n{'=' * 80}")


def fmt_hit(h: dict) -> str:
    ident = f"#{h.get('report_id', h['id'])}" if h["scope"] in ("reports", "sections") else str(h["id"])
    cos = f"{h['semantic_score']:.3f}" if h.get("semantic_score") is not None else "  -  "
    bm = f"{h['bm25_score']:.2f}" if h.get("bm25_score") is not None else "  -  "
    tag = h.get("source") or h.get("program") or h["scope"]
    return f"{ident:<12} rrf={h['rrf_score']:.4f} cos={cos} bm25={bm:<6} [{tag:<18}] {h['title'][:46]}"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Compare lexical/semantic/hybrid RRF search and query all 11 lateral sources.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (readonly=True)")
    p.add_argument(
        "--query",
        default="bypass internal network allowlist via DNS rebinding or redirect to cloud metadata",
        help="Conceptual search query for mode & RRF comparison",
    )
    p.add_argument("--scope", default="reports", choices=["all", "reports", "sections", "techniques", "cves"])
    p.add_argument("--limit", type=int, default=5)
    return p.parse_args()


def main() -> int:
    args = parse_args()

    with BoresightKB(args.db, readonly=True) as kb:
        # 1. Compare lexical vs semantic vs hybrid
        section(f"1. Retrieval Mode Comparison (scope={args.scope})")
        print(f"  Query: \"{args.query}\"\n")
        mode_ids: dict[str, set] = {}
        for mode in ("lexical", "semantic", "hybrid"):
            res = kb.hybrid_search(args.query, scope=args.scope, mode=mode, rrf_k=60, alpha=0.55, limit=args.limit)
            mode_ids[mode] = {h["id"] for h in res["results"]}
            print(
                f"  --- Mode: {mode.upper():<8} (effective={res['effective_mode']}, "
                f"{res['elapsed_ms']} ms, {res['total_candidates']} candidates) ---"
            )
            for rank, h in enumerate(res["results"], 1):
                print(f"    {rank}. {fmt_hit(h)}")
            print()

        only_sem = len(mode_ids["semantic"] - mode_ids["lexical"])
        only_lex = len(mode_ids["lexical"] - mode_ids["semantic"])
        overlap = len(mode_ids["semantic"] & mode_ids["lexical"])
        print(f"  Top-{args.limit} comparison: overlap={overlap}, semantic-only={only_sem}, lexical-only={only_lex}")

        # 2. Tunable RRF (alpha & rrf_k) comparison
        section("2. Tunable RRF Parameter Sweep (alpha = semantic weight, rrf_k = rank smoothing)")
        configs = [
            ("Lexical-heavy  (alpha=0.20, k=60)", 0.20, 60),
            ("Balanced RRF   (alpha=0.55, k=60)", 0.55, 60),
            ("Semantic-heavy (alpha=0.85, k=20)", 0.85, 20),
        ]
        for label, alpha, rrf_k in configs:
            res = kb.hybrid_search(args.query, scope=args.scope, mode="hybrid", alpha=alpha, rrf_k=rrf_k, limit=3)
            print(f"  {label} -> {res['elapsed_ms']} ms")
            for rank, h in enumerate(res["results"], 1):
                print(f"    {rank}. {fmt_hit(h)}")

        # 3. Inventory of all 11 lateral infosec sources
        section("3. Complete 11-Source Lateral Infosec Inventory")
        inv = kb.list_payload_topics()
        print(f"  Total lateral passages: {inv['total_passages']:,} across {inv['total_topics']} topics "
              f"and {len(inv['sources'])} sources\n")
        for s in inv["sources"]:
            print(f"    - {s['source']:<22} {s['entries']:>5,} entries | {s['topics']:>3} topics")

        # 4. Source-scoped hybrid queries across all 11 sources
        section("4. Source-Scoped Hybrid Queries Across All 11 Lateral Sources")
        for source, q in LATERAL_QUERIES:
            res = kb.hybrid_search(q, scope="techniques", source=source, mode="hybrid", alpha=0.55, limit=2)
            top = res["results"][0] if res["results"] else None
            if top:
                snippet = top["snippet"].replace("\n", " ")[:115]
                print(f"  [{source:<20}] ({res['elapsed_ms']:5.1f} ms) rrf={top['rrf_score']:.4f} | {top['title'][:58]}")
                print(f"      Query  : {q}")
                print(f"      Snippet: {snippet}...")
            else:
                print(f"  [{source:<20}] (no hits for '{q}')")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
