#!/usr/bin/env python3
"""60-Second Boresight Showcase — 100% Local Offensive-Security Intelligence.

Demonstrates Boresight's zero-server in-process Python SDK (`BoresightKB`) in a
single self-contained script against `data/boresight.db` (`readonly=True`):
  1. Corpus & Int8 vector coverage telemetry (`ingest_status`)
  2. Hybrid Dense Int8 + FTS5 BM25 RRF search (`hybrid_search`)
  3. Full HackerOne report inspection (`get_report`)
  4. Target program history & Chaos attack surface (`get_program_history`, `get_attack_surface`)
  5. CVE / CISA KEV / FIRST EPSS / Nuclei check audit (`find_cves`)
  6. Lateral purple-team lookup across MITRE-ATTACK, OWASP-CheatSheets & SigmaHQ
  7. Optional `--with-llm` local ASMIE v0.4.0 bare-metal grounded synthesis

Copy-paste run commands (from repository root):
    .venv/bin/python examples/01_quickstart_bootstrap/quickstart.py
    .venv/bin/python examples/01_quickstart_bootstrap/quickstart.py --program GitLab --report-id 767770
    .venv/bin/python examples/01_quickstart_bootstrap/quickstart.py --with-llm --max-tokens 192
"""

from __future__ import annotations

import argparse
import asyncio
import os
import time
from pathlib import Path

# Enforce strict offline mode before importing Boresight settings.
os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight.config import BoresightSettings
from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"


def banner(step: str, title: str) -> None:
    print(f"\n{'=' * 78}")
    print(f"  [{step}] {title}")
    print(f"{'=' * 78}")


def run_llm_synthesis(
    kb: BoresightKB,
    question: str,
    program: str | None,
    max_tokens: int,
) -> None:
    """Run 100% local ASMIE v0.4.0 grounded synthesis using read-only KB retrieval."""
    from boresight.engine.agent import run_ask_sync_payload
    from boresight.engine.asmie_runtime import AsmieRuntime

    settings = BoresightSettings.from_env(db_path=kb.settings.db_path)
    llm = AsmieRuntime(settings)
    try:
        payload = asyncio.run(
            run_ask_sync_payload(
                kb.tools,
                llm,
                question=question,
                program=program,
                scope="all",
                mode="hybrid",
                limit=5,
                max_tokens=max_tokens,
            )
        )
    finally:
        llm.close()

    t = payload["telemetry"]
    cites = [f"#{c['id']}" if c["type"] == "report" else c["id"] for c in payload.get("citations", [])]
    print(f"Question  : {question}")
    print(f"Model     : {t['model']} (local ASMIE v0.4.0, prefix_cache_hit={t['prefix_cache_hit']})")
    print(f"Telemetry : {t['decode_tok_per_sec']} tok/s | {t['latency_ms']} ms | {t['completion_tokens']} tokens")
    print(f"Citations : {', '.join(cites) if cites else '(none parsed)'}")
    print(f"Receipt   : {payload['receipt_id']} (hmac={payload['receipt_hmac'][:20]}...)\n")
    print(payload["answer"].strip())


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="60-second offline Boresight Python SDK showcase.")
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (opened readonly=True)")
    p.add_argument("--program", default="Shopify", help="Bug bounty program to inspect (default: Shopify)")
    p.add_argument("--report-id", type=int, default=341876, help="HackerOne report ID to inspect (default: 341876)")
    p.add_argument("--with-llm", action="store_true", help="Also run live local ASMIE v0.4.0 synthesis")
    p.add_argument("--max-tokens", type=int, default=192, help="Max tokens when --with-llm is set (default: 192)")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    t_start = time.perf_counter()

    print("BORESIGHT 60-Second Offline Showcase (BORESIGHT_OFFLINE=1, readonly=True)")
    print(f"Database: {args.db}")

    with BoresightKB(args.db, readonly=True) as kb:
        # 1. Corpus & Vector Telemetry
        banner("1/6", "Local Corpus & Dense Int8 Vector Inventory")
        status = kb.ingest_status()
        emb = status["embeddings"]["counts"]
        total_vecs = sum(int(v) for v in emb.values())
        print(f"  HackerOne reports : {status['reports']['total']:,} ({status['reports']['with_body']:,} with body)")
        print(f"  Write-up passages : {status['sections']['total']:,}")
        print(f"  Lateral entries   : {status['techniques']['total']:,} across {len(status['techniques']['by_source'])} sources")
        print(f"  CVEs (KEV/EPSS)   : {status['cves']['total']:,}")
        print(f"  Dense Int8 vectors: {total_vecs:,} (reports={emb['reports']:,}, sections={emb['sections']:,}, "
              f"techniques={emb['techniques']:,}, cves={emb['cves']:,})")

        # 2. Hybrid Dense Int8 + FTS5 BM25 RRF Search
        banner("2/6", "Hybrid Dense Int8 + FTS5 BM25 Search (RRF)")
        query = "SSRF AWS IMDS metadata 169.254 allowlist bypass"
        hits = kb.hybrid_search(query, scope="all", mode="hybrid", alpha=0.55, rrf_k=60, limit=5)
        print(f"  Query : {query}")
        print(f"  Mode  : {hits['effective_mode']} | Embedder: {hits['embedder']} | Latency: {hits['elapsed_ms']} ms\n")
        for i, h in enumerate(hits["results"], 1):
            ident = f"#{h.get('report_id', h['id'])}" if h["scope"] in ("reports", "sections") else str(h["id"])
            src = h.get("source") or h.get("program") or h["scope"]
            print(
                f"  {i}. [{h['scope']:<10}] {ident:<12} rrf={h['rrf_score']:.4f} "
                f"cos={h['semantic_score'] or 0:.3f} | {src} — {h['title'][:64]}"
            )

        # 3. Single Report Inspection
        banner("3/6", f"HackerOne Report Inspection (#{args.report_id})")
        rep = kb.get_report(args.report_id, max_chars=900)
        print(f"  Title      : {rep['title']}")
        print(f"  Program    : {rep['program']} | Class: {rep['vuln_class']} | Severity: {rep['severity'] or 'n/a'}")
        print(f"  CWE / CVSS : {rep['cwe_id'] or 'n/a'} | CVSS {rep['cvss_score'] or 'n/a'} | Votes: {rep['votes']}")
        print(f"  Tags       : {', '.join(rep['tags']) if rep['tags'] else '(none)'}")
        if rep["requests_seen"]:
            print(f"  HTTP seen  : {rep['requests_seen'][0]}")
        excerpt = (rep.get("summary") or rep.get("writeup") or "").replace("\n", " ")[:240]
        print(f"  Excerpt    : {excerpt}...")

        # 4. Target Program History & Chaos Attack Surface
        banner("4/6", f"Program Intelligence & Attack Surface ({args.program})")
        hist = kb.get_program_history(args.program, limit=4)
        print(f"  Program     : {hist['program']} — {hist['total_reports']} disclosed reports, ${hist['bounties_usd']:,} bounties")
        top_cls = ", ".join(f"{c['vuln_class']} ({c['reports']})" for c in hist["by_class"][:5])
        print(f"  Top classes : {top_cls}")
        if hist["more_than_usual"]:
            print(f"  Over-repr.  : {', '.join(hist['more_than_usual'])}")
        if hist["rarely_disclosed_here"]:
            print(f"  Under-repr. : {', '.join(hist['rarely_disclosed_here'])}")
        if hist["known_subdomains"] > 0:
            surf = kb.get_attack_surface(hist["program"], contains="api", limit=5)
            print(f"  Chaos hosts : {surf['total_subdomains']:,} total ({surf['matched']:,} matching 'api')")
            print(f"  Sample APIs : {', '.join(surf['hosts'][:5])}")
            print("  Scope note  : Listed subdomains are NOT guaranteed in scope — verify policy first.")

        # 5. CVE / CISA KEV / FIRST EPSS / Nuclei Audit
        banner("5/6", "CVE Stack Check (CISA KEV + FIRST EPSS + Nuclei)")
        stack = ["apache 2.4.49", "grafana 8.3.0"]
        cve_res = kb.find_cves(stack, limit=2)
        for group in cve_res["results"]:
            print(f"  Tech: {group['technology']} ({group['found']} known CVEs)")
            for c in group["cves"]:
                kev = "CISA-KEV" if c["exploited_in_the_wild"] else "non-KEV"
                epss = f"EPSS {c['exploit_likelihood_percent']}%" if c["exploit_likelihood_percent"] is not None else "EPSS n/a"
                print(f"    - {c['id']} [{c['severity'] or 'n/a'} | CVSS {c['cvss'] or 'n/a'} | {kev} | {epss}] {c['name']}")
                if c["run"]:
                    print(f"      Check: {c['run']}")

        # 6. Lateral Purple-Team Lookup (MITRE-ATTACK + OWASP-CheatSheets + SigmaHQ)
        banner("6/6", "Lateral Infosec Lookup (ATT&CK + OWASP CheatSheets + SigmaHQ)")
        lateral_queries = [
            ("MITRE-ATTACK", "cloud instance metadata credential access"),
            ("OWASP-CheatSheets", "SSRF prevention allowlist DNS validation"),
            ("SigmaHQ", "web shell suspicious command execution"),
        ]
        for source, lq in lateral_queries:
            lres = kb.hybrid_search(lq, scope="techniques", source=source, mode="hybrid", limit=2)
            top = lres["results"][0] if lres["results"] else None
            if top:
                print(f"  [{source:<17}] {top['title']} (rrf={top['rrf_score']:.4f}, {lres['elapsed_ms']} ms)")
                print(f"      {top['snippet'][:140].replace(chr(10), ' ')}...")

        # 7. Optional Local ASMIE v0.4.0 LLM Synthesis
        if args.with_llm:
            banner("LLM", "Local ASMIE v0.4.0 Bare-Metal Grounded Synthesis")
            run_llm_synthesis(
                kb,
                question=f"Summarize top SSRF or webhook bypass patterns seen on {hist['program']} with #report_id citations.",
                program=hist["program"],
                max_tokens=args.max_tokens,
            )

    print(f"\nCompleted offline showcase in {time.perf_counter() - t_start:.2f}s (0 external network calls).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
