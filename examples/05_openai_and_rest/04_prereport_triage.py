#!/usr/bin/env python3
"""Pre-submission bug bounty triage client calling `POST /api/v1/triage`.

Sends a draft vulnerability report to Boresight's local triage instrument,
which fuses hybrid dense+BM25 neighbor lookup, program rejection analytics,
and ASMIE v0.4.0 RFC 8259 JSON-constrained reasoning to output:
  - duplicate_risk (0-100%) and informative_risk (0-100%)
  - predicted vulnerability class, CWE, severity, and empirical bounty range
  - target program rejection profile (classes often closed Informative/N/A)
  - nearest disclosed neighbors & rejected precedents
  - concrete ASMIE impact-strengthening steps + cryptographic HMAC receipt

Run:
    .venv/bin/python examples/05_openai_and_rest/04_prereport_triage.py
    .venv/bin/python examples/05_openai_and_rest/04_prereport_triage.py --program GitLab --weakness SSRF --severity high
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict

import httpx


DEFAULT_TITLE = "SSRF in PDF invoice export allows reading AWS IMDSv1 credentials"
DEFAULT_DESC = (
    "The merchant PDF invoice exporter renders user-supplied HTML with headless Chrome without egress "
    "filtering. Injecting <iframe src='http://169.254.169.254/latest/meta-data/iam/security-credentials/'> "
    "into the store footer embeds temporary AWS IAM role credentials directly inside the downloaded PDF."
)


def _risk_bar(pct: int) -> str:
    filled = int(round(max(0, min(100, pct)) / 5))
    return f"[{'#' * filled}{'-' * (20 - filled)}] {pct}%"


def main() -> int:
    parser = argparse.ArgumentParser(description="Boresight pre-report triage client (POST /api/v1/triage)")
    parser.add_argument("--base-url", default=os.environ.get("BORESIGHT_URL", "http://127.0.0.1:8787"))
    parser.add_argument("--title", default=DEFAULT_TITLE)
    parser.add_argument("--desc", default=DEFAULT_DESC)
    parser.add_argument("--program", default="Shopify")
    parser.add_argument("--weakness", default="SSRF")
    parser.add_argument("--severity", default="high")
    parser.add_argument("--token", default=os.environ.get("BORESIGHT_API_TOKEN"))
    parser.add_argument("--json", dest="as_json", action="store_true", help="Print raw JSON payload")
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    headers: Dict[str, str] = {"Content-Type": "application/json"}
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"

    body = {
        "title": args.title,
        "description": args.desc,
        "program": args.program,
        "weakness": args.weakness,
        "severity_claim": args.severity,
    }

    try:
        with httpx.Client(timeout=httpx.Timeout(180.0, connect=10.0)) as client:
            resp = client.post(f"{base}/api/v1/triage", headers=headers, json=body)
            resp.raise_for_status()
            out: Dict[str, Any] = resp.json()
    except httpx.ConnectError as exc:
        print(
            f"[error] Cannot connect to {base}. Start Boresight first:\n"
            f"  .venv/bin/boresight serve --host 127.0.0.1 --port 8787\n({exc})",
            file=sys.stderr,
        )
        return 1

    if args.as_json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    bounty = out["estimated_bounty_usd"]
    tel = out.get("telemetry") or {}
    rcpt = out.get("receipt") or {}

    print("=" * 78)
    print(f"BORESIGHT PRE-REPORT TRIAGE — {args.program}")
    print("=" * 78)
    print(f"Draft Title:        {args.title}")
    print(f"Predicted Class:    {out['predicted_class']} ({out['predicted_class_name']}) | CWE: {out.get('predicted_cwe') or 'n/a'}")
    print(f"Predicted Severity: {out['predicted_severity']} (claimed: {args.severity})")
    print(f"Duplicate Risk:     {_risk_bar(out['duplicate_risk'])}")
    print(f"Informative Risk:   {_risk_bar(out['informative_risk'])}")
    print(f"Estimated Bounty:   ${bounty['min']:,} – ${bounty['max']:,} (median ${bounty['median']:,})")

    print(f"\nVerdict Summary:\n  {out['verdict_summary']}")

    print("\nASMIE Impact-Strengthening Steps:")
    for i, step in enumerate(out.get("impact_strengthening_steps") or [], 1):
        print(f"  {i}. {step}")

    prof = out.get("program_profile")
    if prof:
        print(f"\nProgram Profile ({prof['program']}):")
        print(f"  Disclosed reports: {prof['total_reports']} | Recorded bounties: ${prof['bounties_usd']:,}")
        closed_str = ", ".join(f"{c['status']}={c['reports']}" for c in prof.get("closed_as", [])[:5])
        print(f"  Closure breakdown: {closed_str}")
        if prof.get("often_rejected"):
            rej = ", ".join(
                f"{r['vuln_class']} ({r['informative_or_na']}/{r['of']})" for r in prof["often_rejected"]
            )
            print(f"  Often closed Informative/N/A: {rej}")

    neighbors = out.get("nearest_neighbors") or []
    print(f"\nNearest Disclosed Neighbors ({len(neighbors)}):")
    for n in neighbors[:5]:
        sim = f"cos={n['semantic_score']:.3f}" if n.get("semantic_score") is not None else f"rrf={n.get('rrf_score', 0):.4f}"
        b = f"${int(n['bounty_usd']):,}" if n.get("bounty_usd") else "n/a"
        print(f"  - #{n['id']} {n['title'][:60]} ({n.get('program') or 'n/a'}, {n.get('severity') or 'n/a'}, bounty={b}, {sim})")

    rejected = out.get("rejected_precedents") or []
    if rejected:
        print(f"\nRejected / Duplicate Precedents ({len(rejected)}):")
        for r in rejected[:4]:
            print(f"  - #{r['id']} [{r.get('status')}] {r['title'][:64]} ({r.get('program') or 'n/a'})")

    print("\n" + "-" * 78)
    print(
        f"ASMIE telemetry: model={tel.get('model')} decode={tel.get('decode_tok_per_sec')} tok/s "
        f"latency={tel.get('latency_ms')} ms"
    )
    print(f"HMAC receipt:    {rcpt.get('receipt_id')} ({str(rcpt.get('receipt_hmac', ''))[:24]}...)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
