"""CLI orchestrator for Boresight offline corpus ingestion (`scripts/boresight_ingest.py`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from ._db import (
    DEFAULT_DB_PATH,
    DEFAULT_LOGOS_DIR,
    DEFAULT_SCHEMA_PATH,
    DEFAULT_SUBDOMAINS_DIR,
    collect_db_stats,
    connect_db,
    verify_db_integrity,
)
from .feeds import ingest_chaos, ingest_cves, ingest_logos, ingest_payloads
from .h1_api import ingest_h1_api
from .h1_csv import ingest_h1_csv
from .h1_details import CHALLENGE_EXIT_CODE, RATE_LIMIT_EXIT_CODE, ingest_h1_details
from .indexer import run_full_index
from .lateral import ALL_LATERAL_SOURCES, ingest_lateral


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=False), flush=True)


def run_phase_a(
    db_path: Path,
    *,
    seed_details: int = 250,
    concurrency: int = 2,
    rate: float = 2.2,
    chaos_max_mb: float = 35.0,
) -> dict[str, Any]:
    """Phase A: Fast seed (15,316 CSV + all supplementary feeds + top 250 full H1 details + index + verify)."""
    report: dict[str, Any] = {}
    print("[phase-a] 1/7 Initializing schema...", flush=True)
    conn = connect_db(db_path, init_schema=True, schema_path=DEFAULT_SCHEMA_PATH)
    conn.close()

    print("[phase-a] 2/7 Importing 15,316 HackerOne CSV rows...", flush=True)
    report["h1_csv"] = ingest_h1_csv(db_path)
    print(f"  -> {report['h1_csv']}", flush=True)

    print(f"[phase-a] 3/7 Fetching top {seed_details} full H1 report JSONs...", flush=True)
    report["h1_details"] = ingest_h1_details(
        db_path,
        max_reports=seed_details,
        concurrency=concurrency,
        rate_per_sec=rate,
        batch_size=25,
        inline_index=False,
        progress_every=50,
    )
    print(f"  -> {report['h1_details']}", flush=True)

    print("[phase-a] 4/7 Running full indexer (weakness_guess, body+summary sections, 18 defense tags, refs)...", flush=True)
    report["index"] = run_full_index(db_path)
    print(f"  -> {report['index']}", flush=True)

    print("[phase-a] 5/7 Ingesting PayloadsAllTheThings...", flush=True)
    report["payloads"] = ingest_payloads(db_path)
    print(f"  -> {report['payloads']}", flush=True)

    print("[phase-a] 6/7 Ingesting sparse 7-dir Nuclei CVEs + CISA KEV + FIRST EPSS...", flush=True)
    report["cves"] = ingest_cves(db_path)
    print(f"  -> {report['cves']}", flush=True)

    print("[phase-a] 7/7 Ingesting Chaos subdomains + local program logos...", flush=True)
    report["chaos"] = ingest_chaos(db_path, subdomains_dir=DEFAULT_SUBDOMAINS_DIR, max_total_mb=chaos_max_mb)
    print(f"  -> chaos: {report['chaos']}", flush=True)
    report["logos"] = ingest_logos(db_path, logos_dir=DEFAULT_LOGOS_DIR, max_logos=500)
    print(f"  -> logos: {report['logos']}", flush=True)

    conn = connect_db(db_path)
    try:
        report["integrity"] = verify_db_integrity(conn)
        report["stats"] = collect_db_stats(conn, db_path, DEFAULT_LOGOS_DIR, DEFAULT_SUBDOMAINS_DIR)
    finally:
        conn.close()
    return report


def run_phase_b(
    db_path: Path,
    *,
    concurrency: int = 3,
    rate: float = 2.4,
    batch_size: int = 40,
    progress_every: int = 500,
) -> dict[str, Any]:
    """Phase B: Full resumable fetch until 100% of all 15,316 H1 rows have detail_at IS NOT NULL."""
    print("[phase-b] Starting full resumable HackerOne backfill (inline indexing enabled)...", flush=True)
    det = ingest_h1_details(
        db_path,
        max_reports=None,
        concurrency=concurrency,
        rate_per_sec=rate,
        batch_size=batch_size,
        inline_index=True,
        max_transient_rounds=4,
        progress_every=progress_every,
    )
    out: dict[str, Any] = {"h1_details": det}
    if det.get("stop_reason") in ("paused_challenge", "paused_rate_limit"):
        return out

    print("[phase-b] Running final full indexer pass (cross-report refs + full consistency)...", flush=True)
    out["index"] = run_full_index(db_path)
    print(f"  -> {out['index']}", flush=True)

    print("[phase-b] Refreshing Chaos handles + any newly discovered program logos...", flush=True)
    out["chaos"] = ingest_chaos(db_path, subdomains_dir=DEFAULT_SUBDOMAINS_DIR, max_total_mb=38.0)
    out["logos"] = ingest_logos(db_path, logos_dir=DEFAULT_LOGOS_DIR, max_logos=500)

    conn = connect_db(db_path)
    try:
        out["integrity"] = verify_db_integrity(conn)
        out["stats"] = collect_db_stats(conn, db_path, DEFAULT_LOGOS_DIR, DEFAULT_SUBDOMAINS_DIR)
    finally:
        conn.close()
    return out


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="boresight_ingest", description="Boresight offline corpus ingestion CLI")
    p.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help=f"SQLite DB path (default: {DEFAULT_DB_PATH})")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="Initialize data/boresight.db from db/schema.sql")

    p_csv = sub.add_parser("h1-csv", help="Import master HackerOne CSV (reddelexc/hackerone-reports)")
    p_csv.add_argument("--source", type=str, default=None, help="Optional local CSV path or URL override")

    p_det = sub.add_parser("h1-details", help="Fetch public HackerOne report JSONs for pending rows")
    p_det.add_argument("--max", dest="max_reports", type=int, default=None, help="Max reports to fetch (default: all pending)")
    p_det.add_argument("--concurrency", type=int, default=2, help="Bounded async worker count (default: 2)")
    p_det.add_argument("--rate", type=float, default=2.2, help="Global max requests/sec (default: 2.2)")
    p_det.add_argument("--gap", dest="gap_ms", type=int, default=None, help="Sequential inter-request delay ms (if concurrency=1)")
    p_det.add_argument("--batch-size", type=int, default=35, help="Reports per SQLite transaction (default: 35)")
    p_det.add_argument("--no-inline-index", action="store_true", help="Disable per-batch inline passage/tag indexing")
    p_det.add_argument("--progress-every", type=int, default=250, help="Print progress every N reports")

    p_api = sub.add_parser("h1-api", help="Optional authenticated HackerOne Hacktivity API delta sync")
    p_api.add_argument("--max", dest="max_reports", type=int, default=1000)
    p_api.add_argument("--page", type=int, default=1)

    p_idx = sub.add_parser("index", help="Run full weakness/passage/defense-tag/ref indexer")
    p_idx.add_argument("--batch-size", type=int, default=400)

    p_pat = sub.add_parser("payloads", help="Ingest PayloadsAllTheThings (MIT)")
    p_pat.add_argument("--source-dir", type=Path, default=None)

    p_cve = sub.add_parser("cves", help="Ingest sparse 7-dir Nuclei CVEs + CISA KEV + FIRST EPSS")
    p_cve.add_argument("--nuclei-dir", type=Path, default=None)

    p_ch = sub.add_parser("chaos", help="Ingest ProjectDiscovery Chaos subdomains")
    p_ch.add_argument("--max", dest="max_programs", type=int, default=250)
    p_ch.add_argument("--max-mb", dest="max_total_mb", type=float, default=38.0)

    p_lg = sub.add_parser("logos", help="Populate local program logos into data/logos/")
    p_lg.add_argument("--max", dest="max_logos", type=int, default=500)

    p_lat = sub.add_parser("lateral", help="Ingest lateral complementary infosec corpora (ATT&CK, CWE, CAPEC, OWASP, GTFOBins, LOLBAS, HackTricks, SigmaHQ, Exploit-DB)")
    p_lat.add_argument(
        "--sources",
        nargs="+",
        default=None,
        choices=list(ALL_LATERAL_SOURCES),
        help="Optional subset of lateral sources to ingest (default: all 10)",
    )

    p_pa = sub.add_parser("phase-a", help="Run full Phase A fast seed (CSV + 250 details + all feeds + index + verify)")
    p_pa.add_argument("--seed-details", type=int, default=250)
    p_pa.add_argument("--concurrency", type=int, default=2)
    p_pa.add_argument("--rate", type=float, default=2.2)

    p_pb = sub.add_parser("phase-b", help="Run Phase B full resumable 15,316-report backfill + final index + verify")
    p_pb.add_argument("--concurrency", type=int, default=3)
    p_pb.add_argument("--rate", type=float, default=2.4)
    p_pb.add_argument("--batch-size", type=int, default=40)
    p_pb.add_argument("--progress-every", type=int, default=500)

    sub.add_parser("status", help="Print DB corpus, feed, disk, and recent fetch_runs stats")
    sub.add_parser("verify", help="Run PRAGMA integrity_check, foreign_key_check, and all 6 FTS5 checks")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    db_path: Path = args.db

    if args.cmd == "init":
        conn = connect_db(db_path, init_schema=True, schema_path=DEFAULT_SCHEMA_PATH)
        conn.close()
        _print_json({"status": "initialized", "db": str(db_path)})
        return 0

    if args.cmd == "h1-csv":
        _print_json(ingest_h1_csv(db_path, source=args.source))
        return 0

    if args.cmd == "h1-details":
        res = ingest_h1_details(
            db_path,
            max_reports=args.max_reports,
            concurrency=args.concurrency,
            rate_per_sec=args.rate,
            gap_ms=args.gap_ms,
            batch_size=args.batch_size,
            inline_index=not args.no_inline_index,
            progress_every=args.progress_every,
        )
        _print_json(res)
        if res.get("stop_reason") == "paused_challenge":
            return CHALLENGE_EXIT_CODE
        if res.get("stop_reason") == "paused_rate_limit":
            return RATE_LIMIT_EXIT_CODE
        return 0

    if args.cmd == "h1-api":
        _print_json(ingest_h1_api(db_path, max_reports=args.max_reports, start_page=args.page))
        return 0

    if args.cmd == "index":
        _print_json(run_full_index(db_path, batch_size=args.batch_size))
        return 0

    if args.cmd == "payloads":
        _print_json(ingest_payloads(db_path, source_dir=args.source_dir))
        return 0

    if args.cmd == "cves":
        _print_json(ingest_cves(db_path, nuclei_dir=args.nuclei_dir))
        return 0

    if args.cmd == "chaos":
        _print_json(
            ingest_chaos(
                db_path,
                subdomains_dir=DEFAULT_SUBDOMAINS_DIR,
                max_programs=args.max_programs,
                max_total_mb=args.max_total_mb,
            )
        )
        return 0

    if args.cmd == "logos":
        _print_json(ingest_logos(db_path, logos_dir=DEFAULT_LOGOS_DIR, max_logos=args.max_logos))
        return 0

    if args.cmd == "lateral":
        res = ingest_lateral(db_path, sources=args.sources)
        _print_json(res)
        if not res.get("integrity", {}).get("ok", True):
            return 2
        return 0

    if args.cmd == "phase-a":
        res = run_phase_a(db_path, seed_details=args.seed_details, concurrency=args.concurrency, rate=args.rate)
        _print_json(res)
        det = res.get("h1_details", {})
        if det.get("stop_reason") == "paused_challenge":
            return CHALLENGE_EXIT_CODE
        if not res.get("integrity", {}).get("ok"):
            return 2
        return 0

    if args.cmd == "phase-b":
        res = run_phase_b(
            db_path,
            concurrency=args.concurrency,
            rate=args.rate,
            batch_size=args.batch_size,
            progress_every=args.progress_every,
        )
        _print_json(res)
        det = res.get("h1_details", {})
        if det.get("stop_reason") == "paused_challenge":
            return CHALLENGE_EXIT_CODE
        if det.get("stop_reason") == "paused_rate_limit":
            return RATE_LIMIT_EXIT_CODE
        if not res.get("integrity", {}).get("ok", True):
            return 2
        return 0

    if args.cmd == "status":
        conn = connect_db(db_path, init_schema=False)
        try:
            _print_json(collect_db_stats(conn, db_path, DEFAULT_LOGOS_DIR, DEFAULT_SUBDOMAINS_DIR))
        finally:
            conn.close()
        return 0

    if args.cmd == "verify":
        conn = connect_db(db_path, init_schema=False)
        try:
            res = verify_db_integrity(conn)
            _print_json(res)
            return 0 if res["ok"] else 2
        finally:
            conn.close()

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
