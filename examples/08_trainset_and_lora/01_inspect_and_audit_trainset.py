#!/usr/bin/env python3
"""08.1 / Inspect & Cryptographically Audit Boresight's 5-Track ML Trainset.

Loads `data/trainset/manifest.json` and performs a complete offline audit:
  1. Verifies SHA-256 checksums, byte sizes, and exact record counts for ALL
     18 files listed in `manifest.json`
  2. Prints per-track & per-split statistics + task/source/kind/reason breakdowns
  3. Displays a compact sample record from each of the 5 tracks:
       - `sft_chat`
       - `tool_use_sft`
       - `embedding_triplets`
       - `cpt_corpus`
       - `dpo_pairs`
  4. Independently verifies ZERO cross-split leakage directly across the JSONL
     files (`report_id`, `cve_id`, `cpt_corpus.id`, triplet `(query, positive)`
     hashes, and `dpo_pairs` prompt hashes) and confirms `manifest.json`'s
     `leakage_audit.passed == true`.

Usage:
  .venv/bin/python examples/08_trainset_and_lora/01_inspect_and_audit_trainset.py
  .venv/bin/python examples/08_trainset_and_lora/01_inspect_and_audit_trainset.py --skip-sha256
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Dict, List, Set, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TRAINSET_DIR = REPO_ROOT / "data" / "trainset"
TRACKS: Tuple[str, ...] = (
    "sft_chat",
    "tool_use_sft",
    "embedding_triplets",
    "cpt_corpus",
    "dpo_pairs",
)
SPLITS: Tuple[str, ...] = ("train", "val", "test")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def trunc(val: Any, limit: int = 110) -> str:
    s = " ".join(str(val).split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def pair_overlaps(split_sets: Dict[str, Set[Any]]) -> int:
    tr, va, te = split_sets["train"], split_sets["val"], split_sets["test"]
    return len(tr & va) + len(tr & te) + len(va & te)


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect and audit Boresight 5-track ML trainset")
    ap.add_argument("--trainset-dir", type=Path, default=DEFAULT_TRAINSET_DIR)
    ap.add_argument("--skip-sha256", action="store_true", help="Skip SHA-256 re-hashing of JSONL files")
    args = ap.parse_args()

    t0 = time.perf_counter()
    tdir = args.trainset_dir.expanduser().resolve()
    manifest_path = tdir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"manifest.json not found under {tdir}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files_spec: Dict[str, Dict[str, Any]] = manifest.get("files") or {}

    print("=== Boresight 5-Track ML Trainset Inspector & Leakage Auditor ===")
    print(f"Trainset dir : {tdir}")
    print(f"Build ID     : {manifest.get('build_id')} | schema={manifest.get('schema')} | seed={manifest.get('seed')}")
    print(f"Split policy : {manifest.get('ratios')} | total_records={manifest.get('total_records'):,}")

    # 1. Verify SHA-256 and byte sizes of all listed files
    errors: List[str] = []
    verified_files = 0
    total_bytes = 0
    t_hash0 = time.perf_counter()
    for fname, meta in sorted(files_spec.items()):
        fpath = tdir / fname
        if not fpath.is_file():
            errors.append(f"Missing file: {fname}")
            continue
        sz = fpath.stat().st_size
        total_bytes += sz
        if sz != int(meta["bytes"]):
            errors.append(f"Size mismatch for {fname}: expected {meta['bytes']}, got {sz}")
            continue
        if not args.skip_sha256:
            got = sha256_file(fpath)
            if got != meta["sha256"]:
                errors.append(f"SHA-256 mismatch for {fname}: expected {meta['sha256']}, got {got}")
                continue
        verified_files += 1
    hash_ms = (time.perf_counter() - t_hash0) * 1000.0
    print(
        f"\n[1/4] Manifest Integrity : {verified_files}/{len(files_spec)} files OK "
        f"({total_bytes / (1024 * 1024):.1f} MiB, {'size-only' if args.skip_sha256 else f'SHA-256 in {hash_ms:.0f} ms'})"
    )

    # 2. Scan all 15 JSONL files -> stats, samples, and independent leakage sets
    stats: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
    samples: Dict[str, Dict[str, Any]] = {}
    track_facets: Dict[str, Counter[str]] = defaultdict(Counter)

    leak_sft_reports: Dict[str, Set[int]] = {sp: set() for sp in SPLITS}
    leak_sft_cves: Dict[str, Set[str]] = {sp: set() for sp in SPLITS}
    leak_tool_reports: Dict[str, Set[int]] = {sp: set() for sp in SPLITS}
    leak_cpt_ids: Dict[str, Set[str]] = {sp: set() for sp in SPLITS}
    leak_triplet_qp: Dict[str, Set[str]] = {sp: set() for sp in SPLITS}
    leak_dpo_prompts: Dict[str, Set[str]] = {sp: set() for sp in SPLITS}

    for track in TRACKS:
        for sp in SPLITS:
            fname = f"{track}_{sp}.jsonl"
            fpath = tdir / fname
            n_rec = 0
            total_chars = 0
            with fpath.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    n_rec += 1
                    total_chars += len(line)
                    if track not in samples and sp == "train":
                        samples[track] = rec
                    if rec.get("split") != sp:
                        errors.append(f"{fname}: record split={rec.get('split')!r} != {sp!r}")

                    if track == "sft_chat":
                        track_facets[track][str(rec.get("task") or "unknown")] += 1
                        if rec.get("report_id") is not None:
                            leak_sft_reports[sp].add(int(rec["report_id"]))
                        if rec.get("cve_id"):
                            leak_sft_cves[sp].add(str(rec["cve_id"]))
                    elif track == "tool_use_sft":
                        track_facets[track][str(rec.get("scenario") or "unknown")] += 1
                        if rec.get("report_id") is not None:
                            leak_tool_reports[sp].add(int(rec["report_id"]))
                    elif track == "embedding_triplets":
                        track_facets[track][str(rec.get("kind") or "unknown")] += 1
                        qp_sig = sha256_text(f"{rec.get('query', '')}\x00{rec.get('positive', '')}")
                        leak_triplet_qp[sp].add(qp_sig)
                    elif track == "cpt_corpus":
                        track_facets[track][str(rec.get("source") or "unknown")] += 1
                        if rec.get("id"):
                            leak_cpt_ids[sp].add(str(rec["id"]))
                    elif track == "dpo_pairs":
                        track_facets[track][str(rec.get("reason") or "unknown")] += 1
                        leak_dpo_prompts[sp].add(sha256_text(str(rec.get("prompt") or "")))

            exp_rec = int(files_spec[fname]["records"])
            if n_rec != exp_rec:
                errors.append(f"Record count mismatch for {fname}: expected {exp_rec}, got {n_rec}")
            stats[track][sp] = {
                "records": n_rec,
                "bytes": fpath.stat().st_size,
                "avg_chars": round(total_chars / max(1, n_rec)),
            }

    print("\n[2/4] Per-Track & Per-Split Statistics:")
    print(f"  {'Track':<20} | {'Train':>7} | {'Val':>6} | {'Test':>6} | {'Total':>7} | {'Size MiB':>8} | {'Avg B/rec':>9}")
    print(f"  {'-' * 20}-+-{'-' * 7}-+-{'-' * 6}-+-{'-' * 6}-+-{'-' * 7}-+-{'-' * 8}-+-{'-' * 9}")
    grand_total = 0
    for track in TRACKS:
        tr = stats[track]["train"]["records"]
        va = stats[track]["val"]["records"]
        te = stats[track]["test"]["records"]
        tot = tr + va + te
        grand_total += tot
        tot_b = sum(stats[track][s]["bytes"] for s in SPLITS)
        avg_b = round(tot_b / max(1, tot))
        print(
            f"  {track:<20} | {tr:>7,} | {va:>6,} | {te:>6,} | {tot:>7,} | {tot_b / (1024 * 1024):>8.2f} | {avg_b:>9,}"
        )
    print(f"  {'TOTAL':<20} | {'':>7} | {'':>6} | {'':>6} | {grand_total:>7,} |")

    print("\n  Track Composition Highlights (top facets across all splits):")
    for track in TRACKS:
        top_items = ", ".join(f"{k}={v:,}" for k, v in track_facets[track].most_common(6))
        print(f"    - {track:<20}: {top_items}")

    # 3. Display sample record from every track
    print("\n[3/4] Sample Records Across All 5 Tracks:")
    for track in TRACKS:
        rec = samples[track]
        print(f"\n  --- {track} (keys={list(rec.keys())}) ---")
        if track in ("sft_chat", "tool_use_sft"):
            msgs = rec["messages"]
            meta_str = ", ".join(f"{k}={rec.get(k)!r}" for k in rec.keys() if k != "messages")
            print(f"    meta     : {meta_str} | turns={len(msgs)}")
            for idx, m in enumerate(msgs[:4]):
                role = m.get("role", "?")
                name_tag = f"({m['name']})" if m.get("name") else ""
                print(f"    turn[{idx}]  : [{role}{name_tag}] {trunc(m.get('content', ''), 105)}")
            if len(msgs) > 4:
                print(f"    ... (+{len(msgs) - 4} more turns; final assistant: {trunc(msgs[-1].get('content', ''), 95)})")
        elif track == "embedding_triplets":
            print(f"    meta     : kind={rec.get('kind')} | class={rec.get('class_id')} | split={rec.get('split')}")
            print(f"    query    : {trunc(rec.get('query'), 105)}")
            print(f"    positive : {trunc(rec.get('positive'), 105)}")
            print(f"    hard_neg : {trunc(rec.get('hard_negative'), 105)}")
        elif track == "cpt_corpus":
            print(f"    meta     : id={rec.get('id')} | source={rec.get('source')} | class={rec.get('class_id')} | char_len={rec.get('char_len')}")
            print(f"    text     : {trunc(rec.get('text'), 115)}")
        elif track == "dpo_pairs":
            print(f"    meta     : reason={rec.get('reason')} | class={rec.get('class_id')} | split={rec.get('split')}")
            print(f"    prompt   : {trunc(rec.get('prompt'), 105)}")
            print(f"    chosen   : {trunc(rec.get('chosen'), 105)}")
            print(f"    rejected : {trunc(rec.get('rejected'), 105)}")

    # 4. Independent Cross-Split Leakage Audit
    leak_checks = {
        "sft_chat report_id cross-split overlap": pair_overlaps(leak_sft_reports),
        "sft_chat cve_id cross-split overlap": pair_overlaps(leak_sft_cves),
        "tool_use_sft report_id cross-split overlap": pair_overlaps(leak_tool_reports),
        "cpt_corpus doc id (h1/tech/cve) overlap": pair_overlaps(leak_cpt_ids),
        "embedding_triplets (query,pos) overlap": pair_overlaps(leak_triplet_qp),
        "dpo_pairs prompt overlap": pair_overlaps(leak_dpo_prompts),
    }
    manifest_leak = manifest.get("leakage_audit") or {}

    print("\n[4/4] Independent Cross-Split Leakage Audit:")
    for label, count in leak_checks.items():
        status = "PASS (0 leaks)" if count == 0 else f"FAIL ({count} leaks!)"
        print(f"  - {label:<44}: {status}")
        if count != 0:
            errors.append(f"Leakage detected: {label} = {count}")

    print(
        f"  - manifest.json leakage_audit.passed         : {manifest_leak.get('passed')} "
        f"(clusters={manifest_leak.get('leaked_clusters')}, orig_edges={manifest_leak.get('leaked_original_report_edges')}, "
        f"prog_titles={manifest_leak.get('leaked_program_titles')}, body_pfx={manifest_leak.get('leaked_body_prefixes')}, "
        f"tech_docs={manifest_leak.get('leaked_technique_docs')})"
    )
    if not manifest_leak.get("passed"):
        errors.append("manifest.json leakage_audit.passed is not True")

    elapsed = time.perf_counter() - t0
    if errors:
        print(f"\n[FAIL] Audit found {len(errors)} error(s) in {elapsed:.2f}s:")
        for e in errors:
            print(f"  * {e}")
        return 1

    print(f"\n[PASS] All {len(files_spec)} files verified, {grand_total:,} records audited, 0 cross-split leaks ({elapsed:.2f}s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
