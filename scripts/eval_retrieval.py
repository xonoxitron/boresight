#!/usr/bin/env python3
"""Reproducible, strictly read-only retrieval quality & SQL latency benchmark harness.

Runs 100% offline (`BORESIGHT_OFFLINE=1`, `readonly=True`) and verifies zero
database mutation across four benchmark suites:
  1. SQL & Cold-Start Latency Suite:
     `get_graph()` cold vs warm, `data_version()` warm, `get_program_dots("Shopify")`
     cold vs warm, and `semantic_map()` cold vs warm.
  2. Exact Security ID Hit@1 Suite (9 canonical IDs):
     `CVE-2024-3400`, `CVE-2021-41773`, `CWE-918`, `T1190`, `T1552.005`,
     `CAPEC-664`, `#341876`, `341876`, `WSTG-INPV-05` in `hybrid_search(scope="all")`
     and `quick_search()`.
  3. Security Acronym Suite (N=12):
     `IMDS`, `IDOR`, `SSTI`, `XXE`, `LFI`, `ATO`, `SQLi`, `RCE`, `SSRF`, `XSS`,
     `CSRF`, `JWT none algorithm` (MRR@10, P@5, P@10, p50 ms across lexical,
     semantic, hybrid).
  4. Held-Out `data/trainset/embedding_triplets_test.jsonl` Evaluation:
     N=100 `scope="all"` + N=100 matched-scope (deterministic `seed=42`) measuring
     MRR@10, Hit@1, Recall@10, p50/p95 ms across lexical, semantic, hybrid.

Usage:
    BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py
    BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py --strict
    BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py --quick
    BORESIGHT_OFFLINE=1 .venv/bin/python scripts/eval_retrieval.py --json-out /tmp/eval.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import re
import sqlite3
import statistics
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# Enforce strict offline boundary before importing boresight.
os.environ["BORESIGHT_OFFLINE"] = "1"

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from boresight import __version__ as BORESIGHT_VERSION  # noqa: E402
from boresight.sdk import BoresightKB  # noqa: E402

DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"
DEFAULT_TRIPLETS = REPO_ROOT / "data" / "trainset" / "embedding_triplets_test.jsonl"

# SLA thresholds enforced under --strict
SLA_EXACT_ID_HIT1 = 1.00
SLA_SCOPE_ALL_MRR10 = 0.88
SLA_DELEAKED_PAIRWISE_ACC = 0.70
SLA_ACRONYM_MRR10 = 0.95
SLA_ACRONYM_P10 = 0.85
SLA_DATA_VERSION_MS = 2.0
SLA_GET_GRAPH_COLD_MS = 2000.0

_CVE_PREFIX_RE = re.compile(r"^(CVE-\d{4}-\d{4,7})\b", re.IGNORECASE)
_TECH_PREFIX_RE = re.compile(r"^\[([^\]]+)\]\s*(.+)$")
_NORM_WS_RE = re.compile(r"\s+")
_SEP_RE = re.compile(r"\s*(?:\u2014|--|\|)\s*|\s+-\s+")


def _norm(text: Optional[str]) -> str:
    return _NORM_WS_RE.sub(" ", (text or "").strip().lower())


def _percentile(values: Sequence[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    if len(s) == 1:
        return float(s[0])
    k = (len(s) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(len(s) - 1, lo + 1)
    frac = k - lo
    return float(s[lo] + (s[hi] - s[lo]) * frac)


def _hit_text_blob(hit: Dict[str, Any]) -> str:
    parts = [
        str(hit.get("id") or ""),
        str(hit.get("report_id") or ""),
        str(hit.get("source") or ""),
        str(hit.get("title") or ""),
        str(hit.get("topic") or ""),
        str(hit.get("path") or ""),
        str(hit.get("heading") or ""),
        str(hit.get("weakness") or ""),
        str(hit.get("vuln_class") or ""),
        str(hit.get("class_id") or ""),
        str(hit.get("cwe_id") or ""),
        str(hit.get("snippet") or ""),
    ]
    return " ".join(parts).lower()


# ---------------------------------------------------------------------------
# 1. Exact Security ID Suite
# ---------------------------------------------------------------------------

def _make_exact_id_cases() -> List[Dict[str, Any]]:
    def _match_cve(cid: str) -> Callable[[Dict[str, Any]], bool]:
        up = cid.upper()
        return lambda r: r.get("scope") == "cves" and str(r.get("id") or "").upper() == up

    def _qs_cve(cid: str) -> Callable[[Dict[str, Any]], bool]:
        up = cid.upper()
        return lambda qs: any(str(c.get("id") or "").upper() == up for c in (qs.get("cves") or []))

    def _match_tech_id(tid: str, expected_src: str) -> Callable[[Dict[str, Any]], bool]:
        low = tid.lower()
        src_low = expected_src.lower()
        return lambda r: (
            r.get("scope") == "techniques"
            and str(r.get("source") or "").lower() == src_low
            and low in _hit_text_blob(r)
        )

    def _qs_tech_id(tid: str) -> Callable[[Dict[str, Any]], bool]:
        low = tid.lower()
        def _check(qs: Dict[str, Any]) -> bool:
            for key in ("techniques", "payload_topics", "classes"):
                for item in (qs.get(key) or []):
                    blob = " ".join(str(v) for v in item.values() if v is not None).lower()
                    if low in blob:
                        return True
            return False
        return _check

    def _match_report_id(rid: int) -> Callable[[Dict[str, Any]], bool]:
        return lambda r: (
            r.get("scope") in ("reports", "sections")
            and int(r.get("report_id") or (r.get("id") if r.get("scope") == "reports" else 0) or 0) == rid
        )

    def _qs_report_id(rid: int) -> Callable[[Dict[str, Any]], bool]:
        return lambda qs: any(int(r.get("id") or 0) == rid for r in (qs.get("reports") or []))

    def _match_wstg_inpv_05(r: Dict[str, Any]) -> bool:
        if r.get("scope") != "techniques":
            return False
        if str(r.get("source") or "").lower() != "owasp-wstg":
            return False
        blob = _hit_text_blob(r)
        if "wstg-inpv-05" in blob:
            return True
        title_path = f"{r.get('title') or ''} {r.get('path') or ''}".lower()
        return "sql injection" in title_path

    def _qs_wstg_inpv_05(qs: Dict[str, Any]) -> bool:
        for key in ("techniques", "payload_topics"):
            for item in (qs.get(key) or []):
                blob = " ".join(str(v) for v in item.values() if v is not None).lower()
                if "wstg-inpv-05" in blob:
                    return True
                if ("owasp-wstg" in blob or "wstg / injection" in blob) and "sql injection" in blob:
                    return True
        return False

    return [
        {"query": "CVE-2024-3400", "kind": "cve", "match": _match_cve("CVE-2024-3400"), "qs_match": _qs_cve("CVE-2024-3400")},
        {"query": "CVE-2021-41773", "kind": "cve", "match": _match_cve("CVE-2021-41773"), "qs_match": _qs_cve("CVE-2021-41773")},
        {"query": "CWE-918", "kind": "cwe", "match": _match_tech_id("CWE-918", "MITRE-CWE"), "qs_match": _qs_tech_id("CWE-918")},
        {"query": "T1190", "kind": "attack", "match": _match_tech_id("T1190", "MITRE-ATTACK"), "qs_match": _qs_tech_id("T1190")},
        {"query": "T1552.005", "kind": "attack", "match": _match_tech_id("T1552.005", "MITRE-ATTACK"), "qs_match": _qs_tech_id("T1552.005")},
        {"query": "CAPEC-664", "kind": "capec", "match": _match_tech_id("CAPEC-664", "MITRE-CAPEC"), "qs_match": _qs_tech_id("CAPEC-664")},
        {"query": "#341876", "kind": "report_hash", "match": _match_report_id(341876), "qs_match": _qs_report_id(341876)},
        {"query": "341876", "kind": "report_num", "match": _match_report_id(341876), "qs_match": _qs_report_id(341876)},
        {"query": "WSTG-INPV-05", "kind": "wstg", "match": _match_wstg_inpv_05, "qs_match": _qs_wstg_inpv_05},
    ]


def eval_exact_ids(
    kb: BoresightKB,
    cases: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    active_cases = list(cases) if cases is not None else _make_exact_id_cases()
    rows: List[Dict[str, Any]] = []
    hybrid_hit1 = 0
    lexical_hit1 = 0
    qs_hits = 0

    for case in active_cases:
        q = case["query"]
        matcher = case["match"]
        qs_matcher = case["qs_match"]

        t0 = time.perf_counter()
        h_res = kb.hybrid_search(q, scope="all", mode="hybrid", limit=10)
        h_ms = (time.perf_counter() - t0) * 1000.0
        h_rank = next((i + 1 for i, r in enumerate(h_res["results"]) if matcher(r)), None)

        t1 = time.perf_counter()
        l_res = kb.hybrid_search(q, scope="all", mode="lexical", limit=10)
        l_ms = (time.perf_counter() - t1) * 1000.0
        l_rank = next((i + 1 for i, r in enumerate(l_res["results"]) if matcher(r)), None)

        t2 = time.perf_counter()
        qs = kb.db.quick_search(q, limit=8)
        qs_ms = (time.perf_counter() - t2) * 1000.0
        qs_ok = bool(qs_matcher(qs))

        if h_rank == 1:
            hybrid_hit1 += 1
        if l_rank == 1:
            lexical_hit1 += 1
        if qs_ok:
            qs_hits += 1

        top1 = h_res["results"][0] if h_res["results"] else None
        top1_desc = (
            f"{top1.get('scope')}:{top1.get('id')} {(top1.get('title') or '')[:42]}"
            if top1
            else "(no results)"
        )
        qs_counts = {k: len(v) for k, v in qs.items() if isinstance(v, list) and v}

        rows.append(
            {
                "query": q,
                "kind": case["kind"],
                "hybrid_rank": h_rank,
                "hybrid_ms": round(h_ms, 2),
                "lexical_rank": l_rank,
                "lexical_ms": round(l_ms, 2),
                "quick_search_hit": qs_ok,
                "quick_search_ms": round(qs_ms, 2),
                "quick_search_counts": qs_counts,
                "hybrid_top1": top1_desc,
            }
        )

    total = len(active_cases)
    return {
        "total": total,
        "hybrid_hit1": hybrid_hit1,
        "hybrid_hit1_rate": round(hybrid_hit1 / total, 4) if total else 0.0,
        "lexical_hit1": lexical_hit1,
        "lexical_hit1_rate": round(lexical_hit1 / total, 4) if total else 0.0,
        "quick_search_hits": qs_hits,
        "quick_search_rate": round(qs_hits / total, 4) if total else 0.0,
        "hybrid_p50_ms": round(_percentile([r["hybrid_ms"] for r in rows], 50), 2),
        "cases": rows,
    }


# ---------------------------------------------------------------------------
# 2. Security Acronym Suite (N=12)
# ---------------------------------------------------------------------------

ACRONYM_SUITE: List[Tuple[str, Tuple[str, ...], Tuple[str, ...]]] = [
    ("IMDS", ("imds", "169.254.169.254", "metadata", "ec2", "instance metadata", "cloud metadata"), ()),
    ("IDOR", ("idor", "insecure direct object", "direct object reference", "broken access", "unauthorized access", "bola"), ("AUTHZ",)),
    ("SSTI", ("ssti", "template injection", "jinja", "twig", "freemarker", "velocity", "mako", "erb"), ()),
    ("XXE", ("xxe", "xml external entity", "external entity", "doctype", "xml injection", "cwe-611"), ()),
    ("LFI", ("lfi", "local file inclusion", "path traversal", "directory traversal", "file inclusion", "arbitrary file read", "cwe-22"), ("TRAV",)),
    ("ATO", ("account takeover", "ato", "takeover", "session hijack", "password reset", "hijack"), ()),
    ("SQLi", ("sqli", "sql injection", "cwe-89", "union select", "blind sql"), ("SQLI",)),
    ("RCE", ("rce", "remote code execution", "command injection", "code execution", "os command", "arbitrary code", "cwe-78", "cwe-94"), ("RCE",)),
    ("SSRF", ("ssrf", "server-side request forgery", "server side request forgery", "cwe-918", "169.254.169.254"), ("SSRF",)),
    ("XSS", ("xss", "cross-site scripting", "cross site scripting", "cwe-79", "dom xss", "stored xss", "reflected xss"), ("XSS",)),
    ("CSRF", ("csrf", "cross-site request forgery", "cross site request forgery", "xsrf", "cwe-352"), ("CSRF",)),
    ("JWT none algorithm", ("jwt", "json web token", "alg: none", "none algorithm", "jwk", "jws", "token signature"), ()),
]


def _full_doc_blob(kb: BoresightKB, hit: Dict[str, Any]) -> str:
    """Read-only full-text lookup for relevance judging when a 220-char snippet truncates before keywords."""
    sc = str(hit.get("scope") or "")
    hid = hit.get("id")
    if hid is None:
        return ""
    try:
        if sc == "reports":
            row = kb.db.fetchone("SELECT summary, body FROM reports WHERE id = ?", (int(hid),))
            if row:
                return f"{row['summary'] or ''} {row['body'] or ''}".lower()
        elif sc == "sections":
            row = kb.db.fetchone("SELECT text FROM sections WHERE id = ?", (int(hid),))
            if row:
                return str(row["text"] or "").lower()
        elif sc == "techniques":
            row = kb.db.fetchone("SELECT text FROM techniques WHERE id = ?", (int(hid),))
            if row:
                return str(row["text"] or "").lower()
        elif sc == "cves":
            row = kb.db.fetchone("SELECT description, impact FROM cves WHERE id = ?", (str(hid),))
            if row:
                return f"{row['description'] or ''} {row['impact'] or ''}".lower()
    except Exception:
        return ""
    return ""


def _blob_has_keyword(blob: str, keywords: Tuple[str, ...]) -> bool:
    for kw in keywords:
        if len(kw) <= 3 and kw.isalpha():
            if re.search(rf"\b{re.escape(kw)}\b", blob):
                return True
        elif kw in blob:
            return True
    return False


def _acronym_hit_relevant(
    hit: Dict[str, Any],
    keywords: Tuple[str, ...],
    class_ids: Tuple[str, ...],
    kb: Optional[BoresightKB] = None,
) -> bool:
    cid = str(hit.get("class_id") or "").upper()
    if cid and cid in class_ids:
        return True
    if _blob_has_keyword(_hit_text_blob(hit), keywords):
        return True
    if kb is not None:
        full_blob = _full_doc_blob(kb, hit)
        if full_blob and _blob_has_keyword(full_blob, keywords):
            return True
    return False


def eval_acronyms(kb: BoresightKB) -> Dict[str, Any]:
    modes = ("lexical", "semantic", "hybrid")
    by_mode: Dict[str, Dict[str, Any]] = {}
    per_query: Dict[str, Dict[str, Any]] = {q: {} for q, _, _ in ACRONYM_SUITE}

    for mode in modes:
        rrs: List[float] = []
        p5s: List[float] = []
        p10s: List[float] = []
        lat_ms: List[float] = []

        for q, kws, cids in ACRONYM_SUITE:
            t0 = time.perf_counter()
            res = kb.hybrid_search(q, scope="all", mode=mode, limit=10)
            dt = (time.perf_counter() - t0) * 1000.0
            hits = res["results"]

            flags = [_acronym_hit_relevant(h, kws, cids, kb=kb) for h in hits]
            first_rel = next((i + 1 for i, ok in enumerate(flags) if ok), None)
            rr = (1.0 / first_rel) if first_rel else 0.0
            p5 = sum(flags[:5]) / 5.0
            p10 = sum(flags[:10]) / 10.0

            rrs.append(rr)
            p5s.append(p5)
            p10s.append(p10)
            lat_ms.append(dt)
            per_query[q][mode] = {
                "first_rank": first_rel,
                "p5": round(p5, 3),
                "p10": round(p10, 3),
                "ms": round(dt, 2),
            }

        by_mode[mode] = {
            "mrr_at_10": round(statistics.mean(rrs), 4),
            "p_at_5": round(statistics.mean(p5s), 4),
            "p_at_10": round(statistics.mean(p10s), 4),
            "p50_ms": round(_percentile(lat_ms, 50), 2),
            "p95_ms": round(_percentile(lat_ms, 95), 2),
        }

    return {"n": len(ACRONYM_SUITE), "modes": by_mode, "per_query": per_query}


# ---------------------------------------------------------------------------
# 3. Held-Out Triplets Evaluation (embedding_triplets_test.jsonl)
# ---------------------------------------------------------------------------

def _triplet_matched_scope(kind: str) -> str:
    if kind == "cve_product_to_advisory":
        return "cves"
    if kind in ("cross_domain_lateral", "class_to_technique"):
        return "techniques"
    return "reports"


def _sample_triplets(path: Path, n: int, seed: int) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    if not rows:
        return []
    if n >= len(rows):
        return rows

    rng = random.Random(seed)
    by_kind: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in rows:
        by_kind[str(row.get("kind") or "unknown")].append(row)

    # Stratified proportional sampling so every kind is deterministically represented.
    total = len(rows)
    selected: List[Dict[str, Any]] = []
    remainders: List[Tuple[float, str, List[Dict[str, Any]]]] = []
    used_per_kind: Dict[str, int] = {}

    for kind in sorted(by_kind.keys()):
        bucket = list(by_kind[kind])
        rng.shuffle(bucket)
        exact = (len(bucket) / total) * n
        take = min(len(bucket), max(1, int(exact)))
        selected.extend(bucket[:take])
        used_per_kind[kind] = take
        remainders.append((exact - int(exact), kind, bucket[take:]))

    # Adjust to hit exact target size n.
    if len(selected) < n:
        remainders.sort(key=lambda x: (-x[0], x[1]))
        for _, _, leftover in remainders:
            for item in leftover:
                if len(selected) >= n:
                    break
                selected.append(item)
            if len(selected) >= n:
                break
    elif len(selected) > n:
        rng.shuffle(selected)
        selected = selected[:n]

    rng.shuffle(selected)
    return selected


def _make_triplet_matcher(triplet: Dict[str, Any]) -> Callable[[Dict[str, Any]], bool]:
    kind = str(triplet.get("kind") or "")
    pos = str(triplet.get("positive") or "")
    pos_lines = [ln.strip() for ln in pos.splitlines() if ln.strip()]
    first_line = pos_lines[0] if pos_lines else ""
    first_norm = _norm(first_line)
    pos_norm = _norm(pos)
    body_frag = _norm(" ".join(pos_lines[1:3]))[:90] if len(pos_lines) > 1 else ""

    if kind == "cve_product_to_advisory":
        m = _CVE_PREFIX_RE.match(first_line)
        target_cve = m.group(1).upper() if m else ""
        def _match_cve(hit: Dict[str, Any]) -> bool:
            if hit.get("scope") != "cves":
                return False
            if target_cve and str(hit.get("id") or "").upper() == target_cve:
                return True
            ht = _norm(hit.get("title"))
            return bool(ht and ht in first_norm)
        return _match_cve

    if kind in ("cross_domain_lateral", "class_to_technique"):
        src_expected = str(triplet.get("source") or "").strip().lower()
        rest = first_line
        m = _TECH_PREFIX_RE.match(first_line)
        if m:
            if not src_expected:
                src_expected = m.group(1).strip().lower()
            rest = m.group(2).strip()
        parts = _SEP_RE.split(rest, maxsplit=1)
        all_parts = _SEP_RE.split(rest)
        topic_expected = _norm(parts[0]) if parts else ""
        path_expected = _norm(parts[1]) if len(parts) > 1 else _norm(rest)
        tail_expected = _norm(all_parts[-1]) if len(all_parts) > 2 else ""

        def _match_tech(hit: Dict[str, Any]) -> bool:
            if hit.get("scope") != "techniques":
                return False
            h_src = str(hit.get("source") or "").strip().lower()
            if src_expected and h_src and h_src != src_expected:
                return False
            h_title = _norm(hit.get("title"))
            h_path = _norm(hit.get("path"))
            h_snip = _norm(hit.get("snippet"))
            if path_expected and (
                path_expected == h_path
                or (len(path_expected) >= 6 and (path_expected in h_path or path_expected in h_title))
            ):
                return True
            if tail_expected and (
                tail_expected == h_path
                or (len(tail_expected) >= 6 and tail_expected in h_path)
            ):
                return True
            if topic_expected and topic_expected in h_title:
                if body_frag and len(body_frag) >= 24 and body_frag[:40] in h_snip:
                    return True
                if h_snip and len(h_snip) >= 32 and h_snip[:48] in pos_norm:
                    return True
            return False
        return _match_tech

    # report_title_to_passage / bypass_query_to_passage
    def _match_report(hit: Dict[str, Any]) -> bool:
        if hit.get("scope") not in ("reports", "sections"):
            return False
        h_title = _norm(hit.get("title"))
        if first_norm and h_title:
            if h_title == first_norm:
                return True
            if len(first_norm) >= 16 and (first_norm in h_title or h_title in first_norm):
                return True
        h_snip = _norm(hit.get("snippet"))
        if body_frag and len(body_frag) >= 32 and body_frag[:50] in h_snip:
            return True
        if h_snip and len(h_snip) >= 48 and h_snip[:60] in pos_norm:
            return True
        return False

    return _match_report


def eval_triplet_pairwise(kb: BoresightKB, triplets: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Evaluate zero-leak dense cosine discrimination `sim(query, positive) > sim(query, hard_negative)`."""
    emb = kb.search_engine.embedder
    if not triplets or not emb.available:
        return {"skipped": True, "n": len(triplets)}
    import numpy as np

    qs = [str(t.get("query") or "") for t in triplets]
    ps = [str(t.get("positive") or "") for t in triplets]
    ns = [str(t.get("hard_negative") or "") for t in triplets]
    t0 = time.perf_counter()
    qv = emb.encode(qs, is_query=True)
    pv = emb.encode(ps, is_query=False)
    nv = emb.encode(ns, is_query=False)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    pos_sim = np.sum(qv * pv, axis=1)
    neg_sim = np.sum(qv * nv, axis=1)
    margins = pos_sim - neg_sim
    acc = float(np.mean(pos_sim > neg_sim))
    return {
        "skipped": False,
        "n": len(triplets),
        "pairwise_accuracy": round(acc, 4),
        "mean_pos_sim": round(float(np.mean(pos_sim)), 4),
        "mean_neg_sim": round(float(np.mean(neg_sim)), 4),
        "mean_margin": round(float(np.mean(margins)), 4),
        "elapsed_ms": round(dt_ms, 2),
    }


def eval_triplets(
    kb: BoresightKB,
    triplets: Sequence[Dict[str, Any]],
    *,
    matched_scope: bool,
) -> Dict[str, Any]:
    modes = ("lexical", "semantic", "hybrid")
    out_modes: Dict[str, Any] = {}
    matchers = [_make_triplet_matcher(t) for t in triplets]

    for mode in modes:
        rrs: List[float] = []
        hit1 = 0
        rec10 = 0
        lat_ms: List[float] = []
        by_kind_rr: Dict[str, List[float]] = defaultdict(list)

        for triplet, matcher in zip(triplets, matchers):
            q = str(triplet.get("query") or "")
            kind = str(triplet.get("kind") or "unknown")
            sc = _triplet_matched_scope(kind) if matched_scope else "all"

            t0 = time.perf_counter()
            res = kb.hybrid_search(q, scope=sc, mode=mode, limit=10)
            dt = (time.perf_counter() - t0) * 1000.0
            hits = res["results"]

            rank = next((i + 1 for i, h in enumerate(hits) if matcher(h)), None)
            rr = (1.0 / rank) if rank is not None else 0.0
            rrs.append(rr)
            by_kind_rr[kind].append(rr)
            if rank == 1:
                hit1 += 1
            if rank is not None:
                rec10 += 1
            lat_ms.append(dt)

        n = len(triplets)
        out_modes[mode] = {
            "mrr_at_10": round(statistics.mean(rrs), 4) if n else 0.0,
            "hit_at_1": round(hit1 / n, 4) if n else 0.0,
            "recall_at_10": round(rec10 / n, 4) if n else 0.0,
            "p50_ms": round(_percentile(lat_ms, 50), 2),
            "p95_ms": round(_percentile(lat_ms, 95), 2),
            "by_kind_mrr10": {
                k: round(statistics.mean(v), 4) for k, v in sorted(by_kind_rr.items())
            },
        }

    return {
        "n": len(triplets),
        "scope_mode": "matched" if matched_scope else "all",
        "modes": out_modes,
    }


# ---------------------------------------------------------------------------
# 4. SQL & Cold-Start Latency Suite
# ---------------------------------------------------------------------------

def eval_sql_and_cold_start(db_path: Path, *, warm_iters: int = 5) -> Dict[str, Any]:
    """Run on a fresh readonly BoresightKB instance so cold calls are truly uncached."""
    with BoresightKB(db_path, readonly=True) as kb:
        # 1. get_graph() cold vs warm
        t0 = time.perf_counter()
        g = kb.db.get_graph()
        graph_cold_ms = (time.perf_counter() - t0) * 1000.0

        graph_warm: List[float] = []
        for _ in range(warm_iters):
            t = time.perf_counter()
            kb.db.get_graph()
            graph_warm.append((time.perf_counter() - t) * 1000.0)

        # 2. data_version() warm
        dv_times: List[float] = []
        dv_val = ""
        for _ in range(max(warm_iters * 4, 20)):
            t = time.perf_counter()
            dv_val = kb.db.data_version()
            dv_times.append((time.perf_counter() - t) * 1000.0)

        # 3. get_program_dots("Shopify") cold vs warm
        t0 = time.perf_counter()
        dots = kb.db.get_program_dots("Shopify")
        dots_cold_ms = (time.perf_counter() - t0) * 1000.0

        dots_warm: List[float] = []
        for _ in range(warm_iters):
            t = time.perf_counter()
            kb.db.get_program_dots("Shopify")
            dots_warm.append((time.perf_counter() - t) * 1000.0)

        # 4. semantic_map() cold vs warm
        t0 = time.perf_counter()
        smap = kb.semantic_map()
        smap_cold_ms = (time.perf_counter() - t0) * 1000.0

        smap_warm: List[float] = []
        for _ in range(warm_iters):
            t = time.perf_counter()
            kb.semantic_map()
            smap_warm.append((time.perf_counter() - t) * 1000.0)

    return {
        "get_graph_cold_ms": round(graph_cold_ms, 2),
        "get_graph_warm_p50_ms": round(_percentile(graph_warm, 50), 3),
        "graph_reports": int(g.get("total") or 0),
        "graph_links": len(g.get("links") or []),
        "data_version_value": dv_val,
        "data_version_warm_p50_ms": round(_percentile(dv_times, 50), 3),
        "data_version_warm_mean_ms": round(statistics.mean(dv_times), 3),
        "program_dots_shopify_cold_ms": round(dots_cold_ms, 2),
        "program_dots_shopify_warm_p50_ms": round(_percentile(dots_warm, 50), 3),
        "program_dots_shopify_weaknesses": len(dots),
        "semantic_map_cold_ms": round(smap_cold_ms, 2),
        "semantic_map_warm_p50_ms": round(_percentile(smap_warm, 50), 3),
        "semantic_map_points": len(smap.get("points") or []),
    }


# ---------------------------------------------------------------------------
# 5. Deterministic CI Golden Fixture Loader & Evaluator (`--fixture`)
# ---------------------------------------------------------------------------


def _build_fixture_db(fixture: Dict[str, Any], db_path: Path) -> Dict[str, Any]:
    """Materialize a golden retrieval JSON fixture into a temporary SQLite DB."""
    schema_sql = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    corpus = fixture.get("corpus") or {}
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sql)

        reports = corpus.get("reports") or []
        for r in reports:
            conn.execute(
                """
                INSERT INTO reports(
                    id, title, program, program_name, severity, substate, bounty, votes,
                    weakness, cwe_id, cve_ids, disclosed_at, summary, body
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(r["id"]),
                    str(r["title"]),
                    r.get("program"),
                    r.get("program_name"),
                    r.get("severity"),
                    r.get("substate") or "resolved",
                    float(r["bounty"]) if r.get("bounty") is not None else None,
                    int(r.get("votes") or 0),
                    r.get("weakness"),
                    r.get("cwe_id"),
                    r.get("cve_ids") or "[]",
                    r.get("disclosed_at"),
                    r.get("summary"),
                    r.get("body"),
                ),
            )

        sections = corpus.get("sections") or []
        for s in sections:
            conn.execute(
                "INSERT INTO sections(report_id, seq, origin, heading, text) VALUES (?, ?, ?, ?, ?)",
                (
                    int(s["report_id"]),
                    int(s.get("seq") or 0),
                    str(s.get("origin") or "body"),
                    s.get("heading"),
                    str(s["text"]),
                ),
            )

        techniques = corpus.get("techniques") or []
        for t in techniques:
            src_key = f"{t['source']}:{t['topic']}:{t['path']}"
            conn.execute(
                """
                INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(t["source"]),
                    str(t["topic"]),
                    t.get("class_id"),
                    str(t["path"]),
                    str(t["text"]),
                    str(t.get("url") or "https://example.invalid"),
                    src_key,
                ),
            )

        cves = corpus.get("cves") or []
        for c in cves:
            conn.execute(
                """
                INSERT INTO cves(
                    id, name, severity, description, vendor, product, cvss, cwe, tags,
                    kev, epss, epss_pct, template_path, template
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(c["id"]),
                    c.get("name"),
                    c.get("severity"),
                    c.get("description"),
                    c.get("vendor"),
                    c.get("product"),
                    float(c["cvss"]) if c.get("cvss") is not None else None,
                    c.get("cwe"),
                    c.get("tags"),
                    int(c.get("kev") or 0),
                    float(c["epss"]) if c.get("epss") is not None else None,
                    float(c["epss_pct"]) if c.get("epss_pct") is not None else None,
                    c.get("template_path"),
                    c.get("template"),
                ),
            )

        links = corpus.get("entity_links") or []
        for lk in links:
            conn.execute(
                """
                INSERT OR IGNORE INTO entity_links(src_type, src_id, rel, dst_type, dst_id, weight, source)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(lk["src_type"]),
                    str(lk["src_id"]),
                    str(lk["rel"]),
                    str(lk["dst_type"]),
                    str(lk["dst_id"]),
                    float(lk.get("weight") or 1.0),
                    str(lk.get("source") or "fixture"),
                ),
            )

        # If the local offline ONNX embedder is present, compute genuine Int8 embeddings for all fixture docs.
        embedded_counts = {"reports": 0, "sections": 0, "techniques": 0, "cves": 0}
        embedded_model: Optional[str] = None
        try:
            from boresight.config import BoresightSettings
            from boresight.engine.embeddings import OnnxEmbedder, quantize_int8

            cfg = BoresightSettings.from_env(db_path=db_path)
            emb = OnnxEmbedder(cfg.embedder_dir, threads=min(4, cfg.threads))
            if emb.available:
                embedded_model = emb.model_id
                conn.execute(
                    """
                    INSERT INTO embedding_meta(model_id, backend, dim, dtype, pooling, normalize, is_default)
                    VALUES (?, 'onnxruntime', ?, 'int8', ?, 1, 1)
                    """,
                    (emb.model_id, emb.dim, emb.pooling),
                )
                rep_rows = conn.execute(
                    "SELECT id, title, program_name, weakness, summary, body FROM reports ORDER BY id"
                ).fetchall()
                if rep_rows:
                    rep_texts = [
                        f"{r[1] or ''}\n{r[2] or ''} {r[3] or ''}\n{(r[4] or '')[:400]}\n{(r[5] or '')[:1200]}"
                        for r in rep_rows
                    ]
                    rep_vecs = emb.encode(rep_texts, is_query=False)
                    for row, txt, vec in zip(rep_rows, rep_texts, rep_vecs):
                        blob, sc, nrm = quantize_int8(vec)
                        ch = hashlib.sha256(txt.encode("utf-8")).hexdigest()
                        conn.execute(
                            "INSERT INTO report_embeddings(report_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?)",
                            (int(row[0]), emb.model_id, emb.dim, blob, sc, nrm, ch),
                        )
                    embedded_counts["reports"] = len(rep_rows)

                sec_rows = conn.execute(
                    "SELECT id, report_id, heading, text FROM sections ORDER BY id"
                ).fetchall()
                if sec_rows:
                    sec_texts = [f"{r[2] or ''}\n{r[3] or ''}" for r in sec_rows]
                    sec_vecs = emb.encode(sec_texts, is_query=False)
                    for row, txt, vec in zip(sec_rows, sec_texts, sec_vecs):
                        blob, sc, nrm = quantize_int8(vec)
                        ch = hashlib.sha256(txt.encode("utf-8")).hexdigest()
                        conn.execute(
                            "INSERT INTO section_embeddings(section_id, report_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, ?, 'int8', ?, ?, ?, ?)",
                            (int(row[0]), int(row[1]), emb.model_id, emb.dim, blob, sc, nrm, ch),
                        )
                    embedded_counts["sections"] = len(sec_rows)

                tech_rows = conn.execute(
                    "SELECT id, source, topic, path, text FROM techniques ORDER BY id"
                ).fetchall()
                if tech_rows:
                    tech_texts = [f"{r[1]} {r[2]} {r[3]}\n{(r[4] or '')[:1200]}" for r in tech_rows]
                    tech_vecs = emb.encode(tech_texts, is_query=False)
                    for row, txt, vec in zip(tech_rows, tech_texts, tech_vecs):
                        blob, sc, nrm = quantize_int8(vec)
                        ch = hashlib.sha256(txt.encode("utf-8")).hexdigest()
                        conn.execute(
                            "INSERT INTO technique_embeddings(technique_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?)",
                            (int(row[0]), emb.model_id, emb.dim, blob, sc, nrm, ch),
                        )
                    embedded_counts["techniques"] = len(tech_rows)

                cve_rows = conn.execute(
                    "SELECT id, name, vendor, product, tags, description FROM cves ORDER BY id"
                ).fetchall()
                if cve_rows:
                    cve_texts = [
                        f"{r[0]} {r[1] or ''} {r[2] or ''} {r[3] or ''} {r[4] or ''}\n{(r[5] or '')[:1000]}"
                        for r in cve_rows
                    ]
                    cve_vecs = emb.encode(cve_texts, is_query=False)
                    for row, txt, vec in zip(cve_rows, cve_texts, cve_vecs):
                        blob, sc, nrm = quantize_int8(vec)
                        ch = hashlib.sha256(txt.encode("utf-8")).hexdigest()
                        conn.execute(
                            "INSERT INTO cve_embeddings(cve_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, 'int8', ?, ?, ?, ?)",
                            (str(row[0]), emb.model_id, emb.dim, blob, sc, nrm, ch),
                        )
                    embedded_counts["cves"] = len(cve_rows)
        except Exception:
            embedded_model = None

        conn.execute(
            "INSERT INTO meta(k, v) VALUES ('data_at', '2026-01-01T00:00:00Z') "
            "ON CONFLICT(k) DO UPDATE SET v = excluded.v"
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "reports": len(reports),
        "sections": len(sections),
        "techniques": len(techniques),
        "cves": len(cves),
        "embedded_model": embedded_model,
        "embedded_counts": embedded_counts,
    }


def _make_fixture_exact_id_cases(fixture: Dict[str, Any]) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    for item in fixture.get("exact_ids") or []:
        q = str(item["query"])
        kind = str(item.get("kind") or "id")
        exp_scope = str(item.get("expected_scope") or "")
        exp_id = item.get("expected_id")
        exp_src = str(item.get("expected_source") or "").lower()
        exp_needle = str(item.get("expected_needle") or "").lower()

        def _build_matchers(
            _scope: str = exp_scope,
            _id: Any = exp_id,
            _src: str = exp_src,
            _needle: str = exp_needle,
        ) -> Tuple[Callable[[Dict[str, Any]], bool], Callable[[Dict[str, Any]], bool]]:
            if _scope == "cves":
                up = str(_id).upper()
                return (
                    lambda r: r.get("scope") == "cves" and str(r.get("id") or "").upper() == up,
                    lambda qs: any(str(c.get("id") or "").upper() == up for c in (qs.get("cves") or [])),
                )
            if _scope == "reports":
                rid = int(_id)
                return (
                    lambda r: (
                        r.get("scope") in ("reports", "sections")
                        and int(r.get("report_id") or (r.get("id") if r.get("scope") == "reports" else 0) or 0) == rid
                    ),
                    lambda qs: any(int(r.get("id") or 0) == rid for r in (qs.get("reports") or [])),
                )

            def _tech_match(r: Dict[str, Any]) -> bool:
                if r.get("scope") != "techniques":
                    return False
                if _src and str(r.get("source") or "").lower() != _src:
                    return False
                return (not _needle) or (_needle in _hit_text_blob(r))

            def _qs_tech_match(qs: Dict[str, Any]) -> bool:
                for key in ("techniques", "payload_topics", "classes"):
                    for entry in (qs.get(key) or []):
                        blob = " ".join(str(v) for v in entry.values() if v is not None).lower()
                        if _needle and _needle in blob:
                            return True
                return False

            return _tech_match, _qs_tech_match

        m_fn, qs_fn = _build_matchers()
        cases.append({"query": q, "kind": kind, "match": m_fn, "qs_match": qs_fn})
    return cases


def _labeled_pair_matches(hit: Dict[str, Any], expected_list: Sequence[Dict[str, Any]]) -> bool:
    h_scope = str(hit.get("scope") or "")
    h_blob = _hit_text_blob(hit)
    for exp in expected_list:
        e_scope = str(exp.get("scope") or "")
        if e_scope and h_scope != e_scope:
            continue
        if "id" in exp and exp["id"] is not None:
            if str(hit.get("id") or "").upper() == str(exp["id"]).upper():
                return True
            continue
        if "report_id" in exp and exp["report_id"] is not None:
            rid = hit.get("report_id") if hit.get("report_id") is not None else hit.get("id")
            if rid is not None and str(rid) == str(exp["report_id"]):
                return True
            continue
        src_ok = (not exp.get("source")) or (str(hit.get("source") or "").lower() == str(exp["source"]).lower())
        needle = str(exp.get("needle") or "").lower()
        if src_ok and (not needle or needle in h_blob):
            return True
    return False


def eval_labeled_pairs(kb: BoresightKB, pairs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    modes = ("lexical", "semantic", "hybrid")
    out_modes: Dict[str, Any] = {}
    per_case: List[Dict[str, Any]] = []

    for mode in modes:
        rrs: List[float] = []
        hit1 = 0
        hit5 = 0
        rec10 = 0
        lat_ms: List[float] = []

        for pair in pairs:
            q = str(pair["query"])
            sc = str(pair.get("scope") or "all")
            expected = pair.get("expected") or []
            t0 = time.perf_counter()
            res = kb.hybrid_search(q, scope=sc, mode=mode, limit=10)
            dt = (time.perf_counter() - t0) * 1000.0
            hits = res["results"]
            rank = next((i + 1 for i, h in enumerate(hits) if _labeled_pair_matches(h, expected)), None)
            rr = (1.0 / rank) if rank is not None else 0.0
            rrs.append(rr)
            if rank == 1:
                hit1 += 1
            if rank is not None and rank <= 5:
                hit5 += 1
            if rank is not None:
                rec10 += 1
            lat_ms.append(dt)
            if mode == "hybrid":
                per_case.append(
                    {
                        "id": pair.get("id"),
                        "query": q,
                        "hybrid_rank": rank,
                        "hybrid_ms": round(dt, 2),
                    }
                )

        n = len(pairs)
        out_modes[mode] = {
            "mrr_at_10": round(statistics.mean(rrs), 4) if n else 0.0,
            "hit_at_1": round(hit1 / n, 4) if n else 0.0,
            "hit_at_5": round(hit5 / n, 4) if n else 0.0,
            "recall_at_10": round(rec10 / n, 4) if n else 0.0,
            "p50_ms": round(_percentile(lat_ms, 50), 2),
            "p95_ms": round(_percentile(lat_ms, 95), 2),
        }

    return {
        "n": len(pairs),
        "scope_mode": "all",
        "modes": out_modes,
        "cases": per_case,
    }


# ---------------------------------------------------------------------------
# Pretty Printing & SLA Gate
# ---------------------------------------------------------------------------

def _print_report(report: Dict[str, Any]) -> None:
    meta = report["meta"]
    print("=" * 84)
    print(f"  BORESIGHT v{meta['version']} RETRIEVAL & SQL EVALUATION HARNESS (OFFLINE, READ-ONLY)")
    print("=" * 84)
    print(f"  Database : {meta['db_path']}")
    print(f"  Embedder : {meta['embedder']} | Seed: {meta['seed']} | Triplets N: {meta['triplets_n']}")
    print(f"  DB Clean : {meta['db_unmodified']} (zero mutation verified)")
    print("=" * 84)

    # 1. SQL & Cold-Start
    sql = report["sql_latency"]
    print("\n[1/4] SQL & Cold-Start Latency Suite")
    print(f"  {'Operation':<34} {'Cold (ms)':>12} {'Warm p50 (ms)':>15} {'Detail':>18}")
    print("  " + "-" * 80)
    g_detail = f"{sql['graph_reports']} rep / {sql['graph_links']} lnk"
    dv_detail = f"mean={sql['data_version_warm_mean_ms']:.3f}ms"
    dots_detail = f"{sql['program_dots_shopify_weaknesses']} weaknesses"
    smap_detail = f"{sql['semantic_map_points']} pts"
    print(
        f"  {'get_graph()':<34} {sql['get_graph_cold_ms']:>12.2f} "
        f"{sql['get_graph_warm_p50_ms']:>15.3f} {g_detail:>18}"
    )
    print(
        f"  {'data_version()':<34} {'-':>12} "
        f"{sql['data_version_warm_p50_ms']:>15.3f} {dv_detail:>18}"
    )
    dots_label = 'get_program_dots("Shopify")'
    print(
        f"  {dots_label:<34} {sql['program_dots_shopify_cold_ms']:>12.2f} "
        f"{sql['program_dots_shopify_warm_p50_ms']:>15.3f} {dots_detail:>18}"
    )
    print(
        f"  {'semantic_map()':<34} {sql['semantic_map_cold_ms']:>12.2f} "
        f"{sql['semantic_map_warm_p50_ms']:>15.3f} {smap_detail:>18}"
    )

    # 2. Exact Security IDs
    ex = report["exact_ids"]
    print(
        f"\n[2/4] Exact Security ID Hit@1 Suite "
        f"(hybrid Hit@1={ex['hybrid_hit1']}/{ex['total']} [{ex['hybrid_hit1_rate']*100:.1f}%], "
        f"lexical={ex['lexical_hit1']}/{ex['total']}, "
        f"quick_search={ex['quick_search_hits']}/{ex['total']}, p50={ex['hybrid_p50_ms']:.1f}ms)"
    )
    print(f"  {'Query':<16} {'HybRk':>6} {'LexRk':>6} {'Quick':>6} {'Hyb ms':>8}  {'Hybrid Top-1'}")
    print("  " + "-" * 80)
    for row in ex["cases"]:
        hr = str(row["hybrid_rank"]) if row["hybrid_rank"] is not None else "None"
        lr = str(row["lexical_rank"]) if row["lexical_rank"] is not None else "None"
        qs_s = "HIT" if row["quick_search_hit"] else "MISS"
        print(
            f"  {row['query']:<16} {hr:>6} {lr:>6} {qs_s:>6} {row['hybrid_ms']:>8.2f}  {row['hybrid_top1']}"
        )

    # 3. Acronym Suite
    acr = report["acronyms"]
    print(f"\n[3/4] Security Acronym Suite (N={acr['n']}, scope='all')")
    print(f"  {'Mode':<12} {'MRR@10':>10} {'P@5':>10} {'P@10':>10} {'p50 ms':>10} {'p95 ms':>10}")
    print("  " + "-" * 66)
    for mode in ("lexical", "semantic", "hybrid"):
        m = acr["modes"][mode]
        print(
            f"  {mode:<12} {m['mrr_at_10']:>10.4f} {m['p_at_5']:>10.4f} "
            f"{m['p_at_10']:>10.4f} {m['p50_ms']:>10.2f} {m['p95_ms']:>10.2f}"
        )
    imds = acr["per_query"].get("IMDS") or {}
    if imds:
        print(
            "  Highlight IMDS P@10 -> "
            f"lexical={imds['lexical']['p10']:.2f} | "
            f"semantic={imds['semantic']['p10']:.2f} | "
            f"hybrid={imds['hybrid']['p10']:.2f}"
        )

    # 4. Held-out Triplets or Golden Labeled Pairs
    lp = report.get("labeled_pairs")
    if lp:
        print(f"\n[4/4] Golden Labeled Query/Doc Pairs (N={lp['n']}, scope='all')")
        print(
            f"  {'Mode':<12} {'MRR@10':>10} {'Hit@1':>10} {'Hit@5':>10} {'Recall@10':>11} {'p50 ms':>10}"
        )
        print("  " + "-" * 68)
        for mode in ("lexical", "semantic", "hybrid"):
            m = lp["modes"][mode]
            print(
                f"  {mode:<12} {m['mrr_at_10']:>10.4f} {m['hit_at_1']*100:>9.1f}% "
                f"{m['hit_at_5']*100:>9.1f}% {m['recall_at_10']*100:>10.1f}% {m['p50_ms']:>10.2f}"
            )

    tr = report.get("triplets")
    if tr and tr.get("skipped") and not lp:
        print(f"\n[4/4] Held-Out Triplets Evaluation: SKIPPED ({tr['reason']})")
    elif tr and not tr.get("skipped"):
        pw = tr.get("pairwise") or {}
        if pw and not pw.get("skipped"):
            print(
                f"\n[4/4] Held-Out Triplets Pairwise Discrimination (N={pw['n']}, de_leaked={tr.get('de_leaked')}): "
                f"Acc={pw['pairwise_accuracy']*100:.1f}% | pos={pw['mean_pos_sim']:.4f} | "
                f"neg={pw['mean_neg_sim']:.4f} | margin={pw['mean_margin']:+.4f}"
            )
        for label, key in (
            ("Held-Out Triplets: scope='all'", "scope_all"),
            ("Held-Out Triplets: matched-scope", "matched_scope"),
        ):
            block = tr[key]
            print(f"\n[4/4] {label} (N={block['n']}, seed={meta['seed']})")
            print(
                f"  {'Mode':<12} {'MRR@10':>10} {'Hit@1':>10} {'Recall@10':>11} {'p50 ms':>10} {'p95 ms':>10}"
            )
            print("  " + "-" * 68)
            for mode in ("lexical", "semantic", "hybrid"):
                m = block["modes"][mode]
                print(
                    f"  {mode:<12} {m['mrr_at_10']:>10.4f} {m['hit_at_1']*100:>9.1f}% "
                    f"{m['recall_at_10']*100:>10.1f}% {m['p50_ms']:>10.2f} {m['p95_ms']:>10.2f}"
                )

    sla = report.get("sla")
    if sla:
        print("\n" + "=" * 84)
        print(f"  STRICT SLA GATE: {'PASS' if sla['passed'] else 'FAIL'}")
        for chk in sla["checks"]:
            status = "PASS" if chk["ok"] else "FAIL"
            print(f"  [{status}] {chk['name']:<38} actual: {chk['actual']:<12} target: {chk['target']}")
        print("=" * 84)


def _evaluate_slas(report: Dict[str, Any]) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    ex_rate = report["exact_ids"]["hybrid_hit1_rate"]
    checks.append(
        {
            "name": "Exact-ID Hit@1 (hybrid, scope='all')",
            "ok": ex_rate >= SLA_EXACT_ID_HIT1,
            "actual": f"{ex_rate * 100:.1f}%",
            "target": f"== {SLA_EXACT_ID_HIT1 * 100:.0f}%",
        }
    )

    lp = report.get("labeled_pairs")
    if lp:
        lp_mrr = lp["modes"]["hybrid"]["mrr_at_10"]
        lp_hit5 = lp["modes"]["hybrid"]["hit_at_5"]
        checks.append(
            {
                "name": "Golden pairs scope='all' hybrid MRR@10",
                "ok": lp_mrr >= SLA_SCOPE_ALL_MRR10,
                "actual": f"{lp_mrr:.4f}",
                "target": f">= {SLA_SCOPE_ALL_MRR10:.2f}",
            }
        )
        checks.append(
            {
                "name": "Golden pairs scope='all' hybrid Hit@5",
                "ok": lp_hit5 >= 0.90,
                "actual": f"{lp_hit5 * 100:.1f}%",
                "target": ">= 90.0%",
            }
        )
        acr_mrr = report["acronyms"]["modes"]["hybrid"]["mrr_at_10"]
        checks.append(
            {
                "name": "Security acronyms hybrid MRR@10",
                "ok": acr_mrr >= 0.90,
                "actual": f"{acr_mrr:.4f}",
                "target": ">= 0.90",
            }
        )

    tr = report.get("triplets")
    if tr and not tr.get("skipped"):
        all_mrr = tr["scope_all"]["modes"]["hybrid"]["mrr_at_10"]
        lex_mrr = tr["scope_all"]["modes"]["lexical"]["mrr_at_10"]
        if tr.get("de_leaked"):
            pw = tr.get("pairwise") or {}
            if pw and not pw.get("skipped"):
                pw_acc = float(pw["pairwise_accuracy"])
                checks.append(
                    {
                        "name": "De-leaked triplets pairwise accuracy",
                        "ok": pw_acc >= SLA_DELEAKED_PAIRWISE_ACC and float(pw["mean_margin"]) > 0.05,
                        "actual": f"{pw_acc * 100:.1f}% ({pw['mean_margin']:+.3f})",
                        "target": f">= {SLA_DELEAKED_PAIRWISE_ACC * 100:.0f}% (>+0.05)",
                    }
                )
            checks.append(
                {
                    "name": "De-leaked hybrid >= lexical MRR@10",
                    "ok": all_mrr >= lex_mrr,
                    "actual": f"{all_mrr:.4f} vs {lex_mrr:.4f}",
                    "target": "hybrid >= lexical",
                }
            )
            acr_m = report["acronyms"]["modes"]["hybrid"]
            checks.append(
                {
                    "name": "Acronyms hybrid MRR@10 & P@10",
                    "ok": acr_m["mrr_at_10"] >= SLA_ACRONYM_MRR10 and acr_m["p_at_10"] >= SLA_ACRONYM_P10,
                    "actual": f"MRR={acr_m['mrr_at_10']:.4f} P@10={acr_m['p_at_10']:.4f}",
                    "target": f">={SLA_ACRONYM_MRR10:.2f} / >={SLA_ACRONYM_P10:.2f}",
                }
            )
        else:
            checks.append(
                {
                    "name": "Held-out scope='all' hybrid MRR@10",
                    "ok": all_mrr >= SLA_SCOPE_ALL_MRR10,
                    "actual": f"{all_mrr:.4f}",
                    "target": f">= {SLA_SCOPE_ALL_MRR10:.2f}",
                }
            )

    dv_ms = report["sql_latency"]["data_version_warm_p50_ms"]
    checks.append(
        {
            "name": "data_version() warm p50 latency",
            "ok": dv_ms < SLA_DATA_VERSION_MS,
            "actual": f"{dv_ms:.3f} ms",
            "target": f"< {SLA_DATA_VERSION_MS:.1f} ms",
        }
    )

    gg_ms = report["sql_latency"]["get_graph_cold_ms"]
    checks.append(
        {
            "name": "get_graph() cold latency",
            "ok": gg_ms < SLA_GET_GRAPH_COLD_MS,
            "actual": f"{gg_ms:.2f} ms",
            "target": f"< {SLA_GET_GRAPH_COLD_MS:.0f} ms",
        }
    )

    return {"passed": all(c["ok"] for c in checks), "checks": checks}


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Boresight offline read-only retrieval quality & SQL latency benchmark harness."
    )
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to SQLite database (opened readonly=True)")
    p.add_argument(
        "--fixture",
        type=Path,
        default=None,
        help="Path to deterministic golden retrieval JSON fixture (builds isolated temp SQLite DB for CI)",
    )
    p.add_argument(
        "--triplets",
        type=Path,
        default=DEFAULT_TRIPLETS,
        help="Path to held-out embedding_triplets_test.jsonl",
    )
    p.add_argument("--triplets-n", type=int, default=100, help="Triplets sampled per scope mode (default: 100)")
    p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    p.add_argument(
        "--quick",
        action="store_true",
        help="Fast smoke mode (uses N=15 held-out triplets and fewer warm iterations)",
    )
    p.add_argument(
        "--strict",
        action="store_true",
        help="Assert v0.5.0 target SLAs and exit non-zero on any regression",
    )
    p.add_argument("--json-out", type=Path, default=None, help="Optional path to write full JSON results")
    p.add_argument("--quiet", action="store_true", help="Suppress terminal tables (useful with --json-out)")
    return p.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    t_start = time.perf_counter()

    if args.fixture is not None:
        fixture_path = args.fixture.expanduser().resolve()
        if not fixture_path.exists():
            print(f"[eval] ERROR: fixture not found at {fixture_path}", file=sys.stderr)
            return 1
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        warm_iters = 3 if args.quick else 5

        with tempfile.TemporaryDirectory(prefix="boresight-golden-fixture-") as td:
            db_path = Path(td) / "golden_fixture.db"
            build_info = _build_fixture_db(fixture, db_path)
            db_stat_before = (db_path.stat().st_size, db_path.stat().st_mtime_ns)

            sql_res = eval_sql_and_cold_start(db_path, warm_iters=warm_iters)
            with BoresightKB(db_path, readonly=True) as kb:
                embedder_id = build_info.get("embedded_model")
                kb.hybrid_search("warmup ssrf", scope="all", mode="hybrid", limit=3)
                fx_cases = _make_fixture_exact_id_cases(fixture)
                exact_res = eval_exact_ids(kb, cases=fx_cases)
                acronym_res = eval_acronyms(kb)
                pairs = fixture.get("labeled_pairs") or []
                labeled_res = eval_labeled_pairs(kb, pairs)

            db_stat_after = (db_path.stat().st_size, db_path.stat().st_mtime_ns)
            db_unmodified = db_stat_before == db_stat_after

        total_s = round(time.perf_counter() - t_start, 2)
        report: Dict[str, Any] = {
            "meta": {
                "version": BORESIGHT_VERSION,
                "db_path": f"fixture:{fixture_path.name}",
                "fixture": str(fixture_path),
                "fixture_counts": build_info,
                "embedder": embedder_id,
                "seed": args.seed,
                "triplets_n": len(pairs),
                "quick": args.quick,
                "offline": True,
                "readonly": True,
                "db_unmodified": db_unmodified,
                "wall_seconds": total_s,
            },
            "sql_latency": sql_res,
            "exact_ids": exact_res,
            "acronyms": acronym_res,
            "labeled_pairs": labeled_res,
            "triplets": {"skipped": True, "reason": "fixture mode uses labeled_pairs"},
        }
        report["sla"] = _evaluate_slas(report)

        if args.json_out is not None:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

        if not args.quiet:
            _print_report(report)
            print(f"\nCompleted in {total_s:.2f}s.")

        if not db_unmodified:
            print("[eval] ERROR: fixture database changed during read-only eval!", file=sys.stderr)
            return 1
        if args.strict and not report["sla"]["passed"]:
            return 1
        return 0

    db_path = args.db.expanduser().resolve()
    if not db_path.exists():
        print(f"[eval] ERROR: database not found at {db_path}", file=sys.stderr)
        return 1

    triplets_n = 15 if args.quick else max(1, int(args.triplets_n))
    warm_iters = 3 if args.quick else 5
    db_stat_before = (db_path.stat().st_size, db_path.stat().st_mtime_ns)

    # Run SQL & cold-start latency FIRST on a fresh readonly handle.
    sql_res = eval_sql_and_cold_start(db_path, warm_iters=warm_iters)

    with BoresightKB(db_path, readonly=True) as kb:
        embedder_id = kb.search_engine.embedder.model_id if kb.search_engine.embedder.available else None
        # Warm embedder + matrices once before timed retrieval suites so cold load doesn't skew 1st query.
        kb.hybrid_search("warmup ssrf", scope="all", mode="hybrid", limit=3)

        exact_res = eval_exact_ids(kb)
        acronym_res = eval_acronyms(kb)

        triplets_path = args.triplets.expanduser().resolve()
        sampled = _sample_triplets(triplets_path, triplets_n, args.seed)
        if sampled:
            de_leaked = any(str(t.get("kind") or "") == "report_symptom_to_passage" for t in sampled)
            triplets_res: Dict[str, Any] = {
                "skipped": False,
                "path": str(triplets_path),
                "de_leaked": de_leaked,
                "pairwise": eval_triplet_pairwise(kb, sampled),
                "scope_all": eval_triplets(kb, sampled, matched_scope=False),
                "matched_scope": eval_triplets(kb, sampled, matched_scope=True),
            }
        else:
            triplets_res = {
                "skipped": True,
                "reason": f"file not found or empty: {triplets_path}",
            }

    db_stat_after = (db_path.stat().st_size, db_path.stat().st_mtime_ns)
    db_unmodified = db_stat_before == db_stat_after
    total_s = round(time.perf_counter() - t_start, 2)

    report: Dict[str, Any] = {
        "meta": {
            "version": BORESIGHT_VERSION,
            "db_path": str(db_path),
            "embedder": embedder_id,
            "seed": args.seed,
            "triplets_n": triplets_n,
            "quick": args.quick,
            "offline": True,
            "readonly": True,
            "db_unmodified": db_unmodified,
            "wall_seconds": total_s,
        },
        "sql_latency": sql_res,
        "exact_ids": exact_res,
        "acronyms": acronym_res,
        "triplets": triplets_res,
    }
    report["sla"] = _evaluate_slas(report)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if not args.quiet:
        _print_report(report)
        print(f"\nCompleted in {total_s:.2f}s.")

    if not db_unmodified:
        print("[eval] ERROR: database file size/mtime changed during read-only eval!", file=sys.stderr)
        return 1

    if args.strict and not report["sla"]["passed"]:
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
