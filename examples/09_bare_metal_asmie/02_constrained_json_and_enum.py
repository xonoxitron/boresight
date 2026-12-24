#!/usr/bin/env python3
"""09.2 / Zero-Malloc Constrained Decoding: RFC 8259 JSON & 18-Class ENUM.

Demonstrates ASMIE v0.4.0's native finite-state-machine grammar constraints directly
on real disclosed HackerOne reports loaded read-only from `data/portable/latest/boresight.db`:
  - **Part A: RFC 8259 Constrained JSON (`json_mode=True` & `AsmieGrammar.json()`)**:
    Forces the LLM token logits to emit strictly valid RFC 8259 JSON (zero markdown
    fences, zero trailing commentary) for structured vulnerability triage extraction.
  - **Part B: Closed-Set 18-Class ENUM (`AsmieGrammar.enum(CLASS_ORDER)`)**:
    Constrains generation strictly to Boresight's 18 canonical vulnerability classes
    (`XSS`, `CSRF`, `SSRF`, `SQLI`, `IDOR`, `RCE`, `TRAV`, `AUTH`, `ACL`, `INFO`,
    `REDIR`, `LOGIC`, `MEM`, `DOS`, `INJ`, `CRYPTO`, `CONF`, `OTHER`), reusing an
    `ASPX` cached system prefix so classifying 6 real H1 report titles flies!

CRITICAL ASMIE RULE: Always encode/decode Qwen2.5 via HF Rust `tokenizers` and call
`ctx.generate_tokens(ids, stop_token_id=151645)` with `threads=6, kv_dtype="i8"`.

Usage:
  .venv/bin/python examples/09_bare_metal_asmie/02_constrained_json_and_enum.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))

from boresight.config import _resolve_asmie_lib

ASMIE_LIB = _resolve_asmie_lib(REPO_ROOT)
ASMIE_PY_DIR = REPO_ROOT / "asmie" / "bindings" / "python"
MODEL_GGUF = REPO_ROOT / "data" / "models" / "llm" / "qwen2.5-coder-3b-instruct-q4_0.gguf"
TOKENIZER_JSON = REPO_ROOT / "data" / "models" / "llm" / "qwen2.5-coder-3b-instruct.tokenizer.json"
PORTABLE_DB = REPO_ROOT / "data" / "portable" / "latest" / "boresight.db"
QWEN_IM_END_ID = 151645

# Real disclosed HackerOne reports spanning diverse vulnerability classes
DEMO_JSON_REPORT_IDS = [341876, 827052]
DEMO_ENUM_REPORT_IDS = [341876, 827052, 470520, 737140, 921780, 403417]


def load_reports(db_path: Path, report_ids: List[int]) -> Dict[int, Dict[str, Any]]:
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        qmarks = ",".join("?" for _ in report_ids)
        rows = conn.execute(
            f"""
            SELECT id, title, COALESCE(program_name, program, 'Unknown') AS program,
                   COALESCE(severity, 'unknown') AS severity,
                   COALESCE(weakness, weakness_guess, '') AS weakness,
                   COALESCE(summary, '') AS summary,
                   COALESCE(body, '') AS body
            FROM reports WHERE id IN ({qmarks})
            """,
            tuple(report_ids),
        ).fetchall()
        return {int(r["id"]): dict(r) for r in rows}
    finally:
        conn.close()


def main() -> int:
    os.environ["ASMIE_LIB_PATH"] = str(ASMIE_LIB)
    if str(ASMIE_PY_DIR) not in sys.path:
        sys.path.insert(0, str(ASMIE_PY_DIR))

    import asmie  # type: ignore
    from tokenizers import Tokenizer
    from boresight.core.taxonomy import CLASS_ORDER, class_of

    all_ids = sorted(set(DEMO_JSON_REPORT_IDS) | set(DEMO_ENUM_REPORT_IDS))
    reports = load_reports(PORTABLE_DB, all_ids)
    assert len(reports) == len(all_ids), f"Expected {len(all_ids)} demo reports in {PORTABLE_DB}"

    print("=== ASMIE v0.4.0 Constrained Decoding: RFC 8259 JSON & 18-Class ENUM ===")
    t_load0 = time.perf_counter()
    tok = Tokenizer.from_file(str(TOKENIZER_JSON))
    model = asmie.AsmieModel(MODEL_GGUF, use_mmap=True, verify_crc=False, lib_path=ASMIE_LIB)
    ctx = asmie.AsmieContext(
        model,
        threads=6,
        kv_dtype="i8",
        max_seq_len=4096,
        max_batch_tokens=64,
        kv_sink_len=4,
    )
    print(f"Loaded Qwen2.5-Coder-3B Q4_0 ({ctx.backend_name}) in {time.perf_counter() - t_load0:.2f}s")

    def encode(text: str) -> List[int]:
        return list(tok.encode(text, add_special_tokens=False).ids)

    # -------------------------------------------------------------------------
    # Part A: RFC 8259 Constrained JSON Extraction (`json_mode=True` & AsmieGrammar.json)
    # -------------------------------------------------------------------------
    print("\n[Part A] RFC 8259 Constrained JSON Vulnerability Extraction:")
    json_sys = (
        "<|im_start|>system\n"
        "You are a security triage engine. Output ONLY a compact RFC 8259 JSON object with keys: "
        '"vuln_class", "severity", "component", "attack_vector", "recommended_fix". '
        "Keep every value concise (<18 words).<|im_end|>\n"
    )
    ctx.reset_kv()
    ctx.eval_batch(encode(json_sys), 0)
    json_prefix_blob = ctx.prefix_save()

    for idx, rid in enumerate(DEMO_JSON_REPORT_IDS):
        rep = reports[rid]
        snippet = (rep["summary"] or rep["body"])[:420].replace("\n", " ").strip()
        user_turn = (
            f"<|im_start|>user\nReport #{rid} ({rep['program']})\n"
            f"Title: {rep['title']}\n"
            f"Excerpt: {snippet}\n"
            f"Return JSON triage.<|im_end|>\n<|im_start|>assistant\n"
        )
        ctx.prefix_restore(json_prefix_blob)
        t0 = time.perf_counter()
        if idx == 0:
            # Mode 1: Direct `json_mode=True` convenience flag
            gen_ids = ctx.generate_tokens(
                encode(user_turn),
                max_tokens=128,
                temperature=0.0,
                seed=42,
                stop_token_id=QWEN_IM_END_ID,
                json_mode=True,
            )
            mode_label = "json_mode=True"
        else:
            # Mode 2: Explicit AsmieGrammar.json() with instant early-stop on grammar.complete
            g_json = asmie.AsmieGrammar.json(lib=ctx._lib)
            gen_ids = ctx.generate_tokens(
                encode(user_turn),
                max_tokens=128,
                temperature=0.0,
                seed=42,
                stop_token_id=QWEN_IM_END_ID,
                grammar=g_json,
                on_token=lambda _tid, _p: not g_json.complete,
            )
            mode_label = f"AsmieGrammar.json (complete={g_json.complete})"

        ms = (time.perf_counter() - t0) * 1000.0
        raw_text = tok.decode(gen_ids, skip_special_tokens=True).strip()
        parsed = json.loads(raw_text)  # Strict RFC 8259 validation!
        assert isinstance(parsed, dict), f"Expected JSON object, got {type(parsed)}"
        print(f"\n  Report #{rid} ({rep['program']}) [{mode_label} | {len(gen_ids)} tok in {ms:.0f} ms]:")
        print(f"    Title  : {rep['title']}")
        print(f"    JSON   : {json.dumps(parsed, ensure_ascii=False)}")

    # -------------------------------------------------------------------------
    # Part B: Closed-Set 18-Class ENUM (`AsmieGrammar.enum(CLASS_ORDER)`)
    # -------------------------------------------------------------------------
    print(f"\n[Part B] Closed-Set {len(CLASS_ORDER)}-Class ENUM Classification (AsmieGrammar.enum):")
    print(f"  Allowed set: {', '.join(CLASS_ORDER)}")

    enum_sys = (
        "<|im_start|>system\n"
        "Classify the vulnerability title into EXACTLY ONE Boresight class ID from:\n"
        "XSS (Cross-Site Scripting), CSRF (Cross-Site Request Forgery), SSRF (Server-Side Request Forgery), "
        "SQLI (SQL Injection), IDOR (Insecure Direct Object Reference), RCE (Remote Code / Command Execution), "
        "TRAV (Path Traversal / File Read), AUTH (Authentication / Session / Login / OTP), "
        "ACL (Access Control / Privilege Escalation), INFO (Information Disclosure), REDIR (Open Redirect), "
        "LOGIC (Business Logic / Race Condition), MEM (Buffer Overflow / Memory Corruption), "
        "DOS (Denial of Service), INJ (HTTP Request Smuggling / XXE / CRLF / Header Injection), "
        "CRYPTO (Cryptography / TLS), CONF (Misconfiguration / CORS / Takeover), OTHER.\n"
        "Output ONLY the class ID.<|im_end|>\n"
    )
    ctx.reset_kv()
    ctx.eval_batch(encode(enum_sys), 0)
    enum_prefix_blob = ctx.prefix_save()

    grammar_valid = 0
    exact_matches = 0
    print("\n  Report  | Ground Truth | Predicted | Match | Latency | Title")
    print("  --------+--------------+-----------+-------+---------+--------------------------------------------------")
    for rid in DEMO_ENUM_REPORT_IDS:
        rep = reports[rid]
        truth = class_of(rep["weakness"]).id
        user_turn = f"<|im_start|>user\nTitle: {rep['title']}<|im_end|>\n<|im_start|>assistant\n"
        g_enum = asmie.AsmieGrammar.enum(list(CLASS_ORDER), lib=ctx._lib)

        ctx.prefix_restore(enum_prefix_blob)
        t0 = time.perf_counter()
        gen_ids = ctx.generate_tokens(
            encode(user_turn),
            max_tokens=16,
            temperature=0.0,
            seed=42,
            stop_token_id=QWEN_IM_END_ID,
            grammar=g_enum,
            on_token=lambda _tid, _p: not g_enum.complete,
        )
        ms = (time.perf_counter() - t0) * 1000.0
        pred = tok.decode(gen_ids, skip_special_tokens=True).strip()
        assert pred in CLASS_ORDER, f"ENUM grammar violation: {pred!r} not in {CLASS_ORDER}"
        grammar_valid += 1
        matched = pred == truth
        if matched:
            exact_matches += 1
        title_s = rep["title"][:50] + ("…" if len(rep["title"]) > 50 else "")
        print(
            f"  #{rid:<6} | {truth:<12} | {pred:<9} | {'YES' if matched else 'diff':<5} | "
            f"{ms:>5.0f}ms | {title_s}"
        )

    print(
        f"\n[PASS] JSON strict RFC 8259 validity: {len(DEMO_JSON_REPORT_IDS)}/{len(DEMO_JSON_REPORT_IDS)} (100%) | "
        f"ENUM closed-set compliance: {grammar_valid}/{len(DEMO_ENUM_REPORT_IDS)} (100%) | "
        f"Exact H1 class match: {exact_matches}/{len(DEMO_ENUM_REPORT_IDS)}"
    )

    ctx.close()
    model.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
