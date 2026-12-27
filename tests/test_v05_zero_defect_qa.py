"""Exhaustive Zero-Defect Backend, Engine, Security, Pack, Suite Interop & CLI QA Suite (`v0.6.0`).

Covers every Pass-2 architectural fix and corner case across both `@pytest.mark.synthetic`
(CI-safe zero-corpus) and `@pytest.mark.full_corpus` (read-only live corpus) tracks:
  1. Native C99 SIMD NaN/Inf heap safety, FFI shape/dtype/non-contiguous ValueError,
     NumPy `norms` parity, and pthread 65K+ tiling parity.
  2. `_FastJsonTokenTable` depth=32 opener masking, root escapes, root multi-digit/float
     numbers, nested depth>=2 post-close tokens, and `.npz` disk cache (skipped in readonly).
  3. `_RadixPrefixCache` disk LRU cap + internal prompt allowlist, Gemma-3 prefix hit,
     and corrupt `seq_len` rejection.
  4. `_IncrementalToolCallLexer` message-mode zero false `tool_call_start`, split UTF-16
     surrogates, truncated prefix repair, `parallel_tool_calls`, OpenAI/Ollama `json_schema`
     validation + repair retry, and Anthropic monotonic `content_block` index.
  5. Fail-closed `BORESIGHT_API_TOKENS`, RFC 6750 401 vs 403, `allow_private_docs` scope
     guard, W3C `traceparent`, `file://` `0600` audit sink, proxy CIDR `X-Forwarded-For`,
     bounded `/metrics` O(1) under 500 random 404s, outer pre-auth IP rate limit, `/readyz`
     under 100% `read_executor` saturation, `/logos/*.svg` sandbox CSP + symlink reject,
     and MCP 64-session `429` quota + typed stateless cancel isolation.
  6. YAML Billion Laughs `_NoAliasSafeLoader` rejection, OSV dict+list + offline CVSS 3.x,
     `entity_links` Sigma/Exploit-DB boost & CWE hub quota, `(CWE-NNN)` non-hijack,
     `SubdomainStore` anti-gzip-bomb, and Receipt Ledger v3 (`args_json` tamper,
     `result_summary` tamper, multi-process `flock` rotation, checkpoint truncation).
  7. `verify_pack` `BORESIGHT_VERIFY_NO_COPY=1`, zip FIFO & symlink rejection, lazy tar,
     trigger `WHEN`/subquery rejection, `BoresightKB.close()` zero leaked `bs-search`
     threads, `AsyncBoresightKB` concurrent lazy-open lock, signed engagement bundles +
     standalone `verify_bundle.py`, `boresight export --target ...`, `boresight init
     --pull-pack` fail-closed without hash, and `boresight models pull --profile edge --dry-run`.
  8. Full-corpus checks: `_SEP_RE` splitting all `cross_domain_lateral` triplets cleanly,
     real Qwen2.5 151K `_FastJsonTokenTable` `.npz` round-trip, live `BORESIGHT_VERIFY_NO_COPY=1`
     pack verify, null-class technique rate < 3%, and 0% trainset title leakage.

SAFETY: Live `data/boresight.db` is NEVER mutated.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tarfile
import threading
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

import numpy as np
import pytest
import yaml
from fastapi.testclient import TestClient

from conftest import LIVE_DB, PORTABLE_LATEST, REPO_ROOT, TRAINSET_DIR, VENV_CLI, VENV_PYTHON


# ---------------------------------------------------------------------------
# Shared Synthetic Fixture Helper
# ---------------------------------------------------------------------------


def _build_synthetic_db(db_path: Path) -> Path:
    """Create a rich, self-contained synthetic SQLite DB with full canonical schema."""
    schema_sql = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_sql)
        conn.execute(
            """
            INSERT INTO reports(
                id, title, program, program_name, severity, substate, bounty, votes,
                weakness, cwe_id, cve_ids, cvss_score, disclosed_at, summary, body
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                341876,
                "Webhook preview endpoint follows 302 redirect to AWS cloud metadata IMDS service",
                "shopify",
                "Shopify",
                "high",
                "resolved",
                7500.0,
                142,
                "Server-Side Request Forgery (SSRF)",
                "CWE-918",
                '["CVE-2021-41773"]',
                8.6,
                "2026-01-15T00:00:00Z",
                "Webhook preview fetcher follows HTTP 302 redirects to 169.254.169.254 AWS metadata.",
                "Steps: register webhook preview URL returning 302 to http://169.254.169.254/latest/meta-data/.",
            ),
        )
        conn.execute(
            """
            INSERT INTO reports(
                id, title, program, program_name, severity, substate, bounty, votes,
                weakness, cwe_id, cve_ids, cvss_score, disclosed_at, summary, body
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                512001,
                "Stored XSS in markdown comment preview bypassing CSP",
                "shopify",
                "Shopify",
                "medium",
                "resolved",
                2500.0,
                55,
                "Cross-site Scripting (XSS) - Stored",
                "CWE-79",
                "[]",
                6.1,
                "2026-02-01T00:00:00Z",
                "Unescaped SVG event handler executes JavaScript.",
                "Stored XSS via inline SVG onload payload bypassing script-src.",
            ),
        )
        conn.execute(
            "INSERT INTO sections(report_id, seq, origin, heading, text) VALUES (?, ?, ?, ?, ?)",
            (
                341876,
                0,
                "body",
                "SSRF Redirect PoC",
                "Webhook URL preview redirects to 169.254.169.254 cloud instance metadata endpoint.",
            ),
        )
        conn.execute(
            "INSERT INTO report_tags(report_id, tag) VALUES (?, ?)",
            (341876, "ssrf"),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "MITRE-CWE",
                "Server-Side Request Forgery (SSRF)",
                "SSRF",
                "CWE-918: Server-Side Request Forgery (SSRF)",
                "The web server receives a URL from an upstream component and retrieves it without validation.",
                "https://cwe.mitre.org/data/definitions/918.html",
                "MITRE-CWE:CWE-918",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "MITRE-ATTACK",
                "Credential Access",
                "SSRF",
                "T1552.005: Cloud Instance Metadata API",
                "Adversaries query instance metadata services for IAM credentials.",
                "https://attack.mitre.org/techniques/T1552/005/",
                "MITRE-ATTACK:T1552.005",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "OWASP-CheatSheets",
                "Server Side Request Forgery Prevention",
                "SSRF",
                "Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md",
                "Validate resolved IP addresses, block link-local 169.254.0.0/16, and disable HTTP redirects.",
                "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
                "OWASP-CheatSheets:SSRF",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "OWASP-WSTG",
                "Testing for Server-Side Request Forgery",
                "SSRF",
                "WSTG-INPV-19-Testing_for_Server_Side_Request_Forgery.md",
                "Verify outbound HTTP fetchers reject private RFC1918 and cloud metadata endpoints.",
                "https://owasp.org/www-project-web-security-testing-guide/",
                "OWASP-WSTG:WSTG-INPV-19",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "SigmaHQ",
                "Webserver Outbound Metadata SSRF",
                "SSRF",
                "rules/web/web_ssrf_imds.yml",
                "id: 11111111-2222-3333-4444-555555555555\ntitle: Webserver SSRF to IMDS\nlogsource: web",
                "https://github.com/SigmaHQ/sigma",
                "SigmaHQ:11111111-2222-3333-4444-555555555555",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "Exploit-DB",
                "Webapps Exploit",
                "XSS",
                "EDB-51234: Stored XSS PoC",
                "Exploit-DB EDB-51234 stored cross-site scripting proof of concept.",
                "https://www.exploit-db.com/exploits/51234",
                "Exploit-DB:EDB-51234",
            ),
        )
        conn.execute(
            """
            INSERT INTO techniques(source, topic, class_id, path, text, url, source_key)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "GTFOBins",
                "curl",
                "RCE",
                "_gtfobins/curl.md",
                "curl outbound file read and shell payload transfer.",
                "https://gtfobins.github.io/gtfobins/curl/",
                "GTFOBins:curl",
            ),
        )
        conn.execute(
            """
            INSERT INTO cves(
                id, name, severity, description, vendor, product, cvss, cwe, tags,
                kev, epss, epss_pct, template_path, template
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "CVE-2021-41773",
                "Apache HTTP Server 2.4.49 Path Traversal",
                "critical",
                "Path traversal and remote code execution in Apache HTTP Server 2.4.49.",
                "apache",
                "http_server",
                9.8,
                "CWE-22",
                "cve,apache,lfi,rce,kev",
                1,
                0.97,
                99.9,
                "http/cves/2021/CVE-2021-41773.yaml",
                "id: CVE-2021-41773\ninfo:\n  name: Apache 2.4.49 Traversal\n",
            ),
        )
        conn.execute(
            """
            INSERT INTO custom_docs(slug, title, program, vuln_class, severity, content, content_sha256)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "private-engagement-note",
                "Private SSRF Notes",
                "Shopify",
                "SSRF",
                "high",
                "PRIVATE_CANARY_DOC_TOKEN_V05_771 internal webhook test note.",
                hashlib.sha256(b"PRIVATE_CANARY_DOC_TOKEN_V05_771").hexdigest(),
            ),
        )
        conn.execute(
            "INSERT INTO meta(k, v) VALUES ('data_at', '2026-03-01T00:00:00Z') "
            "ON CONFLICT(k) DO UPDATE SET v = excluded.v"
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


def _build_synthetic_hf_tokenizer() -> Any:
    """Create a tiny self-contained HF Rust WordLevel tokenizer covering JSON grammar edge cases."""
    from tokenizers import Tokenizer
    from tokenizers.models import WordLevel
    from tokenizers.pre_tokenizers import WhitespaceSplit

    tokens = [
        "<|im_end|>",
        "{",
        "}",
        "[",
        "]",
        '"',
        ":",
        ",",
        "\\",
        "n",
        "t",
        "r",
        "u",
        "0",
        "1",
        "2",
        "4",
        ".",
        "e",
        "+",
        "-",
        "a",
        "b",
        "true",
        "false",
        "null",
        " ",
        "},",
        "],",
        '"},',
        '"},\n',
        '"},"',
        "}}",
        '":"',
        "0041",
        "hello",
        "\u2581world",
        "<0x0A>",
    ]
    vocab = {tok: idx for idx, tok in enumerate(tokens)}
    tok = Tokenizer(WordLevel(vocab=vocab, unk_token="<|im_end|>"))
    tok.pre_tokenizer = WhitespaceSplit()
    return tok, vocab


# ---------------------------------------------------------------------------
# 1. Native C99 SIMD Safety, Validation, Norms Parity & 65K+ Pthread Tiling
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_simd_nan_inf_ffi_validation_norms_and_65k_tiling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import boresight.native as native_mod
    from boresight.native import dot_i8_all, dot_i8_topk, quantize_query_int8

    rng = np.random.default_rng(2026)
    n, dim = 512, 384
    raw_vecs = rng.normal(0.0, 1.0, size=(n, dim)).astype(np.float32)
    raw_vecs /= np.linalg.norm(raw_vecs, axis=1, keepdims=True)
    scales = (np.max(np.abs(raw_vecs), axis=1) / 127.0).astype(np.float32)
    q_mat = np.clip(np.round(raw_vecs / scales[:, None]), -127, 127).astype(np.int8)
    norms = np.linalg.norm(q_mat.astype(np.float32), axis=1).astype(np.float32)

    q_clean = raw_vecs[42].copy()

    # ENG-P0-01: Inject NaN / +Inf / -Inf into scales and norms; top-k must NEVER poison heap!
    bad_scales = scales.copy()
    bad_scales[0] = np.nan
    bad_scales[1] = np.inf
    bad_scales[2] = -np.inf
    bad_scales[3] = np.nan
    bad_norms = norms.copy()
    bad_norms[4] = np.nan
    bad_norms[5] = 0.0
    bad_norms[6] = np.inf

    idx_sc, sc_sc = dot_i8_topk(q_mat, bad_scales, q_clean, top_k=20)
    assert len(idx_sc) == 20
    assert np.all(np.isfinite(sc_sc))
    assert not ({0, 1, 2, 3} & set(int(i) for i in idx_sc))
    assert int(idx_sc[0]) == 42

    idx_nm, sc_nm = dot_i8_topk(q_mat, scales, q_clean, top_k=20, norms=bad_norms)
    assert len(idx_nm) == 20
    assert np.all(np.isfinite(sc_nm))
    assert 42 in set(int(i) for i in idx_nm[:3])

    # Query NaN/Inf sanitization
    q_dirty = q_clean.copy()
    q_dirty[0] = np.nan
    q_dirty[1] = np.inf
    q_dirty[2] = -np.inf
    qi8, qsc, qnm = quantize_query_int8(q_dirty)
    assert qi8.dtype == np.int8 and qi8.shape == (dim,)
    assert np.isfinite(qsc) and np.isfinite(qnm) and qnm > 0.0
    assert int(qi8[0]) == 0 and int(qi8[1]) == 0 and int(qi8[2]) == 0

    # ENG-P0-02: Strict FFI shape / dtype / ndim ValueError checks
    with pytest.raises(ValueError):
        dot_i8_all(q_mat.reshape(-1), scales, q_clean)  # 1D q_mat
    with pytest.raises(ValueError):
        dot_i8_all(q_mat.astype(np.float32), scales, q_clean)  # wrong dtype
    with pytest.raises(ValueError):
        dot_i8_all(q_mat, scales, q_clean[:128])  # mismatched query dim
    with pytest.raises(ValueError):
        dot_i8_all(q_mat, scales, q_clean.reshape(1, dim))  # 2D query
    with pytest.raises(ValueError):
        dot_i8_all(q_mat, scales[:10], q_clean)  # mismatched scales len
    with pytest.raises(ValueError):
        dot_i8_topk(q_mat, scales, q_clean, 5, norms=norms[:10])  # mismatched norms len

    # Non-contiguous slice & Fortran-order matrix handled cleanly (no C over-read!)
    non_contig_mat = np.asfortranarray(q_mat)
    assert not non_contig_mat.flags["C_CONTIGUOUS"]
    sc_contig = dot_i8_all(q_mat, scales, q_clean, norms=norms)
    sc_fortran = dot_i8_all(non_contig_mat, scales, q_clean, norms=norms)
    np.testing.assert_allclose(sc_fortran, sc_contig, atol=1e-6)

    strided_mat = q_mat[::2, :]
    strided_sc = scales[::2]
    strided_nm = norms[::2]
    idx_str, val_str = dot_i8_topk(strided_mat, strided_sc, q_clean, 5, norms=strided_nm)
    assert int(idx_str[0]) == 21  # row 42 // 2

    # ENG-P2-01: Native SIMD vs NumPy fallback `norms` parity on scaled non-unit query
    q_scaled = q_clean * 25.0
    native_all = dot_i8_all(q_mat, scales, q_scaled, norms=norms)
    native_idx, native_top = dot_i8_topk(q_mat, scales, q_scaled, 10, norms=norms)

    monkeypatch.setattr(native_mod, "_LIB", None)
    monkeypatch.setattr(native_mod, "_LOADED", True)
    fallback_all = dot_i8_all(q_mat, scales, q_scaled, norms=norms)
    fb_idx, fb_top = dot_i8_topk(q_mat, scales, q_scaled, 10, norms=norms)

    max_diff = float(np.max(np.abs(native_all - fallback_all)))
    assert max_diff < 0.02, f"Native vs NumPy norms parity drifted: max_diff={max_diff}"
    assert int(fb_idx[0]) == int(native_idx[0]) == 42
    assert float(np.max(np.abs(native_top[:3] - fb_top[:3]))) < 0.02

    # Restore native library for 65K+ pthread tiling parity check
    monkeypatch.undo()
    native_mod.reload_simd_lib()

    n_big = 70_000
    rng_big = np.random.default_rng(7)
    big_mat = rng_big.integers(-40, 41, size=(n_big, dim), dtype=np.int8)
    big_q = rng_big.normal(0.0, 1.0, size=(dim,)).astype(np.float32)
    big_q /= np.linalg.norm(big_q)
    needle_i8 = np.clip(np.round(big_q / (np.max(np.abs(big_q)) / 127.0)), -127, 127).astype(np.int8)

    # Plant needles across all 4 thread tiles
    planted = [7, 22_000, 45_000, 69_990]
    for rank_i, row_idx in enumerate(planted):
        vec = needle_i8.copy()
        if rank_i > 0:
            vec[: rank_i * 6] = -vec[: rank_i * 6]
        big_mat[row_idx] = vec

    big_scales = np.full((n_big,), 1.0 / 127.0, dtype=np.float32)
    big_norms = np.linalg.norm(big_mat.astype(np.float32), axis=1).astype(np.float32)

    all_big = dot_i8_all(big_mat, big_scales, big_q, norms=big_norms)
    top_idx, top_sc = dot_i8_topk(big_mat, big_scales, big_q, 10, norms=big_norms)
    assert list(int(x) for x in top_idx[:4]) == planted
    for i, sc in zip(top_idx, top_sc):
        assert abs(float(sc) - float(all_big[int(i)])) < 1e-5


# ---------------------------------------------------------------------------
# 2. _FastJsonTokenTable: Depth=32, Root Escapes, Root Numbers, Depth>=2, .npz Cache
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_fast_json_token_table_depth32_escapes_root_numbers_nested_and_npz_cache(
    tmp_path: Path,
) -> None:
    from boresight.engine.asmie_runtime import (
        _MAX_JSON_DEPTH,
        _FastJsonTokenTable,
        _JsonFsmState,
    )

    tok, vocab = _build_synthetic_hf_tokenizer()
    stop_id = vocab["<|im_end|>"]
    npz_path = tmp_path / "json_fsm_synth.npz"

    # Readonly must NOT write `.npz`
    tbl_ro = _FastJsonTokenTable.load_or_build(
        tok, len(vocab), stop_id, cache_path=npz_path, readonly=True
    )
    assert not npz_path.exists()
    assert not tbl_ro.loaded_from_cache

    # Writable build saves `.npz`, second call loads from cache with identical masks
    tbl = _FastJsonTokenTable.load_or_build(
        tok, len(vocab), stop_id, cache_path=npz_path, readonly=False
    )
    assert npz_path.is_file()
    tbl_cached = _FastJsonTokenTable.load_or_build(
        tok, len(vocab), stop_id, cache_path=npz_path, readonly=False
    )
    assert tbl_cached.loaded_from_cache is True

    # 1) Depth=32 opener masking (both root array and nested inside object)
    fsm_d32 = _JsonFsmState(require_object=False)
    assert fsm_d32.step_bytes(b"[" * _MAX_JSON_DEPTH)
    assert len(fsm_d32.stack) == _MAX_JSON_DEPTH
    mask_d32 = tbl.build_allow_mask(fsm_d32)
    mask_d32_cached = tbl_cached.build_allow_mask(fsm_d32)
    np.testing.assert_array_equal(mask_d32, mask_d32_cached)
    assert not bool(mask_d32[vocab["["]]), "Opener '[' must be masked off at depth==32"
    assert not bool(mask_d32[vocab["{"]]), "Opener '{' must be masked off at depth==32"
    assert bool(mask_d32[vocab["]"]]), "Closer ']' must remain allowed at depth==32"

    # 2) Root string escapes (top=0 in _JST_STRING_ESC)
    fsm_esc = _JsonFsmState(require_object=False)
    assert fsm_esc.step_bytes(b'"hello\\')
    assert len(fsm_esc.stack) == 0
    mask_esc = tbl.build_allow_mask(fsm_esc)
    assert bool(mask_esc[vocab["n"]]), "Root escape '\\n' must be allowed at top=0"
    assert bool(mask_esc[vocab["u"]]), "Root escape '\\u' must be allowed at top=0"
    assert bool(mask_esc[vocab['"']]), "Root escape '\\\"' must be allowed at top=0"
    assert fsm_esc.step_bytes(b'u0041"')
    assert fsm_esc.complete is True

    # 3) Root multi-digit, float & scientific numbers (top=0 continuation + can_stop)
    fsm_num = _JsonFsmState(require_object=False)
    assert fsm_num.step_bytes(b"-4")
    assert len(fsm_num.stack) == 0
    assert fsm_num.can_stop is True
    assert fsm_num.complete is False
    mask_num = tbl.build_allow_mask(fsm_num)
    assert bool(mask_num[vocab["2"]]), "Root multi-digit continuation must be allowed"
    assert bool(mask_num[vocab["."]]), "Root float decimal '.' must be allowed"
    assert bool(mask_num[vocab["e"]]), "Root exponent 'e' must be allowed"
    assert bool(mask_num[stop_id]), "Stop token must be allowed when root number can_stop=True"
    assert fsm_num.step_bytes(b"2.1e+0")
    assert fsm_num.can_stop is True

    # 4) Nested depth>=2 post-close tokens (`},`, `"},`, `}}`, `],`)
    fsm_nested_obj = _JsonFsmState(require_object=True)
    assert fsm_nested_obj.step_bytes(b'{"a":{"b":1')
    assert len(fsm_nested_obj.stack) == 2
    mask_nobj = tbl.build_allow_mask(fsm_nested_obj)
    assert bool(mask_nobj[vocab["},"]]), "Nested depth=2 token '},' must be allowed"
    assert bool(mask_nobj[vocab["}}"]]), "Nested depth=2 token '}}' must be allowed"

    fsm_nested_str = _JsonFsmState(require_object=True)
    assert fsm_nested_str.step_bytes(b'{"a":{"b":"hello')
    assert len(fsm_nested_str.stack) == 2
    mask_nstr = tbl.build_allow_mask(fsm_nested_str)
    assert bool(mask_nstr[vocab['"},']]), "Nested depth=2 token '\"},' must be allowed"
    assert bool(mask_nstr[vocab['"},\n']]), "Nested depth=2 token '\"},\\n' must be allowed"
    assert bool(mask_nstr[vocab['"},"']]), "Nested depth=2 token '\"},\"' must be allowed"

    fsm_nested_arr = _JsonFsmState(require_object=False)
    assert fsm_nested_arr.step_bytes(b'[[1')
    assert len(fsm_nested_arr.stack) == 2
    mask_narr = tbl.build_allow_mask(fsm_nested_arr)
    assert bool(mask_narr[vocab["],"]]), "Nested depth=2 token '],' must be allowed"


# ---------------------------------------------------------------------------
# 3. _RadixPrefixCache: Disk LRU Cap, Allowlist, Gemma-3 Hit & Corrupt seq_len
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_radix_prefix_cache_disk_lru_allowlist_gemma3_and_corrupt_seq_len(
    tmp_path: Path,
) -> None:
    from boresight.config import BoresightSettings
    from boresight.engine.agent import ASK_SYSTEM_PROMPT
    from boresight.engine.asmie_runtime import _ASPX_MAGIC, AsmieRuntime

    class _FakeKv:
        def __init__(self, seq_len: int = 0) -> None:
            self.seq_len = seq_len

    class _FakeCtx:
        def __init__(self, *, corrupt_seq_delta: int = 0) -> None:
            self.kv = _FakeKv(0)
            self.corrupt_seq_delta = corrupt_seq_delta
            self.resets = 0
            self.evals: List[Tuple[int, int]] = []

        def reset_kv(self) -> None:
            self.kv.seq_len = 0
            self.resets += 1

        def eval_batch(self, token_ids: Sequence[int], pos0: int) -> None:
            self.evals.append((pos0, len(token_ids)))
            self.kv.seq_len = pos0 + len(token_ids)

        def prefix_save(self) -> bytes:
            header = _ASPX_MAGIC + self.kv.seq_len.to_bytes(4, "little")
            return header + (b"\x01" * 120)

        def prefix_restore(self, blob: bytes) -> None:
            assert blob[:4] == _ASPX_MAGIC
            stored = int.from_bytes(blob[4:8], "little")
            self.kv.seq_len = stored + self.corrupt_seq_delta

    class _ByteTokenizer:
        """Deterministic word/char tokenizer producing >= 30 tokens for system prompts."""

        def encode(self, text: str, add_special_tokens: bool = False):
            ids = [100 + (b % 200) for b in (text or "").encode("utf-8")]
            return type("Enc", (), {"ids": ids})()

        def decode(self, ids: Sequence[int], skip_special_tokens: bool = True) -> str:
            return ""

    cache_dir = tmp_path / ".aspx_cache"
    cfg = BoresightSettings.from_env(db_path=tmp_path / "dummy.db")
    cfg.readonly = False
    cfg.aspx_disk_cache = True
    cfg.aspx_cache_dir = cache_dir
    cfg.aspx_disk_max_mb = 16
    cfg.llm_template = "chatml"

    rt = AsmieRuntime(cfg)
    rt._loaded = True
    rt._tokenizer = _ByteTokenizer()
    ctx = _FakeCtx()

    # 1) Allowlist: external arbitrary caller system prompt stays RAM-only (zero disk .aspx!)
    ext_sys = (
        "You are an arbitrary external tenant system prompt with secret instructions "
        "that must never be persisted to the shared disk ASPX cache directory."
    )
    rt._prepare_radix_kv(
        ctx,
        [{"role": "system", "content": ext_sys}, {"role": "user", "content": "Hello turn 1"}],
        use_prefix_cache=True,
        max_tokens=64,
    )
    disk_files_after_ext = list(cache_dir.glob("*.aspx")) if cache_dir.exists() else []
    assert len(disk_files_after_ext) == 0, f"Untrusted caller prompt leaked to disk: {disk_files_after_ext}"

    # 2) Registered internal prompt IS persisted to disk & hits on cold restart
    rt._prepare_radix_kv(
        ctx,
        [{"role": "system", "content": ASK_SYSTEM_PROMPT}, {"role": "user", "content": "Explain SSRF"}],
        use_prefix_cache=True,
        max_tokens=64,
    )
    disk_files_after_int = list(cache_dir.glob("*.aspx"))
    assert len(disk_files_after_int) == 1

    # Cold-start second runtime loads from disk ASPX
    rt2 = AsmieRuntime(cfg)
    rt2._loaded = True
    rt2._tokenizer = _ByteTokenizer()
    ctx2 = _FakeCtx()
    _delta, _pos, hit2, hit_toks2, _created2 = rt2._prepare_radix_kv(
        ctx2,
        [{"role": "system", "content": ASK_SYSTEM_PROMPT}, {"role": "user", "content": "Explain XSS"}],
        use_prefix_cache=True,
        max_tokens=64,
    )
    assert hit2 is True and hit_toks2 >= 20
    assert rt2._radix_cache.disk_hits == 1

    # 3) Corrupt seq_len rejection (both disk & RAM!)
    corrupt_ctx = _FakeCtx(corrupt_seq_delta=77)
    rt3 = AsmieRuntime(cfg)
    rt3._loaded = True
    rt3._tokenizer = _ByteTokenizer()
    _d3, _p3, hit3, _ht3, _cr3 = rt3._prepare_radix_kv(
        corrupt_ctx,
        [{"role": "system", "content": ASK_SYSTEM_PROMPT}, {"role": "user", "content": "Corrupt probe"}],
        use_prefix_cache=True,
        max_tokens=64,
    )
    assert hit3 is False, "Corrupt seq_len disk ASPX must be rejected"
    assert corrupt_ctx.resets >= 1

    # RAM corrupt seq_len rejection
    _d4, _p4, hit4, _ht4, _cr4 = rt3._prepare_radix_kv(
        corrupt_ctx,
        [{"role": "system", "content": ASK_SYSTEM_PROMPT}, {"role": "user", "content": "Corrupt RAM probe"}],
        use_prefix_cache=True,
        max_tokens=64,
    )
    assert hit4 is False, "Corrupt seq_len RAM ASPX must be rejected"

    # 4) Disk LRU cap (max_files=32)
    cache_dir.mkdir(parents=True, exist_ok=True)
    for f in cache_dir.glob("*.aspx"):
        f.unlink()
    base_ts = time.time() - 1000
    for i in range(38):
        fp = cache_dir / f"old_{i:02d}.aspx"
        fp.write_bytes(_ASPX_MAGIC + (b"\x02" * 124))
        os.utime(fp, (base_ts + i, base_ts + i))
    rt._save_disk_aspx("newest_entry_0001", _ASPX_MAGIC + (b"\x03" * 124))
    remaining = sorted(p.name for p in cache_dir.glob("*.aspx"))
    assert len(remaining) <= 32, f"Expected <=32 disk .aspx files after LRU eviction, got {len(remaining)}"
    assert "old_00.aspx" not in remaining and "old_05.aspx" not in remaining
    assert any("newest_entry_0001" in nm for nm in remaining)

    # 5) Gemma-3 folded system-into-user prefix hit
    cfg_g3 = BoresightSettings.from_env(db_path=tmp_path / "dummy.db")
    cfg_g3.readonly = True
    cfg_g3.llm_template = "gemma3"
    rt_g3 = AsmieRuntime(cfg_g3)
    rt_g3._loaded = True
    rt_g3._tokenizer = _ByteTokenizer()
    ctx_g3 = _FakeCtx()

    _dg1, _pg1, hit_g1, _htg1, _crg1 = rt_g3._prepare_radix_kv(
        ctx_g3,
        [{"role": "system", "content": ASK_SYSTEM_PROMPT}, {"role": "user", "content": "First Gemma query"}],
        use_prefix_cache=True,
        max_tokens=64,
    )
    assert hit_g1 is False
    _dg2, _pg2, hit_g2, hit_toks_g2, _crg2 = rt_g3._prepare_radix_kv(
        ctx_g3,
        [{"role": "system", "content": ASK_SYSTEM_PROMPT}, {"role": "user", "content": "Second Gemma query"}],
        use_prefix_cache=True,
        max_tokens=64,
    )
    assert hit_g2 is True and hit_toks_g2 >= 20, "Gemma-3 folded system prompt must hit RAM Radix cache"


# ---------------------------------------------------------------------------
# 4. _IncrementalToolCallLexer, OpenAI/Ollama json_schema & Anthropic Indices
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_incremental_tool_lexer_and_protocol_schema_streaming_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from boresight.config import BoresightSettings
    from boresight.engine.asmie_runtime import (
        GenerationResult,
        _IncrementalToolCallLexer,
        _repair_truncated_json_object,
    )
    from boresight.main import create_app

    by_name = {
        "lookup_cve": {"name": "lookup_cve"},
        "search_reports": {"name": "search_reports"},
    }

    # 1) Message-mode zero false `tool_call_start` when content embeds fake JSON tool call
    msg_payload = (
        '{"content":"Example: {\\"action\\":\\"tool_call\\",\\"name\\":\\"lookup_cve\\",'
        '\\"arguments\\":{\\"id\\":\\"CVE-2021-41773\\"}}","action":"message"}'
    )
    lex1 = _IncrementalToolCallLexer(by_name=by_name)
    evs1: List[Dict[str, Any]] = []
    for i in range(0, len(msg_payload), 3):
        evs1.extend(lex1.feed(msg_payload[i : i + 3]))
    assert not any(e["type"] == "tool_call_start" for e in evs1), f"Bogus tool_call_start emitted: {evs1}"
    decoded1 = "".join(e["text"] for e in evs1 if e["type"] == "text_delta")
    assert '"action":"tool_call"' in decoded1

    # 2) UTF-16 surrogate pair split mid-escape across chunk boundaries
    surr_payload = '{"action":"message","content":"Emoji \\uD83D\\uDE00 \\n\\t\\"ok\\""}'
    lex2 = _IncrementalToolCallLexer(by_name=by_name)
    evs2: List[Dict[str, Any]] = []
    for ch in surr_payload:  # worst-case 1-char streaming
        evs2.extend(lex2.feed(ch))
    decoded2 = "".join(e["text"] for e in evs2 if e["type"] == "text_delta")
    assert decoded2 == 'Emoji \U0001f600 \n\t"ok"'

    # 3) Truncated prefix repair across tricky JSON cutpoints
    prefixes = [
        '{"id":"CVE-2021-41773',
        '{"id":"abc\\',
        '{"id":"\\u00',
        '{"id":',
        '{"id"',
        '{"id":"ok",',
        '{"arr":[1,2,',
        '{"nested":{"flag":tr',
    ]
    for pref in prefixes:
        suf, repaired = _repair_truncated_json_object(pref)
        parsed = json.loads(pref + suf)
        assert isinstance(parsed, dict) and isinstance(repaired, dict)

    # 4) parallel_tool_calls streaming emits 2 ordered tool calls
    par_payload = (
        '{"action":"tool_calls","calls":['
        '{"name":"lookup_cve","arguments":{"id":"CVE-2021-41773"}},'
        '{"name":"search_reports","arguments":{"query":"SSRF"}}]}'
    )
    lex3 = _IncrementalToolCallLexer(by_name=by_name, parallel_tool_calls=True)
    evs3: List[Dict[str, Any]] = []
    for i in range(0, len(par_payload), 4):
        evs3.extend(lex3.feed(par_payload[i : i + 4]))
    starts = [e for e in evs3 if e["type"] == "tool_call_start"]
    ends = [e for e in evs3 if e["type"] == "tool_call_end"]
    assert [s["name"] for s in starts] == ["lookup_cve", "search_reports"]
    assert [s["index"] for s in starts] == [0, 1]
    assert len(ends) == 2

    # 5) OpenAI & Ollama json_schema validation + repair retry, and Anthropic monotonic content_block index
    db_path = _build_synthetic_db(tmp_path / "proto.db")
    monkeypatch.delenv("BORESIGHT_API_TOKEN", raising=False)
    monkeypatch.delenv("BORESIGHT_API_TOKENS", raising=False)
    cfg = BoresightSettings.from_env(db_path=db_path)
    app = create_app(settings=cfg)

    class _MockProtoLlm:
        def __init__(self, settings: BoresightSettings) -> None:
            self.settings = settings
            self.available = True
            self.loaded = True
            self.executor = None
            self.json_calls = 0

        def count_tokens(self, text: str) -> int:
            return max(1, len((text or "").split()))

        def count_messages_tokens(self, msgs: Sequence[Dict[str, str]]) -> int:
            return sum(self.count_tokens(m.get("content", "")) for m in msgs)

        def health_info(self) -> Dict[str, Any]:
            return {"available": True, "loaded": True, "ctx_pool": {}, "aspx_prefix_cache": {}}

        def generate_json_sync(self, messages: Sequence[Dict[str, str]], **kwargs: Any):
            self.json_calls += 1
            if self.json_calls % 2 == 1:
                bad = {"unexpected": "wrong_shape"}
                txt = json.dumps(bad)
                obj = bad
            else:
                good = {"severity": "high", "score": 8.6}
                txt = json.dumps(good)
                obj = good
            return (
                obj,
                GenerationResult(
                    text=txt,
                    token_ids=[],
                    prompt_tokens=32,
                    completion_tokens=12,
                    latency_ms=5,
                    prefill_tok_per_sec=100.0,
                    decode_tok_per_sec=50.0,
                    prefix_cache_hit=False,
                    finish_reason="stop",
                ),
            )

        async def generate_tool_call_stream(self, messages: Sequence[Dict[str, str]], tools: Any, **kwargs: Any):
            gen = GenerationResult(
                text='{"action":"tool_call","name":"lookup_cve","arguments":{"id":"CVE-2021-41773"}}',
                token_ids=[],
                prompt_tokens=48,
                completion_tokens=18,
                latency_ms=6,
                prefill_tok_per_sec=100.0,
                decode_tok_per_sec=50.0,
                prefix_cache_hit=True,
                finish_reason="stop",
            )
            # Emit text_delta BEFORE tool_call_start to stress Anthropic monotonic block index!
            yield {"type": "text_delta", "text": "Checking CVE database now."}
            yield {"type": "tool_call_start", "index": 0, "name": "lookup_cve"}
            yield {"type": "tool_call_args_delta", "index": 0, "delta": '{"id":"CVE-2021-41773"}'}
            yield {"type": "tool_call_end", "index": 0, "name": "lookup_cve", "arguments": {"id": "CVE-2021-41773"}}
            yield {
                "type": "done",
                "result": {
                    "kind": "tool_calls",
                    "content": "Checking CVE database now.",
                    "tool_calls": [{"name": "lookup_cve", "arguments": {"id": "CVE-2021-41773"}}],
                    "gen": gen,
                },
            }

        def close(self) -> None:
            pass

    target_schema = {
        "type": "object",
        "properties": {
            "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
            "score": {"type": "number"},
        },
        "required": ["severity", "score"],
        "additionalProperties": False,
    }

    with TestClient(app) as client:
        mock_llm = _MockProtoLlm(cfg)
        app.state.llm = mock_llm

        # OpenAI json_schema validation triggers repair retry and returns valid schema JSON
        r_oa = client.post(
            "/v1/chat/completions",
            json={
                "model": "qwen2.5-coder-3b-instruct",
                "messages": [{"role": "user", "content": "Rate SSRF"}],
                "response_format": {
                    "type": "json_schema",
                    "json_schema": {"name": "rating", "schema": target_schema},
                },
            },
        )
        assert r_oa.status_code == 200, r_oa.text
        parsed_oa = json.loads(r_oa.json()["choices"][0]["message"]["content"])
        assert parsed_oa == {"severity": "high", "score": 8.6}
        assert mock_llm.json_calls == 2

        # Ollama /api/chat format JSON Schema dict triggers validation + repair retry
        r_ol_js = client.post(
            "/api/chat",
            json={
                "model": "qwen2.5-coder:3b-q4_0",
                "messages": [{"role": "user", "content": "Rate SSRF"}],
                "format": target_schema,
                "stream": False,
            },
        )
        assert r_ol_js.status_code == 200, r_ol_js.text
        parsed_ol = json.loads(r_ol_js.json()["message"]["content"])
        assert parsed_ol == {"severity": "high", "score": 8.6}

        # Ollama /api/chat streaming tool calling emits done:False tool frame + done:True telemetry
        r_ol_st = client.post(
            "/api/chat",
            json={
                "model": "qwen2.5-coder:3b-q4_0",
                "messages": [{"role": "user", "content": "Check CVE-2021-41773"}],
                "stream": True,
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "lookup_cve",
                            "description": "Lookup CVE",
                            "parameters": {"type": "object", "properties": {"id": {"type": "string"}}},
                        },
                    }
                ],
            },
        )
        assert r_ol_st.status_code == 200
        frames = [json.loads(ln) for ln in r_ol_st.text.splitlines() if ln.strip()]
        assert any(f.get("done") is False and (f.get("message") or {}).get("tool_calls") for f in frames)
        assert frames[-1]["done"] is True

        # Anthropic /v1/messages streaming text BEFORE tool_use -> monotonic content_block indices (0, 1)
        r_anth = client.post(
            "/v1/messages",
            json={
                "model": "qwen2.5-coder-3b-instruct",
                "max_tokens": 128,
                "stream": True,
                "messages": [{"role": "user", "content": "Check CVE-2021-41773"}],
                "tools": [
                    {
                        "name": "lookup_cve",
                        "description": "Lookup CVE",
                        "input_schema": {"type": "object", "properties": {"id": {"type": "string"}}},
                    }
                ],
            },
        )
        assert r_anth.status_code == 200, r_anth.text
        block_starts: List[Tuple[int, str]] = []
        for ln in r_anth.text.splitlines():
            if ln.startswith("data: "):
                ev = json.loads(ln[6:])
                if ev.get("type") == "content_block_start":
                    block_starts.append((int(ev["index"]), str(ev["content_block"]["type"])))
        assert block_starts == [(0, "text"), (1, "tool_use")], f"Non-monotonic block starts: {block_starts}"


# ---------------------------------------------------------------------------
# 5. Auth Fail-Closed, RFC 6750 401/403, RBAC, Audit Sink, Traceparent, Proxy CIDR
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_fail_closed_auth_rfc6750_rbac_audit_sink_traceparent_and_proxy_cidr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from boresight.config import BoresightSettings, load_api_tokens_strict, parse_api_tokens
    from boresight.main import _parse_trusted_proxies, create_app, resolve_client_ip

    # 1) Fail-closed token parser (missing file / malformed JSON -> RuntimeError; "*" -> all scopes)
    with pytest.raises(RuntimeError):
        parse_api_tokens("/nonexistent/path/to/boresight_tokens.json")
    with pytest.raises(RuntimeError):
        parse_api_tokens("./does_not_exist_tokens.json")
    with pytest.raises(RuntimeError):
        parse_api_tokens('[{"token": "broken_json"')
    with pytest.raises(RuntimeError):
        parse_api_tokens('{"not": "valid_schema_empty_list"}')

    star_map = parse_api_tokens('[{"token": "tok-star-01", "scopes": ["*"]}]')
    assert {"read", "write", "llm", "admin"}.issubset(set(star_map["tok-star-01"]))

    metrics_map = parse_api_tokens('[{"token": "tok-prom-01", "scopes": ["metrics"]}]')
    assert metrics_map["tok-prom-01"] == ["metrics"]

    # Missing file passed via env must fail closed in load_api_tokens_strict
    cfg_bad = BoresightSettings.from_env(db_path=tmp_path / "missing_tok.db")
    cfg_bad.api_tokens_raw = str(tmp_path / "absent_tokens.json")
    with pytest.raises(RuntimeError):
        load_api_tokens_strict(cfg_bad)

    # 2) Proxy CIDR rightmost-untrusted X-Forwarded-For extraction
    trusted = _parse_trusted_proxies("127.0.0.1/32,10.0.0.0/8")
    scope_trusted = {
        "client": ("10.1.2.3", 55555),
        "headers": [(b"x-forwarded-for", b"198.51.100.7, 203.0.113.9, 10.2.3.4")],
    }
    assert resolve_client_ip(scope_trusted, trusted) == "203.0.113.9"

    scope_untrusted = {
        "client": ("198.51.100.88", 55555),
        "headers": [(b"x-forwarded-for", b"203.0.113.9")],
    }
    assert resolve_client_ip(scope_untrusted, trusted) == "198.51.100.88"

    # 3) Live FastAPI app: RFC 6750 401/403, RBAC scopes, allow_private_docs, traceparent, file:// 0600 audit sink
    db_path = _build_synthetic_db(tmp_path / "rbac.db")
    audit_path = tmp_path / "audit.jsonl"
    tokens_file = tmp_path / "tokens.json"
    tokens_file.write_text(
        json.dumps(
            [
                {"token": "tok-read", "scopes": ["read"], "id": "reader"},
                {"token": "tok-prom", "scopes": ["metrics"], "id": "prometheus"},
                {"token": "tok-llm", "scopes": ["read", "llm"], "id": "analyst"},
                {"token": "tok-priv", "scopes": ["read", "llm", "private"], "id": "priv-analyst"},
                {"token": "tok-admin", "scopes": ["*"], "id": "root-admin"},
                {"token": "tok-exp", "scopes": ["admin"], "id": "expired", "expires_at": "2020-01-01T00:00:00Z"},
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("BORESIGHT_API_TOKENS", str(tokens_file))
    monkeypatch.delenv("BORESIGHT_API_TOKEN", raising=False)
    monkeypatch.setenv("BORESIGHT_AUDIT_SINK", f"file://{audit_path}")

    cfg = BoresightSettings.from_env(db_path=db_path)
    app = create_app(settings=cfg)

    with TestClient(app) as client:
        # RFC 6750: missing / invalid / expired -> 401 Unauthorized + WWW-Authenticate: Bearer
        for hdrs in (
            {},
            {"Authorization": "Bearer totally-wrong-token"},
            {"x-api-key": "totally-wrong-token"},
            {"Authorization": "Bearer tok-exp"},
        ):
            r401 = client.get("/api/v1/list_classes", headers=hdrs)
            assert r401.status_code == 401, f"Expected 401 for {hdrs}, got {r401.status_code}"
            assert "bearer" in (r401.headers.get("www-authenticate") or "").lower()

        # RFC 6750: valid token with insufficient scope -> 403 Forbidden
        r_doc_read = client.get("/api/v1/docs", headers={"Authorization": "Bearer tok-read"})
        assert r_doc_read.status_code == 403
        assert "insufficient_scope" in (r_doc_read.headers.get("www-authenticate") or "").lower()

        r_doc_priv = client.get("/api/v1/docs", headers={"Authorization": "Bearer tok-priv"})
        assert r_doc_priv.status_code == 200

        # allow_private_docs=True requires write|private|admin
        r_agent_deny = client.post(
            "/api/v1/agent/run",
            headers={"Authorization": "Bearer tok-llm"},
            json={"prompt": "check notes", "allow_private_docs": True},
        )
        assert r_agent_deny.status_code == 403

        # Dedicated metrics-only scrape token: allowed on /metrics, denied 403 on API routes
        assert client.get("/metrics", headers={"Authorization": "Bearer tok-prom"}).status_code == 200
        assert client.get("/api/v1/list_classes", headers={"Authorization": "Bearer tok-prom"}).status_code == 403

        # Admin diagnostics require admin scope
        assert client.get("/api/v1/system/doctor", headers={"Authorization": "Bearer tok-read"}).status_code == 403
        assert client.get("/api/v1/receipts/verify", headers={"Authorization": "Bearer tok-read"}).status_code == 403
        assert client.post("/api/v1/receipts/rotate", headers={"Authorization": "Bearer tok-priv"}).status_code == 403

        # Health path redaction for non-admin vs admin (JSON-encoded check handles Windows backslashes)
        h_read = client.get("/api/v1/system/health", headers={"Authorization": "Bearer tok-read"}).json()
        h_admin = client.get("/api/v1/system/health", headers={"Authorization": "Bearer tok-admin"}).json()
        encoded_db_path = json.dumps(str(db_path))
        assert encoded_db_path not in json.dumps(h_read), "Non-admin health leaked absolute DB path!"
        assert str(db_path) not in json.dumps(h_read), "Non-admin health leaked absolute DB path!"
        assert (
            h_admin.get("sqlite", {}).get("db_path") == str(db_path)
            or h_admin.get("db_path") == str(db_path)
            or encoded_db_path in json.dumps(h_admin)
        )

        # W3C traceparent propagation
        in_trace_id = "0af7651916cd43dd8448eb211c80319c"
        in_parent = "b7ad6b7169203331"
        r_tp = client.get(
            "/api/v1/list_classes",
            headers={
                "Authorization": "Bearer tok-read",
                "traceparent": f"00-{in_trace_id}-{in_parent}-01",
            },
        )
        assert r_tp.status_code == 200
        out_tp = r_tp.headers.get("traceparent") or ""
        parts = out_tp.split("-")
        assert len(parts) == 4 and parts[0] == "00" and parts[1] == in_trace_id and parts[2] != in_parent

    # Verify file:// audit sink exists with 0600 permissions and logged auth failures + trace_id
    assert audit_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(audit_path.stat().st_mode) == 0o600
    audit_lines = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(audit_lines) >= 3
    assert any("auth" in str(ev.get("event") or "") for ev in audit_lines)


# ---------------------------------------------------------------------------
# 6. Bounded /metrics, Pre-Auth Rate Limit, /readyz Isolation, SVG CSP & MCP Quota
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_bounded_metrics_preauth_ratelimit_readyz_isolation_svg_csp_and_mcp_quota(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from boresight.api.mcp import _McpSessionStore
    from boresight.config import BoresightSettings
    from boresight.main import create_app

    db_path = _build_synthetic_db(tmp_path / "sec_ops.db")

    # Prepare valid SVG logo + symlink escape outside logos dir
    logos_dir = db_path.parent / "logos"
    logos_dir.mkdir(parents=True, exist_ok=True)
    (logos_dir / "clean.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4"/></svg>',
        encoding="utf-8",
    )
    outside_file = tmp_path / "secret_outside.svg"
    outside_file.write_text("<svg>secret</svg>", encoding="utf-8")
    escape_link = logos_dir / "escape.svg"
    escape_link.symlink_to(outside_file)

    monkeypatch.delenv("BORESIGHT_API_TOKEN", raising=False)
    monkeypatch.delenv("BORESIGHT_API_TOKENS", raising=False)
    monkeypatch.setenv("BORESIGHT_RATE_LIMIT_RPM", "0")
    cfg = BoresightSettings.from_env(db_path=db_path)
    app = create_app(settings=cfg)

    with TestClient(app) as client:
        # 1) Bounded /metrics O(1) cardinality under 500 random 404 paths
        for i in range(500):
            if i % 3 == 0:
                p = f"/api/v1/system/bogus-{uuid.uuid4().hex[:10]}"
            elif i % 3 == 1:
                p = f"/api/v1/nonexistent-{uuid.uuid4().hex[:10]}"
            else:
                p = f"/api/bogus-{uuid.uuid4().hex[:10]}"
            resp = client.get(p)
            assert resp.status_code == 404

        card = app.state.metrics.cardinality()
        assert card["http_requests"] <= 20, f"Unbounded /metrics cardinality: {card}"
        m_text = client.get("/metrics").text
        assert 'path_group="/_unmatched"' in m_text
        assert "bogus-" not in m_text and "nonexistent-" not in m_text

        # 2) /readyz stays fast (<250ms) under 100% read_executor saturation!
        read_ex = app.state.read_executor
        gate = threading.Event()
        started = threading.Barrier(read_ex._max_workers + 1)

        def _hold_worker() -> None:
            started.wait(timeout=5.0)
            gate.wait(timeout=10.0)

        futs = [read_ex.submit(_hold_worker) for _ in range(read_ex._max_workers)]
        started.wait(timeout=5.0)
        try:
            t0 = time.perf_counter()
            r_ready = client.get("/readyz")
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert r_ready.status_code == 200
            assert r_ready.json().get("status") == "ready"
            assert r_ready.json().get("sqlite_ok") is True
            assert dt_ms < 500.0, f"/readyz stalled during read_executor saturation: {dt_ms:.1f}ms"
        finally:
            gate.set()
            for f in futs:
                f.result(timeout=5.0)

        # 3) /logos/*.svg strict sandbox CSP + symlink escape rejection
        r_svg = client.get("/logos/clean.svg")
        assert r_svg.status_code == 200
        assert r_svg.headers.get("content-security-policy") == "default-src 'none'; sandbox"
        assert r_svg.headers.get("x-content-type-options") == "nosniff"

        r_esc = client.get("/logos/escape.svg")
        assert r_esc.status_code == 400

        # 4) MCP 64-session per-principal 429 quota
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "qa-test", "version": "1.0"},
            },
        }
        sids: List[str] = []
        for _ in range(64):
            ri = client.post("/api/mcp", json=init_payload)
            assert ri.status_code == 200, f"MCP init failed before quota: {ri.status_code} {ri.text}"
            sids.append(ri.headers["mcp-session-id"])
        assert len(set(sids)) == 64

        r_65 = client.post("/api/mcp", json=init_payload)
        assert r_65.status_code == 429, f"Expected 429 on 65th MCP session, got {r_65.status_code}"

    # 5) Typed stateless cancel isolation in _McpSessionStore
    store = _McpSessionStore()
    s1 = store.create("2025-06-18", principal="alice")
    ev_int = store.register_inflight(s1.session_id, 1)
    ev_str = store.register_inflight(s1.session_id, "1")
    store.mark_cancelled(s1.session_id, 1)
    assert ev_int.is_set() is True
    assert ev_str.is_set() is False, "Integer ID 1 collided with string ID '1'!"

    ev_stateless = store.register_inflight(None, 1)
    store.mark_cancelled(None, 1)
    assert ev_stateless.is_set() is False, "Stateless request was hijacked by anonymous cancel!"

    # 6) Outer pre-auth IP rate limit throttles unauthenticated flood with 429
    monkeypatch.setenv("BORESIGHT_API_TOKEN", "valid-secret-token")
    monkeypatch.setenv("BORESIGHT_RATE_LIMIT_RPM", "5")
    cfg_rl = BoresightSettings.from_env(db_path=db_path)
    app_rl = create_app(settings=cfg_rl)
    with TestClient(app_rl) as c_rl:
        statuses = [
            c_rl.get("/api/v1/list_classes", headers={"Authorization": "Bearer bad-tok"}).status_code
            for _ in range(12)
        ]
        assert 401 in statuses
        assert 429 in statuses, f"Outer pre-auth rate limiter did not fire 429: {statuses}"


# ---------------------------------------------------------------------------
# 7. YAML Billion Laughs, OSV Dict+List, CVSS 3.x, Entity Links, CWE Non-Hijack & Gzip Bomb
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_yaml_billion_laughs_osv_cvss_entity_links_cwe_nonhijack_and_gzip_bomb(
    tmp_path: Path,
) -> None:
    from boresight.core.cves import compute_cvss_base_score, match_osv_advisories, osv_version_affected
    from boresight.core.subdomains import SubdomainStore
    from boresight.core.workflows import safe_load_yaml_no_aliases
    from boresight.sdk import BoresightKB

    # 1) SEC-P0-05: YAML Billion Laughs alias & depth-16 rejection
    billion_laughs = (
        "a: &a ['lol','lol','lol','lol','lol']\n"
        "b: &b [*a,*a,*a,*a,*a]\n"
        "c: [*b,*b,*b,*b,*b]\n"
    )
    with pytest.raises(ValueError, match="(?i)alias"):
        safe_load_yaml_no_aliases(billion_laughs)

    deep_yaml = "a:\n" + "".join("  " * i + f"k{i}:\n" for i in range(1, 20)) + "  " * 20 + "v: 1\n"
    with pytest.raises(ValueError, match="(?i)depth"):
        safe_load_yaml_no_aliases(deep_yaml)

    # 2) ENG-P0-04: OSV dict+list schema + offline CVSS 3.0 / 3.1 calculator
    list_ranges = [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}]
    dict_ranges = {
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.5.0"}]}],
        "versions": ["2.0.1", "2.0.2"],
    }
    assert osv_version_affected("1.2.3", list_ranges) is True
    assert osv_version_affected("1.5.0", list_ranges) is False
    assert osv_version_affected("1.2.3", dict_ranges) is True
    assert osv_version_affected("2.0.1", dict_ranges) is True
    assert osv_version_affected("2.0.3", dict_ranges) is False

    # Official FIRST.org CVSS 3.1 & 3.0 vectors
    assert compute_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert compute_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N") == 5.4
    assert compute_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert compute_cvss_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert compute_cvss_base_score("NOT-A-CVSS-VECTOR") is None

    db_path = _build_synthetic_db(tmp_path / "intel.db")
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO osv_advisories(
                id, ecosystem, package, aliases_json, summary, severity, cvss, affected_ranges, fixed_versions
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "GHSA-dict-0001",
                "PyPI",
                "demo-pkg",
                '["CVE-2026-0001"]',
                "Dict ranges advisory",
                "critical",
                9.8,
                json.dumps(dict_ranges),
                '["1.5.0"]',
            ),
        )
        # ENG-P0-05: CWE-79 hub with 35 report edges + 1 sigma + 1 exploitdb edge
        for rid in range(600001, 600036):
            conn.execute(
                "INSERT INTO entity_links(src_type, src_id, rel, dst_type, dst_id, weight, source) VALUES (?, ?, ?, ?, ?, ?, ?)",
                ("cwe", "CWE-79", "weakness_of", "report", str(rid), 1.5, "test"),
            )
        conn.execute(
            "INSERT INTO entity_links(src_type, src_id, rel, dst_type, dst_id, weight, source) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("cwe", "CWE-79", "detected_by", "sigma", "11111111-2222-3333-4444-555555555555", 1.0, "test"),
        )
        conn.execute(
            "INSERT INTO entity_links(src_type, src_id, rel, dst_type, dst_id, weight, source) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("cwe", "CWE-79", "exploited_by", "exploitdb", "EDB-51234", 1.0, "test"),
        )
        conn.commit()
    finally:
        conn.close()

    with BoresightKB(db_path, readonly=True) as kb:
        # Verify match_osv_advisories with dict affected_ranges
        adv_hit = match_osv_advisories(kb.db, "demo-pkg", "2.0.1", ecosystem="PyPI")
        assert len(adv_hit) == 1 and adv_hit[0]["id"] == "GHSA-dict-0001"
        assert match_osv_advisories(kb.db, "demo-pkg", "3.0.0", ecosystem="PyPI") == []

        # Verify enrich_findings rejects YAML Billion Laughs
        with pytest.raises(ValueError, match="(?i)alias"):
            kb.enrich_findings(billion_laughs, fmt="ebpf-sentinel")

        # ENG-P0-05: entity_links hub quota preserves sigma & exploitdb edges under 35-report hub
        boosts = kb.search_engine._entity_links_boost_map(
            {"security_ids": [("cwe", "CWE-79")]},
            ("reports", "techniques", "cves"),
        )
        rep_boosts = [k for k in boosts if k[0] == "reports"]
        tech_boosts = [k for k in boosts if k[0] == "techniques"]
        assert len(rep_boosts) <= 20, f"Per-dst_type quota exceeded: {len(rep_boosts)}"
        assert len(tech_boosts) >= 2, f"Sigma/Exploit-DB edges starved or unmapped: {boosts}"

        # ENG-P0-06: (CWE-NNN) non-hijack on long multi-clause query vs short exact CWE query
        short_res = kb.hybrid_search("CWE-918", scope="all", mode="lexical", limit=5)["results"]
        assert short_res and short_res[0]["scope"] == "techniques"

        long_q = "webhook preview endpoint follows 302 redirect to AWS cloud metadata service (CWE-918)"
        soft_boosts: Dict[Tuple[str, Any], Tuple[float, str]] = {}
        pinned = kb.search_engine._embedded_id_hits(
            long_q,
            ("reports", "sections", "techniques", "cves"),
            program=None,
            topic=None,
            min_severity=None,
            status=None,
            source=None,
            soft_boosts_out=soft_boosts,
        )
        assert pinned == [], f"Long (CWE-918) query should not hard-pin at 0.96: {pinned}"
        assert any(k[0] == "techniques" and abs(v[0] - 0.004) < 1e-6 for k, v in soft_boosts.items())

        long_res = kb.hybrid_search(long_q, scope="all", mode="lexical", limit=5)["results"]
        assert float(short_res[0]["rrf_score"]) >= 0.96
        assert all(float(r["rrf_score"]) < 0.5 for r in long_res), (
            f"Long (CWE-918) query must not hard-pin at 0.96: {long_res[:2]}"
        )
        assert any(r["scope"] == "reports" and int(r["id"]) == 341876 for r in long_res[:3])

        # SEC-P1-08: SubdomainStore anti-gzip-bomb streaming cap
        sub_dir = db_path.parent / "subdomains"
        sub_dir.mkdir(parents=True, exist_ok=True)
        bomb_gz = sub_dir / "bombtarget.txt.gz"
        with gzip.open(bomb_gz, "wb") as gz:
            gz.write((b"sub.bombtarget.example.invalid\n") * 20_000)  # ~620 KiB uncompressed
        assert bomb_gz.stat().st_size < 10_000  # highly compressed
        store = SubdomainStore(kb.db, max_decompressed_bytes=65_536)
        with pytest.raises(ValueError, match="(?i)exceeds cap"):
            store.hosts("bombtarget")


# ---------------------------------------------------------------------------
# 8. Receipt Ledger v3: args_json/result_summary Tamper, flock Rotation & Checkpoints
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_receipt_ledger_v3_tamper_flock_rotation_and_checkpoint_truncation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from boresight.core.db import Database
    from boresight.engine.receipts import (
        keyring_path_for,
        record_receipt,
        verify_chain,
        verify_checkpoint,
        write_checkpoint,
    )

    db_path = _build_synthetic_db(tmp_path / "rcpt_v3.db")
    monkeypatch.setenv("BORESIGHT_RECEIPT_KEY", str(db_path.parent / ".receipt_key"))
    db = Database(db_path, readonly=False)
    try:
        r1 = record_receipt(db, caller="qa", tool_name="t1", args={"q": "a"}, result={"ok": 1}, summary="sum-1")
        r2 = record_receipt(db, caller="qa", tool_name="t2", args={"q": "b"}, result={"ok": 2}, summary="sum-2")
        r3 = record_receipt(db, caller="qa", tool_name="t3", args={"q": "c"}, result={"ok": 3}, summary="sum-3")
        assert r1["hmac_alg"] == "hmac-sha256-v3"
        assert [r1["seq_no"], r2["seq_no"], r3["seq_no"]] == [1, 2, 3]
        assert verify_chain(db)["ok"] is True

        # Tamper args_json directly (without touching args_sha256 or receipt_hmac)
        with db.state_write_tx() as conn:
            orig_args = conn.execute(
                "SELECT args_json FROM tool_receipts WHERE receipt_id = ?", (r2["receipt_id"],)
            ).fetchone()["args_json"]
            conn.execute(
                "UPDATE tool_receipts SET args_json = ? WHERE receipt_id = ?",
                ('{"q":"TAMPERED"}', r2["receipt_id"]),
            )
        chk_args = verify_chain(db)
        assert chk_args["ok"] is False
        assert any("args_json_mismatch" in b for b in chk_args["broken"])
        with db.state_write_tx() as conn:
            conn.execute(
                "UPDATE tool_receipts SET args_json = ? WHERE receipt_id = ?",
                (orig_args, r2["receipt_id"]),
            )
        assert verify_chain(db)["ok"] is True

        # Tamper result_summary directly
        with db.state_write_tx() as conn:
            orig_sum = conn.execute(
                "SELECT result_summary FROM tool_receipts WHERE receipt_id = ?", (r2["receipt_id"],)
            ).fetchone()["result_summary"]
            conn.execute(
                "UPDATE tool_receipts SET result_summary = ? WHERE receipt_id = ?",
                ("TAMPERED_SUMMARY", r2["receipt_id"]),
            )
        chk_sum = verify_chain(db)
        assert chk_sum["ok"] is False
        assert any("result_summary_mismatch" in b for b in chk_sum["broken"])
        with db.state_write_tx() as conn:
            conn.execute(
                "UPDATE tool_receipts SET result_summary = ? WHERE receipt_id = ?",
                (orig_sum, r2["receipt_id"]),
            )
        assert verify_chain(db)["ok"] is True

        # Write external checkpoint -> append 1 receipt -> verify_checkpoint PASS
        cp_file = tmp_path / "external_cp.json"
        write_checkpoint(db, checkpoint_path=cp_file)
        r4 = record_receipt(db, caller="qa", tool_name="t4", args={"q": "d"}, result={"ok": 4}, summary="sum-4")
        vc_ok = verify_checkpoint(db, checkpoint_path=cp_file)
        assert vc_ok["ok"] is True and vc_ok["appended_since_checkpoint"] == 1

        # Tail truncation detection (delete rows 3 & 4 so current_count < checkpoint_count)
        with db.state_write_tx() as conn:
            conn.execute("DELETE FROM tool_receipts WHERE receipt_id IN (?, ?)", (r3["receipt_id"], r4["receipt_id"]))
        vc_tail = verify_checkpoint(db, checkpoint_path=cp_file)
        assert vc_tail["ok"] is False and vc_tail["truncation_detected"] is True

        # Head truncation detection (delete genesis row 1)
        with db.state_write_tx() as conn:
            conn.execute("DELETE FROM tool_receipts WHERE receipt_id = ?", (r1["receipt_id"],))
        vc_head = verify_checkpoint(db, checkpoint_path=cp_file)
        assert vc_head["ok"] is False and vc_head["truncation_detected"] is True
    finally:
        db.close()

    # Multi-process flock key rotation preserves 100% of concurrently rotated keys
    key_path = db_path.parent / ".receipt_key"
    worker_code = (
        "import sys; sys.path.insert(0, 'backend'); "
        "from pathlib import Path; "
        "from boresight.engine.receipts import rotate_key; "
        "res = rotate_key(key_path=Path(sys.argv[1]), label=f'w{sys.argv[2]}'); "
        "print(res['key_id'])"
    )
    procs = [
        subprocess.Popen(
            [str(VENV_PYTHON), "-c", worker_code, str(key_path), str(i)],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for i in range(6)
    ]
    created_kids: List[str] = []
    for p in procs:
        out, err = p.communicate(timeout=20)
        assert p.returncode == 0, f"Concurrent rotate_key failed: {err}"
        created_kids.append(out.strip())

    kr_path = keyring_path_for(key_path)
    kr_doc = json.loads(kr_path.read_text(encoding="utf-8"))
    for kid in created_kids:
        assert kid in kr_doc["keys"], f"Lost key {kid} during concurrent flock rotation!"
    assert len(kr_doc["keys"]) >= 7
    if os.name != "nt":
        assert stat.S_IMODE(kr_path.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# 9. Pack Hardening: NO_COPY, Zip FIFO/Symlink, Lazy Tar & Trigger WHEN/Subquery
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_pack_nocopy_zip_fifo_symlink_lazy_tar_and_trigger_when_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from boresight.pipeline.pack_exporter import (
        _audit_sqlite_schema_allowlist,
        _is_safe_fts_trigger_sql,
        export_pack,
        import_pack,
        verify_pack,
    )

    db_path = _build_synthetic_db(tmp_path / "pack_src.db")
    pack_dir = tmp_path / "pack_out"
    export_pack(db_path, pack_dir, include_assets=False)

    # 1) BORESIGHT_VERIFY_NO_COPY=1 verifies pack without copying boresight.db
    monkeypatch.setenv("BORESIGHT_VERIFY_NO_COPY", "1")
    v_res = verify_pack(pack_dir)
    assert v_res["passed"] is True, f"NO_COPY verify_pack failed: {v_res}"
    assert v_res["db_checks"]["fts5_mode"] == "readonly_immutable"

    # 2) Zip FIFO rejection (mode 0o010644)
    fifo_zip = tmp_path / "fifo_attack.zip"
    with zipfile.ZipFile(fifo_zip, "w") as zf:
        zi = zipfile.ZipInfo("manifest.json")
        zi.external_attr = 0o010644 << 16  # S_IFIFO
        zf.writestr(zi, "{}")
    with pytest.raises(ValueError):
        import_pack(fifo_zip, tmp_path / "out_fifo.db")

    # 3) Zip symlink rejection (mode 0o120777)
    sym_zip = tmp_path / "sym_attack.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("manifest.json")
        zi.external_attr = 0o120777 << 16  # S_IFLNK
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(ValueError, match="(?i)symlink"):
        import_pack(sym_zip, tmp_path / "out_sym.db")

    # 4) Lazy tar extraction rejects traversal and symlink entries cleanly
    bad_tar = tmp_path / "bad_pack.tar.gz"
    with tarfile.open(bad_tar, "w:gz") as tf:
        ti = tarfile.TarInfo(name="../escape.txt")
        data = b"pwned"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    with pytest.raises(ValueError):
        import_pack(bad_tar, tmp_path / "out_tar.db")

    # 5) Trigger WHEN / subquery / arbitrary function rejection
    evil_trigger_when = (
        "CREATE TRIGGER reports_ai AFTER INSERT ON reports WHEN (SELECT 1) BEGIN "
        "INSERT INTO reports_fts(rowid, title) VALUES (new.id, new.title); END"
    )
    evil_trigger_subq = (
        "CREATE TRIGGER reports_ai AFTER INSERT ON reports BEGIN "
        "INSERT INTO reports_fts(rowid, title) VALUES (new.id, (SELECT name FROM sqlite_master LIMIT 1)); END"
    )
    assert _is_safe_fts_trigger_sql("reports_ai", "reports", evil_trigger_when) is False
    assert _is_safe_fts_trigger_sql("reports_ai", "reports", evil_trigger_subq) is False

    # Schema allowlist detects an injected malicious trigger in a live SQLite DB
    poisoned_db = _build_synthetic_db(tmp_path / "poisoned_trig.db")
    pconn = sqlite3.connect(str(poisoned_db))
    try:
        pconn.execute(
            "CREATE TRIGGER evil_when AFTER INSERT ON reports WHEN (1=1) "
            "BEGIN INSERT INTO reports_fts(rowid, title) VALUES (new.id, new.title); END;"
        )
        pconn.commit()
        violations = _audit_sqlite_schema_allowlist(pconn)
        assert any("evil_when" in v for v in violations), f"Failed to flag WHEN trigger: {violations}"
    finally:
        pconn.close()


# ---------------------------------------------------------------------------
# 10. SDK Zero-Leak Close, Async Lock, Signed Bundles + verify_bundle.py & CLI
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v05_sdk_close_zero_thread_leak_async_lock_bundle_verify_and_cli_exports(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from boresight.config import BoresightSettings
    from boresight.core.ecosystem import validate_ecosystem_payload
    from boresight.main import create_app
    from boresight.sdk import AsyncBoresightKB, BoresightKB

    db_path = _build_synthetic_db(tmp_path / "sdk_cli.db")
    monkeypatch.setenv("BORESIGHT_RECEIPT_KEY", str(db_path.parent / ".receipt_key"))

    # 1) BoresightKB.close() leaks ZERO `bs-search` threads
    def _bs_search_threads() -> int:
        return sum(1 for t in threading.enumerate() if t.is_alive() and t.name.startswith("bs-search"))

    baseline_threads = _bs_search_threads()
    kb = BoresightKB(db_path, readonly=False)
    kb.hybrid_search("SSRF cloud metadata", scope="all", mode="lexical", limit=5)
    kb.close()
    assert _bs_search_threads() <= baseline_threads, "bs-search threads leaked after BoresightKB.close()!"

    # 2) AsyncBoresightKB concurrent lazy-open asyncio.Lock constructs exactly 1 BoresightKB
    orig_init = BoresightKB.__init__
    init_calls = 0

    def _counted_init(self, *args, **kwargs):
        nonlocal init_calls
        init_calls += 1
        return orig_init(self, *args, **kwargs)

    async def _run_async_lock_check() -> None:
        akb = AsyncBoresightKB(db_path, readonly=True)
        try:
            results = await asyncio.gather(*(akb.list_classes() for _ in range(8)))
            assert len(results) == 8
            assert all(r["total_reports"] >= 2 for r in results)
        finally:
            await akb.close()

    monkeypatch.setattr(BoresightKB, "__init__", _counted_init)
    try:
        asyncio.run(_run_async_lock_check())
    finally:
        monkeypatch.setattr(BoresightKB, "__init__", orig_init)
    assert init_calls == 1, f"AsyncBoresightKB raced lazy init: {init_calls} instances created!"

    # 3) Signed engagement bundle (SDK + standalone verify_bundle.py + tamper detection + REST endpoint)
    bundle_zip = tmp_path / "eng_bundle.zip"
    with BoresightKB(db_path, readonly=False) as kb_w:
        kb_w.call_tool("boresight_list_classes", {}, record_audit=True)
        kb_w.create_engagement("qa-eng-v05", "QA v0.5 Engagement", target="Shopify", program="Shopify")
        kb_w.pin_engagement_artifact(
            "qa-eng-v05",
            "note",
            "SSRF Finding Draft",
            payload={"predicted_class": "SSRF", "predicted_severity": "high"},
            content_md="Verified SSRF metadata boundary check.",
        )
        b_res = kb_w.export_engagement_bundle("qa-eng-v05", out_path=bundle_zip)
        assert b_res["ok"] is True and bundle_zip.is_file()
        assert b_res["signed"] is True and b_res["receipt_chain_valid"] is True

    extract_dir = tmp_path / "bundle_extracted"
    with zipfile.ZipFile(bundle_zip, "r") as zf:
        zf.extractall(extract_dir)
    html_body = (extract_dir / "executive_report.html").read_text(encoding="utf-8")
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', html_body, re.I), (
        "Bundle HTML must have zero external resource URLs"
    )
    assert "fonts.googleapis" not in html_body and "cdn." not in html_body
    assert "<svg" in html_body

    v_proc = subprocess.run(
        [str(VENV_PYTHON), str(extract_dir / "verify_bundle.py")],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert v_proc.returncode == 0, f"verify_bundle.py failed: {v_proc.stderr}"

    # Tamper 1 file -> verify_bundle.py MUST exit non-zero
    (extract_dir / "executive_report.md").write_text("TAMPERED", encoding="utf-8")
    v_tamper = subprocess.run(
        [str(VENV_PYTHON), str(extract_dir / "verify_bundle.py")],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert v_tamper.returncode != 0

    # Also verify REST POST /api/v1/engagements/{slug}/bundle endpoint + its --zip verifier
    monkeypatch.delenv("BORESIGHT_API_TOKEN", raising=False)
    monkeypatch.delenv("BORESIGHT_API_TOKENS", raising=False)
    app = create_app(settings=BoresightSettings.from_env(db_path=db_path))
    with TestClient(app) as client:
        r_b = client.post("/api/v1/engagements/qa-eng-v05/bundle")
        assert r_b.status_code == 200 and r_b.headers["content-type"] == "application/zip"
        api_zip = tmp_path / "api_bundle.zip"
        api_zip.write_bytes(r_b.content)
        with zipfile.ZipFile(api_zip, "r") as zf:
            api_verifier = tmp_path / "api_verify_bundle.py"
            api_verifier.write_bytes(zf.read("verify_bundle.py"))
        v_api = subprocess.run(
            [
                str(VENV_PYTHON),
                str(api_verifier),
                "--zip",
                str(api_zip),
                "--key-file",
                str(db_path.parent / ".receipt_key"),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert v_api.returncode == 0, f"API verify_bundle.py failed: {v_api.stdout} {v_api.stderr}"

    # 4) CLI `boresight export --target metamorph|bounty-report-studio|ebpf-sentinel`
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}
    for target in ("metamorph", "bounty-report-studio", "ebpf-sentinel"):
        p_exp = subprocess.run(
            [
                str(VENV_CLI),
                "export",
                "--target",
                target,
                "--program",
                "Shopify",
                "--db",
                str(db_path),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_exp.returncode == 0, f"boresight export --target {target} failed: {p_exp.stderr}"
        parsed = yaml.safe_load(p_exp.stdout) if target == "ebpf-sentinel" else json.loads(p_exp.stdout)
        ok_s, errs_s = validate_ecosystem_payload(target, parsed)
        assert ok_s, f"{target} schema validation failed: {errs_s}"

    # 5) CLI `boresight init --pull-pack` fails closed without hash on custom URL
    p_pull = subprocess.run(
        [
            str(VENV_CLI),
            "init",
            "--pull-pack",
            "--pack-url",
            "https://example.invalid/custom-pack.tar.gz",
            "--db",
            str(tmp_path / "init_fail.db"),
            "--json",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert p_pull.returncode != 0, f"Expected fail-closed exit on unsigned --pull-pack: {p_pull.stdout}"

    # 6) CLI `boresight models pull --profile edge --dry-run` works cleanly offline
    p_edge = subprocess.run(
        [str(VENV_CLI), "models", "pull", "--profile", "edge", "--dry-run", "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert p_edge.returncode == 0, f"models --profile edge --dry-run failed: {p_edge.stderr}"
    edge_doc = json.loads(p_edge.stdout)
    assert edge_doc.get("profile") == "edge"
    assert edge_doc.get("dry_run") is True


@pytest.mark.synthetic
def test_v06_cli_init_pull_pack_sha_validation_no_nameerror(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """P0 regression test: `_cmd_init --pull-pack` validates SHA-256 without NameError."""
    from boresight.cli import main as cli_main

    monkeypatch.setenv("BORESIGHT_OFFLINE", "1")
    db_file = tmp_path / "init_sha.db"

    # 1) Custom URL with missing SHA fails closed with exit 1 (no NameError)
    rc_missing = cli_main([
        "init",
        "--pull-pack",
        "--pack-url",
        "https://example.invalid/custom-pack.tar.gz",
        "--db",
        str(db_file),
        "--json",
    ])
    assert rc_missing == 1
    out1 = json.loads(capsys.readouterr().out)
    assert out1["ok"] is False and "64-character lowercase hex" in out1["steps"][0]["error"]

    # 2) Custom URL with malformed (non-64-hex) SHA fails closed with exit 1 (no NameError)
    rc_bad_sha = cli_main([
        "init",
        "--pull-pack",
        "--pack-url",
        "https://example.invalid/custom-pack.tar.gz",
        "--expected-sha256",
        "deadbeef",
        "--db",
        str(db_file),
        "--json",
    ])
    assert rc_bad_sha == 1
    out2 = json.loads(capsys.readouterr().out)
    assert out2["ok"] is False and "64-character lowercase hex" in out2["steps"][0]["error"]

    # 3) Official allowlisted release URL with valid 64-hex SHA in --dry-run mode succeeds cleanly offline
    valid_sha = "a" * 64
    rc_dry = cli_main([
        "init",
        "--embedder-only",
        "--pull-pack",
        "--pack-url",
        "https://github.com/xonoxitron/boresight/releases/download/v0.6.0/boresight-pack-v0.6.0.tar.gz",
        "--expected-sha256",
        valid_sha,
        "--db",
        str(db_file),
        "--dry-run",
        "--json",
    ])
    assert rc_dry == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["ok"] is True and out3["dry_run"] is True


@pytest.mark.synthetic
def test_v06_schema_packaging_and_suite_exporters(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 4-surface schema staging and all 6 suite exporters across SDK, REST, and CLI."""
    from boresight._data import _sync_build
    from boresight.config import BoresightSettings
    from boresight.core.ecosystem import (
        VALID_ECOSYSTEM_TARGETS,
        load_ecosystem_schema,
        normalize_target,
        resolve_schema_path,
        validate_ecosystem_payload,
    )
    from boresight.main import create_app
    from boresight.sdk import BoresightKB

    # 1) All 6 schemas resolve cleanly and validate as Draft 2020-12 JSON objects
    assert set(VALID_ECOSYSTEM_TARGETS) == {
        "metamorph",
        "bounty-report-studio",
        "ebpf-sentinel",
        "bulkhead-kev-catalog",
        "ironforge-cti-pack",
        "caisson-pov-seed",
    }
    assert normalize_target("bulkhead") == "bulkhead-kev-catalog"
    assert normalize_target("ironforge") == "ironforge-cti-pack"
    assert normalize_target("caisson") == "caisson-pov-seed"
    for tgt in VALID_ECOSYSTEM_TARGETS:
        p = resolve_schema_path(tgt)
        assert p.is_file(), f"Schema path missing for {tgt}: {p}"
        doc = load_ecosystem_schema(tgt)
        assert doc.get("type") == "object"

    # 2) PEP 517 _sync_build stages all docs/schemas/*.json into boresight/_data/docs/schemas/
    with _sync_build._staged_package_data():
        staged_dir = _sync_build.DATA_DIR / "docs" / "schemas"
        assert staged_dir.is_dir()
        for fname in (
            "metamorph.prior-art.v1.json",
            "bounty-report-studio.draft.v1.json",
            "ebpf-sentinel.detection-bundle.v1.json",
            "bulkhead.kev-catalog.v1.json",
            "ironforge.cti-pack.v1.json",
            "caisson.pov-seed.v1.json",
        ):
            assert (staged_dir / fname).is_file(), f"Missing staged wheel schema: {fname}"
    assert not (_sync_build.DATA_DIR / "docs").exists(), "_staged_package_data leaked staged docs/"

    # 3) SDK, CLI, and REST export for all 3 new suite targets
    db_path = _build_synthetic_db(tmp_path / "suite_export.db")
    monkeypatch.setenv("BORESIGHT_OFFLINE", "1")
    monkeypatch.setenv("BORESIGHT_RECEIPT_KEY", str(tmp_path / ".receipt_key"))
    monkeypatch.delenv("BORESIGHT_API_TOKEN", raising=False)
    monkeypatch.delenv("BORESIGHT_API_TOKENS", raising=False)

    with BoresightKB(db_path, readonly=True) as kb:
        bh = kb.export_ecosystem("bulkhead-kev-catalog", technologies=["pan-os 10.2"], limit=5)
        assert bh["ok"] is True and bh["schema_validated"] is True
        assert bh["payload"]["schema"] == "xonoxitron.bulkhead.kev-catalog.v1"
        assert len(bh["payload"]["advisories"]) >= 1
        adv0 = bh["payload"]["advisories"][0]
        assert adv0["cve_id"].startswith("CVE-")
        assert adv0["purl"].startswith("pkg:")
        assert isinstance(adv0["library_patterns"], list)
        assert isinstance(bh["payload"]["trusted_elf_build_ids"], list)

        inf = kb.export_ecosystem("ironforge-cti-pack", program="Shopify", vuln_class="SSRF", limit=5)
        assert inf["ok"] is True and inf["schema_validated"] is True
        assert inf["payload"]["schema"] == "xonoxitron.ironforge.cti-pack.v1"
        assert inf["payload"]["requires_human_signature"] is True
        assert inf["payload"]["source_uri"].startswith("boresight://")
        assert " " not in inf["payload"]["source_uri"]
        assert inf["payload"]["corpus_kind"] in ("CISA_KEV", "SIGNED_CTI_PROPERTY_PACK")

        cs = kb.export_ecosystem("caisson-pov-seed", program="Shopify", vuln_class="SSRF", limit=5)
        assert cs["ok"] is True and cs["schema_validated"] is True
        assert cs["payload"]["schema"] == "xonoxitron.caisson.pov-seed.v1"
        assert cs["payload"]["untrusted_pov_input_only"] is True
        assert cs["payload"]["target_purl"].startswith("pkg:")
        assert cs["payload"]["suggested_max_input_bytes"] == 65536

    # REST POST /api/v1/export/{target}
    app = create_app(settings=BoresightSettings.from_env(db_path=db_path))
    with TestClient(app) as client:
        for tgt in ("bulkhead-kev-catalog", "ironforge-cti-pack", "caisson-pov-seed"):
            r = client.post(f"/api/v1/export/{tgt}", json={"program": "Shopify", "vuln_class": "SSRF", "limit": 5})
            assert r.status_code == 200, f"REST export {tgt} failed: {r.text}"
            body = r.json()
            ok, errs = validate_ecosystem_payload(tgt, body["payload"])
            assert ok, f"REST {tgt} validation failed: {errs}"

    # CLI boresight export --target ...
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}
    for tgt in ("bulkhead-kev-catalog", "ironforge-cti-pack", "caisson-pov-seed"):
        p_exp = subprocess.run(
            [str(VENV_CLI), "export", "--target", tgt, "--program", "Shopify", "--db", str(db_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert p_exp.returncode == 0, f"CLI export {tgt} failed: {p_exp.stderr}"
        parsed = json.loads(p_exp.stdout)
        ok, errs = validate_ecosystem_payload(tgt, parsed)
        assert ok, f"CLI {tgt} validation failed: {errs}"


@pytest.mark.synthetic
def test_v06_enrich_auto_ingest_bulkhead_and_caplock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify additive `boresight enrich` auto-ingest for BULKHEAD & CAPLOCK outputs."""
    from boresight.sdk import BoresightKB

    db_path = _build_synthetic_db(tmp_path / "enrich_suite.db")
    monkeypatch.setenv("BORESIGHT_OFFLINE", "1")
    monkeypatch.setenv("BORESIGHT_RECEIPT_KEY", str(tmp_path / ".receipt_key"))

    ram_kev_payload = json.dumps({
        "processes_scanned": 12,
        "mapped_elf_objects": 48,
        "total_advisories_evaluated": 2,
        "reachable_in_ram_count": 1,
        "loaded_symbol_unused_count": 0,
        "on_disk_not_mapped_count": 1,
        "untrusted_elf_count": 1,
        "noise_reduction_pct": 50.0,
        "advisory_findings": [
            {
                "status": "REACHABLE_IN_RAM",
                "cve_id": "CVE-2021-41773",
                "purl": "pkg:generic/apache@2.4.49",
                "kev_catalog_entry": True,
                "matched_pids": [412],
                "matched_elf_paths": ["/usr/sbin/httpd"],
                "matched_build_ids": ["deadbeef01"],
                "imported_vulnerable_symbols": ["ap_normalize_path"],
                "unused_vulnerable_symbols": [],
                "untrusted_build_id": False,
                "detail": "Live httpd imports vulnerable symbol ap_normalize_path.",
            }
        ],
        "untrusted_elf_findings": [
            {
                "status": "UNTRUSTED_ELF_BUILD_ID",
                "cve_id": None,
                "purl": None,
                "kev_catalog_entry": False,
                "matched_pids": [999],
                "matched_elf_paths": ["/tmp/unverified.so"],
                "matched_build_ids": ["cafebabe99"],
                "imported_vulnerable_symbols": [],
                "unused_vulnerable_symbols": [],
                "untrusted_build_id": True,
                "detail": "ELF Build-ID absent from BuildTrustBundle/v1.",
            }
        ],
    })

    observed_edge_ndjson = "\n".join([
        json.dumps({
            "schema": "ocsf.bulkhead.observed_edge/v1",
            "ocsf_version": "1.3.0",
            "class_uid": 4001,
            "trace_id": "a" * 32,
            "observed_at_ms": 1735300000000,
            "node_spiffe_id": "spiffe://prod/node/host-01",
            "source_proc": "/usr/bin/webhook-worker",
            "sink_uri": "http://169.254.169.254/latest/meta-data/",
            "sink_kind": "CLOUD_API",
            "taint_c": 1,
            "taint_i": 2,
            "count": 4,
            "first_seen_ms": 1735300000000,
            "last_seen_ms": 1735300005000,
            "matches_bundle_baseline": False,
        }),
        json.dumps({
            "schema": "ocsf.bulkhead.security_finding/v1",
            "ocsf_version": "1.3.0",
            "class_uid": 2001,
            "category_uid": 2,
            "activity_id": 1,
            "severity_id": 5,
            "status_id": 1,
            "time_ms": 1735300005000,
            "finding_uid": "01940000-0000-7000-8000-000000000001",
            "title": "Airlock Min-Cut Triggered on SSRF Egress",
            "message": "Contained metadata egress from webhook worker (CWE-918).",
            "node_spiffe_id": "spiffe://prod/node/host-01",
            "trace_id": "a" * 32,
            "taint_c": 1,
            "taint_i": 2,
            "trigger_reason": "AIRLOCK_MINCUT",
            "evidence_digests": {},
        }),
    ])

    caplock_audit_payload = json.dumps({
        "endpoint": "http://127.0.0.1:8787/api/mcp",
        "auth_enforced": False,
        "tool_count": 16,
        "manifest_digest": "blake3:" + ("0" * 64),
        "risk_score": 85,
        "passed": False,
        "findings": [
            {
                "kind": "TOOL_POISONING_PROMPT_INJECTION",
                "severity": "HIGH",
                "subject": "fetch_url",
                "detail": "Tool description contains hidden instruction override targeting CWE-918 SSRF metadata.",
            },
            {
                "kind": "ANONYMOUS_MCP_ACCESS",
                "severity": "CRITICAL",
                "subject": "tools/list",
                "detail": "MCP endpoint permits unauthenticated invocation.",
            },
        ],
    })

    caplock_receipt_ndjson = json.dumps({
        "receipt": {
            "schema": "caplock.action_receipt/v1",
            "receipt_id": "01940000-0000-7000-8000-000000000002",
            "ocsf_version": "1.3.0",
            "class_uid": 6003,
            "trace_id": "b" * 32,
            "timestamp_ms": 1735300010000,
            "proxy_mode": "enforce",
            "decision": "DENY",
            "reason_code": "MANIFEST_DRIFT",
            "proxy_spiffe_id": "spiffe://prod/caplock/proxy-01",
            "actor_spiffe_id": "spiffe://prod/agent/planner",
            "epoch_prefix": "0000000000000001",
            "route_kind": "mcp",
            "method": "POST",
            "target_uri": "mcp://boresight",
            "tool_name": "boresight_search_reports",
            "taint_c": 1,
            "taint_i": 2,
            "decision_latency_us": 42,
            "http_status": 403,
            "sig": "ed25519:base64url:" + ("A" * 86),
        }
    })

    with BoresightKB(db_path, readonly=True) as kb:
        # 1) BULKHEAD RamKevReport auto-detect + KEV fail-on gate
        r_rk = kb.enrich_findings(ram_kev_payload, fmt="auto", fail_on="kev", limit=2)
        assert r_rk["format_detected"] == "bulkhead"
        assert r_rk["summary"]["total_findings"] == 2
        assert r_rk["summary"]["kev_matches"] >= 1
        assert r_rk["summary"]["policy_passed"] is False

        # 2) BULKHEAD ObservedEdgeV1 + OcsfSecurityFinding NDJSON auto-detect
        r_oe = kb.enrich_findings(observed_edge_ndjson, fmt="auto", fail_on="high", limit=2)
        assert r_oe["format_detected"] == "bulkhead"
        assert r_oe["summary"]["total_findings"] == 2
        assert r_oe["summary"]["policy_passed"] is False

        # 3) CAPLOCK audit-mcp JSON auto-detect
        r_am = kb.enrich_findings(caplock_audit_payload, fmt="auto", fail_on="high", limit=2)
        assert r_am["format_detected"] == "caplock"
        assert r_am["summary"]["total_findings"] == 2
        assert r_am["summary"]["policy_passed"] is False

        # 4) CAPLOCK SignedActionReceipt / ActionReceipt/v1 auto-detect
        r_ar = kb.enrich_findings(caplock_receipt_ndjson, fmt="auto", fail_on="critical", limit=2)
        assert r_ar["format_detected"] == "caplock"
        assert r_ar["summary"]["total_findings"] == 1
        assert r_ar["findings"][0]["effective_severity"] == "critical"
        assert r_ar["summary"]["policy_passed"] is False

    # 5) CLI `boresight enrich` with bulkhead & caplock files
    bh_file = tmp_path / "ram_kev.json"
    bh_file.write_text(ram_kev_payload, encoding="utf-8")
    cl_file = tmp_path / "audit_mcp.json"
    cl_file.write_text(caplock_audit_payload, encoding="utf-8")
    env = {**os.environ, "BORESIGHT_OFFLINE": "1"}
    p_bh = subprocess.run(
        [str(VENV_CLI), "enrich", str(bh_file), "--db", str(db_path), "--fail-on", "kev", "--output-format", "json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert p_bh.returncode == 2  # KEV breach exits 2
    assert json.loads(p_bh.stdout)["format_detected"] == "bulkhead"

    p_cl = subprocess.run(
        [str(VENV_CLI), "enrich", str(cl_file), "--db", str(db_path), "--format", "caplock", "--output-format", "json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert p_cl.returncode == 0
    assert json.loads(p_cl.stdout)["format_detected"] == "caplock"


# ---------------------------------------------------------------------------
# 11. Full-Corpus Pass-2 Quality & Calibration Gates (Read-Only)
# ---------------------------------------------------------------------------


@pytest.mark.full_corpus
def test_v05_full_corpus_eval_retrieval_sep_re_qwen_fsm_nocopy_pack_and_zero_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read-only verification against live data/boresight.db, Qwen tokenizer, trainset, and portable pack."""
    from boresight.config import BoresightSettings
    from boresight.engine.asmie_runtime import _MAX_JSON_DEPTH, _FastJsonTokenTable, _JsonFsmState
    from boresight.pipeline.pack_exporter import verify_pack

    # 1) ENG-P0-06: `_SEP_RE` in scripts/eval_retrieval.py splits 100% of cross_domain_lateral triplets
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    import eval_retrieval as er_mod

    triplets_file = TRAINSET_DIR / "embedding_triplets_test.jsonl"
    assert triplets_file.is_file(), f"Missing {triplets_file}"
    lat_total = 0
    lat_split_ok = 0
    for ln in triplets_file.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        rec = json.loads(ln)
        if rec.get("kind") != "cross_domain_lateral":
            continue
        lat_total += 1
        first_line = str(rec.get("positive") or "").splitlines()[0].strip()
        m = er_mod._TECH_PREFIX_RE.match(first_line)
        rest = m.group(2).strip() if m else first_line
        parts = er_mod._SEP_RE.split(rest, maxsplit=1)
        if len(parts) == 2 and parts[0].strip() and parts[1].strip():
            lat_split_ok += 1
    assert lat_total > 0 and lat_split_ok == lat_total, (
        f"_SEP_RE failed to split cross_domain_lateral triplets: {lat_split_ok}/{lat_total}"
    )

    # 2) Live DB read-only null-class technique rate < 3% & zero live mutation
    conn = sqlite3.connect(f"{LIVE_DB.resolve().as_uri()}?mode=ro", uri=True)
    try:
        tot_t = int(conn.execute("SELECT COUNT(*) FROM techniques").fetchone()[0])
        null_t = int(conn.execute("SELECT COUNT(*) FROM techniques WHERE class_id IS NULL OR class_id = ''").fetchone()[0])
        null_pct = (null_t / tot_t * 100.0) if tot_t else 0.0
        assert null_pct < 3.0, f"Null-class technique rate {null_pct:.2f}% ({null_t}/{tot_t}) exceeds 3.0% target!"
    finally:
        conn.close()

    # 3) Real Qwen2.5-Coder-3B 151,936-vocab _FastJsonTokenTable + .npz disk cache round-trip in /tmp
    cfg = BoresightSettings.from_env(db_path=LIVE_DB)
    if cfg.llm_tokenizer_path.is_file():
        from tokenizers import Tokenizer

        qtok = Tokenizer.from_file(str(cfg.llm_tokenizer_path))
        vocab_sz = 151936
        stop_id = int(qtok.token_to_id("<|im_end|>") or 151645)
        tmp_npz = tmp_path / "qwen_fsm_test.npz"
        tbl1 = _FastJsonTokenTable.load_or_build(qtok, vocab_sz, stop_id, cache_path=tmp_npz, readonly=False)
        assert tmp_npz.is_file()
        tbl2 = _FastJsonTokenTable.load_or_build(qtok, vocab_sz, stop_id, cache_path=tmp_npz, readonly=False)
        assert tbl2.loaded_from_cache is True

        fsm = _JsonFsmState(require_object=False)
        assert fsm.step_bytes(b"[" * _MAX_JSON_DEPTH)
        m1 = tbl1.build_allow_mask(fsm)
        m2 = tbl2.build_allow_mask(fsm)
        np.testing.assert_array_equal(m1, m2)
        brace_id = qtok.token_to_id("{")
        assert brace_id is not None and not bool(m1[brace_id])

    # 4) Live portable pack verify under BORESIGHT_VERIFY_NO_COPY=1
    if PORTABLE_LATEST.exists():
        monkeypatch.setenv("BORESIGHT_VERIFY_NO_COPY", "1")
        vp = verify_pack(PORTABLE_LATEST)
        assert vp["passed"] is True, f"Live NO_COPY pack verify failed: {vp.get('errors')}"
        assert vp["db_checks"]["fts5_mode"] == "readonly_immutable"
        assert vp["db_checks"]["index_parity"] is True
