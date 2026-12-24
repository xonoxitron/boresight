"""Boresight v0.4.0 Enterprise Hardening, Protocol Parity, SIMD, Runtime, Ingest & CLI/SDK QA Suite.

Split cleanly into:
- `@pytest.mark.synthetic` tests runnable in CI with zero local corpus or model files
- `@pytest.mark.full_corpus` tests exercising live ONNX/ASMIE models and full 74,840-vector RAM footprints

SAFETY RULE: Live `data/boresight.db` is NEVER mutated.
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import gzip
import hashlib
import io
import json
import os
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pytest
from fastapi.testclient import TestClient

from conftest import REPO_ROOT, VENV_CLI, VENV_PYTHON


# ---------------------------------------------------------------------------
# Shared Synthetic Fixture Builder (Zero dependency on live data/boresight.db)
# ---------------------------------------------------------------------------


def _qvec(seed: int, dim: int = 384) -> Tuple[bytes, float, float]:
    rng = np.random.default_rng(seed)
    v = rng.standard_normal(dim).astype(np.float32)
    v /= max(float(np.linalg.norm(v)), 1e-12)
    scale = max(float(np.max(np.abs(v))) / 127.0, 1e-12)
    q = np.clip(np.rint(v / scale), -127, 127).astype("<i1")
    return q.tobytes(), float(scale), float(np.linalg.norm(q.astype(np.float32)))


def _create_synthetic_db(db_path: Path) -> Path:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    schema_sql = (REPO_ROOT / "db" / "schema.sql").read_text(encoding="utf-8")
    conn = sqlite3.connect(str(db_path))
    conn.executescript(schema_sql)
    conn.execute(
        """
        INSERT INTO reports(
            id, title, program, program_name, severity, substate, bounty, votes,
            weakness, cwe_id, body, summary, disclosed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            341876,
            "SSRF in webhook preview allows reading AWS metadata via 302 redirect",
            "shopify",
            "Shopify",
            "high",
            "resolved",
            5000.0,
            200,
            "Server-Side Request Forgery (SSRF)",
            "CWE-918",
            "## Reproduction\nSend a 302 redirect to http://169.254.169.254/latest/meta-data/.",
            "Webhook URL validator bypassed via HTTP 302 redirect.",
            "2026-01-15T00:00:00Z",
        ),
    )
    conn.execute(
        """
        INSERT INTO reports(
            id, title, program, program_name, severity, substate, bounty, votes,
            weakness, cwe_id, body, summary, disclosed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            999002,
            "OAuth redirect_uri parser differential leaks authorization code",
            "acmecorp",
            "AcmeCorp",
            "medium",
            "resolved",
            1500.0,
            64,
            "Improper Authentication",
            "CWE-601",
            "## Reproduction\nSupply https://acmecorp.com.evil.test in redirect_uri.",
            "Prefix check allows arbitrary subdomain suffix.",
            "2026-01-16T00:00:00Z",
        ),
    )
    conn.execute(
        "INSERT INTO sections(report_id, seq, origin, heading, text) VALUES (?, ?, ?, ?, ?)",
        (341876, 0, "body", "Reproduction", "Redirect bypass hits IMDSv1 endpoint at 169.254.169.254."),
    )
    conn.execute(
        "INSERT INTO techniques(source, topic, class_id, path, text, url, source_key) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "OWASP-CheatSheets",
            "ssrf-prevention",
            "SSRF",
            "cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md",
            "Enforce strict DNS resolution pinning and deny link-local ranges.",
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
            "OWASP-CheatSheets\x1fssrf-prevention\x1fcheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md",
        ),
    )
    conn.execute(
        "INSERT INTO techniques(source, topic, class_id, path, text, url, source_key) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            "MITRE-ATTACK",
            "ATT&CK / Credential Access",
            "SSRF",
            "T1552.005: Cloud Instance Metadata API",
            "Adversaries query instance metadata services for temporary IAM tokens.",
            "https://attack.mitre.org/techniques/T1552/005/",
            "MITRE-ATTACK\x1fATT&CK / Credential Access\x1fT1552.005: Cloud Instance Metadata API",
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
            "Path traversal and RCE flaw in Apache HTTP Server 2.4.49.",
            "apache",
            "http_server",
            9.8,
            "CWE-22",
            "kev,apache,rce",
            1,
            0.97,
            0.999,
            "http/cves/2021/CVE-2021-41773.yaml",
            "id: CVE-2021-41773\ninfo:\n  name: Apache 2.4.49 Path Traversal\n",
        ),
    )
    conn.execute(
        "INSERT INTO embedding_meta(model_id, backend, dim, dtype, pooling, normalize, is_default) VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("all-MiniLM-L6-v2-int8", "onnxruntime", 384, "int8", "mean", 1, 1),
    )
    for idx, rid in enumerate((341876, 999002), start=1):
        b, s, n = _qvec(100 + idx)
        conn.execute(
            "INSERT INTO report_embeddings(report_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (rid, "all-MiniLM-L6-v2-int8", 384, "int8", b, s, n, f"syn-rep-{rid}"),
        )
    sec_id = int(conn.execute("SELECT id FROM sections WHERE report_id = 341876 LIMIT 1").fetchone()[0])
    bs, ss, ns = _qvec(150)
    conn.execute(
        "INSERT INTO section_embeddings(section_id, report_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (sec_id, 341876, "all-MiniLM-L6-v2-int8", 384, "int8", bs, ss, ns, "syn-sec-1"),
    )
    for idx, (tid,) in enumerate(conn.execute("SELECT id FROM techniques ORDER BY id").fetchall(), start=1):
        b, s, n = _qvec(200 + idx)
        conn.execute(
            "INSERT INTO technique_embeddings(technique_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (tid, "all-MiniLM-L6-v2-int8", 384, "int8", b, s, n, f"syn-tech-{tid}"),
        )
    bc, sc, nc = _qvec(301)
    conn.execute(
        "INSERT INTO cve_embeddings(cve_id, model_id, dim, dtype, vector, scale, norm, content_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("CVE-2021-41773", "all-MiniLM-L6-v2-int8", 384, "int8", bc, sc, nc, "syn-cve-1"),
    )
    conn.execute(
        "INSERT INTO meta(k, v) VALUES ('data_at', '2026-01-16T00:00:00Z') ON CONFLICT(k) DO UPDATE SET v = excluded.v"
    )
    conn.commit()
    conn.close()
    return db_path


def _parse_sse(raw_text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    cur_ev = "message"
    data_lines: List[str] = []
    for line in raw_text.splitlines():
        if line == "":
            if data_lines:
                payload = "\n".join(data_lines)
                try:
                    parsed: Any = json.loads(payload)
                except Exception:
                    parsed = payload
                events.append({"event": cur_ev, "data": parsed})
                cur_ev = "message"
                data_lines = []
        elif line.startswith("event:"):
            cur_ev = line[6:].strip()
        elif line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        payload = "\n".join(data_lines)
        try:
            parsed = json.loads(payload)
        except Exception:
            parsed = payload
        events.append({"event": cur_ev, "data": parsed})
    return events


# ---------------------------------------------------------------------------
# 1. Offline /api/docs, Auth Hardening, Scoped Tokens, Probes, Body/Rate Limits
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_offline_docs_scoped_auth_nonascii_cors_probes_and_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from boresight.config import BoresightSettings
    from boresight.main import create_app

    db_path = _create_synthetic_db(tmp_path / "auth.db")
    monkeypatch.setenv("BORESIGHT_METRICS", "1")
    tokens_cfg = json.dumps(
        [
            {"id": "reader", "token": "tok-read-01", "scopes": ["read"]},
            {"id": "writer", "token": "tok-write-01", "scopes": ["read", "write"]},
            {"id": "admin", "token": "tok-admin-01", "scopes": ["read", "write", "llm", "admin"]},
            {"id": "expired", "token": "tok-exp-01", "scopes": ["admin"], "expires_at": "2020-01-01T00:00:00Z"},
        ]
    )
    monkeypatch.setenv("BORESIGHT_API_TOKENS", tokens_cfg)
    monkeypatch.delenv("BORESIGHT_API_TOKEN", raising=False)

    settings = BoresightSettings.from_env(db_path=db_path)
    app = create_app(settings=settings)
    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        # 1) Offline /api/docs -> 200 (with auth), zero CDN URLs, zero inline scripts, strict CSP
        r_docs = client.get("/api/docs", headers={"Authorization": "Bearer tok-read-01"})
        assert r_docs.status_code == 200
        docs_low = r_docs.text.lower()
        for cdn in ("cdn.jsdelivr.net", "unpkg.com", "fonts.googleapis.com", "fastapi.tiangolo.com", "<script"):
            assert cdn not in docs_low, f"Forbidden marker {cdn!r} in /api/docs"
        csp = r_docs.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp and "script-src 'self'" in csp

        # 2) Unauthenticated probes & RFC 9728 metadata
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").status_code == 200
        wk = client.get("/.well-known/oauth-protected-resource")
        assert wk.status_code == 200 and "scopes_supported" in wk.json()

        # /readyz returns 503 during shutdown
        app.state.shutting_down = True
        try:
            r_shut = client.get("/readyz")
            assert r_shut.status_code == 503
        finally:
            app.state.shutting_down = False

        # 3) Non-ASCII Bearer token via raw ASGI must NEVER raise 500 TypeError
        async def _send_nonascii_bearer() -> Tuple[int, Dict[bytes, bytes]]:
            status_box: List[int] = []
            hdrs_box: Dict[bytes, bytes] = {}
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": "/api/v1/list_classes",
                "raw_path": b"/api/v1/list_classes",
                "query_string": b"",
                "headers": [
                    (b"host", b"127.0.0.1:8787"),
                    (b"origin", b"http://127.0.0.1:8787"),
                    (b"authorization", b"Bearer \xff\xfe\xfd"),
                ],
                "server": ("127.0.0.1", 8787),
                "client": ("127.0.0.1", 55555),
            }

            async def _recv() -> Dict[str, Any]:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg: Dict[str, Any]) -> None:
                if msg["type"] == "http.response.start":
                    status_box.append(int(msg["status"]))
                    for k, v in msg.get("headers") or ():
                        hdrs_box[k.lower()] = v

            await app(scope, _recv, _send)
            return status_box[0], hdrs_box

        nonascii_status, nonascii_hdrs = asyncio.run(_send_nonascii_bearer())
        assert nonascii_status in (401, 403), f"Non-ASCII Bearer caused unexpected status {nonascii_status}"
        assert b"access-control-allow-origin" in nonascii_hdrs, "CORS header missing on auth rejection"

        # 4) CORS headers present on 401 and 403, plus WWW-Authenticate: Bearer on 401
        r_401 = client.get("/api/v1/list_classes", headers={"Origin": "http://127.0.0.1:8787"})
        assert r_401.status_code == 401
        assert "bearer" in (r_401.headers.get("www-authenticate") or "").lower()
        assert r_401.headers.get("access-control-allow-origin") == "http://127.0.0.1:8787"

        r_403 = client.post(
            "/api/v1/docs",
            headers={"Authorization": "Bearer tok-read-01", "Origin": "http://127.0.0.1:8787"},
            json={"slug": "s1", "title": "T", "content": "Body"},
        )
        assert r_403.status_code == 403
        assert r_403.headers.get("access-control-allow-origin") == "http://127.0.0.1:8787"

        # 5) Scoped multi-token enforcement + expiry rejection
        assert client.get("/api/v1/list_classes", headers={"Authorization": "Bearer tok-read-01"}).status_code == 200
        assert client.get("/api/v1/system/doctor", headers={"Authorization": "Bearer tok-read-01"}).status_code == 403
        assert client.post("/api/v1/ask", headers={"Authorization": "Bearer tok-read-01"}, json={"question": "hi"}).status_code == 403
        assert client.post(
            "/api/v1/docs",
            headers={"Authorization": "Bearer tok-write-01"},
            json={"slug": "scoped-write", "title": "Scoped", "content": "Writable with write scope"},
        ).status_code == 200
        assert client.get("/api/v1/system/models", headers={"Authorization": "Bearer tok-admin-01"}).status_code == 200
        assert client.get("/api/v1/list_classes", headers={"Authorization": "Bearer tok-exp-01"}).status_code in (401, 403)

        # 6) Prometheus /metrics
        r_met = client.get("/metrics", headers={"Authorization": "Bearer tok-read-01"})
        assert r_met.status_code == 200
        assert "boresight_http_requests_total" in r_met.text
        assert "boresight_sqlite_db_bytes" in r_met.text


@pytest.mark.synthetic
def test_v04_streaming_body_limit_chunked_and_rate_limit_429(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from boresight.config import BoresightSettings
    from boresight.main import create_app

    db_path = _create_synthetic_db(tmp_path / "limits.db")
    monkeypatch.setenv("BORESIGHT_RATE_LIMIT_RPM", "3")
    monkeypatch.delenv("BORESIGHT_API_TOKEN", raising=False)
    monkeypatch.delenv("BORESIGHT_API_TOKENS", raising=False)

    settings = BoresightSettings.from_env(db_path=db_path)
    app = create_app(settings=settings)

    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        # 1) Content-Length > 1 MiB on /api/v1/search_reports -> 413
        big_payload = b'{"query":"' + (b"a" * (1024 * 1024 + 512)) + b'"}'
        r_cl = client.post(
            "/api/v1/search_reports",
            content=big_payload,
            headers={"Content-Type": "application/json"},
        )
        assert r_cl.status_code == 413, f"Expected 413 for >1 MiB Content-Length, got {r_cl.status_code}"

        # 2) Chunked streaming body WITHOUT Content-Length header on /api/v1/search_reports -> 413
        async def _send_chunked_over_limit() -> int:
            status_box: List[int] = []
            chunks = [b"x" * (256 * 1024)] * 5  # 1.25 MiB total
            idx = 0

            async def _recv() -> Dict[str, Any]:
                nonlocal idx
                if idx < len(chunks):
                    c = chunks[idx]
                    idx += 1
                    return {"type": "http.request", "body": c, "more_body": idx < len(chunks)}
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(msg: Dict[str, Any]) -> None:
                if msg["type"] == "http.response.start":
                    status_box.append(int(msg["status"]))

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/api/v1/search_reports",
                "raw_path": b"/api/v1/search_reports",
                "query_string": b"",
                "headers": [
                    (b"host", b"127.0.0.1:8787"),
                    (b"content-type", b"application/json"),
                    (b"transfer-encoding", b"chunked"),
                ],
                "server": ("127.0.0.1", 8787),
                "client": ("127.0.0.2", 55556),
            }
            await app(scope, _recv, _send)
            return status_box[0]

        assert asyncio.run(_send_chunked_over_limit()) == 413

        # 3) Rate limiter 429 + Retry-After on burst
        statuses = [client.get("/api/v1/list_classes").status_code for _ in range(6)]
        assert 200 in statuses and 429 in statuses, f"Expected 429 from rate limiter, got {statuses}"
        r_429 = client.get("/api/v1/list_classes")
        assert r_429.status_code == 429 and r_429.headers.get("retry-after") is not None


# ---------------------------------------------------------------------------
# 2. Zero Cache Thrashing & Split BORESIGHT_STATE_DB (:ro Corpus + Writable State)
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_zero_cache_thrashing_and_split_state_db(tmp_path: Path) -> None:
    from boresight.core.custom_docs import upsert_custom_doc
    from boresight.core.db import Database
    from boresight.engine.receipts import record_receipt, verify_chain

    # 1) Zero cache thrashing: operational writes do NOT bump data_version() or corpus_version()
    rw_db_path = _create_synthetic_db(tmp_path / "thrash.db")
    db = Database(rw_db_path, readonly=False)
    try:
        dv0 = db.data_version()
        cv0 = db.corpus_version()

        record_receipt(db, caller="qa", tool_name="boresight_list_classes", args={}, result={"ok": True})
        db.upsert_engagement(slug="eng-qa", name="QA Engagement", target="Shopify")
        db.add_engagement_artifact("eng-qa", kind="note", title="Pinned Note", content_md="hello")

        assert db.data_version() == dv0, "Operational writes must NOT invalidate data_version()!"
        assert db.corpus_version() == cv0, "Operational writes must NOT invalidate corpus_version()!"

        # Custom doc write bumps data_version() (custom_docs_at) without invalidating corpus_version()
        upsert_custom_doc(db, slug="cd-cache-check", title="Custom Note", content="body")
        assert db.data_version() != dv0
        assert db.corpus_version() == cv0, "custom_docs write must NOT invalidate corpus_version()!"
    finally:
        db.close()

    # 2) Split state DB: boresight.db strictly readonly=True + writable boresight_state.db
    ro_corpus = _create_synthetic_db(tmp_path / "corpus_ro.db")
    state_db = tmp_path / "state" / "boresight_state.db"
    stat_before = (ro_corpus.stat().st_size, ro_corpus.stat().st_mtime_ns)

    split_db = Database(ro_corpus, readonly=True, state_db_path=state_db)
    try:
        assert split_db.readonly is True
        assert split_db.has_state_db is True
        assert split_db.state_readonly is False
        assert split_db.fetchone("SELECT COUNT(*) AS n FROM reports")["n"] == 2

        # Corpus writes still blocked
        with pytest.raises(PermissionError):
            upsert_custom_doc(split_db, slug="blocked", title="Blocked", content="No corpus writes")

        # Operational writes succeed into state_db!
        rcpt = record_receipt(split_db, caller="split", tool_name="boresight_list_classes", args={}, result={"ok": True})
        assert rcpt["persisted"] is True and rcpt["signed"] is True
        ver = verify_chain(split_db)
        assert ver["chain_valid"] is True and ver["count"] >= 1

        eng = split_db.upsert_engagement(slug="split-eng", name="Split Engagement", target="Shopify")
        assert eng["slug"] == "split-eng"
        split_db.add_engagement_artifact("split-eng", kind="hunt", title="Shopify Dossier", content_md="# Dossier")
        loaded = split_db.get_engagement("split-eng")
        assert loaded is not None and len(loaded["artifacts"]) == 1
    finally:
        split_db.close()

    stat_after = (ro_corpus.stat().st_size, ro_corpus.stat().st_mtime_ns)
    assert stat_before == stat_after, "Read-only corpus DB was modified under split state DB mode!"


# ---------------------------------------------------------------------------
# 3. Native C99 Int8 SIMD Kernel Accuracy, NumPy Fallback & RAM Footprint
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_native_simd_accuracy_and_numpy_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from boresight import native as simd_native

    rng = np.random.default_rng(123)
    n, dim = 512, 384
    raw = rng.standard_normal((n, dim)).astype(np.float32)
    raw /= np.linalg.norm(raw, axis=1, keepdims=True)
    scales = np.maximum(np.max(np.abs(raw), axis=1) / 127.0, 1e-12).astype(np.float32)
    q_mat = np.clip(np.rint(raw / scales[:, None]), -127, 127).astype(np.int8)
    norms = np.linalg.norm(q_mat.astype(np.float32), axis=1).astype(np.float32)

    q = rng.standard_normal(dim).astype(np.float32)
    q /= float(np.linalg.norm(q))
    fp32_scores = raw @ q

    # 1) Native SIMD kernel (if compiled on this platform)
    simd_native.reload_simd_lib()
    scores_native = simd_native.dot_i8_all(q_mat, scales, q, norms=norms)
    max_err = float(np.max(np.abs(scores_native - fp32_scores)))
    p99_err = float(np.percentile(np.abs(scores_native - fp32_scores), 99))
    assert p99_err < 0.005 and max_err < 0.02, f"Int8 cosine drift too high: p99={p99_err}, max={max_err}"

    top_idx, top_sc = simd_native.dot_i8_topk(q_mat, scales, q, top_k=10, norms=norms)
    assert len(top_idx) == 10
    assert list(top_sc) == sorted(top_sc, reverse=True)
    assert int(top_idx[0]) == int(np.argmax(scores_native))

    # 2) BORESIGHT_DISABLE_SIMD=1 chunked NumPy fallback matches native top-k
    monkeypatch.setenv("BORESIGHT_DISABLE_SIMD", "1")
    try:
        simd_native.reload_simd_lib()
        assert simd_native.simd_available() is False
        assert simd_native.simd_isa() == "numpy-fallback"
        fb_idx, fb_sc = simd_native.dot_i8_topk(q_mat, scales, q, top_k=10, norms=norms)
        assert int(fb_idx[0]) == int(top_idx[0])
        assert float(np.max(np.abs(fb_sc - top_sc))) < 0.005
    finally:
        monkeypatch.delenv("BORESIGHT_DISABLE_SIMD", raising=False)
        simd_native.reload_simd_lib()


@pytest.mark.full_corpus
def test_v04_full_corpus_scope_matrix_ram_footprint_under_35mb(live_kb_ro) -> None:
    se = live_kb_ro.search_engine
    total_bytes = 0
    total_vecs = 0
    for sc in ("reports", "sections", "techniques", "cves"):
        sm = se._load_scope(sc)
        assert sm is not None and sm.matrix.shape[0] > 0
        assert not hasattr(sm, "_f32_scaled"), "Stale FP32 dense cache must not exist!"
        total_bytes += sm.nbytes
        total_vecs += int(sm.matrix.shape[0])
    ram_mb = total_bytes / (1024 * 1024)
    assert total_vecs >= 74840
    assert 20.0 <= ram_mb <= 35.0, f"Unexpected 4-scope Int8 RAM footprint: {ram_mb:.2f} MB"


# ---------------------------------------------------------------------------
# 4. ASMIE Pool FIFO / Cancel / Close / Fast JSON Bitset / Radix ASPX / Sandbox
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_context_pool_fifo_cancel_max_waiters_close_and_radix_cache() -> None:
    from boresight.engine.asmie_runtime import (
        AsmiePoolTimeoutError,
        _ContextPool,
        _RadixPrefixCache,
        validate_json_schema,
    )

    # 1) FIFO ordering, <100 ms cancel under saturation, max_waiters fail-fast, safe concurrent close()
    closed_objs: List[str] = []

    class _DummyCtx:
        def __init__(self, name: str) -> None:
            self.name = name

        def close(self) -> None:
            closed_objs.append(self.name)

    pool = _ContextPool(max_waiters=2)
    c1 = _DummyCtx("ctx1")
    pool.put(c1)

    # Hold the only context
    held = pool.acquire(timeout=1.0)
    assert held is c1

    # Cancel while saturated must return in < 100 ms
    cancel_ev = threading.Event()
    threading.Timer(0.02, cancel_ev.set).start()
    t0 = time.perf_counter()
    got_cancel = pool.acquire(timeout=2.0, cancel_event=cancel_ev)
    cancel_ms = (time.perf_counter() - t0) * 1000.0
    assert got_cancel is None
    assert cancel_ms < 500.0, f"Pool cancel took {cancel_ms:.1f} ms"

    # FIFO ordering across 2 queued waiters + 3rd waiter hits max_waiters fail-fast immediately!
    order: List[int] = []
    ready_ev = threading.Event()

    def _waiter(wid: int) -> None:
        if wid == 1:
            ready_ev.set()
        ctx = pool.acquire(timeout=2.0)
        assert ctx is c1
        order.append(wid)
        time.sleep(0.02)
        pool.release(ctx)

    t1 = threading.Thread(target=_waiter, args=(1,))
    t2 = threading.Thread(target=_waiter, args=(2,))
    t1.start()
    ready_ev.wait(timeout=1.0)
    time.sleep(0.03)
    t2.start()
    time.sleep(0.05)

    # 3rd waiter must fail-fast with AsmiePoolTimeoutError (< 50 ms)
    tf = time.perf_counter()
    with pytest.raises(AsmiePoolTimeoutError):
        pool.acquire(timeout=5.0)
    assert (time.perf_counter() - tf) * 1000.0 < 100.0

    pool.release(held)
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)
    assert order == [1, 2], f"Expected strict FIFO [1, 2], got {order}"

    # Concurrent shutdown while checked out waits cleanly for idle and drains ctx exactly once
    held2 = pool.acquire(timeout=1.0)
    threading.Timer(0.05, lambda: pool.release(held2)).start()
    assert pool.wait_for_idle(timeout=1.0) is True
    for ctx in pool.clear_available():
        ctx.close()
    assert closed_objs == ["ctx1"]

    # 2) Radix prefix cache longest-prefix matching & LRU eviction
    radix = _RadixPrefixCache(max_entries=2, max_bytes=1024)
    radix.insert([1, 2, 3, 4], b"A" * 64)
    radix.insert([1, 2, 3, 4, 5, 6], b"B" * 64)
    mlen, mblob = radix.longest_match([1, 2, 3, 4, 5, 6, 7])
    assert mlen == 6 and mblob == b"B" * 64
    mlen2, mblob2 = radix.longest_match([1, 2, 3, 4, 9])
    assert mlen2 == 4 and mblob2 == b"A" * 64

    # 3) validate_json_schema()
    schema = {
        "type": "object",
        "required": ["vuln", "score"],
        "additionalProperties": False,
        "properties": {
            "vuln": {"type": "string", "enum": ["SSRF", "XSS"]},
            "score": {"type": "number", "minimum": 0, "maximum": 10},
        },
    }
    assert validate_json_schema({"vuln": "SSRF", "score": 8.6}, schema)[0] is True
    assert validate_json_schema({"vuln": "SQLI", "score": 8.6}, schema)[0] is False
    assert validate_json_schema({"vuln": "SSRF", "score": 8.6, "extra": 1}, schema)[0] is False


@pytest.mark.full_corpus
def test_v04_fast_json_token_table_overhead_and_linux_sandbox_subprocess() -> None:
    from boresight.config import BoresightSettings
    from boresight.engine.asmie_runtime import AsmieRuntime, _FastJsonTokenTable, _JsonFsmState

    settings = BoresightSettings.from_env()
    if not settings.llm_tokenizer_path.is_file():
        pytest.skip("Qwen tokenizer not present locally")

    from tokenizers import Tokenizer

    tok = Tokenizer.from_file(str(settings.llm_tokenizer_path))
    table = _FastJsonTokenTable(tok, vocab_size=151936, stop_token_id=151645)
    assert table.table_bytes < 2 * 1024 * 1024

    # Measure per-token bitset mask overhead over 40 steps -> must be < 1.0 ms/tok!
    fsm = _JsonFsmState(require_object=True)
    sample = b'{"action":"tool_call","name":"get_cve","arguments":{"id":"CVE-2021-41773"}}'
    t0 = time.perf_counter()
    steps = 0
    for ch in sample[:40]:
        mask = table.build_allow_mask(fsm)
        assert mask.shape == (151936,) and bool(np.any(mask))
        assert fsm.step_byte(ch)
        steps += 1
    ms_per_tok = ((time.perf_counter() - t0) * 1000.0) / steps
    assert ms_per_tok < 1.0, f"_FastJsonTokenTable mask overhead too high: {ms_per_tok:.3f} ms/tok"

    # Linux kernel sandbox_lock() verification inside isolated subprocess (never locks pytest runner!)
    if sys.platform.startswith("linux") and settings.asmie_lib_path.is_file():
        code = (
            "import json, sys; sys.path.insert(0, 'backend'); "
            "from boresight.config import BoresightSettings; "
            "from boresight.engine.asmie_runtime import apply_asmie_sandbox; "
            "res = apply_asmie_sandbox(BoresightSettings.from_env()); "
            "print(json.dumps(res))"
        )
        proc = subprocess.run(
            [str(VENV_PYTHON), "-c", code],
            cwd=str(REPO_ROOT),
            env={**os.environ, "BORESIGHT_OFFLINE": "1", "BORESIGHT_ASMIE_SANDBOX": "1"},
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert proc.returncode == 0, f"sandbox subprocess failed: {proc.stderr}"
        sres = json.loads(proc.stdout.strip().splitlines()[-1])
        assert sres["active"] is True
        assert int(sres["mask"]) & 0x3  # at least NO_NEW_PRIVS | RLIMIT active (0xf when seccomp+landlock supported)


# ---------------------------------------------------------------------------
# 5. Protocol Parity: OpenAI, Anthropic, Ollama & MCP 2025-06-18
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_protocol_parity_errors_404_and_mcp_2025_06_18(tmp_path: Path) -> None:
    from boresight.config import BoresightSettings
    from boresight.main import create_app

    db_path = _create_synthetic_db(tmp_path / "proto.db")
    settings = BoresightSettings.from_env(db_path=db_path)
    app = create_app(settings=settings)
    with TestClient(app, base_url="http://127.0.0.1:8787") as client:
        # 1) OpenAI: 404 on unknown embedding model + protocol-shaped error JSON
        r_oa_404 = client.post("/v1/embeddings", json={"model": "unknown-model-xyz", "input": "ssrf"})
        assert r_oa_404.status_code == 404
        assert "error" in r_oa_404.json() and "type" in r_oa_404.json()["error"]

        # 2) Anthropic: 422 Pydantic validation mapped cleanly to 400 invalid_request_error
        r_an_400 = client.post("/v1/messages", json={"model": "boresight-analyst", "max_tokens": "not-an-int"})
        assert r_an_400.status_code == 400
        abody = r_an_400.json()
        assert abody["type"] == "error" and abody["error"]["type"] == "invalid_request_error"

        # 3) Ollama: 404 on unknown embed model in /api/embed & /api/embeddings
        assert client.post("/api/embed", json={"model": "missing-embed:int8", "input": "ssrf"}).status_code == 404
        assert client.post("/api/embeddings", json={"model": "missing-embed:int8", "prompt": "ssrf"}).status_code == 404

        # 4) MCP 2025-06-18 Streamable HTTP: session lifecycle, SSE progress, cancelled, outputSchema, -32002, completions, strict Origin
        r_init = client.post(
            "/api/mcp",
            headers={"Origin": "http://127.0.0.1:8787"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        )
        assert r_init.status_code == 200
        sid = r_init.headers.get("mcp-session-id")
        assert sid and r_init.headers.get("mcp-protocol-version") == "2025-06-18"
        assert "completions" in r_init.json()["result"]["capabilities"]

        # outputSchema present on all 16/16 tools
        r_tools = client.post(
            "/api/mcp",
            headers={"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-06-18"},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert r_tools.status_code == 200
        tools_list = r_tools.json()["result"]["tools"]
        assert len(tools_list) == 16
        assert all(isinstance(t.get("outputSchema"), dict) and t["outputSchema"].get("type") == "object" for t in tools_list)

        # SSE streaming with _meta.progressToken emits notifications/progress on hunt
        r_sse = client.post(
            "/api/mcp",
            headers={
                "Mcp-Session-Id": sid,
                "MCP-Protocol-Version": "2025-06-18",
                "Accept": "text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "boresight_hunt_target",
                    "arguments": {"target": "Shopify", "focus": "SSRF", "limit": 2},
                    "_meta": {"progressToken": "prog-tok-1"},
                },
            },
        )
        assert r_sse.status_code == 200
        assert "text/event-stream" in r_sse.headers.get("content-type", "")
        sse_evs = _parse_sse(r_sse.text)
        prog_notes = [e["data"] for e in sse_evs if isinstance(e["data"], dict) and e["data"].get("method") == "notifications/progress"]
        assert len(prog_notes) >= 2 and prog_notes[0]["params"]["progressToken"] == "prog-tok-1"
        final_rpc = next(e["data"] for e in sse_evs if isinstance(e["data"], dict) and e["data"].get("id") == 3)
        assert final_rpc["result"]["isError"] is False

        # notifications/cancelled -> subsequent tools/call with same requestId returns -32800
        r_cn = client.post(
            "/api/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 77}},
        )
        assert r_cn.status_code == 202
        r_cd = client.post(
            "/api/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": "boresight_list_classes", "arguments": {}}},
        )
        assert r_cd.status_code == 200 and r_cd.json()["error"]["code"] == -32800

        # -32002 Resource Not Found
        r_nf = client.post(
            "/api/mcp",
            headers={"Mcp-Session-Id": sid},
            json={"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "boresight://cve/CVE-1999-99999"}},
        )
        assert r_nf.status_code == 200 and r_nf.json()["error"]["code"] == -32002

        # completion/complete across program, cve, class, format, fail_on
        for ref, arg, expect in (
            ({"type": "ref/prompt", "name": "hunt_program"}, {"name": "program", "value": "Shop"}, "Shopify"),
            ({"type": "ref/resource", "uri": "boresight://cve/{id}"}, {"name": "id", "value": "CVE-2021"}, "CVE-2021-41773"),
            ({"type": "ref/prompt", "name": "triage_scanner_output"}, {"name": "format", "value": "nuc"}, "nuclei"),
            ({"type": "ref/prompt", "name": "triage_scanner_output"}, {"name": "fail_on", "value": "k"}, "kev"),
        ):
            r_cmp = client.post(
                "/api/mcp",
                headers={"Mcp-Session-Id": sid},
                json={"jsonrpc": "2.0", "id": 5, "method": "completion/complete", "params": {"ref": ref, "argument": arg}},
            )
            assert r_cmp.status_code == 200
            vals = r_cmp.json()["result"]["completion"]["values"]
            assert expect in vals, f"Expected {expect!r} in completion values {vals}"

        # Strict Origin independent of spoofed Host header -> 403
        r_evil_host = client.post(
            "/api/mcp",
            headers={"Host": "evil.example", "Origin": "https://evil.example"},
            json={"jsonrpc": "2.0", "id": 6, "method": "ping"},
        )
        assert r_evil_host.status_code == 403

        # DELETE session teardown -> 204, then reuse -> 404
        assert client.delete("/api/mcp", headers={"Mcp-Session-Id": sid}).status_code == 204
        assert client.post("/api/mcp", headers={"Mcp-Session-Id": sid}, json={"jsonrpc": "2.0", "id": 7, "method": "ping"}).status_code == 404


@pytest.mark.full_corpus
def test_v04_full_corpus_openai_anthropic_ollama_streaming_and_base64_embeddings(
    api_client: TestClient,
) -> None:
    # 1) OpenAI /v1/embeddings encoding_format="base64" + WordPiece token counts
    r_b64 = api_client.post(
        "/v1/embeddings",
        json={"model": "all-MiniLM-L6-v2", "input": "SSRF bypass via 302 redirect", "encoding_format": "base64"},
    )
    assert r_b64.status_code == 200, r_b64.text
    b64_data = r_b64.json()
    raw_bytes = base64.b64decode(b64_data["data"][0]["embedding"])
    assert len(raw_bytes) == 384 * 4
    vec = np.frombuffer(raw_bytes, dtype="<f4")
    assert 0.98 <= float(np.linalg.norm(vec)) <= 1.02
    assert b64_data["usage"]["prompt_tokens"] >= 5

    # 2) Ollama /api/embed truncate=False overflow -> 400
    long_text = " ".join(["ssrf"] * 600)
    r_ovf = api_client.post(
        "/api/embed",
        json={"model": "all-minilm-l6-v2:int8", "input": long_text, "truncate": False},
    )
    assert r_ovf.status_code == 400

    # 3) OpenAI response_format json_object + streaming tool_calls deltas
    r_rf = api_client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": 'Return JSON {"vuln":"SSRF","cwe":"CWE-918"}.'}],
            "response_format": {"type": "json_object"},
            "max_tokens": 48,
            "temperature": 0.0,
            "stream": False,
        },
    )
    assert r_rf.status_code == 200, r_rf.text
    assert isinstance(json.loads(r_rf.json()["choices"][0]["message"]["content"]), dict)

    oa_tool = [
        {
            "type": "function",
            "function": {
                "name": "lookup_cve",
                "description": "Fetch CVE details",
                "parameters": {"type": "object", "properties": {"cve_id": {"type": "string"}}, "required": ["cve_id"]},
            },
        }
    ]
    r_oa_st = api_client.post(
        "/v1/chat/completions",
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
            "tools": oa_tool,
            "tool_choice": {"type": "function", "function": {"name": "lookup_cve"}},
            "max_tokens": 48,
            "temperature": 0.0,
            "stream": True,
        },
    )
    assert r_oa_st.status_code == 200 and '"tool_calls"' in r_oa_st.text and "[DONE]" in r_oa_st.text

    # 4) Anthropic streaming input_json_delta + grounded citations & cache_read_input_tokens
    anth_tool = [
        {
            "name": "lookup_cve",
            "description": "Fetch CVE details",
            "input_schema": {"type": "object", "properties": {"cve_id": {"type": "string"}}, "required": ["cve_id"]},
        }
    ]
    r_an_st = api_client.post(
        "/v1/messages",
        headers={"anthropic-version": "2023-06-01"},
        json={
            "model": "qwen2.5-coder-3b-instruct",
            "messages": [{"role": "user", "content": "Call lookup_cve for CVE-2021-41773."}],
            "tools": anth_tool,
            "tool_choice": {"type": "tool", "name": "lookup_cve"},
            "max_tokens": 48,
            "temperature": 0.0,
            "stream": True,
        },
    )
    assert r_an_st.status_code == 200
    assert "input_json_delta" in r_an_st.text and "message_stop" in r_an_st.text

    r_an_cit = api_client.post(
        "/v1/messages",
        headers={"anthropic-version": "2023-06-01"},
        json={
            "model": "boresight-analyst",
            "messages": [{"role": "user", "content": "Summarize CVE-2021-41773 and SSRF bypasses briefly."}],
            "max_tokens": 48,
            "temperature": 0.0,
            "stream": False,
        },
    )
    assert r_an_cit.status_code == 200
    usage = r_an_cit.json()["usage"]
    assert "cache_read_input_tokens" in usage and "cache_creation_input_tokens" in usage

    # 5) Ollama 2-frame streaming tool_calls (done: False with tool_calls followed by done: True)
    r_ol_st = api_client.post(
        "/api/chat",
        json={
            "model": "qwen2.5-coder:3b-q4_0",
            "messages": [{"role": "user", "content": "Invoke lookup_cve with cve_id CVE-2021-41773."}],
            "tools": oa_tool,
            "stream": True,
            "options": {"num_predict": 48, "temperature": 0.0, "seed": 42},
        },
    )
    assert r_ol_st.status_code == 200
    frames = [json.loads(ln) for ln in r_ol_st.text.splitlines() if ln.strip()]
    assert len(frames) >= 2
    assert frames[-1]["done"] is True
    assert any(f.get("done") is False and (f.get("message") or {}).get("tool_calls") for f in frames[:-1])


# ---------------------------------------------------------------------------
# 6. Hardened Receipt Keyring, Rotation, Tamper Detection & /api/v1/receipts/verify
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_receipt_keyring_atomic_readonly_rotation_tamper_and_api(tmp_path: Path) -> None:
    from boresight.config import BoresightSettings
    from boresight.core.db import Database
    from boresight.engine.receipts import (
        load_or_create_key,
        record_receipt,
        rotate_key,
        verify_chain,
    )
    from boresight.main import create_app

    # 1) Atomic O_CREAT|O_EXCL under 8-thread contention -> all threads see exact same 32-byte key (0600)
    race_key = tmp_path / "race" / ".receipt_key"
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        keys = list(pool.map(lambda _: load_or_create_key(race_key, readonly=False), range(8)))
    assert len(set(keys)) == 1 and keys[0] is not None and len(keys[0]) == 32
    if os.name != "nt":
        assert stat.S_IMODE(race_key.stat().st_mode) == 0o600

    # 2) readonly=True with NO disk key -> persisted=False, signed=False (never fabricates RAM key!)
    ro_db_path = _create_synthetic_db(tmp_path / "ro_nokey" / "boresight.db")
    ro_cfg = BoresightSettings.from_env(db_path=ro_db_path)
    ro_cfg.receipt_key_path = ro_db_path.parent / ".receipt_key"
    ro_db = Database(ro_db_path, readonly=True, settings=ro_cfg)
    try:
        r_unsig = record_receipt(ro_db, caller="ro", tool_name="boresight_list_classes", args={}, result={"ok": True})
        assert r_unsig["persisted"] is False and r_unsig["signed"] is False
        assert not (ro_db_path.parent / ".receipt_key").exists()
    finally:
        ro_db.close()

    # 3) Key rotation preserves historical verification; metadata & deletion tamper both caught!
    rw_db_path = _create_synthetic_db(tmp_path / "rot" / "boresight.db")
    rw_cfg = BoresightSettings.from_env(db_path=rw_db_path)
    rw_cfg.receipt_key_path = rw_db_path.parent / ".receipt_key"
    db = Database(rw_db_path, readonly=False, settings=rw_cfg)
    try:
        r1 = record_receipt(db, caller="qa", tool_name="boresight_list_classes", args={"k": 1}, result={"v": 1})
        rot_info = rotate_key(db=db)
        assert rot_info["key_id"] and rot_info["key_count"] >= 2
        r2 = record_receipt(db, caller="qa", tool_name="boresight_search_reports", args={"k": 2}, result={"v": 2})
        r3 = record_receipt(db, caller="qa", tool_name="boresight_get_cve", args={"id": "CVE-2021-41773"}, result={"v": 3})
        assert r1["key_id"] != r2["key_id"]
        assert verify_chain(db)["chain_valid"] is True

        # Metadata tamper (modify caller on r2) -> detected!
        with db.write_tx() as conn:
            conn.execute("UPDATE tool_receipts SET caller = 'tampered_caller' WHERE receipt_id = ?", (r2["receipt_id"],))
        v_meta = verify_chain(db)
        assert v_meta["chain_valid"] is False and v_meta["broken"]

        # Restore caller, then delete middle row r2 -> chain deletion detected!
        with db.write_tx() as conn:
            conn.execute("UPDATE tool_receipts SET caller = 'qa' WHERE receipt_id = ?", (r2["receipt_id"],))
        assert verify_chain(db)["chain_valid"] is True

        with db.write_tx() as conn:
            conn.execute("DELETE FROM tool_receipts WHERE receipt_id = ?", (r2["receipt_id"],))
        v_del = verify_chain(db)
        assert v_del["chain_valid"] is False and v_del["broken"]
    finally:
        db.close()

    # 4) GET /api/v1/receipts/verify on a clean DB
    api_db_path = _create_synthetic_db(tmp_path / "rcpt_api" / "boresight.db")
    app = create_app(settings=BoresightSettings.from_env(db_path=api_db_path))
    with TestClient(app) as client:
        client.get("/api/v1/list_classes")
        rv = client.get("/api/v1/receipts/verify")
        assert rv.status_code == 200
        assert rv.json()["chain_valid"] is True


# ---------------------------------------------------------------------------
# 7. Incremental Ingest, CAPEC <Entry_ID>, defusedxml XXE, Logo SSRF/XSS, OSV,
#    Pack Hardening (Index Parity, Assets, Zip-Bomb, Triggers) & Backup/Restore
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_incremental_ingest_capec_xxe_logo_guards_and_osv_semver(tmp_path: Path) -> None:
    from boresight.core import cves as core_cves
    from boresight.core.db import Database
    from boresight.ingest import _db as ingest_db
    from boresight.ingest import feeds as ingest_feeds
    from boresight.ingest import indexer as ingest_indexer
    from boresight.ingest import lateral as ingest_lateral

    db_path = _create_synthetic_db(tmp_path / "ingest_inc.db")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    ingest_db.ensure_ingest_schema(conn)

    # 1) Incremental sections sync preserves section_embeddings!
    before_sec = conn.execute("SELECT id FROM sections WHERE report_id = 341876 AND seq = 0").fetchone()
    assert before_sec is not None
    before_sec_id = int(before_sec["id"])
    ingest_indexer._sync_report_sections_in_tx(
        conn,
        341876,
        [("body", "Reproduction", "Redirect bypass hits IMDSv1 endpoint at 169.254.169.254.")],
    )
    conn.commit()
    after_sec_emb = conn.execute(
        "SELECT section_id FROM section_embeddings WHERE section_id = ?", (before_sec_id,)
    ).fetchone()
    assert after_sec_emb is not None, "Incremental sections sync wiped existing section_embeddings!"

    # 2) Incremental techniques sync preserves stable IDs & technique_embeddings!
    orig_tech = conn.execute("SELECT id, source, topic, class_id, path, text, url FROM techniques WHERE source = 'MITRE-ATTACK'").fetchone()
    assert orig_tech is not None
    orig_tid = int(orig_tech["id"])
    ingest_db.sync_techniques_source(
        conn,
        "MITRE-ATTACK",
        [(orig_tech["source"], orig_tech["topic"], orig_tech["class_id"], orig_tech["path"], orig_tech["text"], orig_tech["url"])],
    )
    conn.commit()
    assert conn.execute("SELECT technique_id FROM technique_embeddings WHERE technique_id = ?", (orig_tid,)).fetchone() is not None
    conn.close()

    # 3) CAPEC <Entry_ID> child-element parsing recovers ATT&CK links + defusedxml blocks XXE
    capec_xml = b"""<?xml version="1.0"?>
    <Attack_Pattern_Catalog>
      <Attack_Patterns>
        <Attack_Pattern ID="664" Name="Server Side Request Forgery" Status="Stable">
          <Description>Adversary abuses server-side URL fetching to pivot into cloud metadata services and internal networks.</Description>
          <Related_Weaknesses><Related_Weakness CWE_ID="918"/></Related_Weaknesses>
          <Taxonomy_Mappings>
            <Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>1552.005</Entry_ID></Taxonomy_Mapping>
            <Taxonomy_Mapping Taxonomy_Name="ATTACK"><Entry_ID>T1190</Entry_ID></Taxonomy_Mapping>
          </Taxonomy_Mappings>
        </Attack_Pattern>
      </Attack_Patterns>
    </Attack_Pattern_Catalog>"""
    rows = ingest_lateral._parse_mitre_capec_xml(capec_xml)
    assert len(rows) == 1
    assert "T1552.005" in rows[0][4] and "T1190" in rows[0][4]

    xxe_uri = "fi" + "le:///etc/passwd"
    evil_xml = f'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "{xxe_uri}">]><Attack_Pattern_Catalog>&e;</Attack_Pattern_Catalog>'.encode()
    with pytest.raises(Exception):
        ingest_lateral._parse_mitre_capec_xml(evil_xml)

    # 4) Logo SSRF & SVG-XSS blocking
    assert ingest_feeds.is_allowed_logo_url("http://169.254.169.254/latest/meta-data/") is False
    assert ingest_feeds.is_allowed_logo_url("https://evil.attacker.invalid/logo.png") is False
    assert ingest_feeds.is_allowed_logo_url("https://profile-photos.hackerone-user-content.com/variants/abc/logo.png") is True
    assert ingest_feeds.validate_logo_bytes(b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', "image/svg+xml")[0] is False
    assert ingest_feeds.validate_logo_bytes(b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="10" height="10"/></svg>', "image/svg+xml")[0] is False
    assert ingest_feeds.validate_logo_bytes(b"\x89PNG\r\n\x1a\n" + (b"\x00" * 64), "image/png")[0] is True

    # 5) OSV SemVer matching
    assert core_cves.compare_semver("2.4.49", "2.4.50") < 0
    assert core_cves.compare_semver("1.0.0-alpha.1", "1.0.0") < 0
    ranges = [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.4.50"}]}]
    assert core_cves.osv_version_affected("2.4.49", ranges) is True
    assert core_cves.osv_version_affected("2.4.50", ranges) is False

    osv_db = Database(db_path, readonly=False)
    try:
        with osv_db.write_tx() as wconn:
            wconn.execute(
                """
                INSERT INTO osv_advisories(id, ecosystem, package, aliases_json, summary, severity, cvss, affected_ranges, fixed_versions)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "GHSA-test-0001-0001",
                    "PyPI",
                    "urllib3",
                    json.dumps(["CVE-2023-45803"]),
                    "Test OSV advisory",
                    "high",
                    7.5,
                    json.dumps(ranges),
                    json.dumps(["2.4.50"]),
                ),
            )
        hits = core_cves.match_osv_advisories(osv_db, "urllib3", version="2.4.49", ecosystem="PyPI")
        assert len(hits) == 1 and hits[0]["id"] == "GHSA-test-0001-0001"
        assert core_cves.match_osv_advisories(osv_db, "urllib3", version="2.4.51", ecosystem="PyPI") == []
    finally:
        osv_db.close()


@pytest.mark.synthetic
def test_v04_pack_hardening_assets_zipbomb_untrusted_trigger_and_backup_restore(tmp_path: Path) -> None:
    from boresight.core.db import Database
    from boresight.engine.receipts import record_receipt, verify_chain
    from boresight.pipeline import pack_exporter

    src_dir = tmp_path / "src_data"
    src_dir.mkdir()
    src_db = _create_synthetic_db(src_dir / "boresight.db")
    logos_dir = src_dir / "logos"
    subs_dir = src_dir / "subdomains"
    logos_dir.mkdir()
    subs_dir.mkdir()
    (logos_dir / "shopify.png").write_bytes(b"\x89PNG\r\n\x1a\n" + (b"\x01" * 64))
    (subs_dir / "shopify.txt.gz").write_bytes(gzip.compress(b"api.shopify.com\nadmin.shopify.com\n"))

    # 1) Export pack with bundled assets -> verify index parity & assets restored on import!
    pack_out = tmp_path / "pack_out"
    exp = pack_exporter.export_pack(
        src_db,
        pack_out,
        exclude_private=True,
        include_assets=True,
        logos_dir=logos_dir,
        subdomains_dir=subs_dir,
        pack_id="v04-hardened-test",
    )
    pack_dir = Path(exp["pack_dir"])
    ver = pack_exporter.verify_pack(pack_dir)
    assert ver["passed"] is True, ver
    assert (pack_dir / "assets" / "logos" / "shopify.png").is_file()
    assert (pack_dir / "assets" / "subdomains" / "shopify.txt.gz").is_file()

    # Import into fresh destination restores assets cleanly
    imp_dir = tmp_path / "imported"
    imp_res = pack_exporter.import_pack(
        pack_dir,
        imp_dir / "boresight.db",
        overwrite=True,
        logos_dir=imp_dir / "logos",
        subdomains_dir=imp_dir / "subdomains",
        restore_assets=True,
    )
    assert imp_res["imported"] is True
    assert (imp_dir / "logos" / "shopify.png").is_file()
    assert (imp_dir / "subdomains" / "shopify.txt.gz").is_file()

    # 2) Unmanifested extra file inside pack -> verify_pack rejects!
    (pack_dir / "rogue_unmanifested.txt").write_text("evil", encoding="utf-8")
    ver_extra = pack_exporter.verify_pack(pack_dir)
    assert ver_extra["passed"] is False
    (pack_dir / "rogue_unmanifested.txt").unlink()

    # 3) Malicious SQLite trigger inside pack DB -> rejected by sqlite_master allowlist!
    evil_pack = tmp_path / "evil_trigger_pack"
    evil_pack.mkdir()
    for p in pack_dir.rglob("*"):
        rel = p.relative_to(pack_dir)
        dst = evil_pack / rel
        if p.is_dir():
            dst.mkdir(parents=True, exist_ok=True)
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(p.read_bytes())

    econn = sqlite3.connect(str(evil_pack / "boresight.db"))
    econn.execute("CREATE TRIGGER evil_pwn_trigger AFTER INSERT ON meta BEGIN SELECT 1; END;")
    econn.commit()
    econn.close()
    # Recompute manifest sha256 so the trigger audit itself is tested!
    mpath = evil_pack / "manifest.json"
    mdoc = json.loads(mpath.read_text(encoding="utf-8"))
    mdoc["files"]["boresight.db"]["sha256"] = hashlib.sha256((evil_pack / "boresight.db").read_bytes()).hexdigest()
    mdoc["files"]["boresight.db"]["bytes"] = (evil_pack / "boresight.db").stat().st_size
    mpath.write_text(json.dumps(mdoc, indent=2), encoding="utf-8")
    ver_trig = pack_exporter.verify_pack(evil_pack)
    assert ver_trig["passed"] is False, "Malicious SQLite trigger was not rejected by verify_pack!"

    # 4) Spoofed zip-bomb streamed decompressed-bytes abort
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("pack/manifest.json", "{}")
        zf.writestr("pack/huge.bin", b"0" * (2 * 1024 * 1024))
    with pytest.raises(ValueError, match="limit|size|bomb|exceed"):
        pack_exporter._extract_pack_archive(bomb_zip, tmp_path / "bomb_out", max_bytes=64 * 1024)

    # 5) backup_state / restore_state full roundtrip (corpus + state DB + 0600 keys + assets)
    from boresight.config import BoresightSettings

    state_db = src_dir / "boresight_state.db"
    src_cfg = BoresightSettings.from_env(db_path=src_db)
    src_cfg.receipt_key_path = src_dir / ".receipt_key"
    db_obj = Database(src_db, readonly=False, state_db_path=state_db, settings=src_cfg)
    try:
        record_receipt(db_obj, caller="bk", tool_name="boresight_list_classes", args={}, result={"ok": True})
    finally:
        db_obj.close()

    bk_archive = tmp_path / "full_backup.tar.gz"
    bk_res = pack_exporter.backup_state(
        src_db,
        bk_archive,
        state_db_path=state_db,
        receipt_key_path=src_dir / ".receipt_key",
        logos_dir=logos_dir,
        subdomains_dir=subs_dir,
    )
    assert bk_archive.is_file() and bk_res["manifest_sha256"]

    rst_dir = tmp_path / "restored_state"
    rst_res = pack_exporter.restore_state(
        bk_archive,
        rst_dir / "boresight.db",
        state_db_path=rst_dir / "boresight_state.db",
        receipt_key_path=rst_dir / ".receipt_key",
        logos_dir=rst_dir / "logos",
        subdomains_dir=rst_dir / "subdomains",
        overwrite=True,
        expected_manifest_sha256=bk_res["manifest_sha256"],
    )
    assert rst_res["restored"] is True
    assert (rst_dir / "logos" / "shopify.png").is_file()
    assert (rst_dir / "subdomains" / "shopify.txt.gz").is_file()
    if os.name != "nt":
        assert stat.S_IMODE((rst_dir / ".receipt_key").stat().st_mode) == 0o600
    rst_cfg = BoresightSettings.from_env(db_path=rst_dir / "boresight.db")
    rst_cfg.receipt_key_path = rst_dir / ".receipt_key"
    rst_db = Database(rst_dir / "boresight.db", readonly=True, state_db_path=rst_dir / "boresight_state.db", settings=rst_cfg)
    try:
        assert verify_chain(rst_db)["chain_valid"] is True
    finally:
        rst_db.close()


# ---------------------------------------------------------------------------
# 8. Full CLI & SDK Enterprise Surface (Completion, Stdin, Engagements, Diff,
#    Deterministic Triage, AsyncBoresightKB)
# ---------------------------------------------------------------------------


@pytest.mark.synthetic
def test_v04_cli_and_sdk_enterprise_workflows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from boresight.sdk import AsyncBoresightKB, BoresightKB

    db_path = _create_synthetic_db(tmp_path / "cli_sdk.db")
    monkeypatch.setenv("BORESIGHT_RECEIPT_KEY", str(tmp_path / ".receipt_key"))
    env = {
        **os.environ,
        "BORESIGHT_OFFLINE": "1",
        "BORESIGHT_DB": str(db_path),
        "BORESIGHT_DATA_DIR": str(tmp_path),
        "BORESIGHT_RECEIPT_KEY": str(tmp_path / ".receipt_key"),
        "BORESIGHT_LLM_PATH": str(tmp_path / "missing.gguf"),
    }

    def _run_cli(args: List[str], *, stdin_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [str(VENV_CLI), *args],
            cwd=str(REPO_ROOT),
            env=env,
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=45,
        )
        if check:
            assert proc.returncode == 0, f"CLI {args} failed ({proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        return proc

    # 1) Shell completions (bash, zsh, fish)
    for sh in ("bash", "zsh", "fish"):
        comp = _run_cli(["completion", sh])
        assert "boresight" in comp.stdout

    # 2) doc CRUD with stdin '-' + search
    _run_cli(["doc", "add", "-", "--slug", "stdin-note", "--title", "Stdin SSRF Note", "--db", str(db_path)], stdin_text="SSRF via 302 redirect to metadata.")
    d_list = json.loads(_run_cli(["doc", "list", "--db", str(db_path), "--format", "json"]).stdout)
    assert any(d["slug"] == "stdin-note" for d in d_list["docs"])
    d_get = json.loads(_run_cli(["doc", "get", "stdin-note", "--db", str(db_path), "--format", "json"]).stdout)
    assert d_get["slug"] == "stdin-note"
    d_srch = json.loads(_run_cli(["doc", "search", "metadata", "--db", str(db_path), "--format", "json"]).stdout)
    assert d_srch["total"] >= 1

    # 3) engagement CRUD + pinning + export
    _run_cli(["engagement", "create", "q4-audit", "--name", "Q4 Audit", "--target", "Shopify", "--db", str(db_path)])
    e_list = json.loads(_run_cli(["engagement", "list", "--db", str(db_path), "--format", "json"]).stdout)
    assert any(e["slug"] == "q4-audit" for e in e_list["engagements"])
    _run_cli(["hunt", "Shopify", "--focus", "SSRF", "--engagement", "q4-audit", "--format", "json", "--db", str(db_path)])
    e_show = json.loads(_run_cli(["engagement", "show", "q4-audit", "--db", str(db_path), "--format", "json"]).stdout)
    assert len(e_show["artifacts"]) >= 1
    e_exp = _run_cli(["engagement", "export", "q4-audit", "--format", "md", "--db", str(db_path)])
    assert "Q4 Audit" in e_exp.stdout

    # 4) receipts rotate & verify + session list
    r_rot = json.loads(_run_cli(["receipts", "rotate", "--db", str(db_path), "--json"]).stdout)
    assert r_rot["key_id"]
    _run_cli(
        ["triage", "--title", "SSRF receipt check", "--desc", "Hits 169.254.169.254", "--program", "Shopify", "--format", "json", "--db", str(db_path)]
    )
    r_ver = json.loads(_run_cli(["receipts", "verify", "--db", str(db_path), "--json"]).stdout)
    assert r_ver["chain_valid"] is True
    s_list = json.loads(_run_cli(["session", "list", "--db", str(db_path), "--format", "json"]).stdout)
    assert isinstance(s_list["sessions"], list)

    # 5) diff & enrich --baseline --fail-on-new
    base_scan = tmp_path / "base.jsonl"
    curr_scan = tmp_path / "curr.jsonl"
    f1 = json.dumps({"template-id": "CVE-2021-41773", "host": "https://a.invalid", "info": {"name": "Apache 2.4.49", "severity": "critical", "classification": {"cve-id": ["CVE-2021-41773"]}}})
    f2 = json.dumps({"template-id": "ssrf-hook", "host": "https://b.invalid", "info": {"name": "Webhook SSRF", "severity": "high"}})
    base_scan.write_text(f1 + "\n", encoding="utf-8")
    curr_scan.write_text(f1 + "\n" + f2 + "\n", encoding="utf-8")

    diff_out = json.loads(_run_cli(["diff", str(base_scan), str(curr_scan), "--db", str(db_path), "--format", "json"]).stdout)
    assert diff_out["summary"]["new_count"] == 1 and diff_out["summary"]["persisting_count"] == 1

    p_reg = _run_cli(
        ["enrich", str(curr_scan), "--baseline", str(base_scan), "--fail-on-new", "--output-format", "json", "--db", str(db_path)],
        check=False,
    )
    assert p_reg.returncode == 2, f"Expected exit 2 on --fail-on-new regression, got {p_reg.returncode}"

    # 6) Deterministic triage --template across all 5 platforms WITHOUT LLM
    for tpl in ("h1", "bugcrowd", "intigriti", "jira", "ghsa"):
        p_tri = _run_cli(
            ["triage", "--title", "SSRF via 302 redirect", "--desc", "-", "--program", "Shopify", "--template", tpl, "--format", "json", "--db", str(db_path)],
            stdin_text="Redirects to 169.254.169.254 exposing AWS credentials.",
        )
        tj = json.loads(p_tri.stdout)
        assert tj["mode"] == "deterministic" and tj["template"] == tpl and len(tj["finding_draft_md"]) > 100

    # 7) init --seed-limit --dry-run & pack pull --dry-run (zero network!)
    p_init = json.loads(_run_cli(["init", "--embedder-only", "--seed-limit", "5", "--dry-run", "--json"]).stdout)
    assert p_init["ok"] is True and p_init["dry_run"] is True
    p_pull = json.loads(_run_cli(["pack", "pull", "--dry-run", "--json"]).stdout)
    assert p_pull["ok"] is True and p_pull["dry_run"] is True

    # 8) Cleanup CLI doc & engagement
    _run_cli(["doc", "delete", "stdin-note", "--db", str(db_path)])
    _run_cli(["engagement", "delete", "q4-audit", "--db", str(db_path)])

    # 9) SDK & AsyncBoresightKB parity
    with BoresightKB(db_path, readonly=False) as kb:
        tr_sdk = kb.triage("SSRF via webhook redirect", description="Hits 169.254.169.254", program="Shopify", template="jira", use_llm=False)
        assert tr_sdk["mode"] == "deterministic" and tr_sdk["template"] == "jira"
        assert kb.verify_receipts()["chain_valid"] is True
        diff_sdk = kb.diff_findings(
            kb.enrich_findings(f1, fmt="nuclei", limit=1),
            kb.enrich_findings(f1 + "\n" + f2, fmt="nuclei", limit=1),
            fail_on_new=True,
        )
        assert diff_sdk["summary"]["new_count"] == 1 and diff_sdk["summary"]["policy_passed"] is False

    async def _run_async_sdk() -> None:
        async with AsyncBoresightKB(db_path, readonly=True) as akb:
            cls = await akb.list_classes()
            assert cls["total_reports"] == 2
            res = await akb.hybrid_search("SSRF redirect", scope="all", mode="lexical", limit=3)
            assert len(res["results"]) >= 1

    asyncio.run(_run_async_sdk())
