"""100% Offline Frontend Audit, End-to-End Headless Browser Verification & XSS/Tracking-Pixel Neutralization."""

from __future__ import annotations

import os
import re
import socket
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Iterator, List

import httpx
import pytest

from conftest import FRONTEND_DIST, REPO_ROOT, VENV_CLI

EXTERNAL_CDN_RE = re.compile(
    r"https?://(fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|ajax\.googleapis\.com)",
    re.I,
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_frontend_dist_zero_external_fonts_or_cdns() -> None:
    assert (FRONTEND_DIST / "index.html").exists(), "frontend/dist/index.html missing"
    fonts_dir = FRONTEND_DIST / "fonts"
    assert fonts_dir.exists() and list(fonts_dir.glob("*.woff2")), "Self-hosted WOFF2 fonts missing in frontend/dist/fonts/"

    for f in FRONTEND_DIST.rglob("*"):
        if f.is_file() and f.suffix.lower() in (".html", ".js", ".css", ".svg", ".json"):
            txt = f.read_text(encoding="utf-8", errors="ignore")
            m = EXTERNAL_CDN_RE.search(txt)
            assert m is None, f"External CDN/font URL found in {f}: {m.group(0)}"


@pytest.fixture(scope="module")
def live_server_url(snapshot_db_path: Path) -> Iterator[str]:
    # Inject a synthetic XSS + tracking-pixel report into the disposable snapshot DB for live browser testing
    conn = sqlite3.connect(str(snapshot_db_path))
    try:
        conn.execute(
            """
            INSERT INTO reports(
                id, title, program, program_name, severity, weakness, votes, substate,
                summary, body, detail_at, detail_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now'), 200)
            ON CONFLICT(id) DO UPDATE SET body=excluded.body, summary=excluded.summary
            """,
            (
                9999991,
                "Verifier XSS and Tracking Pixel Neutralization Probe",
                "shopify",
                "Shopify",
                "high",
                "Cross-site Scripting (XSS) - Stored",
                10,
                "resolved",
                'Summary with <script>window.__bs_xss_sum=1</script> and ![px](https://evil.invalid/summary-pixel.png)',
                (
                    "## PoC\n\n"
                    "<script>window.__bs_xss_body=1</script>\n\n"
                    '<img src="https://evil.invalid/raw-html-pixel.png" onerror="window.__bs_xss_img=1" />\n\n'
                    "![tracker](https://evil.invalid/md-pixel.png)\n\n"
                    "[bad link](javascript:window.__bs_xss_js=1)\n\n"
                    "[safe link](https://hackerone.com/reports/341876)\n"
                ),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    env = {
        **os.environ,
        "BORESIGHT_DB": str(snapshot_db_path),
        "BORESIGHT_OFFLINE": "1",
    }
    proc = subprocess.Popen(
        [str(VENV_CLI), "serve", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.time() + 30.0
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=5)
                raise RuntimeError(f"boresight serve exited early ({proc.returncode}):\n{out}\n{err}")
            try:
                r = httpx.get(f"{url}/api/v1/system/health", timeout=2.0)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.3)
        assert ready, "boresight serve did not become healthy within 30s"
        yield url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
        # Clean up synthetic XSS probe report so session-scoped snapshot stays at exact 15,316 rows
        c_clean = sqlite3.connect(str(snapshot_db_path))
        try:
            c_clean.execute("DELETE FROM reports WHERE id = 9999991")
            c_clean.commit()
        finally:
            c_clean.close()


def test_playwright_all_routes_zero_external_requests_and_xss_neutralized(
    live_server_url: str, snapshot_db_path: Path
) -> None:
    from playwright.sync_api import sync_playwright

    # Pick a real report with body from snapshot DB
    conn = sqlite3.connect(str(snapshot_db_path))
    try:
        row = conn.execute(
            "SELECT id FROM reports WHERE body IS NOT NULL AND length(body) > 200 AND id < 9000000 ORDER BY votes DESC LIMIT 1"
        ).fetchone()
        real_report_id = int(row[0]) if row else 9999991
    finally:
        conn.close()

    routes = [
        "/",
        "/analyst",
        "/triage",
        "/browse",
        "/class/SSRF",
        "/program/shopify",
        f"/report/{real_report_id}",
        "/bypasses",
        "/bypasses/ssrf",
        "/payloads",
        "/cves",
        "/system",
    ]

    external_requests: List[str] = []
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_api: List[str] = []

    with sync_playwright() as p:
        chrome_bin = "/usr/bin/google-chrome" if Path("/usr/bin/google-chrome").exists() else None
        browser = p.chromium.launch(headless=True, executable_path=chrome_bin)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()

        def _on_request(req) -> None:
            u = req.url
            if u.startswith(("data:", "blob:", "about:")):
                return
            if not u.startswith(live_server_url):
                external_requests.append(f"{req.method} {u}")

        def _on_response(resp) -> None:
            if resp.url.startswith(live_server_url) and "/api/" in resp.url and resp.status >= 400:
                failed_api.append(f"{resp.status} {resp.url}")

        page.on("request", _on_request)
        page.on("response", _on_response)
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        for route in routes:
            resp = page.goto(f"{live_server_url}{route}", wait_until="networkidle", timeout=30_000)
            assert resp is not None and resp.status == 200, f"Route {route} returned {resp.status if resp else None}"
            page.wait_for_timeout(350)
            body_text = page.inner_text("body")
            assert len(body_text.strip()) > 20, f"Route {route} rendered empty body"

        # Verify XSS & tracking-pixel neutralization on synthetic report #9999991
        page.goto(f"{live_server_url}/report/9999991", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(400)
        xss_flags = page.evaluate(
            "() => ({sum: window.__bs_xss_sum, body: window.__bs_xss_body, img: window.__bs_xss_img, js: window.__bs_xss_js})"
        )
        assert all(v is None for v in xss_flags.values()), f"XSS executed: {xss_flags}"
        evil_imgs = page.locator("img[src*='evil.invalid']").count()
        assert evil_imgs == 0, "Remote tracking-pixel <img> was NOT neutralized!"
        js_links = page.locator("a[href^='javascript:']").count()
        assert js_links == 0, "javascript: link was NOT stripped!"
        # Neutralized external image link should appear as safe text link
        neutralized = page.locator("a[href='https://evil.invalid/md-pixel.png'][rel*='noopener']").count()
        assert neutralized >= 1, "Markdown remote image was not rewritten to safe outbound link"

        browser.close()

    assert external_requests == [], f"OFFLINE VIOLATION — external requests fired: {external_requests}"
    assert console_errors == [], f"Console errors observed: {console_errors}"
    assert page_errors == [], f"Uncaught page errors observed: {page_errors}"
    assert failed_api == [], f"Failed API calls (>=400): {failed_api}"


def test_playwright_triage_program_profile_rates_render(live_server_url: str) -> None:
    """Verify /triage correctly parses `program_profile.closed_as` returned by `boresight_get_program_history`."""
    from playwright.sync_api import sync_playwright

    # Exact response structure produced by `backend/boresight/engine/agent.py:run_triage`
    mock_triage = {
        "duplicate_risk": 42,
        "informative_risk": 18,
        "predicted_class": "SSRF",
        "predicted_class_name": "Server-Side Request Forgery",
        "predicted_cwe": "CWE-918",
        "predicted_severity": "high",
        "estimated_bounty_usd": {"min": 1500, "median": 5000, "max": 12000},
        "verdict_summary": "High-impact SSRF with clear metadata read.",
        "impact_strengthening_steps": ["Show IAM role credential retrieval"],
        "nearest_neighbors": [],
        "rejected_precedents": [],
        "program_profile": {
            "program": "Shopify",
            "total_reports": 400,
            "bounties_usd": 1200000,
            "closed_as": [
                {"status": "Valid", "reports": 300},
                {"status": "Informative", "reports": 60},
                {"status": "Duplicate", "reports": 40},
            ],
        },
        "receipt": {"receipt_id": "rcpt_mock", "receipt_hmac": "a" * 64, "tool_name": "boresight_triage"},
        "telemetry": {"decode_tok_per_sec": 11.2, "latency_ms": 1200},
    }

    with sync_playwright() as p:
        chrome_bin = "/usr/bin/google-chrome" if Path("/usr/bin/google-chrome").exists() else None
        browser = p.chromium.launch(headless=True, executable_path=chrome_bin)
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.route(
            "**/api/v1/triage",
            lambda route: route.fulfill(
                status=200,
                content_type="application/json",
                body=__import__("json").dumps(mock_triage),
            ),
        )
        page.goto(f"{live_server_url}/triage", wait_until="networkidle", timeout=30_000)
        page.get_by_role("button", name="Load Example SSRF Finding").click()
        page.get_by_role("button", name="Run Pre-Report Triage →").click()
        page.wait_for_selector("text=Program Historical Profile", timeout=10_000)
        txt = page.inner_text("body")
        browser.close()

    low = txt.lower()
    assert "75%" in low and "valid" in low, f"Triage UI failed to render Valid rate from program_profile.closed_as! Body:\n{txt}"
    assert "15%" in low and "informative" in low, f"Triage UI failed to render Informative rate from program_profile.closed_as!"
    assert "10%" in low and "duplicate" in low, f"Triage UI failed to render Duplicate rate from program_profile.closed_as!"


def test_playwright_lateral_payloads_wildcard_and_system_100pct(live_server_url: str) -> None:
    """Verify /payloads (11 lateral sources + slash-delimited topic) and /system (100% H1 + 11 sources) offline."""
    from playwright.sync_api import sync_playwright

    external_requests: List[str] = []
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_api: List[str] = []

    with sync_playwright() as p:
        chrome_bin = "/usr/bin/google-chrome" if Path("/usr/bin/google-chrome").exists() else None
        browser = p.chromium.launch(headless=True, executable_path=chrome_bin)
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        page.on(
            "request",
            lambda req: external_requests.append(req.url)
            if not req.url.startswith((live_server_url, "data:", "blob:", "about:"))
            else None,
        )
        page.on(
            "response",
            lambda resp: failed_api.append(f"{resp.status} {resp.url}")
            if resp.url.startswith(live_server_url) and "/api/" in resp.url and resp.status >= 400
            else None,
        )
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        # 1) /payloads with all 11 lateral source filter pills
        page.goto(f"{live_server_url}/payloads", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(350)
        p_txt = page.inner_text("body")
        for src in (
            "Exploit-DB",
            "HackTricks",
            "PayloadsAllTheThings",
            "OWASP-CheatSheets",
            "MITRE-CWE",
            "MITRE-ATTACK",
            "OWASP-WSTG",
            "MITRE-CAPEC",
            "GTFOBins",
            "SigmaHQ",
            "LOLBAS",
        ):
            assert src in p_txt, f"Lateral source '{src}' missing on /payloads"

        # Click MITRE-ATTACK filter & navigate to slash-delimited topic
        page.goto(f"{live_server_url}/payloads?source=MITRE-ATTACK", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(300)
        assert "ATT&CK / Initial Access" in page.inner_text("body")

        page.goto(
            f"{live_server_url}/payloads/ATT%26CK%20%2F%20Initial%20Access",
            wait_until="networkidle",
            timeout=30_000,
        )
        page.wait_for_timeout(350)
        topic_txt = page.inner_text("body")
        assert "ATT&CK / Initial Access" in topic_txt and "MITRE-ATTACK" in topic_txt

        # 2) /system showing 100.0% H1 sync completion + 11 lateral sources + 100% vector counts
        page.goto(f"{live_server_url}/system", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(450)
        sys_txt = page.inner_text("body")
        assert "100%" in sys_txt or "100.0%" in sys_txt, f"Expected 100% H1 sync on /system:\n{sys_txt[:1000]}"
        assert "10,088" in sys_txt
        assert "MITRE-ATTACK" in sys_txt and "Exploit-DB" in sys_txt and "SigmaHQ" in sys_txt

        browser.close()

    assert external_requests == [], f"OFFLINE VIOLATION: {external_requests}"
    assert console_errors == [], f"Console errors: {console_errors}"
    assert page_errors == [], f"Page errors: {page_errors}"
    assert failed_api == [], f"Failed API responses: {failed_api}"

