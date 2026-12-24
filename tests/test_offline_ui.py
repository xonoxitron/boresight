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
                    "[safe link](https://hackerone.com/reports/341876)\n\n"
                    "```http\n"
                    "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\n"
                    "Host: 169.254.169.254\n"
                    "```\n"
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
        "/cve/CVE-2021-41773",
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
            if route == "/":
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                csp = hdrs.get("content-security-policy", "")
                assert "script-src 'self'" in csp and "'unsafe-eval'" not in csp, f"Weak CSP on /: {csp!r}"
                assert hdrs.get("x-frame-options") == "DENY"
                assert hdrs.get("x-content-type-options") == "nosniff"
                assert hdrs.get("referrer-policy") == "no-referrer"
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

    assert external_requests == [], f"OFFLINE VIOLATION - external requests fired: {external_requests}"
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


def test_playwright_v02_five_lenses_shortcuts_and_responsive_viewports(live_server_url: str) -> None:
    """Deep QA for all 5 v0.2.0 Command Deck lenses, Optical Starburst, keyboard shortcuts,
    Polar callout rail clearance, and responsive zero-overflow checks at 1440x900 and 1024x768."""
    import math
    from playwright.sync_api import sync_playwright

    external_requests: List[str] = []
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_api: List[str] = []
    neighbors_calls: List[str] = []

    def _check_no_overflow(page, label: str) -> None:
        metrics = page.evaluate(
            """() => {
                const vw = window.innerWidth;
                const sw = document.documentElement.scrollWidth;
                const hdr = document.querySelector('header');
                const hdrRight = hdr ? hdr.getBoundingClientRect().right : 0;
                return { vw, sw, hdrRight };
            }"""
        )
        assert metrics["sw"] <= metrics["vw"], f"Horizontal overflow on {label}: {metrics}"
        assert metrics["hdrRight"] <= metrics["vw"] + 1, f"Header clipped on {label}: {metrics}"

    with sync_playwright() as p:
        chrome_bin = "/usr/bin/google-chrome" if Path("/usr/bin/google-chrome").exists() else None
        browser = p.chromium.launch(headless=True, executable_path=chrome_bin)
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        page.on(
            "request",
            lambda req: (
                external_requests.append(f"{req.method} {req.url}")
                if not req.url.startswith((live_server_url, "data:", "blob:", "about:"))
                else None
            ),
        )

        def _on_resp(resp) -> None:
            if resp.url.startswith(live_server_url) and "/api/" in resp.url:
                if "/api/semantic-neighbors/" in resp.url and resp.status == 200:
                    neighbors_calls.append(resp.url)
                if resp.status >= 400:
                    failed_api.append(f"{resp.status} {resp.url}")

        page.on("response", _on_resp)
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        # ---- LENS 1: Semantic Map (default [1]) + Click H1 dot -> Optical Starburst + Rail ----
        root_resp = page.goto(f"{live_server_url}/", wait_until="networkidle", timeout=30_000)
        assert root_resp is not None and root_resp.status == 200
        root_hdrs = {k.lower(): v for k, v in root_resp.headers.items()}
        assert "script-src 'self'" in root_hdrs.get("content-security-policy", "")
        assert root_hdrs.get("x-frame-options") == "DENY"
        assert root_hdrs.get("x-content-type-options") == "nosniff"
        assert root_hdrs.get("referrer-policy") == "no-referrer"
        page.wait_for_selector("canvas[aria-label*='Semantic Vector Atlas']", timeout=15_000)
        page.get_by_text("18,972").first.wait_for(state="visible", timeout=15_000)
        _check_no_overflow(page, "1440x900 lens1 semantic")

        # Turn off cluster beacons briefly so a clean H1 report dot is guaranteed clickable for Optical Starburst
        page.get_by_role("button", name="Beacons").click()
        page.wait_for_timeout(150)

        # Fetch exact projected coordinates of report #341876 and map to canvas screen pixel
        canvas_box = page.locator("canvas[aria-label*='Semantic Vector Atlas']").bounding_box()
        assert canvas_box is not None and canvas_box["width"] > 400
        pt_coords = page.evaluate(
            """async () => {
                const res = await fetch('/api/semantic-map?include_lateral=1&include_kev=1');
                const data = await res.json();
                const hit = data.points.find(pt => pt[7] === 0 && pt[0] === 341876) || data.points.find(pt => pt[7] === 0);
                return { id: hit[0], x: hit[1], y: hit[2] };
            }"""
        )
        w, h = canvas_box["width"], canvas_box["height"]
        sy0 = max(120.0, (h - 96.0) * 0.45)
        sx0 = max(sy0, min(sy0 * 1.48, (w - 110.0) * 0.44))
        click_x = canvas_box["x"] + w * 0.5 + float(pt_coords["x"]) * sx0
        click_y = canvas_box["y"] + h * 0.5 - float(pt_coords["y"]) * sy0

        page.mouse.move(click_x, click_y)
        page.wait_for_timeout(150)
        page.mouse.click(click_x, click_y)
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        page.wait_for_timeout(500)
        rail_txt = page.locator("aside[aria-label='Live Intelligence Rail']").inner_text()
        assert len(rail_txt.strip()) > 30
        # If click landed on an H1 report (expected), /api/semantic-neighbors/ fired for starburst
        assert len(neighbors_calls) >= 1, "Clicking H1 report dot did not trigger /api/semantic-neighbors/{id}!"
        _check_no_overflow(page, "1440x900 lens1 starburst+rail")

        # Re-enable beacons and Esc closes the rail
        page.get_by_role("button", name="Beacons").click()
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
        assert page.locator("aside[aria-label='Live Intelligence Rail']").count() == 0

        # ---- LENS 2: Optical Polar ([2]) + Click class -> 360-deg drill-down + rail margin + Esc step-out ----
        page.keyboard.press("2")
        polar_svg = page.locator("svg[aria-label*='Optical Polar']")
        polar_svg.wait_for(state="visible", timeout=20_000)
        page.get_by_text("18 Vulnerability Classes").first.wait_for(state="visible", timeout=20_000)
        _check_no_overflow(page, "1440x900 lens2 polar overview")

        # Click a class callout label (e.g., ACL) to trigger 360-degree drill-down + Intelligence Rail
        acl_callout = polar_svg.locator("text", has_text="ACL").first
        acl_callout.click()
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        page.get_by_text("ALL 18 CLASSES").first.wait_for(state="visible", timeout=10_000)
        page.wait_for_timeout(250)
        _check_no_overflow(page, "1440x900 lens2 polar focused")

        # Verify polished Optical Polar callouts stay strictly inside SVG viewport (zero overlap with right rail)
        polar_margin = page.evaluate(
            """() => {
                const svg = document.querySelector("svg[aria-label*='Optical Polar']");
                if (!svg) return { ok: false, reason: "no svg" };
                const sRect = svg.getBoundingClientRect();
                let worstRight = 0;
                let worstLeft = 99999;
                for (const t of svg.querySelectorAll("text")) {
                    const r = t.getBoundingClientRect();
                    if (r.width === 0) continue;
                    if (r.right > worstRight) worstRight = r.right;
                    if (r.left < worstLeft) worstLeft = r.left;
                }
                return {
                    ok: worstRight <= sRect.right - 4 && worstLeft >= sRect.left + 4,
                    svgLeft: sRect.left,
                    svgRight: sRect.right,
                    worstLeft,
                    worstRight,
                };
            }"""
        )
        assert polar_margin["ok"], f"Optical Polar text clipped/colliding rail border: {polar_margin}"

        # Esc 1 closes rail, Esc 2 steps out of focused class back to all 18 classes
        page.mouse.move(10, 10)
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert page.locator("aside[aria-label='Live Intelligence Rail']").count() == 0
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
        body_polar_out = page.inner_text("body")
        assert "18 Vulnerability Classes" in body_polar_out
        assert "Click any class arc to expand its weaknesses 360°" in body_polar_out

        # ---- LENS 3: Attack Chains ([3]) + Click node -> Ego network & Rail ----
        page.keyboard.press("3")
        chains_canvas = page.locator("canvas[aria-label*='Attack Chains']")
        chains_canvas.wait_for(state="visible", timeout=15_000)
        page.wait_for_timeout(400)
        _check_no_overflow(page, "1440x900 lens3 chains")

        cbox = chains_canvas.bounding_box()
        assert cbox is not None
        s0 = min(cbox["width"] / 780.0, cbox["height"] / 650.0)
        hit_node = False
        for rad in (225.0, 260.0, 195.0, 285.0):
            for deg in range(0, 360, 15):
                ang = math.radians(deg - 90)
                mx = cbox["x"] + cbox["width"] * 0.5 + math.cos(ang) * rad * s0
                my = cbox["y"] + cbox["height"] * 0.5 + math.sin(ang) * rad * s0
                page.mouse.move(mx, my)
                if page.locator("text=CLASS NODE").count() > 0:
                    page.mouse.click(mx, my)
                    hit_node = True
                    break
            if hit_node:
                break
        assert hit_node, "Could not hover/click a class node on Attack Chains canvas"
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        _check_no_overflow(page, "1440x900 lens3 chains rail")
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
        assert page.locator("aside[aria-label='Live Intelligence Rail']").count() == 0

        # ---- LENS 4: Programs ([4]) + Filter + Click program -> Rail ----
        page.keyboard.press("4")
        page.wait_for_selector("[aria-label='Program Attack-Surface Squarified Treemap']", timeout=15_000)
        page.wait_for_selector("[aria-label='Program Attack-Surface Squarified Treemap'] button", timeout=15_000)
        _check_no_overflow(page, "1440x900 lens4 programs")

        prog_input = page.locator("input[aria-label='Filter programs']")
        prog_input.fill("Shopify")
        page.wait_for_timeout(200)
        page.locator("[aria-label='Program Attack-Surface Squarified Treemap'] button", has_text="Shopify").first.click()
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        assert "Shopify" in page.locator("aside[aria-label='Live Intelligence Rail']").inner_text()
        _check_no_overflow(page, "1440x900 lens4 programs rail")
        prog_input.fill("")
        prog_input.blur()
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # ---- LENS 5: CVE Risk ([5]) + KEV Only + Click CVE -> Rail ----
        page.keyboard.press("5")
        cve_canvas = page.locator("canvas[aria-label*='CVE Publication Year']")
        cve_canvas.wait_for(state="visible", timeout=15_000)
        page.get_by_text("1,863").first.wait_for(state="visible", timeout=15_000)
        _check_no_overflow(page, "1440x900 lens5 cves")

        kev_btn = page.get_by_role("button", name="KEV Only")
        kev_btn.click()
        assert kev_btn.get_attribute("aria-pressed") == "true"
        page.wait_for_timeout(200)

        # Filter to a well-known CISA KEV CVE and click its exact projected scatter dot
        cve_input = page.locator("input[aria-label='Filter CVEs']")
        cve_input.fill("CVE-2021-41773")
        page.wait_for_timeout(250)
        cve_box = cve_canvas.bounding_box()
        assert cve_box is not None
        cve_pt = page.evaluate(
            """async () => {
                const res = await fetch('/api/cve-matrix?limit=10000');
                const data = await res.json();
                const pt = data.points.find(r => r[0] === 'CVE-2021-41773');
                return pt ? { id: pt[0], year: pt[1], epss: pt[2] } : null;
            }"""
        )
        assert cve_pt is not None
        # Compute exact deterministic FNV-1a jitter & screen coords matching CveRiskLens.tsx
        hval = 2166136261
        for ch in cve_pt["id"]:
            hval ^= ord(ch)
            hval = (hval * 16777619) & 0xFFFFFFFF
        jitter = (hval / 0xFFFFFFFF - 0.5) * 0.72
        dx = max(1999.0, min(2026.0, float(cve_pt["year"]))) + jitter
        dy = math.log10(max(0.001, min(1.0, float(cve_pt["epss"]) if float(cve_pt["epss"]) > 0 else 0.001)))
        pw = max(1.0, cve_box["width"] - 66.0 - 24.0)
        ph = max(1.0, cve_box["height"] - 24.0 - 72.0)
        sx = cve_box["x"] + 66.0 + ((dx - 1998.5) / (2026.8 - 1998.5)) * pw
        sy = cve_box["y"] + 24.0 + ((0.12 - dy) / (0.12 - (-3.05))) * ph

        page.mouse.move(sx, sy)
        page.wait_for_timeout(150)
        page.mouse.click(sx, sy)
        page.wait_for_selector("aside[aria-label='Live Intelligence Rail']", timeout=10_000)
        cve_rail = page.locator("aside[aria-label='Live Intelligence Rail']").inner_text()
        assert "CVE-2021-41773" in cve_rail and "CISA KEV" in cve_rail
        _check_no_overflow(page, "1440x900 lens5 cve rail")
        cve_input.fill("")
        cve_input.blur()
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # ---- Keyboard Shortcuts: 1, F (Find modal) -> Esc, A (Analyst drawer) -> Esc ----
        page.keyboard.press("1")
        page.wait_for_timeout(200)
        assert page.locator("nav[aria-label='Command Deck Lenses'] button").nth(0).get_attribute("aria-pressed") == "true"

        page.keyboard.press("f")
        page.wait_for_timeout(200)
        assert page.locator("input[placeholder*='Search'], [role='dialog']").count() >= 1
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        page.keyboard.press("a")
        page.wait_for_timeout(200)
        assert page.get_by_role("button", name="Analyst A").get_attribute("aria-pressed") == "true"
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert page.get_by_role("button", name="Analyst A").get_attribute("aria-pressed") == "false"

        # ---- Responsive Viewport Check at 1024x768 across ALL 5 lenses ----
        page.set_viewport_size({"width": 1024, "height": 768})
        page.wait_for_timeout(250)
        for key, name in (("1", "semantic"), ("2", "polar"), ("3", "chains"), ("4", "programs"), ("5", "cves")):
            page.keyboard.press(key)
            page.wait_for_timeout(300)
            _check_no_overflow(page, f"1024x768 lens{key} {name}")

        browser.close()

    assert external_requests == [], f"OFFLINE VIOLATION: {external_requests}"
    assert console_errors == [], f"Console errors: {console_errors}"
    assert page_errors == [], f"Page errors: {page_errors}"
    assert failed_api == [], f"Failed API responses: {failed_api}"


def test_playwright_v03_deep_linking_enrich_theme_shortcuts_copy_and_hunt(live_server_url: str) -> None:
    """Verify all Boresight v0.3.0 UI features under strict offline CSP:
    - Bidirectional Command Deck deep-linking (?lens=semantic&report=341876, ?lens=polar&class=SSRF, ?lens=cves&cve=CVE-2024-3400)
    - /enrich interactive scanner enricher (sample loader, KPI cards, findings table, export buttons)
    - Light/Dark optical theme toggle + localStorage persistence
    - ? Keyboard Shortcuts modal & global F FindModal on /browse Sheet page
    - Copy button on Writeup fenced code blocks
    - /program/shopify Generate Target Hunt Dossier calling live POST /api/v1/hunt
    - Strict offline CSP & security headers, 0 console errors, 0 page errors, 0 external requests, 0 failed API calls.
    """
    from playwright.sync_api import sync_playwright

    # Verify strict security headers on both SPA root and JSON API health endpoint
    for path in ("/", "/api/v1/system/health"):
        r = httpx.get(f"{live_server_url}{path}", timeout=10.0)
        assert r.status_code == 200
        csp = r.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp and "script-src 'self'" in csp and "'unsafe-eval'" not in csp
        assert r.headers.get("x-frame-options") == "DENY"
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("referrer-policy") == "no-referrer"
        assert "geolocation=()" in r.headers.get("permissions-policy", "")

    external_requests: List[str] = []
    console_errors: List[str] = []
    page_errors: List[str] = []
    failed_api: List[str] = []
    seen_neighbors_341876: List[str] = []
    seen_hunt_calls: List[int] = []
    seen_enrich_calls: List[int] = []

    with sync_playwright() as p:
        chrome_bin = "/usr/bin/google-chrome" if Path("/usr/bin/google-chrome").exists() else None
        browser = p.chromium.launch(headless=True, executable_path=chrome_bin)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()

        page.on(
            "request",
            lambda req: (
                external_requests.append(f"{req.method} {req.url}")
                if not req.url.startswith((live_server_url, "data:", "blob:", "about:"))
                else None
            ),
        )

        def _on_resp(resp) -> None:
            if resp.url.startswith(live_server_url) and "/api/" in resp.url:
                if "/api/semantic-neighbors/341876" in resp.url and resp.status == 200:
                    seen_neighbors_341876.append(resp.url)
                if resp.url.endswith("/api/v1/hunt"):
                    seen_hunt_calls.append(resp.status)
                if "/api/v1/enrich" in resp.url:
                    seen_enrich_calls.append(resp.status)
                if resp.status >= 400:
                    failed_api.append(f"{resp.status} {resp.url}")

        page.on("response", _on_resp)
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        # 1) Bidirectional Command Deck deep-linking
        # 1a) /?lens=semantic&report=341876 -> restores #341876 starburst + Intelligence Rail on load
        page.goto(f"{live_server_url}/?lens=semantic&report=341876", wait_until="networkidle", timeout=30_000)
        page.wait_for_selector("canvas[aria-label*='Semantic Vector Atlas']", timeout=15_000)
        rail = page.locator("aside[aria-label='Live Intelligence Rail']")
        rail.wait_for(state="visible", timeout=15_000)
        rail.get_by_text("341876").first.wait_for(state="visible", timeout=15_000)
        assert len(seen_neighbors_341876) >= 1, "Deep-link /?lens=semantic&report=341876 did not fetch starburst neighbors!"

        # 1b) /?lens=polar&class=SSRF -> restores Optical Polar focused on SSRF
        page.goto(f"{live_server_url}/?lens=polar&class=SSRF", wait_until="networkidle", timeout=30_000)
        page.locator("svg[aria-label*='Optical Polar']").wait_for(state="visible", timeout=20_000)
        page.get_by_text("ALL 18 CLASSES").first.wait_for(state="visible", timeout=15_000)
        rail.wait_for(state="visible", timeout=15_000)
        assert "SSRF" in rail.inner_text().upper() or "SERVER-SIDE REQUEST FORGERY" in rail.inner_text().upper()

        # 1c) /?lens=cves&cve=CVE-2024-3400 -> restores CVE Risk lens + Intelligence Rail for CVE-2024-3400
        page.goto(f"{live_server_url}/?lens=cves&cve=CVE-2024-3400", wait_until="networkidle", timeout=30_000)
        page.locator("canvas[aria-label*='CVE Publication Year']").wait_for(state="visible", timeout=15_000)
        rail.wait_for(state="visible", timeout=15_000)
        rail.get_by_text("CVE-2024-3400").first.wait_for(state="visible", timeout=15_000)

        # 2) /enrich Interactive Scanner Enricher
        page.goto(f"{live_server_url}/enrich", wait_until="networkidle", timeout=30_000)
        page.get_by_role("button", name="Load Sample Multi-Scanner Payload").click()
        page.get_by_text("P0 KEV").first.wait_for(state="visible", timeout=20_000)
        page.get_by_text("CVE-2024-3400").first.wait_for(state="visible", timeout=15_000)
        page.get_by_text("CVE-2021-41773").first.wait_for(state="visible", timeout=15_000)
        assert any(code == 200 for code in seen_enrich_calls), f"/api/v1/enrich not called cleanly: {seen_enrich_calls}"
        for label in ("P0 KEV", "P1 High", "P2 Med", "Nuclei Ready"):
            assert page.get_by_text(label).first.is_visible(), f"KPI card '{label}' missing on /enrich"
        for btn_name in ("Copy .md", "Download .md", "Download .json", "Download .sarif"):
            assert page.get_by_role("button", name=btn_name).is_visible(), f"Export button '{btn_name}' missing on /enrich"

        # 3) Light / Dark Optical Theme Toggle + Persistence across reload
        assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"
        page.get_by_role("button", name="Switch to light theme").click()
        page.wait_for_timeout(150)
        assert page.evaluate("() => document.documentElement.dataset.theme") == "light"
        assert page.evaluate("() => window.localStorage.getItem('boresight.opticalTheme')") == "light"
        page.reload(wait_until="networkidle", timeout=30_000)
        assert page.evaluate("() => document.documentElement.dataset.theme") == "light"
        # Toggle back to dark cleanly
        page.get_by_role("button", name="Switch to dark theme").click()
        page.wait_for_timeout(150)
        assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"

        # 4) `?` Keyboard Shortcuts Modal opens & closes cleanly
        page.keyboard.press("?")
        shortcuts_dlg = page.locator("div[role='dialog'][aria-label='Keyboard Shortcuts']")
        shortcuts_dlg.wait_for(state="visible", timeout=10_000)
        assert "COMMAND DECK LENSES" in shortcuts_dlg.inner_text().upper()
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        assert shortcuts_dlg.count() == 0

        # 5) Global `F` opens FindModal on /browse (Sheet page)
        page.goto(f"{live_server_url}/browse", wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(200)
        page.keyboard.press("f")
        find_input = page.locator("input[placeholder*='Search'], [role='dialog'] input").first
        find_input.wait_for(state="visible", timeout=10_000)
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)

        # 6) Copy button present on Writeup fenced code blocks
        page.goto(f"{live_server_url}/report/9999991", wait_until="networkidle", timeout=30_000)
        copy_btn = page.locator("button[aria-label='Copy code block']").first
        copy_btn.wait_for(state="visible", timeout=10_000)
        assert copy_btn.inner_text().strip().upper() == "COPY"

        # 7) /program/shopify Hunt Dossier button calls live POST /api/v1/hunt
        page.goto(f"{live_server_url}/program/shopify", wait_until="networkidle", timeout=30_000)
        hunt_btn = page.get_by_role("button", name="Generate Target Hunt Dossier")
        hunt_btn.wait_for(state="visible", timeout=15_000)
        with page.expect_response(lambda r: r.url.endswith("/api/v1/hunt") and r.status == 200, timeout=30_000):
            hunt_btn.click()
        page.get_by_text("TARGET HUNT DOSSIER ·").first.wait_for(state="visible", timeout=20_000)
        assert 200 in seen_hunt_calls, f"/api/v1/hunt did not return 200: {seen_hunt_calls}"
        for btn_name in ("Copy .md", "Download .md", "Download .json"):
            assert page.get_by_role("button", name=btn_name).first.is_visible()

        browser.close()

    assert external_requests == [], f"OFFLINE VIOLATION: {external_requests}"
    assert console_errors == [], f"Console errors: {console_errors}"
    assert page_errors == [], f"Page errors: {page_errors}"
    assert failed_api == [], f"Failed API responses: {failed_api}"

