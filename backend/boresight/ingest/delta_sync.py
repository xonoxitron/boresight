"""Opt-in incremental threat-intelligence delta sync (`boresight sync --delta --online`).

STRICT OFFLINE INVARIANT:
- This module lives exclusively under `boresight.ingest` and is NEVER imported by
  runtime surfaces (`core/`, `engine/`, `api/`, `sdk.py`).
- Calling `run_delta_sync()` without explicit `online=True` (or local `source_dir` /
  `dry_run=True`) FAILS CLOSED so `BORESIGHT_OFFLINE=1` is never bypassed silently.
- When the base corpus DB is opened read-only or `--state-db` is specified, deltas are
  written strictly into overlay tables (`delta_cve_overlay`, `delta_sync_runs`) inside
  `BORESIGHT_STATE_DB` without mutating the signed base pack.
- Every completed sync records a cryptographic Receipt Ledger v3 (`hmac-sha256-v3`) entry.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import logging
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import httpx

from ..config import BoresightSettings
from ..core.db import Database
from ..engine.receipts import record_receipt
from ._db import (
    USER_AGENT,
    resilient_http_get,
    utc_now_iso,
    validate_global_host,
)

logger = logging.getLogger("boresight.ingest.delta_sync")

VALID_DELTA_FEEDS: Tuple[str, ...] = ("kev", "epss", "nvd", "osv")

KEV_DELTA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_DELTA_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_QUERY_URL = "https://api.osv.dev/v1/querybatch"

ALLOWED_DELTA_HOSTS: frozenset[str] = frozenset(
    {
        "www.cisa.gov",
        "epss.empiricalsecurity.com",
        "services.nvd.nist.gov",
        "api.osv.dev",
        "osv-vulnerabilities.storage.googleapis.com",
    }
)

_MAX_FEED_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap per feed download

_DELTA_OVERLAY_DDL = """
CREATE TABLE IF NOT EXISTS delta_cve_overlay (
  cve_id          TEXT PRIMARY KEY,
  source          TEXT NOT NULL,
  name            TEXT,
  severity        TEXT,
  cvss            REAL,
  cwe             TEXT,
  description     TEXT,
  vendor          TEXT,
  product         TEXT,
  kev             INTEGER NOT NULL DEFAULT 0,
  kev_added       TEXT,
  kev_ransomware  INTEGER NOT NULL DEFAULT 0,
  epss            REAL,
  published       TEXT,
  updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS delta_cve_overlay_kev ON delta_cve_overlay(kev DESC, epss DESC);
CREATE TABLE IF NOT EXISTS delta_sync_runs (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at      TEXT NOT NULL,
  finished_at     TEXT NOT NULL,
  mode            TEXT NOT NULL,
  feeds_json      TEXT NOT NULL,
  window_hours    INTEGER NOT NULL,
  items_upserted  INTEGER NOT NULL DEFAULT 0,
  kev_upserted    INTEGER NOT NULL DEFAULT 0,
  epss_updated    INTEGER NOT NULL DEFAULT 0,
  nvd_upserted    INTEGER NOT NULL DEFAULT 0,
  osv_upserted    INTEGER NOT NULL DEFAULT 0,
  delta_sha256    TEXT NOT NULL,
  receipt_id      TEXT,
  receipt_hmac    TEXT,
  status          TEXT NOT NULL DEFAULT 'ok'
);
CREATE TABLE IF NOT EXISTS meta (
  k TEXT PRIMARY KEY,
  v TEXT
);
"""


def _ensure_overlay_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(_DELTA_OVERLAY_DDL)


def _norm_sev(raw: Optional[str], cvss: Optional[float] = None) -> str:
    s = (raw or "").strip().lower()
    if s in ("critical", "high", "medium", "low"):
        return s
    if s == "moderate":
        return "medium"
    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss > 0.0:
            return "low"
    return "medium"


def _download_feed_bytes(url: str, *, timeout: float = 45.0) -> bytes:
    parsed = httpx.URL(url)
    if parsed.scheme != "https":
        raise ValueError(f"Refusing non-HTTPS delta feed URL: {url}")
    host = (parsed.host or "").lower()
    if host not in ALLOWED_DELTA_HOSTS:
        raise ValueError(f"Refusing delta feed host outside strict allowlist: {host}")
    validate_global_host(host)
    with httpx.Client(
        headers={"User-Agent": USER_AGENT, "Accept": "application/json, text/csv, */*"},
        follow_redirects=False,
        timeout=timeout,
    ) as client:
        resp = resilient_http_get(client, url, timeout=timeout)
        if resp.status_code != 200:
            raise RuntimeError(f"Delta feed HTTP {resp.status_code} from {url}")
        raw = resp.content
        if len(raw) > _MAX_FEED_BYTES:
            raise ValueError(f"Delta feed payload from {url} exceeds {_MAX_FEED_BYTES} bytes.")
        return raw


def _parse_kev_delta(raw_bytes: bytes, cutoff_date: str) -> List[Dict[str, Any]]:
    doc = json.loads(raw_bytes.decode("utf-8"))
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else []
    if not isinstance(vulns, list):
        return []
    out: List[Dict[str, Any]] = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cid = str(v.get("cveID") or v.get("cve_id") or "").strip().upper()
        if not cid.startswith("CVE-"):
            continue
        added = str(v.get("dateAdded") or "").strip()
        if cutoff_date and added and added < cutoff_date:
            continue
        ransom = str(v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known"
        out.append({
            "cve_id": cid,
            "source": "cisa-kev-delta",
            "name": str(v.get("vulnerabilityName") or cid)[:300],
            "severity": "critical",
            "cvss": None,
            "cwe": ",".join(str(x) for x in (v.get("cwes") or [])[:3]) or None,
            "description": str(v.get("shortDescription") or "")[:1000],
            "vendor": str(v.get("vendorProject") or "")[:120] or None,
            "product": str(v.get("product") or "")[:120] or None,
            "kev": 1,
            "kev_added": added or None,
            "kev_ransomware": 1 if ransom else 0,
            "epss": None,
            "published": added or None,
        })
    return out


def _parse_epss_delta(raw_bytes: bytes, *, min_epss: float = 0.05) -> List[Tuple[str, float]]:
    if raw_bytes[:2] == b"\x1f\x8b":
        raw_bytes = gzip.decompress(raw_bytes)
    text = raw_bytes.decode("utf-8", errors="replace")
    out: List[Tuple[str, float]] = []
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row or row[0].startswith("#") or row[0].lower() == "cve":
            continue
        cid = row[0].strip().upper()
        if not cid.startswith("CVE-") or len(row) < 2:
            continue
        try:
            score = float(row[1])
        except ValueError:
            continue
        if score >= min_epss:
            out.append((cid, round(score, 6)))
    return out


def _parse_nvd_delta(raw_bytes: bytes) -> List[Dict[str, Any]]:
    doc = json.loads(raw_bytes.decode("utf-8"))
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else []
    if not isinstance(vulns, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in vulns:
        cve = item.get("cve") if isinstance(item, dict) and isinstance(item.get("cve"), dict) else item
        if not isinstance(cve, dict):
            continue
        cid = str(cve.get("id") or "").strip().upper()
        if not cid.startswith("CVE-"):
            continue
        descs = cve.get("descriptions") or []
        desc = ""
        for d in descs:
            if isinstance(d, dict) and str(d.get("lang") or "").lower() == "en":
                desc = str(d.get("value") or "")
                break
        if not desc and descs and isinstance(descs[0], dict):
            desc = str(descs[0].get("value") or "")

        cvss_score: Optional[float] = None
        sev_raw: Optional[str] = None
        metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
        for mkey in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            mlist = metrics.get(mkey)
            if isinstance(mlist, list) and mlist and isinstance(mlist[0], dict):
                cdata = mlist[0].get("cvssData") if isinstance(mlist[0].get("cvssData"), dict) else {}
                if cdata.get("baseScore") is not None:
                    try:
                        cvss_score = float(cdata["baseScore"])
                    except (TypeError, ValueError):
                        pass
                sev_raw = cdata.get("baseSeverity") or mlist[0].get("baseSeverity")
                break

        cwe_val: Optional[str] = None
        for wk in cve.get("weaknesses") or []:
            if not isinstance(wk, dict):
                continue
            for wd in wk.get("description") or []:
                if isinstance(wd, dict) and str(wd.get("value") or "").upper().startswith("CWE-"):
                    cwe_val = str(wd["value"]).upper()
                    break
            if cwe_val:
                break

        out.append({
            "cve_id": cid,
            "source": "nvd-2.0-delta",
            "name": desc[:140] or cid,
            "severity": _norm_sev(sev_raw, cvss_score),
            "cvss": cvss_score,
            "cwe": cwe_val,
            "description": desc[:1000],
            "vendor": None,
            "product": None,
            "kev": 0,
            "kev_added": None,
            "kev_ransomware": 0,
            "epss": None,
            "published": str(cve.get("published") or "")[:32] or None,
        })
    return out


def _parse_osv_delta(raw_bytes: bytes) -> List[Dict[str, Any]]:
    doc = json.loads(raw_bytes.decode("utf-8"))
    advisories = doc.get("advisories") if isinstance(doc, dict) else (doc if isinstance(doc, list) else [])
    if not isinstance(advisories, list):
        return []
    out: List[Dict[str, Any]] = []
    for adv in advisories:
        if not isinstance(adv, dict):
            continue
        aliases = [str(a).upper() for a in (adv.get("aliases") or []) if str(a).upper().startswith("CVE-")]
        cid = aliases[0] if aliases else str(adv.get("id") or "").strip().upper()
        if not cid:
            continue
        affected = adv.get("affected") or []
        pkg_name = None
        if isinstance(affected, list) and affected and isinstance(affected[0], dict):
            pkg = affected[0].get("package") or {}
            if isinstance(pkg, dict):
                pkg_name = str(pkg.get("name") or "").strip() or None
        out.append({
            "cve_id": cid,
            "source": "osv-delta",
            "name": str(adv.get("summary") or cid)[:300],
            "severity": _norm_sev(str(adv.get("severity") or "high")),
            "cvss": None,
            "cwe": None,
            "description": str(adv.get("details") or adv.get("summary") or "")[:1000],
            "vendor": None,
            "product": pkg_name,
            "kev": 0,
            "kev_added": None,
            "kev_ransomware": 0,
            "epss": None,
            "published": str(adv.get("published") or "")[:32] or None,
        })
    return out


def run_delta_sync(
    db_path: Path | str,
    *,
    state_db_path: Optional[Path | str] = None,
    online: bool = False,
    feeds: Sequence[str] = VALID_DELTA_FEEDS,
    window_hours: int = 24,
    source_dir: Optional[Path | str] = None,
    dry_run: bool = False,
    settings: Optional[BoresightSettings] = None,
) -> Dict[str, Any]:
    """Run opt-in incremental delta threat-intel sync into writable overlay + Receipt Ledger v3."""
    t0 = time.perf_counter()
    clean_feeds = [f.strip().lower() for f in feeds if f and f.strip()]
    invalid = [f for f in clean_feeds if f not in VALID_DELTA_FEEDS]
    if invalid:
        raise ValueError(
            f"Unsupported delta feed(s): {', '.join(invalid)}. Expected subset of: {', '.join(VALID_DELTA_FEEDS)}."
        )
    if not clean_feeds:
        clean_feeds = list(VALID_DELTA_FEEDS)
    win_h = max(1, min(720, int(window_hours or 24)))

    # Strict offline boundary: NEVER dial out unless caller explicitly passed `online=True`!
    if not online and source_dir is None and not dry_run:
        raise PermissionError(
            "Boresight is strictly offline by default (BORESIGHT_OFFLINE=1). "
            "Pass --online explicitly (`boresight sync --delta --online`) to fetch remote threat-intel deltas, "
            "or use --source-dir <dir> for air-gapped local delta import, or --dry-run to preview."
        )

    now_dt = datetime.now(timezone.utc)
    started_at = utc_now_iso()
    cutoff_dt = now_dt - timedelta(hours=win_h)
    cutoff_date = cutoff_dt.strftime("%Y-%m-%d")
    nvd_start = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S.000")
    nvd_end = now_dt.strftime("%Y-%m-%dT%H:%M:%S.000")

    planned_urls: Dict[str, str] = {}
    if "kev" in clean_feeds:
        planned_urls["kev"] = KEV_DELTA_URL
    if "epss" in clean_feeds:
        planned_urls["epss"] = EPSS_DELTA_URL
    if "nvd" in clean_feeds:
        planned_urls["nvd"] = f"{NVD_API_URL}?lastModStartDate={nvd_start}&lastModEndDate={nvd_end}&resultsPerPage=200"
    if "osv" in clean_feeds:
        planned_urls["osv"] = OSV_QUERY_URL

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "offline_default_preserved": True,
            "online_requested": bool(online),
            "mode": "local_dir" if source_dir is not None else ("online_delta" if online else "dry_run"),
            "feeds": clean_feeds,
            "window_hours": win_h,
            "cutoff_utc": cutoff_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "planned_endpoints": planned_urls,
            "target_overlay_db": str(state_db_path or db_path),
            "network_calls_made": 0,
        }

    src_root = Path(source_dir).expanduser().resolve() if source_dir is not None else None
    mode = "local_delta_dir" if src_root is not None else "online_delta"

    kev_records: List[Dict[str, Any]] = []
    epss_pairs: List[Tuple[str, float]] = []
    nvd_records: List[Dict[str, Any]] = []
    osv_records: List[Dict[str, Any]] = []
    feed_errors: Dict[str, str] = {}
    hasher = hashlib.sha256()

    if "kev" in clean_feeds:
        try:
            raw: Optional[bytes] = None
            if src_root is not None:
                p = src_root / "kev.json"
                if p.is_file():
                    raw = p.read_bytes()
            elif online:
                raw = _download_feed_bytes(KEV_DELTA_URL)
            if raw:
                hasher.update(raw)
                kev_records = _parse_kev_delta(raw, cutoff_date if src_root is None else "")
        except Exception as exc:
            feed_errors["kev"] = str(exc)
            logger.warning("Delta KEV sync error: %s", exc)

    if "epss" in clean_feeds:
        try:
            raw = None
            if src_root is not None:
                for cand in ("epss.csv.gz", "epss.csv"):
                    p = src_root / cand
                    if p.is_file():
                        raw = p.read_bytes()
                        break
            elif online:
                raw = _download_feed_bytes(EPSS_DELTA_URL)
            if raw:
                hasher.update(raw)
                epss_pairs = _parse_epss_delta(raw)
        except Exception as exc:
            feed_errors["epss"] = str(exc)
            logger.warning("Delta EPSS sync error: %s", exc)

    if "nvd" in clean_feeds:
        try:
            raw = None
            if src_root is not None:
                p = src_root / "nvd.json"
                if p.is_file():
                    raw = p.read_bytes()
            elif online:
                raw = _download_feed_bytes(planned_urls["nvd"])
            if raw:
                hasher.update(raw)
                nvd_records = _parse_nvd_delta(raw)
        except Exception as exc:
            feed_errors["nvd"] = str(exc)
            logger.warning("Delta NVD sync error: %s", exc)

    if "osv" in clean_feeds:
        try:
            raw = None
            if src_root is not None:
                p = src_root / "osv.json"
                if p.is_file():
                    raw = p.read_bytes()
            if raw:
                hasher.update(raw)
                osv_records = _parse_osv_delta(raw)
        except Exception as exc:
            feed_errors["osv"] = str(exc)
            logger.warning("Delta OSV sync error: %s", exc)

    delta_sha256 = hasher.hexdigest()
    finished_at = utc_now_iso()

    eff_settings = settings or BoresightSettings.from_env(
        db_path=db_path,
        state_db_path=state_db_path,
    )
    use_state_overlay = bool(eff_settings.state_db_path is not None)
    overlay_target = eff_settings.state_db_path if use_state_overlay else Path(db_path).expanduser().resolve()
    assert overlay_target is not None
    overlay_target.parent.mkdir(parents=True, exist_ok=True)

    # Write delta rows cleanly into overlay tables (never mutating read-only corpus DB)
    conn = sqlite3.connect(str(overlay_target), timeout=30.0)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        _ensure_overlay_schema(conn)
        now_iso = utc_now_iso()
        upserted_total = 0

        def _upsert_overlay(rec: Dict[str, Any]) -> None:
            nonlocal upserted_total
            conn.execute(
                """
                INSERT INTO delta_cve_overlay (
                    cve_id, source, name, severity, cvss, cwe, description,
                    vendor, product, kev, kev_added, kev_ransomware, epss, published, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    source = excluded.source,
                    name = COALESCE(NULLIF(excluded.name, ''), delta_cve_overlay.name),
                    severity = COALESCE(NULLIF(excluded.severity, ''), delta_cve_overlay.severity),
                    cvss = COALESCE(excluded.cvss, delta_cve_overlay.cvss),
                    cwe = COALESCE(excluded.cwe, delta_cve_overlay.cwe),
                    description = COALESCE(NULLIF(excluded.description, ''), delta_cve_overlay.description),
                    vendor = COALESCE(excluded.vendor, delta_cve_overlay.vendor),
                    product = COALESCE(excluded.product, delta_cve_overlay.product),
                    kev = MAX(delta_cve_overlay.kev, excluded.kev),
                    kev_added = COALESCE(excluded.kev_added, delta_cve_overlay.kev_added),
                    kev_ransomware = MAX(delta_cve_overlay.kev_ransomware, excluded.kev_ransomware),
                    epss = COALESCE(excluded.epss, delta_cve_overlay.epss),
                    published = COALESCE(excluded.published, delta_cve_overlay.published),
                    updated_at = excluded.updated_at
                """,
                (
                    rec["cve_id"],
                    rec["source"],
                    rec["name"],
                    rec["severity"],
                    rec["cvss"],
                    rec["cwe"],
                    rec["description"],
                    rec["vendor"],
                    rec["product"],
                    int(rec["kev"]),
                    rec["kev_added"],
                    int(rec["kev_ransomware"]),
                    rec["epss"],
                    rec["published"],
                    now_iso,
                ),
            )
            upserted_total += 1

        for rec in (*kev_records, *nvd_records, *osv_records):
            _upsert_overlay(rec)

        epss_updated = 0
        for cid, score in epss_pairs:
            conn.execute(
                """
                INSERT INTO delta_cve_overlay (cve_id, source, severity, kev, kev_ransomware, epss, updated_at)
                VALUES (?, 'epss-delta', 'medium', 0, 0, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    epss = excluded.epss,
                    updated_at = excluded.updated_at
                """,
                (cid, score, now_iso),
            )
            epss_updated += 1

        # If writing directly into a writable corpus DB (no split state_db), also upsert `cves` cleanly
        if not use_state_overlay:
            has_cves_tbl = bool(
                conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cves'").fetchone()
            )
            if has_cves_tbl:
                for rec in (*kev_records, *nvd_records):
                    conn.execute(
                        """
                        INSERT INTO cves (id, name, severity, description, vendor, product, cvss, cwe, kev, kev_added, kev_ransomware, epss, published)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            name = COALESCE(NULLIF(excluded.name, ''), cves.name),
                            severity = COALESCE(NULLIF(excluded.severity, ''), cves.severity),
                            description = COALESCE(NULLIF(excluded.description, ''), cves.description),
                            cvss = COALESCE(excluded.cvss, cves.cvss),
                            cwe = COALESCE(excluded.cwe, cves.cwe),
                            kev = MAX(COALESCE(cves.kev, 0), excluded.kev),
                            kev_added = COALESCE(excluded.kev_added, cves.kev_added),
                            kev_ransomware = MAX(COALESCE(cves.kev_ransomware, 0), excluded.kev_ransomware),
                            epss = COALESCE(excluded.epss, cves.epss)
                        """,
                        (
                            rec["cve_id"],
                            rec["name"],
                            rec["severity"],
                            rec["description"],
                            rec["vendor"],
                            rec["product"],
                            rec["cvss"],
                            rec["cwe"],
                            int(rec["kev"]),
                            rec["kev_added"],
                            int(rec["kev_ransomware"]),
                            rec["epss"],
                            rec["published"],
                        ),
                    )
                for cid, score in epss_pairs:
                    conn.execute("UPDATE cves SET epss = ? WHERE id = ?", (score, cid))

        conn.commit()
    finally:
        conn.close()

    # Record cryptographic Receipt Ledger v3 entry
    receipt_info: Optional[Dict[str, Any]] = None
    summary_payload = {
        "mode": mode,
        "feeds": clean_feeds,
        "window_hours": win_h,
        "kev_upserted": len(kev_records),
        "epss_updated": epss_updated,
        "nvd_upserted": len(nvd_records),
        "osv_upserted": len(osv_records),
        "items_upserted": upserted_total + epss_updated,
        "delta_sha256": delta_sha256,
        "feed_errors": feed_errors,
        "overlay_db": str(overlay_target),
        "synced_at": finished_at,
    }
    dur_ms = int((time.perf_counter() - t0) * 1000)

    corpus_readonly = bool(use_state_overlay)
    with Database(
        Path(db_path).expanduser().resolve(),
        readonly=corpus_readonly,
        state_db_path=eff_settings.state_db_path,
        settings=eff_settings,
    ) as db:
        receipt_info = record_receipt(
            db,
            caller="cli_sync",
            tool_name="boresight_sync_delta",
            args={
                "mode": mode,
                "feeds": clean_feeds,
                "window_hours": win_h,
                "online": bool(online),
            },
            result=summary_payload,
            duration_ms=dur_ms,
            summary=(
                f"Delta sync ({mode}): {len(kev_records)} KEV, {epss_updated} EPSS, "
                f"{len(nvd_records)} NVD, {len(osv_records)} OSV [sha256:{delta_sha256[:12]}]"
            ),
        )

    # Persist run audit + meta stamps in overlay DB
    conn2 = sqlite3.connect(str(overlay_target), timeout=30.0)
    try:
        _ensure_overlay_schema(conn2)
        conn2.execute(
            """
            INSERT INTO delta_sync_runs (
                started_at, finished_at, mode, feeds_json, window_hours,
                items_upserted, kev_upserted, epss_updated, nvd_upserted, osv_upserted,
                delta_sha256, receipt_id, receipt_hmac, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                started_at,
                finished_at,
                mode,
                json.dumps(clean_feeds),
                win_h,
                upserted_total + epss_updated,
                len(kev_records),
                epss_updated,
                len(nvd_records),
                len(osv_records),
                delta_sha256,
                receipt_info.get("receipt_id") if receipt_info else None,
                receipt_info.get("receipt_hmac") if receipt_info else None,
                "ok" if not feed_errors else "partial",
            ),
        )
        conn2.execute(
            "INSERT INTO meta(k, v) VALUES('delta_sync_last_at', ?) "
            "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            (finished_at,),
        )
        conn2.execute(
            "INSERT INTO meta(k, v) VALUES('delta_sync_summary_json', ?) "
            "ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            (json.dumps(summary_payload, sort_keys=True),),
        )
        conn2.commit()
    finally:
        conn2.close()

    return {
        "ok": True,
        "dry_run": False,
        "offline_default_preserved": True,
        "duration_ms": dur_ms,
        **summary_payload,
        "receipt": receipt_info,
    }
