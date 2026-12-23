"""CVE intelligence lookups, 100-char ReDoS-safe version parsing, and product aliasing."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Sequence, Tuple

if TYPE_CHECKING:
    from .db import Database

LIST_COLS = (
    "id, name, severity, description, vendor, product, cpe, cvss, tags, verified, "
    "protocol, check_summary, template_path, kev, kev_added, kev_ransomware, epss, "
    "epss_pct, (template IS NOT NULL) AS has_check"
)
LIST_COLS_PREFIXED = (
    "c.id, c.name, c.severity, c.description, c.vendor, c.product, c.cpe, c.cvss, "
    "c.tags, c.verified, c.protocol, c.check_summary, c.template_path, c.kev, "
    "c.kev_added, c.kev_ransomware, c.epss, c.epss_pct, (c.template IS NOT NULL) AS has_check"
)

ALIASES: Dict[str, str] = {
    "apache": "http_server",
    "apache httpd": "http_server",
    "httpd": "http_server",
    "apache http server": "http_server",
    "iis": "internet_information_services",
    "apache tomcat": "tomcat",
    "apache struts": "struts",
    "apache solr": "solr",
    "apache druid": "druid",
    "apache airflow": "airflow",
    "apache ofbiz": "ofbiz",
    "exchange": "exchange_server",
    "microsoft exchange": "exchange_server",
    "sharepoint": "sharepoint_server",
    "confluence": "confluence_server",
    "jira": "jira_server",
    "gitlab": "gitlab",
    "spring boot": "spring_boot",
    "spring framework": "spring_framework",
    "weblogic": "weblogic_server",
    "f5 big-ip": "big-ip_access_policy_manager",
}

_PARSE_TECH_RE = re.compile(r"^(.*?)[\s/@:v-]*?(\d+(?:\.\d+)+[\w.-]*)\s*$")
_VER_SPLIT_RE = re.compile(r"[.\-_]")
_BEFORE_RE = re.compile(
    r"(before|prior to|earlier than|below|<=|<|up to and including|up to|through|until)\s*"
    r"(?:version\s*)?v?(\d+(?:\.\d+)+)",
    re.I,
)
_EARLIER_RE = re.compile(r"v?(\d+(?:\.\d+)+)\s*(?:and|or)\s*(?:earlier|below|prior|older)", re.I)
_NAMED_VER_RE = re.compile(r"\b(\d+\.\d+(?:\.\d+)*)\b")
_INCLUSIVE_RE = re.compile(r"<=|including|through|up to|until", re.I)
_WORD_SPLIT_RE = re.compile(r"[^a-z0-9.+#]+")
_UNICODE_WORD_SPLIT_RE = re.compile(r"[^\w.+#]+", re.UNICODE)
_CVE_PREFIX_RE = re.compile(r"^cve-\d{4}-\d*$", re.I)


def _escape_like(text: str) -> str:
    clean = (text or "").replace("\x00", "")[:256]
    return "%" + clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def parse_tech(inp: str) -> Tuple[str, Optional[str]]:
    """Split 'apache http server 2.4.49' into (name, version) with 100-char ReDoS guard."""
    t = (inp or "")[:100].strip()
    m = _PARSE_TECH_RE.match(t)
    if m and m.group(1).strip():
        return m.group(1).strip(), m.group(2)
    return t, None


def _ver_parts(v: str) -> List[int]:
    out: List[int] = []
    for p in _VER_SPLIT_RE.split(v):
        # Match JS parseInt(x, 10) prefix digits behavior
        m = re.match(r"^\d+", p)
        if m:
            out.append(int(m.group(0)))
    return out


def compare_versions(a: str, b: str) -> int:
    x, y = _ver_parts(a), _ver_parts(b)
    for i in range(max(len(x), len(y))):
        xi = x[i] if i < len(x) else 0
        yi = y[i] if i < len(y) else 0
        if xi != yi:
            return -1 if xi < yi else 1
    return 0


def looks_affected(version: str, c: Dict[str, Any]) -> str:
    """Estimate whether `version` looks affected: 'likely' | 'unlikely' | 'unknown'."""
    cpe = c.get("cpe") or ""
    cpe_parts = cpe.split(":")
    if len(cpe_parts) > 5 and cpe_parts[5] and cpe_parts[5][0].isdigit():
        return "likely" if compare_versions(version, cpe_parts[5]) == 0 else "unknown"
    text = f"{c.get('name') or ''}. {c.get('description') or ''}"
    verdict = "unknown"

    def _note(hit: bool) -> None:
        nonlocal verdict
        if hit:
            verdict = "likely"
        elif verdict == "unknown":
            verdict = "unlikely"

    for m in _BEFORE_RE.finditer(text):
        op, ver = m.group(1), m.group(2)
        inclusive = (bool(_INCLUSIVE_RE.search(op)) and not op.startswith("<")) or op == "<="
        cmp_val = compare_versions(version, ver)
        _note(cmp_val <= 0 if inclusive else cmp_val < 0)

    for m in _EARLIER_RE.finditer(text):
        _note(compare_versions(version, m.group(1)) <= 0)

    if verdict == "unknown":
        named = _NAMED_VER_RE.search(c.get("name") or "")
        if named:
            verdict = "likely" if compare_versions(version, named.group(1)) == 0 else "unknown"
    return verdict


def same_product(name: str, c: Dict[str, Any]) -> bool:
    """True when the CVE belongs to the same product named in `name`."""
    n = (name or "").lower().strip()
    product = (c.get("product") or "").lower()
    if not product:
        return False
    if n in ALIASES:
        return product == ALIASES[n]
    flat = re.sub(r"[_-]", " ", product)
    words = [w for w in _WORD_SPLIT_RE.split(n) if w]
    parts = [p for p in flat.split(" ") if p]
    if flat == n or product == "_".join(words) or (len(words) > 1 and all(w in parts for w in words)):
        return True
    vendor = [v for v in re.sub(r"[_-]", " ", (c.get("vendor") or "").lower()).split(" ") if v]
    return bool(vendor) and all(w in words for w in parts) and all(w in parts or w in vendor for w in words)


def get_cve(db: "Database", cve_id: str) -> Optional[Dict[str, Any]]:
    row = db.fetchone("SELECT * FROM cves WHERE id = ?", (cve_id.upper(),))
    return dict(row) if row else None


def get_cve_stub(db: "Database", cve_id: str) -> Optional[Dict[str, Any]]:
    cid = cve_id.upper()
    row = db.fetchone(
        "SELECT m.id, m.epss, i.title, i.cvss, i.product, i.fixed, i.published "
        "FROM cve_map m LEFT JOIN cve_info i ON i.id = m.id WHERE m.id = ?",
        (cid,),
    )
    if row:
        return dict(row)
    fresh = db.fetchone(
        "SELECT id, NULL AS epss, title, cvss, product, fixed, published FROM cve_info WHERE id = ?",
        (cid,),
    )
    return dict(fresh) if fresh else None


def cve_band(
    db: "Database",
    year: int,
    month: int,
    band: int,
    *,
    q: str = "",
    offset: int = 0,
    limit: int = 60,
) -> Dict[str, Any]:
    q_clean = (q or "").strip()[:80]
    pattern = _escape_like(q_clean)
    base_from = (
        "FROM cve_map m LEFT JOIN cves c ON c.id = m.id LEFT JOIN cve_info i ON i.id = m.id "
        "WHERE m.year = ? AND m.month = ? AND m.band = ?"
    )
    args: List[Any] = [year, month, band]
    if q_clean:
        base_from += (
            " AND (m.id LIKE ? ESCAPE '\\' OR COALESCE(c.name, i.title, '') LIKE ? ESCAPE '\\' "
            "OR COALESCE(i.product, c.product, '') LIKE ? ESCAPE '\\')"
        )
        args.extend([pattern, pattern, pattern])
    lim = min(max(int(limit) if limit is not None else 60, 1), 1500)
    off = max(int(offset) if offset is not None else 0, 0)
    total = int(db.fetchone(f"SELECT COUNT(*) AS n {base_from}", tuple(args))["n"])
    rows = db.fetchall(
        f"SELECT m.id, COALESCE(c.name, i.title) AS name, m.epss {base_from} ORDER BY m.pos LIMIT ? OFFSET ?",
        tuple(args + [lim, off]),
    )
    return {
        "total": total,
        "rows": [
            [r["id"], r["name"] or "", 4 - band, 0, round((r["epss"] or 0.0) * 1000) / 10, ""]
            for r in rows
        ],
    }


def cve_core(db: "Database") -> List[List[Any]]:
    rows = db.fetchall(
        "SELECT c.id, COALESCE(c.name, i.title, '') AS name, m.year, m.month, "
        "(c.template IS NOT NULL) AS chk, m.epss "
        "FROM cves c JOIN cve_map m ON m.id = c.id LEFT JOIN cve_info i ON i.id = m.id "
        "WHERE c.kev = 1 AND m.band = 0 ORDER BY c.kev_added DESC, m.epss DESC"
    )
    out: List[List[Any]] = []
    for r in rows:
        name = r["name"] or ""
        if len(name) > 70:
            name = name[:68] + "…"
        out.append([
            r["id"],
            name,
            int(r["year"]),
            int(r["month"]),
            1 if r["chk"] else 0,
            round((r["epss"] or 0.0) * 1000) / 10,
        ])
    return out


def cve_stats(db: "Database") -> Dict[str, int]:
    row = db.fetchone(
        "SELECT COUNT(*) AS total, COALESCE(SUM(template IS NOT NULL), 0) AS with_check, "
        "COALESCE(SUM(kev), 0) AS exploited, "
        "COALESCE(SUM(kev AND template IS NOT NULL), 0) AS exploited_with_check, "
        "(SELECT COUNT(*) FROM cve_map) AS registered FROM cves"
    )
    return {k: int(row[k] or 0) for k in ("total", "with_check", "exploited", "exploited_with_check", "registered")}


def top_cves(db: "Database", limit: int = 24) -> List[Dict[str, Any]]:
    rows = db.fetchall(
        f"SELECT {LIST_COLS} FROM cves WHERE kev = 1 AND template IS NOT NULL "
        "ORDER BY kev_added DESC, epss DESC LIMIT ?",
        (limit,),
    )
    return [dict(r) for r in rows]


def cve_products(db: "Database", limit: int = 40) -> List[Dict[str, Any]]:
    rows = db.fetchall(
        "SELECT product, vendor, COUNT(*) AS n FROM cves "
        "WHERE product IS NOT NULL AND template IS NOT NULL "
        "GROUP BY product ORDER BY n DESC LIMIT ?",
        (limit,),
    )
    return [dict(r) for r in rows]


def list_cves(
    db: "Database",
    *,
    q: Optional[str] = None,
    product: Optional[str] = None,
    kev_only: bool = False,
    with_check: bool = False,
    severity: Optional[str] = None,
    offset: int = 0,
    limit: int = 40,
) -> Dict[str, Any]:
    lim = min(max(int(limit) if limit is not None else 40, 1), 100)
    off = max(int(offset) if offset is not None else 0, 0)
    where: List[str] = []
    args: List[Any] = []
    join = ""
    if q and q.strip():
        q_clean = q.replace("\x00", " ").strip()[:80]
        if _CVE_PREFIX_RE.match(q_clean):
            where.append("c.id >= ? AND c.id < ?")
            args.extend([q_clean.upper(), q_clean.upper() + "\uffff"])
        else:
            words = [
                w.strip(".+#").replace('"', "")
                for w in _UNICODE_WORD_SPLIT_RE.split(q_clean.lower())
                if len(w.strip(".+#").replace('"', "")) > 1
            ][:6]
            if words:
                match_expr = " ".join(f'"{w}"' for w in words)
                join = "JOIN cves_fts f ON f.rowid = c.rowid"
                where.append("cves_fts MATCH ?")
                args.append(match_expr)
            else:
                return {"total": 0, "rows": []}
    if product and product.strip():
        where.append("(lower(c.product) = ? OR lower(c.vendor) = ?)")
        p_low = product.replace("\x00", "").strip().lower()[:128]
        args.extend([p_low, p_low])
    if kev_only:
        where.append("c.kev = 1")
    if with_check:
        where.append("c.template IS NOT NULL")
    if severity and severity.strip():
        where.append("lower(c.severity) = ?")
        args.append(severity.strip().lower()[:32])
    w_sql = ("WHERE " + " AND ".join(where)) if where else ""
    try:
        total = int(db.fetchone(f"SELECT COUNT(*) AS n FROM cves c {join} {w_sql}", tuple(args))["n"])
        rows = db.fetchall(
            f"SELECT {LIST_COLS_PREFIXED} FROM cves c {join} {w_sql} "
            "ORDER BY c.kev DESC, (c.template IS NOT NULL) DESC, c.epss DESC NULLS LAST, c.cvss DESC NULLS LAST, c.id DESC "
            "LIMIT ? OFFSET ?",
            tuple(args + [lim, off]),
        )
    except Exception:
        return {"total": 0, "rows": []}
    return {"total": total, "rows": [dict(r) for r in rows]}


def known_for(
    db: "Database", name: str, limit: int, skip: Sequence[str] = ()
) -> Dict[str, Any]:
    words = [w for w in _WORD_SPLIT_RE.split((name or "").lower()) if len(w) > 1][:4]
    if not words:
        return {"total": 0, "rows": []}
    match_expr = "{product} : (" + " ".join(f'"{w.replace(chr(34), "")}"' for w in words) + ")"
    try:
        got = db.fetchall(
            "SELECT i.id, i.title, i.cvss, i.product, i.fixed, i.kev, i.published, "
            "COUNT(*) OVER () AS total "
            "FROM cve_info_fts f JOIN cve_info i ON i.rowid = f.rowid "
            "WHERE cve_info_fts MATCH ? "
            "ORDER BY i.kev DESC, (i.cvss IS NULL), i.cvss DESC, i.published DESC LIMIT ?",
            (match_expr, limit + len(skip)),
        )
    except Exception:
        return {"total": 0, "rows": []}
    total = int(got[0]["total"]) if got else 0
    skip_set = set(skip)
    rows = [
        {
            "id": r["id"],
            "title": r["title"],
            "cvss": r["cvss"],
            "product": r["product"],
            "fixed": r["fixed"],
            "kev": r["kev"],
            "published": r["published"],
        }
        for r in got
        if r["id"] not in skip_set
    ][:limit]
    return {"total": total, "rows": rows}


def cves_for(db: "Database", name: str, limit: int) -> List[Dict[str, Any]]:
    words = [w for w in _WORD_SPLIT_RE.split((name or "").lower()) if len(w) > 1][:5]
    if not words:
        return []
    alias = ALIASES.get((name or "").lower().strip())
    under = alias or "_".join(words)
    spaced = " ".join(words)
    dashed = "-".join(words)
    exact = [
        dict(r)
        for r in db.fetchall(
            f"SELECT {LIST_COLS} FROM cves WHERE product IN (?, ?, ?) OR vendor IN (?, ?, ?) "
            "ORDER BY kev DESC, epss DESC LIMIT ?",
            (under, spaced, dashed, under, spaced, dashed, limit),
        )
    ]
    if len(exact) >= limit:
        return exact
    seen = {r["id"] for r in exact}
    fts = "{name vendor product tags} : (" + " ".join(f'"{w.replace(chr(34), "")}"' for w in words) + ")"
    try:
        more = [
            dict(r)
            for r in db.fetchall(
                f"SELECT {LIST_COLS_PREFIXED} FROM cves_fts JOIN cves c ON c.rowid = cves_fts.rowid "
                "WHERE cves_fts MATCH ? ORDER BY c.kev DESC, c.epss DESC LIMIT ?",
                (fts, limit * 3),
            )
        ]
    except Exception:
        more = []
    combined = exact + [r for r in more if r["id"] not in seen]
    return combined[: limit * 3]


def find_cves(db: "Database", text: str, limit: int = 6) -> List[Dict[str, Any]]:
    q = (text or "").replace("\x00", " ").strip()[:80]
    if not q:
        return []
    cols = "i.id, i.title, i.cvss, i.product, i.kev"
    if _CVE_PREFIX_RE.match(q):
        upper = q.upper()
        rows = db.fetchall(
            f"SELECT {cols} FROM cve_info i WHERE i.id >= ? AND i.id < ? "
            "ORDER BY length(i.id), i.id LIMIT ?",
            (upper, upper + "\uffff", limit),
        )
        if rows:
            return [dict(r) for r in rows]
        # Fallback to `cves` table when `cve_info` isn't populated yet
        rows2 = db.fetchall(
            "SELECT id, name AS title, cvss, product, kev FROM cves WHERE id >= ? AND id < ? "
            "ORDER BY length(id), id LIMIT ?",
            (upper, upper + "\uffff", limit),
        )
        return [dict(r) for r in rows2]
    words = [
        w.strip(".+#")
        for w in _UNICODE_WORD_SPLIT_RE.split(q.lower())
        if len(w.strip(".+#")) > 1
    ][:6]
    if not words:
        return []
    match_expr = " ".join(
        f'"{w.replace(chr(34), "")}"' + ("*" if i == len(words) - 1 else "")
        for i, w in enumerate(words)
    )
    try:
        rows = db.fetchall(
            f"SELECT {cols} FROM cve_info_fts f JOIN cve_info i ON i.rowid = f.rowid "
            "WHERE cve_info_fts MATCH ? "
            "ORDER BY i.kev DESC, round(bm25(cve_info_fts, 8.0, 1.0), 1), (i.cvss IS NULL), i.cvss DESC LIMIT ?",
            (match_expr, limit),
        )
        if rows:
            return [dict(r) for r in rows]
    except Exception:
        pass
    # Fallback to `cves_fts` if `cve_info` is empty
    try:
        rows2 = db.fetchall(
            "SELECT c.id, c.name AS title, c.cvss, c.product, c.kev "
            "FROM cves_fts f JOIN cves c ON c.rowid = f.rowid "
            "WHERE cves_fts MATCH ? "
            "ORDER BY c.kev DESC, bm25(cves_fts), c.epss DESC LIMIT ?",
            (match_expr, limit),
        )
        return [dict(r) for r in rows2]
    except Exception:
        return []
