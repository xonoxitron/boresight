"""HexBrainAI-parity+ taxonomy classifier, fence-aware body+summary chunker,
18 defense bypass tagger, cross-report ref extractor, and CVSS/CWE normalizers.

Self-contained inside `boresight.ingest` (zero dependency on `boresight.core`).
"""

from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from ._db import (
    DEFAULT_DB_PATH,
    connect_db,
    set_meta,
    touch_data_at,
    track_fetch_run,
    utc_now_iso,
)

# ---------------------------------------------------------------------------
# 1. Vulnerability Taxonomy (EXACT load-bearing rule order from taxonomy.ts)
#    SQLI & RCE MUST precede INJ (which matches generic `injection`).
# ---------------------------------------------------------------------------
CLASSES: list[tuple[str, str, re.Pattern[str]]] = [
    ("XSS", "Cross-site Scripting", re.compile(r"cross-site scripting|\bxss\b", re.I)),
    ("CSRF", "Cross-Site Request Forgery", re.compile(r"cross-site request forgery|\bcsrf\b", re.I)),
    ("SSRF", "Server-Side Request Forgery", re.compile(r"server-side request forgery|\bssrf\b", re.I)),
    ("SQLI", "SQL Injection", re.compile(r"sql injection", re.I)),
    ("IDOR", "Insecure Direct Object Reference", re.compile(r"insecure direct object|\bidor\b", re.I)),
    (
        "RCE",
        "Code Execution",
        re.compile(
            r"code injection|command injection|os command|remote code|deserialization|template injection|"
            r"remote file inclusion|unrestricted upload|without integrity check|untrusted control sphere|"
            r"malware|dangerous (?:method|function)",
            re.I,
        ),
    ),
    (
        "TRAV",
        "Path Traversal",
        re.compile(
            r"path traversal|file inclusion|directory traversal|link following|file name or path|"
            r"search path|resource in another sphere",
            re.I,
        ),
    ),
    (
        "AUTH",
        "Authentication",
        re.compile(
            r"authentication|brute force|session fixation|password|credential|session expiration|2fa|"
            r"reliance on cookies",
            re.I,
        ),
    ),
    (
        "ACL",
        "Access Control",
        re.compile(
            r"access control|authorization|privilege|permission|forced browsing|client-side enforcement|"
            r"untrusted inputs in a security decision|export of android",
            re.I,
        ),
    ),
    (
        "INFO",
        "Information Disclosure",
        re.compile(
            r"information disclosure|information exposure|cleartext|sensitive|exposure|privacy|plaintext|debug code",
            re.I,
        ),
    ),
    ("REDIR", "Open Redirect", re.compile(r"open redirect|url redirection", re.I)),
    (
        "LOGIC",
        "Business Logic",
        re.compile(
            r"business logic|race condition|time-of-check|toctou|assumed-immutable|expected behavior|"
            r"incorrect comparison|critical state data|partial string comparison",
            re.I,
        ),
    ),
    (
        "MEM",
        "Memory Corruption",
        re.compile(
            r"buffer|overflow|underflow|out-of-bounds|use after free|memory|double free|null pointer|"
            r"null termination|integer|uninitialized|type confusion|off-by-one|format string|write-what-where",
            re.I,
        ),
    ),
    (
        "DOS",
        "Denial of Service",
        re.compile(
            r"denial of service|resource consumption|uncontrolled recursion|resource exhaustion|"
            r"allocation of resources|throttling|entity expansion|unreachable exit",
            re.I,
        ),
    ),
    (
        "INJ",
        "Injection and Smuggling",
        re.compile(
            r"injection|crlf|smuggling|response splitting|xml external|\bxxe\b|input validation|"
            r"neutralization|url encoding|csv file",
            re.I,
        ),
    ),
    (
        "CRYPTO",
        "Cryptography",
        re.compile(
            r"cryptograph|certificate|weak|random|\bssl\b|\btls\b|man-in-the-middle|hash|encryption|"
            r"data authenticity|key past|reverse dns",
            re.I,
        ),
    ),
    (
        "CONF",
        "Misconfiguration",
        re.compile(
            r"misconfiguration|secure design|ui redress|clickjacking|phishing|spoofing|subdomain takeover|"
            r"cors|origin|logging|obscurity|known vulnerabilities|temporary file|cache poisoning|"
            r"misrepresentation|exceptional conditions|extraneous untrusted",
            re.I,
        ),
    ),
]

# EXACT load-bearing order from taxonomy.ts TITLE_RULES (27 rules).
TITLE_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?:stored|persistent).{0,20}(?:xss|cross.?site scripting)|"
            r"(?:xss|cross.?site scripting).{0,20}(?:stored|persistent)",
            re.I,
        ),
        "Cross-site Scripting (XSS) - Stored",
    ),
    (
        re.compile(
            r"reflected.{0,20}(?:xss|cross.?site scripting)|(?:xss|cross.?site scripting).{0,20}reflected",
            re.I,
        ),
        "Cross-site Scripting (XSS) - Reflected",
    ),
    (re.compile(r"dom.{0,12}(?:xss|cross.?site scripting)", re.I), "Cross-site Scripting (XSS) - DOM"),
    (
        re.compile(r"\bxss\b|cross.?site scripting|html injection|script injection", re.I),
        "Cross-site Scripting (XSS) - Generic",
    ),
    (re.compile(r"\bcsrf\b|\bxsrf\b|cross.?site request forgery", re.I), "Cross-Site Request Forgery (CSRF)"),
    (re.compile(r"\bssrf\b|server.?side request forgery", re.I), "Server-Side Request Forgery (SSRF)"),
    (re.compile(r"sql injection|\bsqli\b", re.I), "SQL Injection"),
    (re.compile(r"\bidor\b|insecure direct object", re.I), "Insecure Direct Object Reference (IDOR)"),
    (re.compile(r"open redirect|unvalidated redirect|url redirect|redirection", re.I), "Open Redirect"),
    (re.compile(r"request smuggling", re.I), "HTTP Request Smuggling"),
    (re.compile(r"\bcrlf\b|header injection|response splitting", re.I), "CRLF Injection"),
    (re.compile(r"\bxxe\b|xml external", re.I), "XML External Entities (XXE)"),
    (
        re.compile(r"\brce\b|remote code execution|code execution|command injection|command execution|arbitrary code", re.I),
        "Code Injection",
    ),
    (
        re.compile(r"path traversal|directory traversal|\blfi\b|local file|arbitrary file (?:read|access)", re.I),
        "Path Traversal",
    ),
    (re.compile(r"click.?jacking|x-frame-options|ui redress", re.I), "UI Redressing (Clickjacking)"),
    (re.compile(r"brute.?force|rate.?limit|captcha|lockout", re.I), "Improper Restriction of Authentication Attempts"),
    (re.compile(r"privilege escalation|escalat", re.I), "Privilege Escalation"),
    (
        re.compile(r"2fa|two.?factor|password|log.?in|sign.?in|authenticat|session|oauth|account takeover|token", re.I),
        "Improper Authentication - Generic",
    ),
    (
        re.compile(
            r"access control|unauthori[sz]ed|permission|authorization|without (?:permission|being)|restricted|"
            r"private|can (?:view|read|see|delete|edit|modify|access)|bypass",
            re.I,
        ),
        "Improper Access Control - Generic",
    ),
    (
        re.compile(
            r"subdomain takeover|\bspf\b|dmarc|\bdns\b|misconfig|\bcors\b|missing .{0,30}(?:header|flag)|"
            r"security headers?|hsts|cookie",
            re.I,
        ),
        "Misconfiguration",
    ),
    (re.compile(r"ssl|tls|certificate|crypto|cipher|heartbleed|poodle|\bmitm\b", re.I), "Cryptographic Issues - Generic"),
    (
        re.compile(r"overflow|out.of.bounds|use.after.free|memory corruption|heap|segfault|double free|null pointer|oob", re.I),
        "Memory Corruption - Generic",
    ),
    (
        re.compile(r"denial of service|\bdos\b|\bddos\b|crash|resource exhaustion|infinite loop|hang", re.I),
        "Uncontrolled Resource Consumption",
    ),
    (
        re.compile(r"race condition|business logic|logic (?:flaw|error|bug)|payment|price|coupon|free |unlimited", re.I),
        "Business Logic Errors",
    ),
    (re.compile(r"disclos|leak|expos|sensitive|information|enumerat|visible|reveal", re.I), "Information Disclosure"),
    (
        re.compile(r"spoof|phishing|homograph|tabnabbing|content injection|text injection", re.I),
        "Violation of Secure Design Principles",
    ),
    (re.compile(r"injection", re.I), "Code Injection"),
]


def guess_weakness(title: str) -> str:
    """Infer HackerOne weakness name from title; returns '' sentinel when unclassifiable."""
    for pat, name in TITLE_RULES:
        if pat.search(title):
            return name
    return ""


# Authoritative MITRE CWE mapping for canonical HackerOne weakness names (NOT H1 weakness.id!).
WEAKNESS_TO_CWE: dict[str, str] = {
    "Cross-site Scripting (XSS) - Generic": "CWE-79",
    "Cross-site Scripting (XSS) - Stored": "CWE-79",
    "Cross-site Scripting (XSS) - Reflected": "CWE-79",
    "Cross-site Scripting (XSS) - DOM": "CWE-79",
    "Cross-Site Request Forgery (CSRF)": "CWE-352",
    "Server-Side Request Forgery (SSRF)": "CWE-918",
    "SQL Injection": "CWE-89",
    "Insecure Direct Object Reference (IDOR)": "CWE-639",
    "Path Traversal": "CWE-22",
    "OS Command Injection": "CWE-78",
    "Command Injection - Generic": "CWE-77",
    "Code Injection": "CWE-94",
    "Open Redirect": "CWE-601",
    "Information Disclosure": "CWE-200",
    "Information Exposure Through an Error Message": "CWE-209",
    "Improper Access Control - Generic": "CWE-284",
    "Improper Authentication - Generic": "CWE-287",
    "Improper Authorization": "CWE-285",
    "Privilege Escalation": "CWE-269",
    "XML External Entities (XXE)": "CWE-611",
    "HTTP Request Smuggling": "CWE-444",
    "CRLF Injection": "CWE-93",
    "Business Logic Errors": "CWE-840",
    "Race Condition": "CWE-362",
    "UI Redressing (Clickjacking)": "CWE-1021",
    "Uncontrolled Resource Consumption": "CWE-400",
    "Denial of Service": "CWE-400",
    "Improper Restriction of Authentication Attempts": "CWE-307",
    "Memory Corruption - Generic": "CWE-119",
    "Use After Free": "CWE-416",
    "Heap Overflow": "CWE-122",
    "Stack Overflow": "CWE-121",
    "Classic Buffer Overflow": "CWE-120",
    "Out-of-bounds Read": "CWE-125",
    "Write-what-where Condition": "CWE-123",
    "Double Free": "CWE-415",
    "NULL Pointer Dereference": "CWE-476",
    "Integer Overflow": "CWE-190",
    "Integer Underflow": "CWE-191",
    "Deserialization of Untrusted Data": "CWE-502",
    "Session Fixation": "CWE-384",
    "Insufficient Session Expiration": "CWE-613",
    "Cleartext Storage of Sensitive Information": "CWE-312",
    "Cleartext Transmission of Sensitive Information": "CWE-319",
    "Cryptographic Issues - Generic": "CWE-310",
    "Improper Certificate Validation": "CWE-295",
    "Insufficiently Protected Credentials": "CWE-522",
    "Improper Input Validation": "CWE-20",
    "Violation of Secure Design Principles": "CWE-657",
    "Phishing": "CWE-451",
    "Improper Neutralization of Input During Web Page Generation": "CWE-79",
    "Server-Side Template Injection": "CWE-1336",
    "Improper Handling of URL Encoding": "CWE-177",
    "Forced Browsing": "CWE-425",
    "Client-Side Enforcement of Server-Side Security": "CWE-602",
    "Use of Hard-coded Credentials": "CWE-798",
    "Unrestricted Upload of File with Dangerous Type": "CWE-434",
}


def cwe_for_weakness(weakness: str | None) -> str | None:
    if not weakness:
        return None
    return WEAKNESS_TO_CWE.get(weakness.strip())


# ---------------------------------------------------------------------------
# 2. CVSS:3.1 Vector Synthesis from H1 severity.metrics
# ---------------------------------------------------------------------------
_AV = {"network": "N", "adjacent": "A", "adjacent_network": "A", "local": "L", "physical": "P"}
_AC = {"low": "L", "high": "H"}
_PR = {"none": "N", "low": "L", "high": "H"}
_UI = {"none": "N", "required": "R"}
_S = {"unchanged": "U", "changed": "C"}
_CIA = {"none": "N", "low": "L", "high": "H"}


def synthesize_cvss_vector(severity_obj: dict[str, Any] | None) -> str | None:
    """Build CVSS:3.1 vector string from HackerOne's severity.metrics dict."""
    if not isinstance(severity_obj, dict):
        return None
    metrics = severity_obj.get("metrics")
    if not isinstance(metrics, dict):
        return None
    norm = lambda k: str(metrics.get(k) or "").strip().lower()
    av = _AV.get(norm("attack_vector"))
    ac = _AC.get(norm("attack_complexity"))
    pr = _PR.get(norm("privileges_required"))
    ui = _UI.get(norm("user_interaction"))
    sc = _S.get(norm("scope"))
    co = _CIA.get(norm("confidentiality"))
    ig = _CIA.get(norm("integrity"))
    avb = _CIA.get(norm("availability"))
    if all((av, ac, pr, ui, sc, co, ig, avb)):
        return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{sc}/C:{co}/I:{ig}/A:{avb}"
    return None


# ---------------------------------------------------------------------------
# 3. 18 Protection / Defense Bypass Tags & Cross-Report References
#    (Exact parity with src/lib/defences.mjs)
# ---------------------------------------------------------------------------
BYPASS_RE = re.compile(
    r"bypass|circumvent|evad(?:e|es|ed|ing)|work(?:s|ed)? ?around|get(?:s|ting)? (?:around|past)|"
    r"defeat(?:s|ed)?|still (?:vulnerable|possible|exploitable|works|able)|"
    r"not (?:properly |fully )?(?:fixed|patched)|incomplete (?:fix|patch)|"
    r"insufficient (?:fix|patch|validation)",
    re.I,
)
REFIX_RE = re.compile(
    r"(?:bypass|incomplete|insufficient|regression|still (?:vulnerable|exploitable|works)|"
    r"not (?:properly |fully )?(?:fixed|patched)|again).{0,60}(?:fix|patch|mitigation|#\d{4,8}|reports/\d{4,8})|"
    r"(?:fix|patch|mitigation).{0,40}(?:bypass|incomplete|insufficient)",
    re.I,
)

DEFENCES: list[tuple[str, str, re.Pattern[str] | None]] = [
    (
        "waf",
        "Web application firewalls",
        re.compile(r"\bwaf\b|web application firewall|cloudflare|akamai|imperva|incapsula|mod_?security|firewall rule", re.I),
    ),
    ("csp", "Content Security Policy", re.compile(r"\bcsp\b|content[- ]security[- ]policy|script-src|\bnonce\b", re.I)),
    (
        "filter",
        "Input filters and sanitisers",
        re.compile(
            r"\b(?:xss|html|input|tag|keyword|character) (?:filter|filtering|protection|auditor)|"
            r"saniti[sz]|dompurify|purif(?:y|ier)|black ?list|block ?list|escap(?:e|ed|ing)|"
            r"strip(?:s|ped|ping)? (?:tags|script|html)|\bfilter(?:s|ed|ing)?\b",
            re.I,
        ),
    ),
    (
        "ssrf",
        "SSRF protections",
        re.compile(
            r"ssrf (?:filter|protection|check|mitigation|fix)|allow ?list|white ?list|"
            r"internal (?:ip|host|address|network)|private (?:ip|network|address)|"
            r"127\.0\.0\.1|localhost|169\.254|metadata|dns rebind",
            re.I,
        ),
    ),
    (
        "redirect",
        "URL and redirect validation",
        re.compile(
            r"redirect[_ ]?(?:uri|url)?.{0,20}(?:validation|check|filter|restriction)|"
            r"url (?:validation|parser|parsing|check)|host(?:name)? (?:validation|check)|"
            r"domain (?:validation|check|restriction)|open redirect (?:protection|filter|fix)",
            re.I,
        ),
    ),
    (
        "2fa",
        "Two-factor and verification codes",
        re.compile(
            r"\b2fa\b|two[- ]factor|\bmfa\b|multi[- ]factor|\botp\b|one[- ]time (?:password|code|pin)|"
            r"verification code|security code|\bpin\b",
            re.I,
        ),
    ),
    (
        "rate",
        "Rate limits and lockouts",
        re.compile(r"rate[- ]?limit|brute[- ]?force (?:protection|prevention)|throttl|lock ?out|attempt limit|captcha", re.I),
    ),
    (
        "csrf",
        "CSRF protections",
        re.compile(
            r"csrf (?:token|protection|check|validation|mitigation)|anti[- ]?csrf|xsrf|samesite|same-site|"
            r"(?:origin|referer|referrer) (?:check|validation|header)",
            re.I,
        ),
    ),
    (
        "cors",
        "Same-origin and CORS rules",
        re.compile(r"\bcors\b|access-control-allow|same[- ]origin policy|\bsop\b|postmessage origin", re.I),
    ),
    (
        "access",
        "Authorisation and access checks",
        re.compile(
            r"authori[sz]ation|access control|permission(?:s)? (?:check|restriction|model)|"
            r"privilege (?:check|restriction)|role (?:check|restriction)|restriction(?:s)?|paywall|ownership check|acl\b",
            re.I,
        ),
    ),
    (
        "login",
        "Login and identity checks",
        re.compile(
            r"authentication|\blogin\b|sign[- ]?in|\bsso\b|saml|oauth|"
            r"password (?:reset|check|confirmation|prompt)|session (?:check|validation)",
            re.I,
        ),
    ),
    (
        "verify",
        "Email and phone verification",
        re.compile(r"(?:e-?mail|phone|sms|account|domain|identity) (?:verification|confirmation|validation)", re.I),
    ),
    (
        "upload",
        "File upload checks",
        re.compile(
            r"(?:file|upload|extension|content[- ]type|mime|image) (?:validation|restriction|check|filter|type check)|"
            r"file (?:upload|type|extension)|magic bytes",
            re.I,
        ),
    ),
    (
        "path",
        "Path and encoding checks",
        re.compile(
            r"path (?:normali[sz]ation|traversal|validation|check|filter)|\.\./|%2e%2e|"
            r"double[- ]encod|url[- ]encod|unicode normali[sz]|null byte|%00",
            re.I,
        ),
    ),
    (
        "token",
        "Token and signature checks",
        re.compile(
            r"\bjwt\b|signature (?:validation|verification|check)|\bhmac\b|"
            r"token (?:validation|verification|check)|api key (?:validation|check)",
            re.I,
        ),
    ),
    (
        "sandbox",
        "Sandboxes and execution limits",
        re.compile(r"sandbox|\bjail\b|chroot|disable_functions|safe[- ]mode|restricted (?:shell|mode)|seccomp", re.I),
    ),
    ("fix", "Earlier fixes", REFIX_RE),
    ("other", "Other protections", None),
]

_SENTENCE_SPLIT_RE = re.compile(r"\n|(?<=[.!?])\s+")
_REF_ID_RE = re.compile(r"(?:#|reports/)(\d{4,8})\b")


def tag_report(title: str, text: str) -> list[str]:
    """Identify which of the 18 protection categories a report bypassed."""
    tags: set[str] = set()
    lines = [ln for ln in _SENTENCE_SPLIT_RE.split(text or "") if len(ln) < 600 and BYPASS_RE.search(ln)]
    titled = bool(BYPASS_RE.search(title or ""))
    for did, _name, pat in DEFENCES:
        if did == "other" or pat is None:
            continue
        if (titled or did == "fix") and pat.search(title or ""):
            tags.add(did)
        elif any(pat.search(ln) for ln in lines):
            tags.add(did)
    if titled and not tags:
        tags.add("other")
    return sorted(tags)


def referenced_reports(title: str, text: str) -> list[int]:
    """Extract earlier report IDs referenced in bypass context (`#id` or `reports/<id>`)."""
    ids: set[int] = set()
    for ln in [title or "", *(text or "").split("\n")]:
        if not REFIX_RE.search(ln) and not BYPASS_RE.search(ln):
            continue
        for m in _REF_ID_RE.finditer(ln):
            ids.add(int(m.group(1)))
    return sorted(ids)


# ---------------------------------------------------------------------------
# 4. Markdown Code-Fence-Aware Passage Chunker (BOTH body AND summary!)
# ---------------------------------------------------------------------------
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_HEADING_MD_RE = re.compile(r"^\s{0,3}(#{1,4})\s+([^\n#]{2,90}?)\s*#*\s*$")
_HEADING_BOLD_RE = re.compile(r"^\s{0,3}\*\*([^\n*]{2,90}?)\*\*:?\s*$")


def split_passages(
    text: str,
    *,
    max_chars: int = 1400,
    min_chars: int = 60,
    max_passages: int = 40,
    default_heading: str = "",
) -> list[tuple[str | None, str]]:
    """Split Markdown write-up or summary into passages without splitting inside code fences.

    Fixes HexBrainAI's fence-unaware heading regex bug and preserves long blocks via clean chunking
    rather than silent truncation.
    """
    if not text or not text.strip():
        return []

    # Step 1: Parse into logical blocks (heading or paragraph/code-block), respecting fences.
    blocks: list[tuple[str, str]] = []  # ("heading" | "para", content)
    cur_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0

    def flush_para() -> None:
        if not cur_lines:
            return
        joined = "\n".join(cur_lines).strip()
        cur_lines.clear()
        if joined:
            blocks.append(("para", joined))

    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        fm = _FENCE_RE.match(raw_line)
        if fm:
            marker = fm.group(1)
            ch, ln = marker[0], len(marker)
            if fence_char is None:
                fence_char, fence_len = ch, ln
                cur_lines.append(raw_line)
                continue
            if ch == fence_char and ln >= fence_len and raw_line.strip() == marker:
                cur_lines.append(raw_line)
                fence_char, fence_len = None, 0
                continue
            cur_lines.append(raw_line)
            continue

        if fence_char is not None:
            cur_lines.append(raw_line)
            continue

        # Outside code fence
        if not raw_line.strip():
            flush_para()
            continue

        hm = _HEADING_MD_RE.match(raw_line) or _HEADING_BOLD_RE.match(raw_line)
        if hm:
            flush_para()
            heading_txt = hm.group(2 if hm.lastindex == 2 else 1).strip().rstrip(":")
            if heading_txt:
                blocks.append(("heading", heading_txt))
            continue

        cur_lines.append(raw_line)

    flush_para()

    # Step 2: Pack blocks into <= max_chars passages under their active heading.
    out: list[tuple[str | None, str]] = []
    heading = default_heading
    buf = ""

    def emit(h: str, content: str) -> None:
        cleaned = content.strip()
        if len(cleaned) >= min_chars and len(out) < max_passages:
            out.append((h or None, cleaned))

    def flush_buf() -> None:
        nonlocal buf
        if buf:
            emit(heading, buf)
            buf = ""

    for kind, content in blocks:
        if len(out) >= max_passages:
            break
        if kind == "heading":
            flush_buf()
            heading = content
            continue

        if len(content) > max_chars:
            flush_buf()
            # Cleanly slice oversized block along line boundaries where possible
            pos = 0
            n = len(content)
            while pos < n and len(out) < max_passages:
                end = min(n, pos + max_chars)
                if end < n:
                    nl = content.rfind("\n", pos + min_chars, end)
                    if nl > pos:
                        end = nl
                emit(heading, content[pos:end])
                pos = end + (1 if end < n and content[end : end + 1] == "\n" else 0)
            continue

        if buf and len(buf) + 2 + len(content) > max_chars and len(buf) > 200:
            flush_buf()
        buf = f"{buf}\n\n{content}" if buf else content

    flush_buf()
    return out[:max_passages]


def build_report_sections(
    body: str | None,
    summary: str | None,
    *,
    max_total: int = 40,
) -> list[tuple[str, str | None, str]]:
    """Return list of (origin, heading, text) chunking BOTH body and summary."""
    results: list[tuple[str, str | None, str]] = []
    has_body = bool(body and body.strip())
    has_summary = bool(summary and summary.strip())

    # Reserve up to 10 passages for summary when body is also present, or all 40 for summary-only reports.
    if has_body:
        body_cap = max_total - (min(10, max_total // 4) if has_summary else 0)
        for h, t in split_passages(body or "", max_passages=body_cap):
            results.append(("body", h, t))

    if has_summary and len(results) < max_total:
        rem = max_total - len(results)
        for h, t in split_passages(summary or "", max_passages=rem, default_heading="Summary"):
            results.append(("summary", h, t))

    return results[:max_total]


# ---------------------------------------------------------------------------
# 5. DB Indexing Functions (Incremental Batch + Full Rebuild)
# ---------------------------------------------------------------------------
def index_reports_in_tx(
    conn: sqlite3.Connection,
    rows: list[sqlite3.Row],
    known_ids: set[int],
) -> tuple[int, int, int, int]:
    """Index a batch of reports inside an active SQLite transaction.

    Updates `weakness_guess` (only when `weakness IS NULL AND weakness_guess IS NULL`),
    `cwe_id` (only when NULL and exact mapping exists), `sections`, `report_tags`, `report_refs`.
    Returns (n_guessed, n_sections, n_tags, n_refs).
    """
    n_guessed = 0
    n_sections = 0
    n_tags = 0
    n_refs = 0

    del_sec = "DELETE FROM sections WHERE report_id = ?"
    ins_sec = "INSERT INTO sections (report_id, seq, origin, heading, text) VALUES (?, ?, ?, ?, ?)"
    del_tag = "DELETE FROM report_tags WHERE report_id = ?"
    ins_tag = "INSERT OR IGNORE INTO report_tags (report_id, tag) VALUES (?, ?)"
    del_ref = "DELETE FROM report_refs WHERE report_id = ?"
    ins_ref = "INSERT OR IGNORE INTO report_refs (report_id, ref_id) VALUES (?, ?)"

    for r in rows:
        rid = int(r["id"])
        title = r["title"] or ""
        weakness = r["weakness"]
        weakness_guess = r["weakness_guess"]
        cwe_id = r["cwe_id"]
        summary = r["summary"]
        body = r["body"]

        eff_weak = weakness
        if not weakness and weakness_guess is None:
            guessed = guess_weakness(title)
            conn.execute("UPDATE reports SET weakness_guess = ? WHERE id = ?", (guessed, rid))
            eff_weak = guessed or None
            if guessed:
                n_guessed += 1
        elif not weakness and weakness_guess:
            eff_weak = weakness_guess

        if not cwe_id and eff_weak:
            mapped_cwe = cwe_for_weakness(eff_weak)
            if mapped_cwe:
                conn.execute("UPDATE reports SET cwe_id = ? WHERE id = ?", (mapped_cwe, rid))

        # Rebuild sections for this report (triggers keep sections_fts in sync!)
        conn.execute(del_sec, (rid,))
        secs = build_report_sections(body, summary)
        if secs:
            conn.executemany(
                ins_sec,
                [(rid, seq, origin, heading, txt) for seq, (origin, heading, txt) in enumerate(secs)],
            )
            n_sections += len(secs)

        # Rebuild bypass tags & refs
        combined = "\n\n".join(p for p in (summary, body) if p)
        tags = tag_report(title, combined)
        refs = [ref_id for ref_id in referenced_reports(title, combined) if ref_id != rid and ref_id in known_ids]
        if refs and "fix" not in tags:
            tags.append("fix")

        conn.execute(del_tag, (rid,))
        if tags:
            conn.executemany(ins_tag, [(rid, t) for t in tags])
            n_tags += len(tags)

        conn.execute(del_ref, (rid,))
        if tags and refs:
            conn.executemany(ins_ref, [(rid, ref_id) for ref_id in refs])
            n_refs += len(refs)

    return n_guessed, n_sections, n_tags, n_refs


def run_full_index(
    db_path: Path | str = DEFAULT_DB_PATH,
    *,
    batch_size: int = 400,
) -> dict[str, Any]:
    """Full batched indexing pass across all reports in `data/boresight.db`."""
    conn = connect_db(db_path, init_schema=True)
    try:
        with track_fetch_run(conn, "index", config={"batch_size": batch_size}) as run:
            all_ids = [int(r[0]) for r in conn.execute("SELECT id FROM reports ORDER BY id").fetchall()]
            known_ids = set(all_ids)

            tot_guessed = 0
            tot_sections = 0
            tot_tags = 0
            tot_refs = 0

            for start in range(0, len(all_ids), batch_size):
                chunk_ids = all_ids[start : start + batch_size]
                ph = ",".join("?" for _ in chunk_ids)
                rows = conn.execute(
                    f"""
                    SELECT id, title, weakness, weakness_guess, cwe_id, summary, body
                    FROM reports
                    WHERE id IN ({ph})
                    """,
                    chunk_ids,
                ).fetchall()

                conn.execute("BEGIN IMMEDIATE")
                try:
                    g, s, t, rf = index_reports_in_tx(conn, rows, known_ids)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.execute("ROLLBACK")
                    raise

                tot_guessed += g
                tot_sections += s
                tot_tags += t
                tot_refs += rf
                run.items_attempted += len(rows)
                run.items_succeeded += len(rows)
                run.last_cursor = str(chunk_ids[-1])
                run.flush()

            conn.execute("BEGIN IMMEDIATE")
            try:
                set_meta(conn, "indexed_at", utc_now_iso())
                touch_data_at(conn)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

        sec_body = conn.execute("SELECT COUNT(*) FROM sections WHERE origin = 'body'").fetchone()[0]
        sec_sum = conn.execute("SELECT COUNT(*) FROM sections WHERE origin = 'summary'").fetchone()[0]
        bypass_reports = conn.execute("SELECT COUNT(DISTINCT report_id) FROM report_tags").fetchone()[0]
        return {
            "reports_processed": len(all_ids),
            "weakness_guessed_new": tot_guessed,
            "sections_total": tot_sections,
            "sections_body": sec_body,
            "sections_summary": sec_sum,
            "report_tags": tot_tags,
            "bypass_reports": bypass_reports,
            "report_refs": tot_refs,
        }
    finally:
        conn.close()
