"""Vulnerability taxonomy — exact HexBrainAI class, mention, and title-inference rules.

NOTE: Both `CLASSES` order (SQLI/RCE before INJ) and `TITLE_RULES` order are load-bearing.
`guess_weakness()` returns `""` (empty sentinel) on no match.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Pattern, Tuple


@dataclass(frozen=True)
class ClassDef:
    id: str
    name: str
    match: Pattern[str]


CLASSES: List[ClassDef] = [
    ClassDef("XSS", "Cross-site Scripting", re.compile(r"cross-site scripting|\bxss\b", re.I)),
    ClassDef("CSRF", "Cross-Site Request Forgery", re.compile(r"cross-site request forgery|\bcsrf\b", re.I)),
    ClassDef("SSRF", "Server-Side Request Forgery", re.compile(r"server-side request forgery|\bssrf\b", re.I)),
    ClassDef("SQLI", "SQL Injection", re.compile(r"sql injection", re.I)),
    ClassDef("IDOR", "Insecure Direct Object Reference", re.compile(r"insecure direct object|\bidor\b", re.I)),
    ClassDef(
        "RCE",
        "Code Execution",
        re.compile(
            r"code injection|command injection|os command|remote code|deserialization|template injection|"
            r"remote file inclusion|unrestricted upload|without integrity check|untrusted control sphere|"
            r"malware|dangerous (method|function)",
            re.I,
        ),
    ),
    ClassDef(
        "TRAV",
        "Path Traversal",
        re.compile(
            r"path traversal|file inclusion|directory traversal|link following|file name or path|"
            r"search path|resource in another sphere",
            re.I,
        ),
    ),
    ClassDef(
        "AUTH",
        "Authentication",
        re.compile(
            r"authentication|brute force|session fixation|password|credential|session expiration|"
            r"2fa|reliance on cookies",
            re.I,
        ),
    ),
    ClassDef(
        "ACL",
        "Access Control",
        re.compile(
            r"access control|authorization|privilege|permission|forced browsing|client-side enforcement|"
            r"untrusted inputs in a security decision|export of android",
            re.I,
        ),
    ),
    ClassDef(
        "INFO",
        "Information Disclosure",
        re.compile(
            r"information disclosure|information exposure|cleartext|sensitive|exposure|privacy|"
            r"plaintext|debug code",
            re.I,
        ),
    ),
    ClassDef("REDIR", "Open Redirect", re.compile(r"open redirect|url redirection", re.I)),
    ClassDef(
        "LOGIC",
        "Business Logic",
        re.compile(
            r"business logic|race condition|time-of-check|toctou|assumed-immutable|expected behavior|"
            r"incorrect comparison|critical state data|partial string comparison",
            re.I,
        ),
    ),
    ClassDef(
        "MEM",
        "Memory Corruption",
        re.compile(
            r"buffer|overflow|underflow|out-of-bounds|use after free|memory|double free|null pointer|"
            r"null termination|integer|uninitialized|type confusion|off-by-one|format string|write-what-where",
            re.I,
        ),
    ),
    ClassDef(
        "DOS",
        "Denial of Service",
        re.compile(
            r"denial of service|resource consumption|uncontrolled recursion|resource exhaustion|"
            r"allocation of resources|throttling|entity expansion|unreachable exit",
            re.I,
        ),
    ),
    ClassDef(
        "INJ",
        "Injection and Smuggling",
        re.compile(
            r"injection|crlf|smuggling|response splitting|xml external|\bxxe\b|input validation|"
            r"neutralization|url encoding|csv file",
            re.I,
        ),
    ),
    ClassDef(
        "CRYPTO",
        "Cryptography",
        re.compile(
            r"cryptograph|certificate|weak|random|\bssl\b|\btls\b|man-in-the-middle|hash|"
            r"encryption|data authenticity|key past|reverse dns",
            re.I,
        ),
    ),
    ClassDef(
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

OTHER = ClassDef("OTHER", "Other weaknesses", re.compile(r".*"))
CLASS_ORDER = [c.id for c in CLASSES] + [OTHER.id]
CLASS_BY_ID = {c.id: c for c in [*CLASSES, OTHER]}


def class_of(weakness: Optional[str]) -> ClassDef:
    if not weakness:
        return OTHER
    for c in CLASSES:
        if c.match.search(weakness):
            return c
    return OTHER


MENTIONS: List[Tuple[str, Pattern[str]]] = [
    ("XSS", re.compile(r"\bxss\b|cross.site scripting", re.I)),
    ("CSRF", re.compile(r"\bcsrf\b|cross.site request forgery", re.I)),
    ("SSRF", re.compile(r"\bssrf\b|server.side request forgery", re.I)),
    ("SQLI", re.compile(r"sql injection|\bsqli\b", re.I)),
    ("IDOR", re.compile(r"\bidor\b|insecure direct object", re.I)),
    ("RCE", re.compile(r"\brce\b|remote code execution|command injection|arbitrary code", re.I)),
    ("TRAV", re.compile(r"path traversal|directory traversal|\blfi\b|local file inclusion", re.I)),
    ("AUTH", re.compile(r"account takeover|authentication bypass|2fa bypass|password reset|session hijack", re.I)),
    ("ACL", re.compile(r"privilege escalation|access control|authorization bypass|unauthori[sz]ed access", re.I)),
    ("INFO", re.compile(r"information disclosure|information leak|sensitive (data|information)|\bpii\b", re.I)),
    ("REDIR", re.compile(r"open redirect", re.I)),
    ("LOGIC", re.compile(r"race condition|business logic", re.I)),
    ("MEM", re.compile(r"buffer overflow|use.after.free|out.of.bounds|memory corruption|heap overflow", re.I)),
    ("DOS", re.compile(r"denial of service|\bdos\b", re.I)),
    ("INJ", re.compile(r"\bcrlf\b|request smuggling|\bxxe\b|header injection", re.I)),
    ("CRYPTO", re.compile(r"certificate validation|cryptograph|weak cipher", re.I)),
    ("CONF", re.compile(r"subdomain takeover|clickjacking|misconfigur|\bcors\b", re.I)),
]
MENTION_BY_ID = {cid: rx for cid, rx in MENTIONS}


SEVERITIES: Tuple[str, ...] = ("none", "low", "medium", "high", "critical")
_SEV_MAP = {s: i for i, s in enumerate(SEVERITIES)}


def sev_index(s: Optional[str]) -> int:
    if not s:
        return 0
    return _SEV_MAP.get(s.lower().strip(), 0)


TITLE_RULES: List[Tuple[Pattern[str], str]] = [
    (re.compile(r"(stored|persistent).{0,20}(xss|cross.?site scripting)|(xss|cross.?site scripting).{0,20}(stored|persistent)", re.I), "Cross-site Scripting (XSS) - Stored"),
    (re.compile(r"reflected.{0,20}(xss|cross.?site scripting)|(xss|cross.?site scripting).{0,20}reflected", re.I), "Cross-site Scripting (XSS) - Reflected"),
    (re.compile(r"dom.{0,12}(xss|cross.?site scripting)", re.I), "Cross-site Scripting (XSS) - DOM"),
    (re.compile(r"\bxss\b|cross.?site scripting|html injection|script injection", re.I), "Cross-site Scripting (XSS) - Generic"),
    (re.compile(r"\bcsrf\b|\bxsrf\b|cross.?site request forgery", re.I), "Cross-Site Request Forgery (CSRF)"),
    (re.compile(r"\bssrf\b|server.?side request forgery", re.I), "Server-Side Request Forgery (SSRF)"),
    (re.compile(r"sql injection|\bsqli\b", re.I), "SQL Injection"),
    (re.compile(r"\bidor\b|insecure direct object", re.I), "Insecure Direct Object Reference (IDOR)"),
    (re.compile(r"open redirect|unvalidated redirect|url redirect|redirection", re.I), "Open Redirect"),
    (re.compile(r"request smuggling", re.I), "HTTP Request Smuggling"),
    (re.compile(r"\bcrlf\b|header injection|response splitting", re.I), "CRLF Injection"),
    (re.compile(r"\bxxe\b|xml external", re.I), "XML External Entities (XXE)"),
    (re.compile(r"\brce\b|remote code execution|code execution|command injection|command execution|arbitrary code", re.I), "Code Injection"),
    (re.compile(r"path traversal|directory traversal|\blfi\b|local file|arbitrary file (read|access)", re.I), "Path Traversal"),
    (re.compile(r"click.?jacking|x-frame-options|ui redress", re.I), "UI Redressing (Clickjacking)"),
    (re.compile(r"brute.?force|rate.?limit|captcha|lockout", re.I), "Improper Restriction of Authentication Attempts"),
    (re.compile(r"privilege escalation|escalat", re.I), "Privilege Escalation"),
    (re.compile(r"2fa|two.?factor|password|log.?in|sign.?in|authenticat|session|oauth|account takeover|token", re.I), "Improper Authentication - Generic"),
    (re.compile(r"access control|unauthori[sz]ed|permission|authorization|without (permission|being)|restricted|private|can (view|read|see|delete|edit|modify|access)|bypass", re.I), "Improper Access Control - Generic"),
    (re.compile(r"subdomain takeover|\bspf\b|dmarc|\bdns\b|misconfig|\bcors\b|missing .{0,30}(header|flag)|security headers?|hsts|cookie", re.I), "Misconfiguration"),
    (re.compile(r"ssl|tls|certificate|crypto|cipher|heartbleed|poodle|\bmitm\b", re.I), "Cryptographic Issues - Generic"),
    (re.compile(r"overflow|out.of.bounds|use.after.free|memory corruption|heap|segfault|double free|null pointer|oob", re.I), "Memory Corruption - Generic"),
    (re.compile(r"denial of service|\bdos\b|\bddos\b|crash|resource exhaustion|infinite loop|hang", re.I), "Uncontrolled Resource Consumption"),
    (re.compile(r"race condition|business logic|logic (flaw|error|bug)|payment|price|coupon|free |unlimited", re.I), "Business Logic Errors"),
    (re.compile(r"disclos|leak|expos|sensitive|information|enumerat|visible|reveal", re.I), "Information Disclosure"),
    (re.compile(r"spoof|phishing|homograph|tabnabbing|content injection|text injection", re.I), "Violation of Secure Design Principles"),
    (re.compile(r"injection", re.I), "Code Injection"),
]


def guess_weakness(title: str) -> str:
    if not title:
        return ""
    for rx, name in TITLE_RULES:
        if rx.search(title):
            return name
    return ""


STATUSES: List[Tuple[str, str, str]] = [
    ("valid", "Valid", "resolved"),
    ("informative", "Informative", "informative"),
    ("na", "N/A", "not-applicable"),
    ("duplicate", "Duplicate", "duplicate"),
    ("spam", "Spam", "spam"),
]
_STATUS_BY_SUBSTATE = {sub: label for _k, label, sub in STATUSES}


def status_label(substate: Optional[str]) -> Optional[str]:
    if not substate:
        return None
    return _STATUS_BY_SUBSTATE.get(substate)
