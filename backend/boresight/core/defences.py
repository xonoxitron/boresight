"""Protection bypass taxonomy, cross-report reference extraction, and fence-aware chunker."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Pattern

BYPASS: Pattern[str] = re.compile(
    r"bypass|circumvent|evad(e|es|ed|ing)|work(s|ed)? ?around|get(s|ting)? (around|past)|"
    r"defeat(s|ed)?|still (vulnerable|possible|exploitable|works|able)|"
    r"not (properly |fully )?(fixed|patched)|incomplete (fix|patch)|insufficient (fix|patch|validation)",
    re.I,
)

REFIX: Pattern[str] = re.compile(
    r"(bypass|incomplete|insufficient|regression|still (vulnerable|exploitable|works)|"
    r"not (properly |fully )?(fixed|patched)|again).{0,60}(fix|patch|mitigation|#\d{4,8}|reports/\d{4,8})|"
    r"(fix|patch|mitigation).{0,40}(bypass|incomplete|insufficient)",
    re.I,
)


@dataclass(frozen=True)
class DefenceDef:
    id: str
    name: str
    about: str
    re: Pattern[str]


DEFENCES: List[DefenceDef] = [
    DefenceDef("waf", "Web application firewalls", "Cloudflare, Akamai, ModSecurity and other request filters in front of the app", re.compile(r"\bwaf\b|web application firewall|cloudflare|akamai|imperva|incapsula|mod_?security|firewall rule", re.I)),
    DefenceDef("csp", "Content Security Policy", "Script and resource policies, nonces, framing headers and allow-listed hosts", re.compile(r"\bcsp\b|content[- ]security[- ]policy|script-src|\bnonce\b|frame-ancestors|x-frame-options|click[- ]?jacking|ui[- ]?redress|framing (protection|defense|defence|restriction|header)", re.I)),
    DefenceDef("filter", "Input filters and sanitisers", "Blocklists, HTML sanitisers, escaping and tag or attribute stripping", re.compile(r"\b(xss|html|input|tag|keyword|character) (filter|filtering|protection|auditor)|saniti[sz]|dompurify|purif(y|ier)|black ?list|block ?list|escap(e|ed|ing)|strip(s|ped|ping)? (tags|script|html)|\bfilter(s|ed|ing)?\b", re.I)),
    DefenceDef("ssrf", "SSRF protections", "Host allow-lists, anti-SSRF defenses, internal-address blocks, redirect and DNS checks on outbound requests", re.compile(r"anti[- ]?ssrf|ssrf[- ]?(filter|protection|check|mitigation|fix|defen[cs]e|guard|block)|allow ?list|white ?list|internal (ip|host|address|network)|private (ip|network|address)|127\.0\.0\.1|localhost|169\.254|metadata|dns rebind", re.I)),
    DefenceDef("redirect", "URL and redirect validation", "redirect_uri checks, host validation and URL parser differences", re.compile(r"redirect[_ ]?(uri|url)?.{0,20}(validation|check|filter|restriction)|url (validation|parser|parsing|check)|host(name)? (validation|check)|domain (validation|check|restriction)|open redirect (protection|filter|fix)", re.I)),
    DefenceDef("2fa", "Two-factor and verification codes", "2FA, OTP and code checks that can be skipped, reused or guessed", re.compile(r"\b2fa\b|two[- ]factor|\bmfa\b|multi[- ]factor|\botp\b|one[- ]time (password|code|pin)|verification code|security code|\bpin\b", re.I)),
    DefenceDef("rate", "Rate limits and lockouts", "Throttling, attempt limits, lockouts and CAPTCHA", re.compile(r"rate[- ]?limit|brute[- ]?force (protection|prevention)|throttl|lock ?out|attempt limit|captcha", re.I)),
    DefenceDef("csrf", "CSRF protections", "Tokens, SameSite cookies, and Origin or Referer checks", re.compile(r"csrf (token|protection|check|validation|mitigation)|anti[- ]?csrf|xsrf|samesite|same-site|(origin|referer|referrer) (check|validation|header)", re.I)),
    DefenceDef("cors", "Same-origin and CORS rules", "Origin allow-lists, CORS headers and same-origin policy gaps", re.compile(r"\bcors\b|access-control-allow|same[- ]?origin(?: policy| security| check| restriction)?|cross[- ]?origin(?: policy| restriction| check)?|\bsop\b|postmessage origin", re.I)),
    DefenceDef("access", "Authorisation and access checks", "Permission, role, ownership and paywall checks", re.compile(r"authori[sz]ation|access control|permission(s)? (check|restriction|model)|privilege (check|restriction)|role (check|restriction)|restriction(s)?|paywall|ownership check|acl\b", re.I)),
    DefenceDef("login", "Login and identity checks", "Authentication, SSO, session and password-reset checks", re.compile(r"authentication|\blogin\b|sign[- ]?in|\bsso\b|saml|oauth|password (reset|check|confirmation|prompt)|session (check|validation)", re.I)),
    DefenceDef("verify", "Email and phone verification", "Confirming an address or number before it is trusted", re.compile(r"(e-?mail|phone|sms|account|domain|identity) (verification|confirmation|validation)", re.I)),
    DefenceDef("upload", "File upload checks", "Extension, content-type and file-content validation", re.compile(r"(file|upload|extension|content[- ]type|mime|image) (validation|restriction|check|filter|type check)|file (upload|type|extension)|magic bytes", re.I)),
    DefenceDef("path", "Path and encoding checks", "Path normalisation, traversal filters and encoding tricks", re.compile(r"path (normali[sz]ation|traversal|validation|check|filter)|\.\./|%2e%2e|double[- ]encod|url[- ]encod|unicode normali[sz]|null byte|%00", re.I)),
    DefenceDef("token", "Token and signature checks", "JWT, HMAC, signature and API token validation", re.compile(r"\bjwt\b|signature (validation|verification|check)|\bhmac\b|token (validation|verification|check)|api key (validation|check)", re.I)),
    DefenceDef("sandbox", "Sandboxes and execution limits", "Iframe sandboxes, restricted interpreters, jails and disabled functions", re.compile(r"sandbox|\bjail\b|chroot|disable_functions|safe[- ]mode|restricted (shell|mode)|seccomp", re.I)),
    DefenceDef("fix", "Earlier fixes", "Reports that got past the fix for an earlier report", REFIX),
    DefenceDef("other", "Other protections", "Bypasses of checks that fit none of the groups above", re.compile(r"(?!)")),
]

DEFENCE_BY_ID: Dict[str, DefenceDef] = {d.id: d for d in DEFENCES}


def defence_by_id(tag_id: str) -> Optional[DefenceDef]:
    return DEFENCE_BY_ID.get(tag_id)


_SENTENCE_SPLIT = re.compile(r"\n|(?<=[.!?])\s+")
_REF_ID_RE = re.compile(r"(?:#|reports/)(\d{4,8})\b")
_HEADING_RE = re.compile(r"^\s{0,3}(#{1,4}\s+|\*\*)([^\n*#]{2,90}?)(\*\*:?|:)?\s*$")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_FENCED_CODE_RE = re.compile(r"```[a-zA-Z0-9_-]*\n?([\s\S]*?)```")
_INLINE_CODE_RE = re.compile(r"`([^`\n]{6,300})`")
_CODE_SYNTAX_RE = re.compile(r"[<>(){}=/:%&?$\[\]]")


def tag_report(title: str, text: Optional[str]) -> List[str]:
    """Identify which of the 18 protection categories a report got past."""
    tags: List[str] = []
    seen = set()
    lines = [
        line
        for line in _SENTENCE_SPLIT.split(text or "")
        if len(line) < 600 and BYPASS.search(line)
    ]
    titled = bool(BYPASS.search(title or ""))
    for d in DEFENCES:
        if d.id == "other":
            continue
        matched = False
        if (titled or d.id == "fix") and d.re.search(title or ""):
            matched = True
        elif any(d.re.search(line) for line in lines):
            matched = True
        if matched and d.id not in seen:
            seen.add(d.id)
            tags.append(d.id)
    if titled and not tags:
        tags.append("other")
    return tags


def referenced_reports(title: str, text: Optional[str]) -> List[int]:
    """Return earlier HackerOne report IDs referenced in bypass/regression context."""
    ids: List[int] = []
    seen = set()
    lines = [title or ""] + (text or "").split("\n")
    for line in lines:
        if not REFIX.search(line) and not BYPASS.search(line):
            continue
        for m in _REF_ID_RE.finditer(line):
            rid = int(m.group(1))
            if rid not in seen:
                seen.add(rid)
                ids.append(rid)
    return ids


def passages(body: Optional[str], max_chars: int = 1400, max_count: int = 40) -> List[Dict[str, str]]:
    """Fence-aware Markdown chunker splitting write-ups into readable passages.

    Tracks ``` and ~~~ code fences so `# comment` lines inside code blocks never
    trigger false heading splits.
    """
    if not body:
        return []
    text = body.replace("\r\n", "\n").replace("\r", "\n")

    # Group lines into logical blocks, keeping fenced code blocks intact.
    blocks: List[tuple[str, bool]] = []  # (block_text, contains_fence)
    cur_lines: List[str] = []
    in_fence: Optional[str] = None
    block_has_fence = False

    def _emit_block() -> None:
        nonlocal cur_lines, block_has_fence
        if cur_lines:
            joined = "\n".join(cur_lines)
            if joined.strip():
                blocks.append((joined, block_has_fence))
            cur_lines = []
            block_has_fence = False

    for line in text.split("\n"):
        fm = _FENCE_RE.match(line)
        if in_fence is None:
            if fm:
                in_fence = fm.group(1)[0]
                block_has_fence = True
                cur_lines.append(line)
            elif not line.strip():
                _emit_block()
            else:
                cur_lines.append(line)
        else:
            cur_lines.append(line)
            if fm and fm.group(1)[0] == in_fence and line.strip().startswith(in_fence * 3):
                in_fence = None
    _emit_block()

    out: List[Dict[str, str]] = []
    heading = ""
    buf = ""

    def _flush() -> None:
        nonlocal buf
        t = buf.strip()
        if len(t) >= 60:
            out.append({"heading": heading, "text": t})
        buf = ""

    for block, has_fence in blocks:
        if not has_fence and "\n" not in block:
            hm = _HEADING_RE.match(block)
            if hm:
                _flush()
                heading = hm.group(2).strip()
                continue
        if len(buf) + len(block) > max_chars and len(buf) > 200:
            _flush()
        piece = block[: max_chars * 2]
        buf = f"{buf}\n\n{piece}" if buf else piece

    _flush()
    return out[:max_count]


def payloads(text: str, max_count: int = 4) -> List[str]:
    """Extract quoted payloads and commands: fenced blocks first, then syntax-rich inline code."""
    if not text:
        return []
    found: List[str] = []
    seen = set()
    for m in _FENCED_CODE_RE.finditer(text):
        v = m.group(1).strip()
        if len(v) >= 6:
            clipped = v[:400]
            if clipped not in seen:
                seen.add(clipped)
                found.append(clipped)
    stripped = _FENCED_CODE_RE.sub(" ", text)
    for m in _INLINE_CODE_RE.finditer(stripped):
        v = m.group(1)
        if not v.startswith((" ", "\t")) and not v.endswith((" ", "\t")) and _CODE_SYNTAX_RE.search(v):
            if v not in seen:
                seen.add(v)
                found.append(v)
    return found[:max_count]
