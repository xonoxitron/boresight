#!/usr/bin/env python3
"""10 / Zero-Server Interoperability Bridge for the `xonoxitron` Ecosystem.

Demonstrates how a single offline `BoresightKB(readonly=True)` instance backed by
`kb.hunt_target()` feeds all three peer/downstream `xonoxitron` open-source security
repositories without an HTTP server or cloud API, validating every emitted artifact
against its versioned JSON Schema under `docs/schemas/*.v1.json`:

  1. `xonoxitron/metamorph` -> `docs/schemas/metamorph.prior-art.v1.json`
     (CISA KEV + EPSS CVEs, hunt summary, defense bypasses, lateral references,
     duplicate-cluster precedents, and historically chained vulnerability classes)
  2. `xonoxitron/bounty-report-studio` -> `docs/schemas/bounty-report-studio.draft.v1.json`
     (structured draft JSON + Markdown with empirical H1 payout quartiles, empirical
     CVSS from matching corpus reports/CVEs, duplicate radar, OWASP fixes & WSTG QA)
  3. `xonoxitron/ebpf-sentinel` -> `docs/schemas/ebpf-sentinel.detection-bundle.v1.json`
     (MITRE ATT&CK techniques, SigmaHQ rules, GTFOBins post-exploitation signals,
     and Linux eBPF sensor watchpoints serialized to YAML)

Usage (from repository root):
    .venv/bin/python examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py
    .venv/bin/python examples/10_broad_compatibility/05_xonoxitron_ecosystem_bridge.py \
      --program Shopify --vuln-class SSRF --tech "apache 2.4.49" \
      --scenario "SSRF in webhook PDF renderer reaching cloud metadata endpoint" \
      --out-dir /tmp/boresight-ecosystem-export
"""

from __future__ import annotations

import argparse
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from boresight import __version__
from boresight.sdk import BoresightKB

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"
SCHEMAS_DIR = REPO_ROOT / "docs" / "schemas"

ATTACK_TID_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CWE_ID_RE = re.compile(r"\bCWE-\d+\b", re.I)


def _clip(text: str, n: int = 180) -> str:
    clean = " ".join((text or "").split())
    return (clean[:n] + "...") if len(clean) > n else clean


def _cvss_band(score: Optional[float]) -> str:
    if score is None:
        return "unscored"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "none"


def _check_type(val: Any, expected: Any) -> bool:
    if isinstance(expected, list):
        return any(_check_type(val, t) for t in expected)
    if expected == "object":
        return isinstance(val, dict)
    if expected == "array":
        return isinstance(val, list)
    if expected == "string":
        return isinstance(val, str)
    if expected == "boolean":
        return isinstance(val, bool)
    if expected == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if expected == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    if expected == "null":
        return val is None
    return True


def validate_against_schema(payload: Any, schema: Dict[str, Any], path: str = "$") -> None:
    """Zero-extra-dep recursive validator for our versioned Draft 2020-12 JSON Schemas."""
    if "const" in schema and payload != schema["const"]:
        raise ValueError(f"{path}: expected const {schema['const']!r}, got {payload!r}")
    if "type" in schema and not _check_type(payload, schema["type"]):
        raise ValueError(f"{path}: expected type {schema['type']}, got {type(payload).__name__}")
    if isinstance(payload, str):
        if "minLength" in schema and len(payload) < int(schema["minLength"]):
            raise ValueError(f"{path}: string shorter than minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], payload):
            raise ValueError(f"{path}: {payload!r} does not match pattern {schema['pattern']!r}")
    if isinstance(payload, (int, float)) and not isinstance(payload, bool):
        if "minimum" in schema and payload < schema["minimum"]:
            raise ValueError(f"{path}: {payload} < minimum {schema['minimum']}")
        if "maximum" in schema and payload > schema["maximum"]:
            raise ValueError(f"{path}: {payload} > maximum {schema['maximum']}")
    if isinstance(payload, dict):
        props = schema.get("properties") or {}
        for req in schema.get("required") or []:
            if req not in payload:
                raise ValueError(f"{path}: missing required key {req!r}")
        addl = schema.get("additionalProperties", True)
        for k, v in payload.items():
            if k in props:
                validate_against_schema(v, props[k], f"{path}.{k}")
            elif addl is False:
                raise ValueError(f"{path}: unexpected additional property {k!r}")
            elif isinstance(addl, dict):
                validate_against_schema(v, addl, f"{path}.{k}")
    if isinstance(payload, list):
        if "minItems" in schema and len(payload) < int(schema["minItems"]):
            raise ValueError(f"{path}: array shorter than minItems {schema['minItems']}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(payload):
                validate_against_schema(item, item_schema, f"{path}[{idx}]")


def _compute_empirical_cvss(
    kb: BoresightKB,
    *,
    report_ids: Sequence[int],
    cve_scores: Sequence[float],
) -> Dict[str, Any]:
    """Compute empirical CVSS directly from local corpus reports and matched CVEs."""
    scores: List[float] = [float(s) for s in cve_scores if s is not None and 0.0 < float(s) <= 10.0]
    source_parts: List[str] = []
    if scores:
        source_parts.append("matched_cves")

    rep_scores: List[float] = []
    for rid in report_ids:
        try:
            rep = kb.get_report(int(rid), max_chars=256)
        except Exception:
            rep = None
        if rep and rep.get("cvss") is not None:
            val = float(rep["cvss"])
            if 0.0 < val <= 10.0:
                rep_scores.append(val)
    if rep_scores:
        scores.extend(rep_scores)
        source_parts.append("h1_precedents")

    if not scores:
        return {
            "median_score": None,
            "max_score": None,
            "sample_size": 0,
            "severity_band": "unscored",
            "source": "corpus_no_cvss_recorded",
        }

    scores.sort()
    median = round(scores[len(scores) // 2], 1)
    mx = round(scores[-1], 1)
    return {
        "median_score": median,
        "max_score": mx,
        "sample_size": len(scores),
        "severity_band": _cvss_band(median),
        "source": "+".join(source_parts) or "corpus",
    }


def build_metamorph_payload(
    kb: BoresightKB,
    hunt: Dict[str, Any],
    *,
    target: str,
    scenario: str,
    vuln_class: str,
    protection: str,
    technologies: List[str],
    limit: int,
) -> Dict[str, Any]:
    """Build schema-validated prior-art & KEV variant JSON consumed by `xonoxitron/metamorph`."""
    h1_hits = kb.hybrid_search(scenario, scope="reports", mode="hybrid", alpha=0.55, limit=limit)["results"]
    bypasses = kb.find_bypasses(protection=protection, blocked_by=scenario, limit=limit, excerpt_chars=260)
    playbook = kb.get_testing_playbook(vuln_class, limit=2, excerpt_chars=240)
    cve_audit = kb.find_cves(technologies, limit=limit) if technologies else {"results": []}

    kev_variants: List[Dict[str, Any]] = []
    for grp in cve_audit.get("results") or []:
        for c in grp.get("cves") or []:
            kev_variants.append(
                {
                    "technology": grp["technology"],
                    "cve_id": c["id"],
                    "name": c.get("name"),
                    "severity": c.get("severity"),
                    "cvss": c.get("cvss"),
                    "kev": bool(c.get("exploited_in_the_wild")),
                    "epss_percent": c.get("exploit_likelihood_percent"),
                    "version_fit": c.get("version_fit"),
                    "has_check": bool(c.get("run")),
                }
            )

    lateral_refs: Dict[str, List[Dict[str, Any]]] = {}
    for src in ("HackTricks", "PayloadsAllTheThings", "Exploit-DB"):
        hits = kb.hybrid_search(scenario, scope="techniques", source=src, mode="hybrid", limit=2)["results"]
        lateral_refs[src] = [
            {
                "id": h["id"],
                "title": h["title"],
                "rrf_score": round(float(h.get("rrf_score") or 0.0), 4),
                "url": h.get("url"),
            }
            for h in hits
        ]

    hunt_sum = hunt.get("summary") or {}
    quartiles = hunt.get("payout_quartiles") or {}

    return {
        "schema": "xonoxitron.metamorph.prior-art.v1",
        "source_engine": f"boresight/{__version__}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target": target,
        "scenario": scenario,
        "vuln_class": vuln_class,
        "hunt_summary": {
            "total_reports": int(hunt_sum.get("total_reports") or 0),
            "total_cves": int(hunt_sum.get("total_cves") or 0),
            "kev_count": int(hunt_sum.get("kev_count") or 0),
            "payout_median_usd": int(quartiles.get("median") or 0),
        },
        "prior_art_reports": [
            {
                "report_id": int(r["id"]),
                "program": r.get("program"),
                "severity": r.get("severity"),
                "bounty_usd": r.get("bounty_usd"),
                "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                "title": r["title"],
            }
            for r in h1_hits
        ],
        "kev_and_cve_variants": kev_variants,
        "defense_bypass_precedents": [
            {
                "report_id": int(b["id"]),
                "program": b.get("program"),
                "got_past": list(b.get("got_past") or []),
                "title": b["title"],
            }
            for b in (bypasses.get("results") or [])
        ],
        "often_chained_with": list((playbook.get("often_chained_with") or [])[:5]),
        "lateral_references": lateral_refs,
    }


def build_bounty_report_studio_draft(
    kb: BoresightKB,
    hunt: Dict[str, Any],
    *,
    scenario: str,
    program: str,
    vuln_class: str,
    cve_scores: Sequence[float],
    limit: int,
) -> Dict[str, Any]:
    """Build schema-validated disclosure draft JSON + Markdown for `xonoxitron/bounty-report-studio`."""
    h1_hits = kb.hybrid_search(scenario, scope="reports", mode="hybrid", alpha=0.55, limit=limit)["results"]
    prog_hist = hunt.get("program_history") or kb.get_program_history(program, limit=5)
    cwe_hits = kb.hybrid_search(f"{vuln_class} {scenario}", scope="techniques", source="MITRE-CWE", limit=2)["results"]
    owasp_fix = kb.hybrid_search(
        f"{vuln_class} prevention remediation allowlist", scope="techniques", source="OWASP-CheatSheets", limit=2
    )["results"]
    wstg_qa = kb.hybrid_search(
        f"testing for {vuln_class} {scenario}", scope="techniques", source="OWASP-WSTG", limit=2
    )["results"]

    bounties = sorted(int(round(float(r["bounty_usd"]))) for r in h1_hits if r.get("bounty_usd"))
    quartiles = hunt.get("payout_quartiles") or {}
    median_bounty = bounties[len(bounties) // 2] if bounties else (int(quartiles["median"]) if quartiles.get("median") else None)
    max_bounty = bounties[-1] if bounties else (int(quartiles["max"]) if quartiles.get("max") else None)
    p25_bounty = int(quartiles["p25"]) if quartiles.get("p25") else (bounties[len(bounties) // 4] if bounties else None)
    p75_bounty = int(quartiles["p75"]) if quartiles.get("p75") else (bounties[(3 * len(bounties)) // 4] if bounties else None)

    cwe_label = cwe_hits[0]["title"] if cwe_hits else vuln_class
    cwe_codes = CWE_ID_RE.findall(cwe_label)
    cwe_code = cwe_codes[0].upper() if cwe_codes else "CWE-918"

    empirical_cvss = _compute_empirical_cvss(
        kb,
        report_ids=[int(r["id"]) for r in h1_hits],
        cve_scores=cve_scores,
    )
    cvss_display = (
        f"Empirical Median `{empirical_cvss['median_score']:.1f}` ({empirical_cvss['severity_band'].upper()}, "
        f"max `{empirical_cvss['max_score']:.1f}`, n={empirical_cvss['sample_size']} via `{empirical_cvss['source']}`)"
        if empirical_cvss["median_score"] is not None
        else "Unscored in matched precedents (calculate verified CVSS v3.1 vector for target scope)"
    )

    prog_name = str(prog_hist.get("program") or program)
    prog_total = int(prog_hist.get("total_reports") or 0)
    prog_bounties = float(prog_hist.get("bounties_usd") or 0.0)

    lines: List[str] = [
        f"# [DRAFT] {scenario}",
        "",
        "<!-- Pre-filled offline by Boresight (kb.hunt_target) for xonoxitron/bounty-report-studio -->",
        "",
        "| Field | Pre-Filled Empirical Value |",
        "| :--- | :--- |",
        f"| **Target Program** | `{prog_name}` ({prog_total} disclosed reports, `${int(prog_bounties):,}` historic total) |",
        f"| **Vulnerability Class** | `{vuln_class}` |",
        f"| **Primary CWE** | `{cwe_code}` ({cwe_label}) |",
        f"| **Empirical Corpus CVSS** | {cvss_display} |",
        f"| **Empirical Precedent Payout** | Median: `{f'${median_bounty:,}' if median_bounty else 'n/a'}` | Max: `{f'${max_bounty:,}' if max_bounty else 'n/a'}` |",
        "",
        "## 1. Summary",
        f"{scenario}. Complete affected asset URL, tenant scope, and minimal non-destructive verification evidence prior to submission.",
        "",
        "## 2. Duplicate & Prior-Art Collision Radar (Check Before Submitting)",
    ]
    prior_art: List[Dict[str, Any]] = []
    for r in h1_hits:
        b = f"${int(r['bounty_usd']):,}" if r.get("bounty_usd") else "n/a"
        lines.append(
            f"- **#{r['id']}** [{r.get('program') or 'unknown'} | {r.get('severity') or 'n/a'} | {b}] "
            f"{r['title']} (rrf={float(r.get('rrf_score') or 0):.4f})"
        )
        prior_art.append(
            {
                "report_id": int(r["id"]),
                "program": r.get("program"),
                "severity": r.get("severity"),
                "bounty_usd": r.get("bounty_usd"),
                "rrf_score": round(float(r.get("rrf_score") or 0.0), 4),
                "title": r["title"],
            }
        )

    lines.extend(
        [
            "",
            "## 3. Steps to Reproduce (Operator Checklist)",
            "1. Confirm target asset is explicitly in-scope under the program security policy.",
            "2. Record request/response pair demonstrating the security boundary violation in an authorized sandbox.",
            "3. Explain clearly how this finding differs from the prior-art reports listed in Section 2.",
            "",
            "## 4. Recommended Remediation (OWASP CheatSheets)",
        ]
    )
    owasp_out: List[Dict[str, Any]] = []
    for item in owasp_fix:
        snip = _clip(item.get("snippet") or "", 200)
        lines.append(f"- **{item['title']}**")
        if item.get("url"):
            lines.append(f"  - Reference: {item['url']}")
        lines.append(f"  - Guidance: {snip}")
        owasp_out.append({"title": item["title"], "url": item.get("url"), "snippet": snip})

    lines.extend(["", "## 5. Regression Verification Plan (OWASP WSTG)"])
    wstg_out: List[Dict[str, Any]] = []
    for item in wstg_qa:
        snip = _clip(item.get("snippet") or "", 180)
        lines.append(f"- **{item['title']}**: {snip}")
        wstg_out.append({"title": item["title"], "snippet": snip})

    md_text = "\n".join(lines) + "\n"
    return {
        "schema": "xonoxitron.bounty-report-studio.draft.v1",
        "source_engine": f"boresight/{__version__}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "program": {
            "name": prog_name,
            "total_reports": prog_total,
            "bounties_usd": round(prog_bounties, 2),
        },
        "title": scenario,
        "vuln_class": vuln_class,
        "cwe_id": cwe_code,
        "cwe_label": cwe_label,
        "empirical_cvss": empirical_cvss,
        "empirical_payout_usd": {
            "p25": p25_bounty,
            "median": median_bounty,
            "p75": p75_bounty,
            "max": max_bounty,
        },
        "prior_art_radar": prior_art,
        "owasp_remediation": owasp_out,
        "wstg_verification": wstg_out,
        "markdown": md_text,
    }


def build_ebpf_sentinel_bundle(
    kb: BoresightKB,
    *,
    scenario: str,
    vuln_class: str,
    limit: int,
) -> Tuple[Dict[str, Any], str]:
    """Build schema-validated ATT&CK + SigmaHQ detection-as-code bundle for `xonoxitron/ebpf-sentinel`."""
    attack_hits = kb.hybrid_search(
        f"{scenario} cloud metadata credential access", scope="techniques", source="MITRE-ATTACK", limit=limit
    )["results"]
    sigma_hits = kb.hybrid_search(
        f"{vuln_class} {scenario} web request alert", scope="techniques", source="SigmaHQ", limit=limit
    )["results"]
    gtfo_hits = kb.hybrid_search(
        "reverse shell network outbound file read", scope="techniques", source="GTFOBins", limit=2
    )["results"]

    tids: List[str] = []
    attack_out: List[Dict[str, Any]] = []
    for item in attack_hits:
        found = ATTACK_TID_RE.findall(item.get("title") or "")
        tid = found[0] if found else "UNMAPPED"
        if tid != "UNMAPPED" and tid not in tids:
            tids.append(tid)
        entry: Dict[str, Any] = {
            "technique_id": tid,
            "title": item["title"],
            "rrf_score": round(float(item.get("rrf_score") or 0.0), 4),
        }
        if item.get("url"):
            entry["reference"] = str(item["url"])
        attack_out.append(entry)

    sigma_out: List[Dict[str, Any]] = []
    for item in sigma_hits:
        entry = {
            "boresight_tech_id": item["id"],
            "title": item["title"],
            "rrf_score": round(float(item.get("rrf_score") or 0.0), 4),
        }
        if item.get("url"):
            entry["reference"] = str(item["url"])
        sigma_out.append(entry)

    gtfo_out = [{"boresight_tech_id": item["id"], "title": item["title"]} for item in gtfo_hits]

    bundle: Dict[str, Any] = {
        "schema": "xonoxitron.ebpf-sentinel.detection-bundle.v1",
        "generated_by": f"boresight/{__version__}",
        "offline": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scenario": scenario,
        "vuln_class": vuln_class,
        "kernel_sensors": [
            {
                "hook": "tracepoint/syscalls/sys_enter_connect",
                "watch": "outbound_metadata_and_rfc1918_egress",
                "description": "Alert when web application workers initiate unexpected egress sockets to link-local metadata ranges.",
            },
            {
                "hook": "tracepoint/sched/sched_process_exec",
                "watch": "unexpected_child_process_from_web_worker",
                "description": "Alert when HTTP/PDF/worker processes spawn interactive interpreters or network utilities.",
            },
        ],
        "mitre_attack_techniques": attack_out,
        "sigmahq_rules": sigma_out,
        "gtfobins_exec_watch": gtfo_out,
        "attack_ids_summary": tids,
    }
    yaml_text = yaml.safe_dump(bundle, sort_keys=False, allow_unicode=True)
    return bundle, yaml_text


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Generate schema-validated offline bundles for metamorph, bounty-report-studio, and ebpf-sentinel."
    )
    p.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to boresight.db (opened readonly=True)")
    p.add_argument(
        "--scenario",
        default="SSRF in webhook preview renderer reaching internal cloud metadata endpoint",
        help="Security finding / threat scenario",
    )
    p.add_argument("--program", default="Shopify", help="Target program for H1 context (default: Shopify)")
    p.add_argument("--vuln-class", default="SSRF", help="Vulnerability class (default: SSRF)")
    p.add_argument("--protection", default="ssrf", help="Defense category for bypass lookup (default: ssrf)")
    p.add_argument(
        "--tech",
        nargs="*",
        default=["apache 2.4.49", "grafana 8.3.0"],
        help="Stack technologies for KEV/CVE variant correlation",
    )
    p.add_argument("--limit", type=int, default=3, help="Max items per section (default: 3)")
    p.add_argument("--out-dir", type=Path, default=None, help="Optional directory to write all output artifacts")
    return p.parse_args(argv)


def main() -> int:
    args = parse_args()

    with BoresightKB(args.db, readonly=True) as kb:
        hunt = kb.hunt_target(
            args.program,
            focus=f"{args.vuln_class} {args.scenario}"[:180],
            technologies=list(args.tech),
            limit=args.limit,
        )
        metamorph_json = build_metamorph_payload(
            kb,
            hunt,
            target=args.program,
            scenario=args.scenario,
            vuln_class=args.vuln_class,
            protection=args.protection,
            technologies=list(args.tech),
            limit=args.limit,
        )
        cve_scores = [
            float(v["cvss"])
            for v in metamorph_json["kev_and_cve_variants"]
            if v.get("cvss") is not None
        ]
        studio_draft = build_bounty_report_studio_draft(
            kb,
            hunt,
            scenario=args.scenario,
            program=args.program,
            vuln_class=args.vuln_class,
            cve_scores=cve_scores,
            limit=args.limit,
        )
        sentinel_obj, sentinel_yaml = build_ebpf_sentinel_bundle(
            kb,
            scenario=args.scenario,
            vuln_class=args.vuln_class,
            limit=args.limit,
        )

    # Validate all 3 exported payloads against versioned JSON Schemas in docs/schemas/*.v1.json
    schema_checks = [
        ("metamorph.prior-art.v1.json", metamorph_json),
        ("bounty-report-studio.draft.v1.json", studio_draft),
        ("ebpf-sentinel.detection-bundle.v1.json", sentinel_obj),
    ]
    for schema_file, payload in schema_checks:
        schema = json.loads((SCHEMAS_DIR / schema_file).read_text(encoding="utf-8"))
        validate_against_schema(payload, schema)

    print("=" * 78)
    print("  1. xonoxitron/metamorph -> Prior-Art & KEV Variant JSON (schema PASS)")
    print("=" * 78)
    print(json.dumps(metamorph_json, indent=2, ensure_ascii=False))

    print("\n" + "=" * 78)
    print("  2. xonoxitron/bounty-report-studio -> Disclosure Draft (schema PASS)")
    print("=" * 78)
    print(studio_draft["markdown"])

    print("=" * 78)
    print("  3. xonoxitron/ebpf-sentinel -> Detection-as-Code YAML (schema PASS)")
    print("=" * 78)
    print(sentinel_yaml)
    print("[PASS] All 3 ecosystem artifacts validated against docs/schemas/*.v1.json")

    if args.out_dir:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        p_meta = args.out_dir / "metamorph_intel.json"
        p_studio_md = args.out_dir / "bounty_report_draft.md"
        p_studio_json = args.out_dir / "bounty_report_draft.json"
        p_ebpf = args.out_dir / "ebpf_sentinel_rules.yaml"
        p_meta.write_text(json.dumps(metamorph_json, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        p_studio_md.write_text(studio_draft["markdown"], encoding="utf-8")
        p_studio_json.write_text(json.dumps(studio_draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        p_ebpf.write_text(sentinel_yaml, encoding="utf-8")
        print(f"[OK] Wrote schema-validated ecosystem artifacts to {args.out_dir}:")
        print(f"  - {p_meta.name} ({p_meta.stat().st_size:,} B)")
        print(f"  - {p_studio_md.name} ({p_studio_md.stat().st_size:,} B)")
        print(f"  - {p_studio_json.name} ({p_studio_json.stat().st_size:,} B)")
        print(f"  - {p_ebpf.name} ({p_ebpf.stat().st_size:,} B)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
