import { describe, expect, it } from "vitest";
import {
  buildEnrichCsv,
  buildLassoMarkdown,
  buildNotesCsv,
  buildReportsCsv,
  buildTriageDraftFallback,
  csvEscapeCell,
  safeSlug,
  toCsv,
} from "@/lib/export";
import type { EnrichedFinding, SemanticMapPoint, TriageResponse, TriageTemplate } from "@/lib/types";

describe("RFC 4180 CSV encoder & formula-injection hardening", () => {
  it("quotes commas, double quotes, and newlines while prefixing spreadsheet formulas", () => {
    expect(csvEscapeCell("plain")).toBe("plain");
    expect(csvEscapeCell('hello, "world"')).toBe('"hello, ""world"""');
    expect(csvEscapeCell("line1\nline2")).toBe('"line1\nline2"');
    expect(csvEscapeCell("=SUM(A1:A5)")).toBe("'=SUM(A1:A5)");
    expect(csvEscapeCell("+cmd|' /C calc'!A0")).toBe("'+cmd|' /C calc'!A0");
    expect(csvEscapeCell("@HYPERLINK")).toBe("'@HYPERLINK");
    expect(csvEscapeCell(null)).toBe("");
  });

  it("produces CRLF-delimited RFC 4180 CSV for enriched findings, reports, and notes", () => {
    const raw = toCsv(["A", "B"], [["1", "two, 2"]]);
    expect(raw).toBe('A,B\r\n1,"two, 2"\r\n');

    const finding: EnrichedFinding = {
      index: 0,
      scanner: "nuclei",
      priority: "P0",
      title: "Apache Path Traversal",
      target: "https://app.example.com",
      severity: "critical",
      cve_id: "CVE-2021-41773",
      cwe_id: "CWE-22",
      vuln_class: "TRAV",
      kev: true,
      epss: 0.9432,
      cvss: 9.8,
      empirical_median_bounty_usd: 4500,
      nuclei_template: "http/cves/2021/CVE-2021-41773.yaml",
      nuclei_cmd: "nuclei -id CVE-2021-41773 -u https://app.example.com",
      h1_precedents: [{ id: 123456, title: "Traversal", program: "Example", bounty: 4500 }],
      attack_techniques: [],
      owasp_refs: [],
      sigma_rules: [],
    };
    const csv = buildEnrichCsv([finding]);
    expect(csv).toContain("Priority,KEV,Title,Target,Severity,CVE,CWE,Class,EPSS_Pct,CVSS,Est_Median_Bounty_USD");
    expect(csv).toContain("P0,YES,Apache Path Traversal,https://app.example.com,critical,CVE-2021-41773,CWE-22,TRAV,94.32,9.8,4500,1,");

    const repCsv = buildReportsCsv([
      {
        id: 341876,
        title: "SSRF on Webhook, \"Internal\"",
        program: "Shopify",
        weakness: "SSRF",
        severity: "high",
        bounty: 5000,
        votes: 120,
        substate: "resolved",
        disclosed_at: "2024-01-01",
      },
    ]);
    expect(repCsv).toContain(
      '341876,"SSRF on Webhook, ""Internal""",Shopify,high,SSRF,,,5000,120,resolved,2024-01-01',
    );

    const notesCsv = buildNotesCsv([
      {
        id: 1,
        slug: "ssrf-note",
        title: "=Leading Formula",
        program: "Acme",
        vuln_class: "SSRF",
        severity: "high",
        tags: ["ssrf", "imds"],
        content: "Body text",
      },
    ]);
    expect(notesCsv).toContain("ssrf-note,'=Leading Formula,Acme,SSRF,high,ssrf; imds,,Body text");
  });
});

describe("multi-platform triage draft & lasso markdown exports", () => {
  const sampleResult: TriageResponse = {
    mode: "deterministic",
    duplicate_risk: 0.22,
    informative_risk: 0.14,
    predicted_class: "SSRF",
    predicted_cwe: "CWE-918",
    predicted_severity: "high",
    estimated_bounty_usd: 3500,
    nearest_neighbors: [
      { id: 341876, title: "Metadata SSRF", program: "Shopify", severity: "high", bounty: 5000, votes: 42 },
    ],
    impact_strengthening_steps: ["Capture IMDS token proof safely"],
  };

  it("renders distinct platform templates for h1, bugcrowd, intigriti, jira, and ghsa", () => {
    const templates: TriageTemplate[] = ["h1", "bugcrowd", "intigriti", "jira", "ghsa"];
    for (const tpl of templates) {
      const md = buildTriageDraftFallback(
        {
          title: "Blind SSRF in PDF Exporter",
          program: "Shopify",
          description: "POST /export fetches internal host.",
          template: tpl,
          cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
          cvss_score: 8.2,
        },
        sampleResult,
      );
      expect(md).toContain("Blind SSRF in PDF Exporter");
      expect(md).toContain("CWE-918");
      expect(md).toContain("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N");
      if (tpl === "h1" || tpl === "bugcrowd" || tpl === "intigriti") {
        expect(md).toContain("#341876");
      }
    }
    const jira = buildTriageDraftFallback(
      { title: "SSRF", description: "Desc", template: "jira" },
      sampleResult,
    );
    expect(jira).toContain("h1. [SECURITY/HIGH]");
    const ghsa = buildTriageDraftFallback(
      { title: "SSRF", description: "Desc", template: "ghsa" },
      sampleResult,
    );
    expect(ghsa).toContain("# Security Advisory:");
  });

  it("summarizes lasso multi-selections into Markdown", () => {
    const pts: SemanticMapPoint[] = [
      {
        id: 101,
        x: 0.1,
        y: 0.2,
        clsIdx: 0,
        clsId: "SSRF",
        sevIdx: 3,
        bounty: 5000,
        votes: 80,
        kind: 0,
        title: "SSRF in proxy",
        prog: "Acme",
        src: "HackerOne",
      },
      {
        id: "CVE-2024-3400",
        x: 0.12,
        y: 0.22,
        clsIdx: 1,
        clsId: "RCE",
        sevIdx: 4,
        bounty: 0,
        votes: 10,
        kind: 2,
        title: "PAN-OS Command Injection",
        prog: "Palo Alto",
        src: "CISA-KEV",
      },
    ];
    const md = buildLassoMarkdown(pts);
    expect(md).toContain("Selected Points**: 2");
    expect(md).toContain("CVE-2024-3400");
    expect(md).toContain("#101");
    expect(safeSlug("Shopify / Core API!!")).toBe("shopify-core-api");
  });
});
