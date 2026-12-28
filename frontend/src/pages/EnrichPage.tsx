import { Fragment, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import Sheet from "@/components/Sheet";
import ReceiptChip from "@/components/ReceiptChip";
import PinToEngagementBtn from "@/components/PinToEngagementBtn";
import { SkeletonRows } from "@/components/Skeleton";
import { runEnrich, runEnrichDiff } from "@/lib/api";
import { buildEnrichCsv, buildEnrichDiffCsv, copyText, downloadJson, downloadText } from "@/lib/export";
import { money, num } from "@/lib/format";
import type { EnrichDiffBucket, EnrichDiffResponse, EnrichResponse, EnrichedFinding } from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./EnrichPage.module.css";

const SAMPLE_MULTI_SCANNER_JSONL = [
  JSON.stringify({
    "template-id": "CVE-2024-3400",
    info: {
      name: "Palo Alto Networks PAN-OS GlobalProtect Arbitrary File Creation & Command Injection",
      severity: "critical",
      classification: { "cve-id": ["CVE-2024-3400"], "cwe-id": ["CWE-77"] },
      tags: ["cve", "cve2024", "panos", "kev", "rce"],
    },
    host: "https://vpn.edge.example",
    "matched-at": "https://vpn.edge.example/ssl-vpn/hipreport.esp",
  }),
  JSON.stringify({
    "template-id": "CVE-2021-41773",
    info: {
      name: "Apache HTTP Server 2.4.49 Path Traversal and File Disclosure",
      severity: "high",
      classification: { "cve-id": ["CVE-2021-41773"], "cwe-id": ["CWE-22"] },
      tags: ["cve", "apache", "lfi", "kev"],
    },
    host: "https://static.edge.example",
    "matched-at": "https://static.edge.example/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
  }),
  JSON.stringify({
    "template-id": "CVE-2023-22515",
    info: {
      name: "Atlassian Confluence Broken Access Control Privilege Escalation",
      severity: "critical",
      classification: { "cve-id": ["CVE-2023-22515"], "cwe-id": ["CWE-284"] },
      tags: ["cve", "confluence", "auth-bypass", "kev"],
    },
    host: "https://wiki.internal.example",
    "matched-at": "https://wiki.internal.example/server-info.action",
  }),
  JSON.stringify({
    "template-id": "webhook-ssrf-redirect",
    info: {
      name: "SSRF via webhook avatar redirect to cloud IMDS 169.254.169.254",
      severity: "high",
      classification: { "cwe-id": ["CWE-918"] },
      tags: ["ssrf", "imds", "redirect"],
    },
    host: "https://api.app.example",
    "matched-at": "https://api.app.example/v2/webhooks/test",
  }),
  JSON.stringify({
    "template-id": "graphql-introspection-enabled",
    info: {
      name: "GraphQL Introspection Enabled on Production Endpoint",
      severity: "medium",
      classification: { "cwe-id": ["CWE-200"] },
      tags: ["graphql", "exposure"],
    },
    host: "https://api.app.example",
    "matched-at": "https://api.app.example/graphql",
  }),
].join("\n");

const FORMAT_OPTIONS = [
  { id: "auto", label: "Auto-detect" },
  { id: "nuclei", label: "Nuclei JSONL" },
  { id: "burp", label: "Burp Suite XML" },
  { id: "sarif", label: "SARIF 2.1.0" },
  { id: "nmap", label: "Nmap XML" },
  { id: "sbom", label: "CycloneDX / SPDX SBOM" },
  { id: "trivy", label: "Trivy JSON" },
  { id: "semgrep", label: "Semgrep JSON" },
  { id: "checkov", label: "Checkov JSON" },
  { id: "checksec", label: "Checksec JSON" },
  { id: "shearwall", label: "Shearwall" },
  { id: "bulkhead", label: "Bulkhead" },
  { id: "caplock", label: "Caplock" },
  { id: "ebpf-sentinel", label: "eBPF Sentinel" },
  { id: "metamorph", label: "Metamorph" },
] as const;

const POLICY_GATE_OPTIONS = [
  { id: "none", label: "Gate: None" },
  { id: "kev", label: "Fail on CISA KEV" },
  { id: "critical", label: "Fail on Critical" },
  { id: "high", label: "Fail on High+" },
  { id: "medium", label: "Fail on Medium+" },
  { id: "low", label: "Fail on Low+" },
] as const;

type SortKey = "priority" | "epss" | "cvss" | "bounty" | "precedents" | "title";

function priRank(pri: string): number {
  if (pri === "P0") return 0;
  if (pri === "P1") return 1;
  if (pri === "P2") return 2;
  return 3;
}

function secSevForFinding(f: EnrichedFinding): string {
  if (f.cvss != null && Number.isFinite(f.cvss)) return f.cvss.toFixed(1);
  const sev = (f.severity || "").toLowerCase();
  if (sev === "critical" || f.priority === "P0") return "9.5";
  if (sev === "high" || f.priority === "P1") return "7.8";
  if (sev === "medium" || f.priority === "P2") return "5.5";
  if (sev === "low") return "3.1";
  return "1.0";
}

function buildBrsDraftForFinding(f: EnrichedFinding, sourceFormat: string): Record<string, unknown> {
  const sevNorm = (f.severity || (f.priority === "P0" ? "critical" : f.priority === "P1" ? "high" : f.priority === "P2" ? "medium" : "low")).toLowerCase();
  const nowIso = new Date().toISOString();
  const dateUtc = nowIso.slice(0, 10);
  const cweVal = f.cwe_id || "CWE-200";
  const summaryText = f.description || `${f.title}${f.cve_id ? ` (${f.cve_id})` : ""}`;
  const cvssObj =
    sevNorm === "critical" || f.priority === "P0"
      ? { AV: "N", AC: "L", PR: "N", UI: "N", S: "C", C: "H", I: "H", A: "N" }
      : sevNorm === "high" || f.priority === "P1"
        ? { AV: "N", AC: "L", PR: "L", UI: "N", S: "U", C: "H", I: "H", A: "N" }
        : sevNorm === "medium" || f.priority === "P2"
          ? { AV: "N", AC: "L", PR: "L", UI: "R", S: "U", C: "L", I: "L", A: "N" }
          : { AV: "N", AC: "H", PR: "L", UI: "R", S: "U", C: "L", I: "N", A: "N" };
  return {
    schema: "xonoxitron.bounty-report-studio.draft.v1",
    source_engine: "boresight/0.7.0",
    offline: true,
    generated_at: nowIso,
    title: f.title,
    vuln_class: f.vuln_class || "OTHER",
    cwe_id: cweVal,
    bounty_report_studio_report: {
      dateUtc,
      programId: "hackerone",
      program: f.target || sourceFormat,
      vector: (f.vuln_class || "").toUpperCase() === "CRYPTO" ? "crypto" : "offsec",
      cwe: cweVal,
      ...(f.cve_id ? { cve: f.cve_id } : {}),
      title: f.title.length >= 10 ? f.title.slice(0, 240) : `Security Finding: ${f.title}`,
      tldr: summaryText,
      businessImpact: `${f.kev ? "CISA KEV actively exploited vulnerability. " : ""}${f.epss != null ? `EPSS ${(f.epss * 100).toFixed(1)}%. ` : ""}${f.title}`,
      steps: f.nuclei_cmd
        ? [
            `Confirm affected asset ${f.target || "target"} is explicitly in-scope.`,
            `Run non-destructive verification: ${f.nuclei_cmd}`,
            "Capture redacted request/response evidence and verify against prior-art.",
          ]
        : [
            `Confirm affected asset ${f.target || "target"} is explicitly in-scope.`,
            `Inspect scanner finding emitted by ${f.scanner || sourceFormat} and capture minimal proof.`,
          ],
      remediationImmediate: f.remediation || "Apply vendor patch and enforce least-privilege controls.",
      remediationArch: "Add automated CI regression checks (SARIF/OWASP WSTG) covering this trust boundary.",
      cvss: cvssObj,
      attest: { scope: true, minimal: true, noPii: true, cleanup: true },
    },
  };
}

function buildFallbackSarif(
  res: EnrichResponse,
  findingsOverride?: EnrichedFinding[],
): Record<string, unknown> {
  const list = findingsOverride ?? res.findings;
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Boresight Scanner Enricher",
            version: "0.7.0",
            semanticVersion: "0.7.0",
            rules: list.map((f, idx) => ({
              id: f.cve_id || f.cwe_id || `BORESIGHT-${idx + 1}`,
              name: f.title,
              shortDescription: { text: f.title },
              properties: {
                "security-severity": secSevForFinding(f),
                precision: "high",
                priority: f.priority,
                kev: Boolean(f.kev),
                epss: f.epss,
                cvss: f.cvss,
              },
            })),
          },
        },
        results: list.map((f, idx) => ({
          ruleId: f.cve_id || f.cwe_id || `BORESIGHT-${idx + 1}`,
          ruleIndex: idx,
          level: f.priority === "P0" || f.priority === "P1" ? "error" : f.priority === "P2" ? "warning" : "note",
          message: {
            text: `${f.title}${f.kev ? " [CISA KEV]" : ""}${f.epss != null ? ` (EPSS ${(f.epss * 100).toFixed(1)}%)` : ""}`,
          },
          locations: f.target
            ? [{ physicalLocation: { artifactLocation: { uri: f.target } } }]
            : [],
          properties: {
            "security-severity": secSevForFinding(f),
            severity: (f.severity || "medium").toLowerCase(),
            priority: f.priority,
            h1_precedents: f.h1_precedents.map((h) => h.id),
            nuclei_cmd: f.nuclei_cmd,
          },
        })),
      },
    ],
  };
}

function buildScopedMarkdown(res: EnrichResponse, list: EnrichedFinding[], isSubset: boolean): string {
  if (!isSubset && res.markdown) return res.markdown;
  const p0 = list.filter((f) => f.priority === "P0" || f.kev).length;
  const p1 = list.filter((f) => f.priority === "P1").length;
  const p2 = list.filter((f) => f.priority === "P2").length;
  const nuc = list.filter((f) => Boolean(f.nuclei_template || f.nuclei_cmd)).length;
  return (
    [
      `# Boresight Enriched Scanner Report (${res.format.toUpperCase()}${isSubset ? ` · Filtered ${list.length}/${res.findings.length}` : ""})`,
      "",
      `- **Findings Exported**: ${list.length} of ${res.findings.length}`,
      `- **P0 KEV**: ${p0} | **P1 High**: ${p1} | **P2 Med**: ${p2} | **Nuclei Ready**: ${nuc}`,
      "",
      ...list.map(
        (f) =>
          `## [${f.priority}] ${f.title}${f.cve_id ? ` (${f.cve_id})` : ""}\n- Target: ${f.target || "n/a"}\n- Severity: ${f.severity || "unknown"}${f.kev ? " · CISA KEV" : ""}${f.epss != null ? ` · EPSS ${(f.epss * 100).toFixed(1)}%` : ""}${f.nuclei_cmd ? `\n- Nuclei: \`${f.nuclei_cmd}\`` : ""}\n`,
      ),
    ].join("\n") + "\n"
  );
}

export default function EnrichPage() {
  const [viewMode, setViewMode] = useState<"single" | "diff">("single");
  const [content, setContent] = useState("");
  const [baselineContent, setBaselineContent] = useState("");
  const [format, setFormat] = useState("auto");
  const [limitPerFinding, setLimitPerFinding] = useState(3);
  const [failOn, setFailOn] = useState("none");
  const [epssThreshold, setEpssThreshold] = useState(50);
  const [failOnNew, setFailOnNew] = useState(false);

  const [filename, setFilename] = useState<string | null>(null);
  const [baselineFilename, setBaselineFilename] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState("");
  const [result, setResult] = useState<EnrichResponse | null>(null);
  const [diffResult, setDiffResult] = useState<EnrichDiffResponse | null>(null);
  const [diffBucket, setDiffBucket] = useState<"ALL" | EnrichDiffBucket>("ALL");

  // Table state
  const [priFilter, setPriFilter] = useState<"ALL" | "P0" | "P1" | "P2" | "P3">("ALL");
  const [kevOnly, setKevOnly] = useState(false);
  const [nucleiOnly, setNucleiOnly] = useState(false);
  const [tableQuery, setTableQuery] = useState("");
  const [sortBy, setSortBy] = useState<SortKey>("priority");
  const [sortAsc, setSortAsc] = useState(true);
  const [exportScope, setExportScope] = useState<"filtered" | "all">("filtered");
  const [expandedIdx, setExpandedIdx] = useState<number | null>(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const baselineInputRef = useRef<HTMLInputElement>(null);

  const loadFile = (file: File, target: "current" | "baseline" = "current") => {
    const reader = new FileReader();
    reader.onload = () => {
      const txt = typeof reader.result === "string" ? reader.result : "";
      if (target === "baseline") {
        setBaselineContent(txt);
        setBaselineFilename(file.name);
      } else {
        setContent(txt);
        setFilename(file.name);
      }
      setError(null);
    };
    reader.onerror = () => {
      setError(`Could not read ${file.name}`);
    };
    reader.readAsText(file);
  };

  const handleEnrich = async (overrideContent?: string, overrideFormat?: string, overrideFile?: string) => {
    const body = (overrideContent ?? content).trim();
    if (!body || loading) return;
    setLoading(true);
    setError(null);
    setStatusNote("Enriching findings locally...");
    try {
      const res = await runEnrich({
        content: body,
        format: overrideFormat ?? format,
        filename: overrideFile ?? filename ?? undefined,
        limit: limitPerFinding,
        fail_on: failOn,
        epss_threshold_pct: epssThreshold,
      });
      setResult(res);
      setExpandedIdx(res.findings.length > 0 ? (res.findings[0].index ?? 0) : null);
      setStatusNote(`Enriched ${res.total_enriched} findings (${res.counts.p0_kev} P0 KEV).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Enrichment request failed");
      setStatusNote("");
    } finally {
      setLoading(false);
    }
  };

  const handleDiff = async () => {
    if (!baselineContent.trim() || !content.trim() || loading) return;
    setLoading(true);
    setError(null);
    setStatusNote("Computing scan-to-scan diff locally...");
    try {
      const res = await runEnrichDiff({
        baseline: baselineContent.trim(),
        current: content.trim(),
        format,
        fail_on: failOn,
        fail_on_new: failOnNew,
        epss_threshold_pct: epssThreshold,
        limit: limitPerFinding,
      });
      setDiffResult(res);
      setStatusNote(
        `Diff complete: ${res.counts.new} new, ${res.counts.escalated} escalated, ${res.counts.fixed} fixed, ${res.counts.persisting} persisting.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Baseline diff failed");
      setStatusNote("");
    } finally {
      setLoading(false);
    }
  };

  const handleLoadSample = () => {
    setViewMode("single");
    setContent(SAMPLE_MULTI_SCANNER_JSONL);
    setFormat("nuclei");
    setFilename("sample-multi-scanner.jsonl");
    setError(null);
    handleEnrich(SAMPLE_MULTI_SCANNER_JSONL, "nuclei", "sample-multi-scanner.jsonl");
  };

  const toggleSort = (key: SortKey) => {
    if (sortBy === key) {
      setSortAsc((v) => !v);
    } else {
      setSortBy(key);
      setSortAsc(key === "priority" || key === "title");
    }
  };

  const ariaSortFor = (key: SortKey): "ascending" | "descending" | "none" => {
    if (sortBy !== key) return "none";
    return sortAsc ? "ascending" : "descending";
  };

  const visibleFindings = useMemo<EnrichedFinding[]>(() => {
    if (!result) return [];
    const q = tableQuery.trim().toLowerCase();
    const list = result.findings.filter((f) => {
      if (priFilter !== "ALL" && f.priority !== priFilter) return false;
      if (kevOnly && !f.kev) return false;
      if (nucleiOnly && !f.nuclei_template && !f.nuclei_cmd) return false;
      if (q) {
        const hay = `${f.title} ${f.target || ""} ${f.cve_id || ""} ${f.cwe_id || ""} ${f.vuln_class || ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      let cmp = 0;
      if (sortBy === "priority") {
        cmp = priRank(a.priority) - priRank(b.priority);
        if (cmp === 0) cmp = (b.epss ?? -1) - (a.epss ?? -1);
      } else if (sortBy === "epss") {
        cmp = (a.epss ?? -1) - (b.epss ?? -1);
      } else if (sortBy === "cvss") {
        cmp = (a.cvss ?? -1) - (b.cvss ?? -1);
      } else if (sortBy === "bounty") {
        cmp = (a.empirical_median_bounty_usd ?? -1) - (b.empirical_median_bounty_usd ?? -1);
      } else if (sortBy === "precedents") {
        cmp = a.h1_precedents.length - b.h1_precedents.length;
      } else {
        cmp = a.title.localeCompare(b.title);
      }
      return sortAsc ? cmp : -cmp;
    });
  }, [result, priFilter, kevOnly, nucleiOnly, tableQuery, sortBy, sortAsc]);

  const visibleDiffItems = useMemo(() => {
    if (!diffResult) return [];
    if (diffBucket === "ALL") return diffResult.items;
    return diffResult.items.filter((it) => it.status === diffBucket);
  }, [diffResult, diffBucket]);

  const exportFindings = useMemo<EnrichedFinding[]>(() => {
    if (!result) return [];
    return exportScope === "filtered" ? visibleFindings : result.findings;
  }, [result, exportScope, visibleFindings]);

  const isFilteredSubset = Boolean(result && exportScope === "filtered" && visibleFindings.length < result.findings.length);

  const handleCopy = async (text: string, key: string) => {
    const ok = await copyText(text);
    if (ok) {
      setCopiedKey(key);
      setStatusNote("Copied to clipboard.");
      window.setTimeout(() => setCopiedKey(null), 1500);
    }
  };

  return (
    <Sheet here="enrich" className={`${p.page} ${p.xl}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / Interactive Scanner Enricher
      </p>
      <h1>Offline Scanner &amp; SBOM Enricher</h1>
      <p className={p.lede}>
        Drop or paste Nuclei JSONL, Burp Suite XML, SARIF 2.1.0, Nmap XML, CycloneDX/SPDX SBOM,
        eBPF Sentinel, or Metamorph output. Enriches locally against CISA KEV, EPSS, Nuclei checks,
        15,316 HackerOne disclosures, MITRE ATT&amp;CK, OWASP remediation, and SigmaHQ detections
        with zero cloud calls.
      </p>

      <span className="srOnly" aria-live="polite">
        {statusNote}
      </span>

      <div className={p.acts}>
        <div className={s.modeTabs} role="tablist" aria-label="Enricher mode">
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === "single"}
            onClick={() => setViewMode("single")}
          >
            Single Scan Enrich
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={viewMode === "diff"}
            onClick={() => setViewMode("diff")}
          >
            Compare vs Baseline (Diff)
          </button>
        </div>
        <button type="button" className={p.primary} onClick={handleLoadSample} disabled={loading}>
          Load Sample Multi-Scanner Payload
        </button>
        <button type="button" onClick={() => fileInputRef.current?.click()}>
          Upload Scanner File (.jsonl / .xml / .sarif / .json)
        </button>
        {(content || baselineContent) && (
          <button
            type="button"
            onClick={() => {
              setContent("");
              setBaselineContent("");
              setFilename(null);
              setBaselineFilename(null);
              setResult(null);
              setDiffResult(null);
              setError(null);
            }}
          >
            Clear
          </button>
        )}
      </div>

      <section className={s.inputPanel}>
        {viewMode === "diff" && (
          <div className={s.diffSlot}>
            <div className={s.diffSlotHead}>
              <strong>Baseline Scan (Previous Snapshot)</strong>
              <button
                type="button"
                className={s.miniBtn}
                onClick={() => baselineInputRef.current?.click()}
              >
                {baselineFilename ? `Loaded: ${baselineFilename}` : "Upload Baseline File"}
              </button>
              <input
                ref={baselineInputRef}
                type="file"
                accept=".jsonl,.json,.xml,.sarif,.txt,.log"
                style={{ display: "none" }}
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) loadFile(file, "baseline");
                }}
              />
            </div>
            <textarea
              className={s.textarea}
              style={{ minHeight: 96 }}
              value={baselineContent}
              onChange={(e) => setBaselineContent(e.target.value)}
              placeholder="Paste previous baseline scan (Nuclei JSONL, SARIF, Burp XML, or prior Boresight enrich JSON)..."
              aria-label="Baseline scan payload"
              spellCheck={false}
            />
          </div>
        )}

        <div
          className={s.dropZone}
          data-active={dragActive ? "" : undefined}
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            const file = e.dataTransfer.files?.[0];
            if (file) loadFile(file, "current");
          }}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".jsonl,.json,.xml,.sarif,.txt,.log"
            style={{ display: "none" }}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) loadFile(file, "current");
            }}
          />
          <strong>
            {filename
              ? `Loaded${viewMode === "diff" ? " (Current)" : ""}: ${filename}`
              : `Drop ${viewMode === "diff" ? "Current " : ""}Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, or SBOM here`}
          </strong>
          <span>Processed 100% locally in memory · Zero external transmission</span>
        </div>

        <textarea
          className={s.textarea}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder="Or paste raw Nuclei JSONL, Burp XML, SARIF 2.1.0 JSON, Nmap XML, or CycloneDX/SPDX SBOM JSON..."
          aria-label="Scanner payload content"
          spellCheck={false}
        />

        {/* Policy Gate + Precedents/Finding + Format Controls */}
        <div className={s.policyRow}>
          <label className={s.policyCtrl}>
            <span>Policy Gate</span>
            <select
              value={failOn}
              onChange={(e) => setFailOn(e.target.value)}
              aria-label="CI Policy Gate threshold"
            >
              {POLICY_GATE_OPTIONS.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>

          <label className={s.policyCtrl}>
            <span>EPSS Threshold (%)</span>
            <input
              type="number"
              min={0}
              max={100}
              step={5}
              value={epssThreshold}
              onChange={(e) => setEpssThreshold(Math.max(0, Math.min(100, Number(e.target.value) || 0)))}
              aria-label="EPSS threshold percentage"
              style={{ width: 76 }}
            />
          </label>

          <label className={s.policyCtrl}>
            <span>Precedents / finding</span>
            <select
              value={limitPerFinding}
              onChange={(e) => setLimitPerFinding(Number(e.target.value))}
              aria-label="Precedents per finding"
            >
              {[1, 2, 3, 5, 8, 10].map((n) => (
                <option key={n} value={n}>
                  {n} {n === 3 ? "(default)" : ""}
                </option>
              ))}
            </select>
          </label>

          {viewMode === "diff" && (
            <label className={s.checkInline}>
              <input
                type="checkbox"
                checked={failOnNew}
                onChange={(e) => setFailOnNew(e.target.checked)}
              />
              <span>Fail only on net-new / escalated</span>
            </label>
          )}
        </div>

        <div className={s.controlsBar}>
          <div className={s.formatGroup} role="group" aria-label="Scanner format">
            {FORMAT_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                aria-pressed={format === opt.id}
                onClick={() => setFormat(opt.id)}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {viewMode === "diff" ? (
            <button
              type="button"
              className={s.runBtn}
              disabled={loading || !content.trim() || !baselineContent.trim()}
              onClick={handleDiff}
            >
              {loading ? "Diffing Scans Locally..." : "Compare vs Baseline →"}
            </button>
          ) : (
            <button
              type="button"
              className={s.runBtn}
              disabled={loading || !content.trim()}
              onClick={() => handleEnrich()}
            >
              {loading ? "Enriching Locally..." : "Enrich & Prioritize Findings →"}
            </button>
          )}
        </div>

        {error && (
          <div className={p.plate} data-hot="" role="alert">
            <p>
              <b>Enrich Error:</b> {error}
            </p>
          </div>
        )}
      </section>

      {loading && (
        <section style={{ marginTop: 24 }}>
          <SkeletonRows rows={6} />
        </section>
      )}

      {/* DIFF RESULTS VIEW */}
      {viewMode === "diff" && diffResult && !loading && (
        <section className={s.resultsWrap} aria-label="Scan Baseline Diff Results">
          <div className={s.policyBanner} data-pass={diffResult.policy_passed ? "true" : "false"} role="status">
            <strong>POLICY GATE: {diffResult.policy_passed ? "PASS" : "FAIL"}</strong>
            <span>
              {diffResult.counts.new} New · {diffResult.counts.escalated} Escalated ·{" "}
              {diffResult.counts.fixed} Fixed · {diffResult.counts.persisting} Persisting
              {!diffResult.policy_passed && diffResult.policy_violations.length > 0
                ? ` · ${diffResult.policy_violations.length} violation(s): ${diffResult.policy_violations.slice(0, 3).join("; ")}`
                : ""}
            </span>
          </div>

          <div className={s.tableBar}>
            <div className={s.priSeg} role="group" aria-label="Filter diff bucket">
              {(
                [
                  ["ALL", `All (${diffResult.items.length})`],
                  ["NEW", `New (${diffResult.counts.new})`],
                  ["ESCALATED", `Escalated (${diffResult.counts.escalated})`],
                  ["FIXED", `Fixed (${diffResult.counts.fixed})`],
                  ["PERSISTING", `Persisting (${diffResult.counts.persisting})`],
                ] as const
              ).map(([bucket, lbl]) => (
                <button
                  key={bucket}
                  type="button"
                  aria-pressed={diffBucket === bucket}
                  onClick={() => setDiffBucket(bucket)}
                >
                  {lbl}
                </button>
              ))}
            </div>

            <div className={s.exportGroup}>
              {diffResult.receipt && <ReceiptChip receipt={diffResult.receipt} />}
              <PinToEngagementBtn
                compact
                kind="enrich"
                title={`Scan Diff: +${diffResult.counts.new} new, ${diffResult.counts.escalated} escalated, -${diffResult.counts.fixed} fixed`}
                receiptId={diffResult.receipt?.receipt_id}
                contentMd={diffResult.markdown || undefined}
                payload={diffResult}
              />
              {diffResult.markdown && (
                <button
                  type="button"
                  className={s.exportBtn}
                  onClick={() => downloadText("boresight-scan-diff.md", diffResult.markdown)}
                >
                  Download Diff .md
                </button>
              )}
              <button
                type="button"
                className={s.exportBtn}
                onClick={() =>
                  downloadText(
                    "boresight-scan-diff.csv",
                    buildEnrichDiffCsv(visibleDiffItems),
                    "text/csv;charset=utf-8",
                  )
                }
              >
                Download Diff .csv
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() => downloadJson("boresight-scan-diff.json", diffResult)}
              >
                Download Diff .json
              </button>
            </div>
          </div>

          <div className={s.tableWrap}>
            <table className={s.table}>
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Priority</th>
                  <th>Finding &amp; Target</th>
                  <th>Identifiers</th>
                  <th>EPSS</th>
                  <th>Delta / Reason</th>
                </tr>
              </thead>
              <tbody>
                {visibleDiffItems.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ textAlign: "center", color: "var(--dim)", padding: 24 }}>
                      No diff items in this bucket.
                    </td>
                  </tr>
                ) : (
                  visibleDiffItems.map((item) => {
                    const tone =
                      item.status === "NEW"
                        ? "kev"
                        : item.status === "ESCALATED"
                          ? "signal"
                          : item.status === "FIXED"
                            ? "local"
                            : undefined;
                    const deltaSummary =
                      item.reason ||
                      [
                        item.previous_priority || item.prev_priority
                          ? `${item.previous_priority || item.prev_priority} -> ${item.finding.priority}`
                          : null,
                        item.previous_severity &&
                        item.finding.severity &&
                        item.previous_severity.toLowerCase() !== item.finding.severity.toLowerCase()
                          ? `sev ${item.previous_severity} -> ${item.finding.severity}`
                          : null,
                        item.previous_kev_active === false && item.finding.kev ? "added to CISA KEV" : null,
                        item.epss_delta != null
                          ? `EPSS ${item.epss_delta >= 0 ? "+" : ""}${(item.epss_delta * 100).toFixed(1)}%`
                          : null,
                      ]
                        .filter(Boolean)
                        .join(" · ") ||
                      "-";
                    return (
                      <tr key={`${item.status}-${item.fingerprint}`} className={s.dataRow}>
                        <td>
                          <span className={p.badge} data-tone={tone}>
                            {item.status}
                          </span>
                        </td>
                        <td className="mono">{item.finding.priority}</td>
                        <td>
                          <div className={s.findingTitle}>{item.finding.title}</div>
                          {item.finding.target && <div className={s.findingTarget}>{item.finding.target}</div>}
                        </td>
                        <td>
                          <div className={s.idStack}>
                            {item.finding.cve_id && <span className={p.badge}>{item.finding.cve_id}</span>}
                            {item.finding.kev && <span className={p.badge} data-tone="kev">KEV</span>}
                          </div>
                        </td>
                        <td className="mono">
                          {item.finding.epss != null ? `${(item.finding.epss * 100).toFixed(1)}%` : "-"}
                        </td>
                        <td className="mono" style={{ color: "var(--dim)", fontSize: "0.75rem" }}>
                          {deltaSummary}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* SINGLE SCAN ENRICH RESULTS */}
      {viewMode === "single" && result && !loading && (
        <section className={s.resultsWrap}>
          {/* Truncation warning banner (> 250 findings) */}
          {result.truncated && (
            <div className={p.plate} data-amber="" role="alert">
              <p>
                <b>Scan Truncated to 250 Findings:</b> Input contained{" "}
                <b>{num(result.raw_input_findings)}</b> findings; Boresight enriched the highest-signal{" "}
                <b>{num(result.total_enriched)}</b> findings. Split large scans or filter by target
                for complete coverage.
              </p>
            </div>
          )}

          {/* Policy Gate PASS/FAIL banner */}
          {failOn !== "none" && (
            <div
              className={s.policyBanner}
              data-pass={result.policy_passed ? "true" : "false"}
              role="status"
            >
              <strong>
                POLICY GATE ({failOn.toUpperCase()}): {result.policy_passed ? "PASS" : "FAIL"}
              </strong>
              <span>
                {result.policy_passed
                  ? "Zero findings violated the configured gate."
                  : `${result.policy_violations.length || 1} policy violation(s): ${result.policy_violations.slice(0, 3).join("; ")}`}
              </span>
            </div>
          )}

          {/* Summary KPI Strip */}
          <div className={s.kpiStrip}>
            <div className={s.kpiCard} data-tone="kev">
              <b>{num(result.counts.p0_kev)}</b>
              <span>P0 KEV</span>
            </div>
            <div className={s.kpiCard} data-tone="signal">
              <b>{num(result.counts.p1_high)}</b>
              <span>P1 High</span>
            </div>
            <div className={s.kpiCard} data-tone="amber">
              <b>{num(result.counts.p2_med)}</b>
              <span>P2 Med</span>
            </div>
            <div className={s.kpiCard} data-tone="local">
              <b>{num(result.counts.nuclei_ready)}</b>
              <span>Nuclei Ready</span>
            </div>
            <div className={s.kpiCard}>
              <b>{num(result.total_enriched)}</b>
              <span>Total ({result.format.toUpperCase()})</span>
            </div>
          </div>

          {/* Export & Filter Bar */}
          <div className={s.tableBar}>
            <div className={s.filterLeft}>
              <div className={s.priSeg} role="group" aria-label="Priority filter">
                {(["ALL", "P0", "P1", "P2", "P3"] as const).map((tier) => (
                  <button
                    key={tier}
                    type="button"
                    aria-pressed={priFilter === tier}
                    onClick={() => setPriFilter(tier)}
                  >
                    {tier}
                  </button>
                ))}
              </div>
              <button
                type="button"
                className={s.filterToggle}
                aria-pressed={kevOnly}
                onClick={() => setKevOnly((v) => !v)}
              >
                KEV Only
              </button>
              <button
                type="button"
                className={s.filterToggle}
                aria-pressed={nucleiOnly}
                onClick={() => setNucleiOnly((v) => !v)}
              >
                Nuclei Ready
              </button>
              <input
                type="search"
                className={s.searchInput}
                value={tableQuery}
                onChange={(e) => setTableQuery(e.target.value)}
                placeholder="Filter CVE, target, CWE, title..."
                aria-label="Filter enriched findings"
              />
            </div>

            <div className={s.exportGroup}>
              {result.receipt && <ReceiptChip receipt={result.receipt} />}
              <div className={s.priSeg} role="group" aria-label="Export scope">
                <button
                  type="button"
                  aria-pressed={exportScope === "filtered"}
                  onClick={() => setExportScope("filtered")}
                  title="Export only currently filtered findings uniformly across MD, CSV, JSON, and SARIF"
                >
                  Filtered ({num(visibleFindings.length)})
                </button>
                <button
                  type="button"
                  aria-pressed={exportScope === "all"}
                  onClick={() => setExportScope("all")}
                  title="Export all enriched findings uniformly across MD, CSV, JSON, and SARIF"
                >
                  All ({num(result.findings.length)})
                </button>
              </div>
              <PinToEngagementBtn
                compact
                kind="enrich"
                title={`Enrich (${result.format.toUpperCase()}): ${result.total_enriched} findings (${result.counts.p0_kev} KEV)`}
                receiptId={result.receipt?.receipt_id}
                contentMd={buildScopedMarkdown(result, exportFindings, isFilteredSubset)}
                payload={
                  isFilteredSubset
                    ? { ...result, findings: exportFindings, total_enriched: exportFindings.length }
                    : result
                }
              />
              <button
                type="button"
                className={s.exportBtn}
                onClick={() =>
                  handleCopy(buildScopedMarkdown(result, exportFindings, isFilteredSubset), "md")
                }
              >
                {copiedKey === "md" ? "Copied .md" : "Copy .md"}
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() =>
                  downloadText(
                    "boresight-enriched-findings.md",
                    buildScopedMarkdown(result, exportFindings, isFilteredSubset),
                  )
                }
              >
                Download .md
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() =>
                  downloadText(
                    "boresight-enriched-findings.csv",
                    buildEnrichCsv(exportFindings),
                    "text/csv;charset=utf-8",
                  )
                }
              >
                Download .csv
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() =>
                  downloadJson(
                    "boresight-enriched-findings.json",
                    isFilteredSubset
                      ? { ...result, findings: exportFindings, total_enriched: exportFindings.length }
                      : result,
                  )
                }
              >
                Download .json
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() =>
                  downloadJson(
                    "boresight-enriched-findings.sarif",
                    !isFilteredSubset && result.sarif
                      ? result.sarif
                      : buildFallbackSarif(result, exportFindings),
                  )
                }
              >
                Download .sarif
              </button>
            </div>
          </div>

          {/* Sortable Enriched Findings Table with aria-sort & Est. Median Bounty */}
          <div className={s.tableWrap}>
            <table className={s.table}>
              <thead>
                <tr>
                  <th aria-sort={ariaSortFor("priority")}>
                    <button type="button" onClick={() => toggleSort("priority")}>
                      Priority {sortBy === "priority" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th aria-sort={ariaSortFor("title")}>
                    <button type="button" onClick={() => toggleSort("title")}>
                      Finding &amp; Target {sortBy === "title" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th>Identifiers</th>
                  <th aria-sort={ariaSortFor("epss")}>
                    <button type="button" onClick={() => toggleSort("epss")}>
                      EPSS {sortBy === "epss" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th aria-sort={ariaSortFor("cvss")}>
                    <button type="button" onClick={() => toggleSort("cvss")}>
                      CVSS {sortBy === "cvss" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th aria-sort={ariaSortFor("bounty")}>
                    <button type="button" onClick={() => toggleSort("bounty")}>
                      Est. Median Bounty {sortBy === "bounty" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th aria-sort={ariaSortFor("precedents")}>
                    <button type="button" onClick={() => toggleSort("precedents")}>
                      H1 Precedents {sortBy === "precedents" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {visibleFindings.length === 0 ? (
                  <tr>
                    <td colSpan={8} style={{ textAlign: "center", color: "var(--dim)", padding: 24 }}>
                      No findings match the current table filters.
                    </td>
                  </tr>
                ) : (
                  visibleFindings.map((f, idx) => {
                    const rowKey = f.index ?? idx;
                    const isOpen = expandedIdx === rowKey;
                    const priTone =
                      f.priority === "P0"
                        ? "kev"
                        : f.priority === "P1"
                          ? "signal"
                          : f.priority === "P2"
                            ? "amber"
                            : undefined;

                    return (
                      <Fragment key={`${rowKey}-${f.title}`}>
                        <tr
                          className={s.dataRow}
                          data-open={isOpen ? "" : undefined}
                          onClick={() => setExpandedIdx(isOpen ? null : rowKey)}
                        >
                          <td>
                            <span className={p.badge} data-tone={priTone}>
                              {f.priority}
                            </span>
                            {f.kev && (
                              <span
                                className={p.badge}
                                data-tone="kev"
                                style={{ marginLeft: 5 }}
                              >
                                KEV
                              </span>
                            )}
                          </td>
                          <td>
                            <div className={s.findingTitle}>{f.title}</div>
                            {f.target && <div className={s.findingTarget}>{f.target}</div>}
                          </td>
                          <td>
                            <div className={s.idStack}>
                              {f.cve_id && (
                                <Link
                                  to={`/cve/${encodeURIComponent(f.cve_id)}`}
                                  onClick={(e) => e.stopPropagation()}
                                  className={p.badge}
                                  data-tone={f.kev ? "kev" : "signal"}
                                  style={{ textDecoration: "none" }}
                                >
                                  {f.cve_id}
                                </Link>
                              )}
                              {f.cwe_id && <span className={p.badge}>{f.cwe_id}</span>}
                              {f.vuln_class && <span className={p.badge}>{f.vuln_class}</span>}
                              {(f.nuclei_template || f.nuclei_cmd) && (
                                <span className={p.badge} data-tone="local">
                                  Nuclei
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="mono">
                            {f.epss != null ? `${(f.epss * 100).toFixed(1)}%` : "-"}
                          </td>
                          <td className="mono">{f.cvss != null ? f.cvss.toFixed(1) : "-"}</td>
                          <td className="mono" style={{ color: f.empirical_median_bounty_usd ? "var(--signal)" : "var(--dim)" }}>
                            {money(f.empirical_median_bounty_usd) || "-"}
                          </td>
                          <td className="mono">{num(f.h1_precedents.length)}</td>
                          <td>
                            <button
                              type="button"
                              className={s.expandBtn}
                              aria-expanded={isOpen}
                              onClick={(e) => {
                                e.stopPropagation();
                                setExpandedIdx(isOpen ? null : rowKey);
                              }}
                            >
                              {isOpen ? "Hide" : "Inspect"}
                            </button>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className={s.drawerRow}>
                            <td colSpan={8}>
                              <div className={s.drawerGrid}>
                                <div className={s.drawerCol}>
                                  <div className={s.drawerBlock}>
                                    <div className={s.blockHead}>
                                      <h4>Advisory Context</h4>
                                      <button
                                        type="button"
                                        className={s.miniBtn}
                                        onClick={() =>
                                          downloadJson(
                                            `boresight-brs-draft-${(f.cve_id || f.cwe_id || `finding-${rowKey}`).toLowerCase().replace(/[^a-z0-9-]+/g, "-")}.json`,
                                            buildBrsDraftForFinding(f, result.format),
                                          )
                                        }
                                      >
                                        Export BRS Draft
                                      </button>
                                    </div>
                                    {f.description ? (
                                      <p>{f.description}</p>
                                    ) : (
                                      <p className={s.muted}>Export a schema-validated Bounty Report Studio draft JSON directly for this finding.</p>
                                    )}
                                  </div>

                                  {f.nuclei_cmd && (
                                    <div className={s.drawerBlock}>
                                      <div className={s.blockHead}>
                                        <h4>Nuclei Verification Command</h4>
                                        <button
                                          type="button"
                                          className={s.miniBtn}
                                          onClick={() => handleCopy(f.nuclei_cmd!, `nuc-${rowKey}`)}
                                        >
                                          {copiedKey === `nuc-${rowKey}` ? "Copied" : "Copy"}
                                        </button>
                                      </div>
                                      <pre className={s.cmdBox}>{f.nuclei_cmd}</pre>
                                    </div>
                                  )}

                                  {f.remediation && (
                                    <div className={s.drawerBlock}>
                                      <h4>Remediation Guidance</h4>
                                      <p>{f.remediation}</p>
                                    </div>
                                  )}

                                  {f.osv_advisories && f.osv_advisories.length > 0 && (
                                    <div className={s.drawerBlock}>
                                      <h4>OSV Semver Package Advisories ({f.osv_advisories.length})</h4>
                                      <ul className={s.refList}>
                                        {f.osv_advisories.slice(0, 6).map((adv) => (
                                          <li key={adv.id}>
                                            <strong>{adv.id}</strong>
                                            {adv.package ? ` (${adv.ecosystem ? `${adv.ecosystem}:` : ""}${adv.package})` : ""}
                                            {adv.summary ? ` - ${adv.summary}` : ""}
                                            <small>
                                              {[
                                                adv.severity ? adv.severity.toUpperCase() : null,
                                                adv.cvss != null ? `CVSS ${adv.cvss.toFixed(1)}` : null,
                                                adv.aliases?.length ? adv.aliases.slice(0, 3).join(", ") : null,
                                                adv.fixed_versions?.length ? `Fixed: ${adv.fixed_versions.join(", ")}` : null,
                                              ]
                                                .filter(Boolean)
                                                .join(" · ")}
                                            </small>
                                          </li>
                                        ))}
                                      </ul>
                                    </div>
                                  )}

                                  {f.bypasses && f.bypasses.length > 0 && (
                                    <div className={s.drawerBlock}>
                                      <h4>Disclosed Protection Bypasses ({f.bypasses.length})</h4>
                                      <ul className={s.refList}>
                                        {f.bypasses.slice(0, 5).map((bp) => (
                                          <li key={bp.id}>
                                            <Link to={`/report/${bp.id}`}>
                                              #{bp.id} {bp.title}
                                            </Link>
                                            <small>
                                              {[
                                                bp.program,
                                                bp.got_past?.length ? `Bypassed: ${bp.got_past.join(", ")}` : null,
                                              ]
                                                .filter(Boolean)
                                                .join(" · ")}
                                            </small>
                                          </li>
                                        ))}
                                      </ul>
                                    </div>
                                  )}

                                  <div className={s.drawerBlock}>
                                    <h4>Comparable HackerOne Precedents ({f.h1_precedents.length})</h4>
                                    {f.h1_precedents.length === 0 ? (
                                      <p className={s.muted}>No direct HackerOne precedents matched.</p>
                                    ) : (
                                      <ul className={s.refList}>
                                        {f.h1_precedents.slice(0, 5).map((h) => (
                                          <li key={h.id}>
                                            <Link to={`/report/${h.id}`}>
                                              #{h.id} {h.title}
                                            </Link>
                                            <small>
                                              {[
                                                h.program,
                                                h.severity,
                                                money(h.bounty),
                                                typeof h.similarity === "number"
                                                  ? `${(h.similarity * 100).toFixed(0)}% match`
                                                  : null,
                                              ]
                                                .filter(Boolean)
                                                .join(" · ")}
                                            </small>
                                          </li>
                                        ))}
                                      </ul>
                                    )}
                                  </div>
                                </div>

                                <div className={s.drawerCol}>
                                  <div className={s.drawerBlock}>
                                    <h4>MITRE ATT&amp;CK &amp; CAPEC ({f.attack_techniques.length + (f.capec_refs?.length ?? 0)})</h4>
                                    {f.attack_techniques.length === 0 && !(f.capec_refs?.length) ? (
                                      <p className={s.muted}>No ATT&amp;CK or CAPEC links mapped.</p>
                                    ) : (
                                      <ul className={s.refList}>
                                        {[...f.attack_techniques, ...(f.capec_refs || [])].slice(0, 6).map((item, k) => (
                                          <li key={k}>
                                            <Link
                                              to={
                                                item.topic
                                                  ? `/payloads/${encodeURIComponent(item.topic)}${item.source ? `?source=${encodeURIComponent(item.source)}` : ""}`
                                                  : "/payloads?source=MITRE-ATTACK"
                                              }
                                            >
                                              {item.title}
                                            </Link>
                                            {item.source && <small>{item.source}</small>}
                                          </li>
                                        ))}
                                      </ul>
                                    )}
                                  </div>

                                  <div className={s.drawerBlock}>
                                    <h4>OWASP Fixes &amp; Testing ({f.owasp_refs.length})</h4>
                                    {f.owasp_refs.length === 0 ? (
                                      <p className={s.muted}>No OWASP reference matched.</p>
                                    ) : (
                                      <ul className={s.refList}>
                                        {f.owasp_refs.slice(0, 5).map((item, k) => (
                                          <li key={k}>
                                            <Link
                                              to={
                                                item.topic
                                                  ? `/payloads/${encodeURIComponent(item.topic)}${item.source ? `?source=${encodeURIComponent(item.source)}` : ""}`
                                                  : "/payloads?source=OWASP-CheatSheets"
                                              }
                                            >
                                              {item.title}
                                            </Link>
                                            {item.source && <small>{item.source}</small>}
                                          </li>
                                        ))}
                                      </ul>
                                    )}
                                  </div>

                                  <div className={s.drawerBlock}>
                                    <h4>SigmaHQ Detection Rules ({f.sigma_rules.length})</h4>
                                    {f.sigma_rules.length === 0 ? (
                                      <p className={s.muted}>No SigmaHQ rule matched.</p>
                                    ) : (
                                      <ul className={s.refList}>
                                        {f.sigma_rules.slice(0, 5).map((item, k) => (
                                          <li key={k}>
                                            <Link
                                              to={
                                                item.topic
                                                  ? `/payloads/${encodeURIComponent(item.topic)}?source=SigmaHQ`
                                                  : "/payloads?source=SigmaHQ"
                                              }
                                            >
                                              {item.title}
                                            </Link>
                                            <small>{item.source || "SigmaHQ"}</small>
                                          </li>
                                        ))}
                                      </ul>
                                    )}
                                  </div>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </Sheet>
  );
}
