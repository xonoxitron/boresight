import { Fragment, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import Sheet from "@/components/Sheet";
import ReceiptChip from "@/components/ReceiptChip";
import { SkeletonRows } from "@/components/Skeleton";
import { runEnrich } from "@/lib/api";
import { copyText, downloadJson, downloadText } from "@/lib/export";
import { money, num } from "@/lib/format";
import type { EnrichResponse, EnrichedFinding } from "@/lib/types";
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
] as const;

type SortKey = "priority" | "epss" | "cvss" | "precedents" | "title";

function priRank(pri: string): number {
  if (pri === "P0") return 0;
  if (pri === "P1") return 1;
  if (pri === "P2") return 2;
  return 3;
}

function buildFallbackSarif(res: EnrichResponse): Record<string, unknown> {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Boresight Scanner Enricher",
            version: "0.3.0",
            rules: res.findings.map((f, idx) => ({
              id: f.cve_id || f.cwe_id || `BORESIGHT-${idx + 1}`,
              name: f.title,
              shortDescription: { text: f.title },
              properties: {
                priority: f.priority,
                kev: Boolean(f.kev),
                epss: f.epss,
                cvss: f.cvss,
              },
            })),
          },
        },
        results: res.findings.map((f, idx) => ({
          ruleId: f.cve_id || f.cwe_id || `BORESIGHT-${idx + 1}`,
          level: f.priority === "P0" || f.priority === "P1" ? "error" : f.priority === "P2" ? "warning" : "note",
          message: {
            text: `${f.title}${f.kev ? " [CISA KEV]" : ""}${f.epss != null ? ` (EPSS ${(f.epss * 100).toFixed(1)}%)` : ""}`,
          },
          locations: f.target
            ? [{ physicalLocation: { artifactLocation: { uri: f.target } } }]
            : [],
          properties: {
            priority: f.priority,
            h1_precedents: f.h1_precedents.map((h) => h.id),
            nuclei_cmd: f.nuclei_cmd,
          },
        })),
      },
    ],
  };
}

export default function EnrichPage() {
  const [content, setContent] = useState("");
  const [format, setFormat] = useState("auto");
  const [filename, setFilename] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EnrichResponse | null>(null);

  // Table state
  const [priFilter, setPriFilter] = useState<"ALL" | "P0" | "P1" | "P2" | "P3">("ALL");
  const [kevOnly, setKevOnly] = useState(false);
  const [nucleiOnly, setNucleiOnly] = useState(false);
  const [tableQuery, setTableQuery] = useState("");
  const [sortBy, setSortBy] = useState<SortKey>("priority");
  const [sortAsc, setSortAsc] = useState(true);
  const [expandedIdx, setExpandedIdx] = useState<number | null>(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const loadFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const txt = typeof reader.result === "string" ? reader.result : "";
      setContent(txt);
      setFilename(file.name);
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
    try {
      const res = await runEnrich({
        content: body,
        format: overrideFormat ?? format,
        filename: overrideFile ?? filename ?? undefined,
        limit: 100,
      });
      setResult(res);
      setExpandedIdx(res.findings.length > 0 ? (res.findings[0].index ?? 0) : null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Enrichment request failed");
    } finally {
      setLoading(false);
    }
  };

  const handleLoadSample = () => {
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
      } else if (sortBy === "precedents") {
        cmp = a.h1_precedents.length - b.h1_precedents.length;
      } else {
        cmp = a.title.localeCompare(b.title);
      }
      return sortAsc ? cmp : -cmp;
    });
  }, [result, priFilter, kevOnly, nucleiOnly, tableQuery, sortBy, sortAsc]);

  const handleCopy = async (text: string, key: string) => {
    const ok = await copyText(text);
    if (ok) {
      setCopiedKey(key);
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
        Drop or paste Nuclei JSONL, Burp Suite XML, SARIF 2.1.0, Nmap XML, or CycloneDX/SPDX SBOM
        output. Enriches every finding locally against CISA KEV, EPSS, Nuclei checks, 15,316
        HackerOne disclosures, MITRE ATT&amp;CK, OWASP remediation, and SigmaHQ detections with zero
        cloud calls.
      </p>

      <div className={p.acts}>
        <button type="button" className={p.primary} onClick={handleLoadSample} disabled={loading}>
          Load Sample Multi-Scanner Payload
        </button>
        <button type="button" onClick={() => fileInputRef.current?.click()}>
          Upload Scanner File (.jsonl / .xml / .sarif / .json)
        </button>
        {content && (
          <button
            type="button"
            onClick={() => {
              setContent("");
              setFilename(null);
              setResult(null);
              setError(null);
            }}
          >
            Clear
          </button>
        )}
      </div>

      <section className={s.inputPanel}>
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
            if (file) loadFile(file);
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
          aria-label="Drop scanner file or click to browse"
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".jsonl,.json,.xml,.sarif,.txt,.log"
            style={{ display: "none" }}
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) loadFile(file);
            }}
          />
          <strong>
            {filename ? `Loaded: ${filename}` : "Drop Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, or SBOM here"}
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

          <button
            type="button"
            className={s.runBtn}
            disabled={loading || !content.trim()}
            onClick={() => handleEnrich()}
          >
            {loading ? "Enriching Locally..." : "Enrich & Prioritize Findings →"}
          </button>
        </div>

        {error && (
          <div className={p.plate} data-hot="">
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

      {result && !loading && (
        <section className={s.resultsWrap}>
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
              <button
                type="button"
                className={s.exportBtn}
                onClick={() => handleCopy(result.markdown, "md")}
              >
                {copiedKey === "md" ? "Copied .md" : "Copy .md"}
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() => downloadText("boresight-enriched-findings.md", result.markdown)}
              >
                Download .md
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() => downloadJson("boresight-enriched-findings.json", result)}
              >
                Download .json
              </button>
              <button
                type="button"
                className={s.exportBtn}
                onClick={() =>
                  downloadJson(
                    "boresight-enriched-findings.sarif",
                    result.sarif || buildFallbackSarif(result),
                  )
                }
              >
                Download .sarif
              </button>
            </div>
          </div>

          {/* Sortable Enriched Findings Table */}
          <div className={s.tableWrap}>
            <table className={s.table}>
              <thead>
                <tr>
                  <th>
                    <button type="button" onClick={() => toggleSort("priority")}>
                      Priority {sortBy === "priority" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th>
                    <button type="button" onClick={() => toggleSort("title")}>
                      Finding &amp; Target {sortBy === "title" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th>Identifiers</th>
                  <th>
                    <button type="button" onClick={() => toggleSort("epss")}>
                      EPSS {sortBy === "epss" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th>
                    <button type="button" onClick={() => toggleSort("cvss")}>
                      CVSS {sortBy === "cvss" ? (sortAsc ? "↑" : "↓") : ""}
                    </button>
                  </th>
                  <th>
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
                    <td colSpan={7} style={{ textAlign: "center", color: "var(--dim)", padding: 24 }}>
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
                            <td colSpan={7}>
                              <div className={s.drawerGrid}>
                                <div className={s.drawerCol}>
                                  {f.description && (
                                    <div className={s.drawerBlock}>
                                      <h4>Advisory Context</h4>
                                      <p>{f.description}</p>
                                    </div>
                                  )}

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
