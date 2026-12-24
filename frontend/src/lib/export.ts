import { money, num } from "./format";
import type {
  AgentMessageRecord,
  AgentSessionSummary,
  CustomDoc,
  CveDetail,
  DeckSelection,
  EnrichDiffItem,
  EnrichedFinding,
  ReceiptRecord,
  ReportDetail,
  ReportListItem,
  SemanticCluster,
  SemanticHit,
  SemanticMapPoint,
  SemanticNeighborNode,
  TriageResponse,
  TriageTemplate,
} from "./types";

/** Copy arbitrary text to the clipboard with an offline execCommand fallback. */
export async function copyText(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to legacy textarea copy */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

/** Trigger a client-side offline file download using Blob URLs. */
export function downloadText(filename: string, content: string, mime = "text/markdown;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadJson(filename: string, data: unknown) {
  downloadText(filename, JSON.stringify(data, null, 2) + "\n", "application/json;charset=utf-8");
}

/** RFC 4180 CSV encoder with formula-injection hardening for spreadsheet safety. */
export function csvEscapeCell(val: unknown): string {
  if (val === null || val === undefined) return "";
  let s = String(val);
  // Neutralize spreadsheet formula triggers (=, +, -, @, tab, cr) safely when prefixed
  if (/^[=+\-@\t\r]/.test(s)) {
    s = "'" + s;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function toCsv(headers: string[], rows: unknown[][]): string {
  const head = headers.map(csvEscapeCell).join(",");
  const body = rows.map((row) => row.map(csvEscapeCell).join(","));
  return [head, ...body].join("\r\n") + "\r\n";
}

export function downloadCsv(filename: string, headers: string[], rows: unknown[][]) {
  downloadText(filename, toCsv(headers, rows), "text/csv;charset=utf-8");
}

export function buildEnrichCsv(findings: EnrichedFinding[]): string {
  const headers = [
    "Priority",
    "KEV",
    "Title",
    "Target",
    "Severity",
    "CVE",
    "CWE",
    "Class",
    "EPSS_Pct",
    "CVSS",
    "Est_Median_Bounty_USD",
    "H1_Precedents",
    "Nuclei_Command",
  ];
  const rows = findings.map((f) => [
    f.priority,
    f.kev ? "YES" : "NO",
    f.title,
    f.target || "",
    f.severity || "",
    f.cve_id || "",
    f.cwe_id || "",
    f.vuln_class || "",
    f.epss != null ? (f.epss * 100).toFixed(2) : "",
    f.cvss != null ? f.cvss.toFixed(1) : "",
    f.empirical_median_bounty_usd != null ? Math.round(f.empirical_median_bounty_usd) : "",
    f.h1_precedents.length,
    f.nuclei_cmd || "",
  ]);
  return toCsv(headers, rows);
}

export function buildEnrichDiffCsv(items: EnrichDiffItem[]): string {
  const headers = [
    "Status",
    "Priority",
    "Previous_Priority",
    "KEV",
    "Title",
    "Target",
    "Severity",
    "Previous_Severity",
    "CVE",
    "EPSS_Pct",
    "EPSS_Delta_Pct",
    "Delta_Reason",
    "Fingerprint",
  ];
  const rows = items.map((it) => [
    it.status,
    it.finding.priority,
    it.previous_priority || it.prev_priority || "",
    it.finding.kev ? "YES" : "NO",
    it.finding.title,
    it.finding.target || "",
    it.finding.severity || "",
    it.previous_severity || "",
    it.finding.cve_id || "",
    it.finding.epss != null ? (it.finding.epss * 100).toFixed(2) : "",
    it.epss_delta != null ? (it.epss_delta * 100).toFixed(2) : "",
    it.reason || "",
    it.fingerprint,
  ]);
  return toCsv(headers, rows);
}

export function buildSemanticHitsCsv(hits: SemanticHit[]): string {
  const headers = [
    "Kind",
    "ID",
    "Title",
    "Source",
    "Program",
    "Weakness",
    "Severity",
    "Bounty_USD",
    "Semantic_Score",
    "RRF_Score",
    "Score",
  ];
  const rows = hits.map((h) => [
    h.kind,
    h.report_id ?? h.slug ?? h.id,
    h.title,
    h.source || "",
    h.program || "",
    h.weakness || "",
    h.severity || "",
    h.bounty ?? "",
    typeof h.semantic_score === "number" ? h.semantic_score.toFixed(4) : "",
    typeof h.rrf_score === "number" ? h.rrf_score.toFixed(5) : "",
    Number.isFinite(h.score) ? h.score.toFixed(4) : "",
  ]);
  return toCsv(headers, rows);
}

export function buildReportsCsv(reports: ReportListItem[]): string {
  const headers = [
    "ID",
    "Title",
    "Program",
    "Severity",
    "Weakness",
    "CWE",
    "CVSS",
    "Bounty_USD",
    "Votes",
    "Status",
    "Disclosed_At",
  ];
  const rows = reports.map((r) => [
    r.id,
    r.title,
    r.program_name || r.program || "",
    r.severity || "",
    r.weakness || r.weakness_guess || "",
    r.cwe_id || "",
    r.cvss_score != null ? r.cvss_score.toFixed(1) : "",
    r.bounty ?? "",
    r.votes ?? 0,
    r.substate || "",
    r.disclosed_at || "",
  ]);
  return toCsv(headers, rows);
}

export function buildNotesCsv(docs: CustomDoc[]): string {
  const headers = ["Slug", "Title", "Program", "Class", "Severity", "Tags", "Updated_At", "Content"];
  const rows = docs.map((d) => [
    d.slug,
    d.title,
    d.program || "",
    d.vuln_class || "",
    d.severity || "",
    d.tags.join("; "),
    d.updated_at || d.created_at || "",
    d.content,
  ]);
  return toCsv(headers, rows);
}

export function buildNotesBundleMarkdown(docs: CustomDoc[]): string {
  const lines: string[] = [
    "# Boresight Private Research Notes Export",
    "",
    `- **Total Notes**: ${docs.length}`,
    `- **Exported**: ${new Date().toISOString()}`,
    "",
  ];
  for (const d of docs) {
    lines.push(`---`, "", `## ${d.title} (\`${d.slug}\`)`, "");
    const meta: string[] = [];
    if (d.program) meta.push(`Program: ${d.program}`);
    if (d.vuln_class) meta.push(`Class: ${d.vuln_class}`);
    if (d.severity) meta.push(`Severity: ${d.severity}`);
    if (d.tags.length) meta.push(`Tags: ${d.tags.join(", ")}`);
    if (meta.length) lines.push(`*${meta.join(" · ")}*`, "");
    lines.push(d.content.trim(), "");
  }
  return lines.join("\n") + "\n";
}

export function buildLassoMarkdown(points: SemanticMapPoint[]): string {
  const reports = points.filter((pt) => pt.kind === 0);
  const lateral = points.filter((pt) => pt.kind === 1);
  const kevs = points.filter((pt) => pt.kind === 2);
  const totalBounty = reports.reduce((acc, pt) => acc + (pt.bounty || 0), 0);
  const byClass = new Map<string, number>();
  for (const pt of points) {
    byClass.set(pt.clsId, (byClass.get(pt.clsId) || 0) + 1);
  }
  const topClasses = [...byClass.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  const lines: string[] = [
    "# Boresight Semantic Atlas Lasso Selection",
    "",
    `- **Selected Points**: ${num(points.length)} (${num(reports.length)} H1 reports, ${num(lateral.length)} lateral refs, ${num(kevs.length)} CISA KEV CVEs)`,
    `- **Combined Disclosed Bounties**: ${money(totalBounty) || "$0"}`,
    "",
    "## Class Breakdown",
    "",
    ...topClasses.map(([cid, cnt]) => `- **${cid}**: ${num(cnt)}`),
    "",
  ];
  if (kevs.length > 0) {
    lines.push("## Selected CISA KEV CVEs", "");
    kevs.slice(0, 20).forEach((k) => lines.push(`- **${k.id}**: ${k.title}`));
    lines.push("");
  }
  if (reports.length > 0) {
    lines.push("## Top Selected Disclosed Reports", "");
    const sorted = [...reports].sort((a, b) => (b.bounty || 0) - (a.bounty || 0) || b.votes - a.votes);
    sorted.slice(0, 25).forEach((r) => {
      lines.push(
        `- **#${r.id}** (${r.prog || "H1"} · ${r.clsId}${r.bounty ? ` · ${money(r.bounty)}` : ""}): ${r.title}`,
      );
    });
    lines.push("");
  }
  lines.push("---", "*Exported locally from Boresight Semantic Vector Atlas (100% offline).*");
  return lines.join("\n") + "\n";
}

export function safeSlug(raw: string): string {
  return (raw || "boresight")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64) || "boresight";
}

export function buildReportMarkdown(report: ReportDetail): string {
  const lines: string[] = [];
  lines.push(`# Report #${report.id}: ${report.title}`);
  lines.push("");
  const meta: string[] = [];
  if (report.program_name || report.program) meta.push(`- **Program**: ${report.program_name || report.program}`);
  if (report.severity) meta.push(`- **Severity**: ${report.severity}`);
  if (report.bounty) meta.push(`- **Bounty**: ${money(report.bounty)}`);
  if (report.weakness || report.weakness_guess) meta.push(`- **Weakness**: ${report.weakness || report.weakness_guess}`);
  if (report.cwe_id) meta.push(`- **CWE**: ${report.cwe_id}`);
  if (report.cvss_score != null) {
    meta.push(`- **CVSS**: ${report.cvss_score}${report.cvss_vector ? ` (${report.cvss_vector})` : ""}`);
  }
  if (report.substate) meta.push(`- **State**: ${report.substate}`);
  if (report.disclosed_at) meta.push(`- **Disclosed**: ${report.disclosed_at}`);
  if (report.reporter) meta.push(`- **Reporter**: @${report.reporter}`);
  if (report.asset) meta.push(`- **Asset**: ${report.asset}${report.asset_type ? ` (${report.asset_type})` : ""}`);
  if (report.defence_tags?.length) meta.push(`- **Defence Tags**: ${report.defence_tags.join(", ")}`);
  lines.push(...meta);

  if (report.summary) {
    lines.push("", "## Summary", "", report.summary.trim());
  }
  if (report.body) {
    lines.push("", "## Disclosure Write-up", "", report.body.trim());
  }
  if (report.requests_seen && report.requests_seen.length > 0) {
    lines.push("", "## HTTP Requests Observed", "", "```http", ...report.requests_seen, "```");
  }
  lines.push("", "---", "*Exported locally from Boresight (100% offline).*");
  return lines.join("\n") + "\n";
}

export function buildSessionMarkdown(
  session: AgentSessionSummary | null,
  messages: AgentMessageRecord[],
  receipts: ReceiptRecord[],
  chainValid: boolean,
): string {
  const lines: string[] = [];
  lines.push(`# Boresight Analyst Session${session?.title ? `: ${session.title}` : ""}`);
  lines.push("");
  if (session) {
    lines.push(`- **Session ID**: \`${session.id}\``);
    lines.push(`- **Mode**: ${session.mode}`);
    if (session.program) lines.push(`- **Program Scope**: ${session.program}`);
    if (session.model_id) lines.push(`- **Model**: ${session.model_id}`);
    lines.push(`- **Created**: ${session.created_at}`);
    lines.push(`- **Receipt Chain Valid**: ${chainValid ? "YES" : "NO"} (${receipts.length} receipts)`);
  }
  lines.push("");
  for (const m of messages) {
    lines.push(`## ${m.role === "user" ? "Operator" : "Boresight Analyst"}`);
    if (m.tok_per_sec) {
      lines.push(`*Telemetry: ${m.tok_per_sec.toFixed(1)} tok/s${m.latency_ms ? ` · ${m.latency_ms}ms` : ""}*`);
    }
    lines.push("");
    if (m.steps && m.steps.length > 0) {
      lines.push("### Tool Trace");
      for (const st of m.steps) {
        lines.push(`- \`${st.tool}(${JSON.stringify(st.arguments)})\` [${st.status}${st.duration_ms != null ? ` · ${st.duration_ms}ms` : ""}]${st.receipt ? ` (HMAC \`${st.receipt.receipt_hmac.slice(0, 16)}...\`)` : ""}`);
      }
      lines.push("");
    }
    lines.push(m.content || "");
    lines.push("");
  }
  if (receipts.length > 0) {
    lines.push("## Cryptographic HMAC-SHA256 Receipt Chain", "");
    lines.push("| Receipt ID | Tool | Duration (ms) | Receipt HMAC | Prev HMAC |");
    lines.push("| :--- | :--- | ---: | :--- | :--- |");
    for (const r of receipts) {
      lines.push(
        `| \`${r.receipt_id}\` | \`${r.tool_name}\` | ${r.duration_ms ?? 0} | \`${r.receipt_hmac}\` | \`${r.prev_receipt_hmac || "GENESIS"}\` |`,
      );
    }
  }
  lines.push("", "---", "*Exported locally from Boresight Analyst Workbench (100% offline).*");
  return lines.join("\n") + "\n";
}

/** Convert canonical Markdown triage draft into Jira Wiki Markup for direct paste into Jira tickets. */
export function markdownToJiraWiki(md: string): string {
  const out: string[] = [];
  let inCode = false;
  for (const rawLine of md.split("\n")) {
    const line = rawLine.replace(/\r$/, "");
    if (/^```/.test(line)) {
      if (!inCode) {
        const lang = line.slice(3).trim();
        out.push(lang ? `{code:${lang}}` : "{code}");
        inCode = true;
      } else {
        out.push("{code}");
        inCode = false;
      }
      continue;
    }
    if (inCode) {
      out.push(line);
      continue;
    }
    // Skip GFM table separator rows
    if (/^\|\s*:?---/.test(line)) continue;
    if (/^\|.*\|$/.test(line.trim())) {
      const cells = line
        .trim()
        .slice(1, -1)
        .split("|")
        .map((c) => c.trim().replace(/\*\*(.+?)\*\*/g, "*$1*").replace(/`([^`]+)`/g, "{{$1}}"));
      out.push(`| ${cells.join(" | ")} |`);
      continue;
    }
    let converted = line
      .replace(/\*\*(.+?)\*\*/g, "*$1*")
      .replace(/`([^`]+)`/g, "{{$1}}")
      .replace(/\[([^\]]+)\]\(([^)]+)\)/g, "[$1|$2]");
    const heading = converted.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      out.push(`h${heading[1].length}. ${heading[2]}`);
      continue;
    }
    if (/^\s*-\s+\[[ xX]\]\s+/.test(converted)) {
      converted = converted.replace(/^\s*-\s+\[[ xX]\]\s+/, "* ");
    } else if (/^\s*-\s+/.test(converted)) {
      converted = converted.replace(/^\s*-\s+/, "* ");
    } else if (/^\s*\d+\.\s+/.test(converted)) {
      converted = converted.replace(/^\s*\d+\.\s+/, "# ");
    }
    out.push(converted);
  }
  return out.join("\n").trim() + "\n";
}

/** Convert legacy Jira Wiki Markup (`h1.`, `h2.`) back to clean Markdown for rendered Writeup preview. */
export function normalizeJiraDraftToMarkdown(text: string): string {
  const trimmed = text.trim();
  if (!/^h[1-6]\.\s/m.test(trimmed)) return text;
  return trimmed
    .split("\n")
    .map((line) => {
      const h = line.match(/^h([1-6])\.\s+(.*)$/);
      if (h) return `${"#".repeat(Number(h[1]))} ${h[2]}`;
      if (/^\*\s+/.test(line)) return line.replace(/^\*\s+/, "- ");
      if (/^#\s+/.test(line)) return line.replace(/^#\s+/, "1. ");
      return line.replace(/\*([^*:\n]+):?\*/g, "**$1**");
    })
    .join("\n") + "\n";
}

export function buildTriageDraftFallback(
  input: {
    title: string;
    description: string;
    program?: string;
    weakness?: string;
    severity_claim?: string;
    cvss_vector?: string;
    cvss_score?: number;
    template?: TriageTemplate;
  },
  result: TriageResponse,
): string {
  const tpl = input.template || "h1";
  const title = input.title.trim() || "Vulnerability Report Draft";
  const prog = input.program?.trim() || "Unspecified";
  const cwe = result.predicted_cwe ? ` (${result.predicted_cwe})` : "";
  const cvssLine = input.cvss_vector
    ? `${input.cvss_score != null ? `${input.cvss_score.toFixed(1)} ` : ""}(\`${input.cvss_vector}\`)`
    : null;

  const lines: string[] = [];

  if (tpl === "jira") {
    const sev = result.predicted_severity.toUpperCase();
    lines.push(`# [SECURITY/${sev}] ${title}`);
    lines.push("");
    lines.push("| Jira Field | Value |");
    lines.push("| :--- | :--- |");
    lines.push(`| **Issue Type** | Security Bug |`);
    lines.push(`| **Component / Target** | ${prog} |`);
    lines.push(`| **Classification** | ${result.predicted_class}${cwe} |`);
    lines.push(`| **Severity** | **${sev}** |`);
    if (cvssLine) lines.push(`| **CVSS 3.1** | ${cvssLine} |`);
    lines.push(`| **Triage Risk** | Duplicate ${Math.round(result.duplicate_risk * 100)}% / Informative ${Math.round(result.informative_risk * 100)}% |`);
    lines.push("", "## Technical Reproduction", "", input.description.trim());
    if (result.impact_strengthening_steps.length > 0) {
      lines.push("", "## Acceptance Criteria & Impact Verification", "");
      result.impact_strengthening_steps.forEach((step) => lines.push(`- [ ] ${step}`));
    }
    return lines.join("\n") + "\n";
  }

  if (tpl === "ghsa") {
    lines.push(`# Security Advisory: ${title}`);
    lines.push("");
    lines.push(`### Summary`);
    lines.push(`- **Affected Package / Target**: ${prog}`);
    lines.push(`- **Weakness**: ${result.predicted_class}${cwe}`);
    lines.push(`- **Severity**: ${result.predicted_severity.toUpperCase()}${cvssLine ? ` (${cvssLine})` : ""}`);
    lines.push("", "### Details & Proof of Concept", "", input.description.trim());
    if (result.impact_strengthening_steps.length > 0) {
      lines.push("", "### Impact & Mitigation Verification", "");
      result.impact_strengthening_steps.forEach((step) => lines.push(`- ${step}`));
    }
    return lines.join("\n") + "\n";
  }

  const headerTag =
    tpl === "bugcrowd"
      ? "Bugcrowd VRT Submission Draft"
      : tpl === "intigriti"
        ? "Intigriti Submission Draft"
        : "HackerOne Submission Draft";

  lines.push(`# ${title}`);
  lines.push("");
  lines.push(`> **Template**: ${headerTag}`);
  lines.push(`- **Program**: ${prog}`);
  lines.push(`- **Predicted Class**: ${result.predicted_class}${cwe}`);
  lines.push(`- **Predicted Severity**: ${result.predicted_severity}`);
  if (cvssLine) lines.push(`- **CVSS 3.1**: ${cvssLine}`);
  lines.push(`- **Duplicate Risk**: ${Math.round(result.duplicate_risk * 100)}%`);
  lines.push(`- **Informative Risk**: ${Math.round(result.informative_risk * 100)}%`);
  lines.push("");
  lines.push("## Technical Summary & Reproduction", "", input.description.trim());
  if (result.impact_strengthening_steps.length > 0) {
    lines.push("", "## Impact & Proof-of-Concept Checklist", "");
    result.impact_strengthening_steps.forEach((step, idx) => {
      lines.push(`${idx + 1}. ${step}`);
    });
  }
  if (result.nearest_neighbors.length > 0) {
    lines.push("", "## Comparable Disclosed Precedents", "");
    for (const n of result.nearest_neighbors.slice(0, 5)) {
      lines.push(
        `- **#${n.id}** (${n.program || "unknown"} · ${n.severity || "unrated"}${n.bounty ? ` · ${money(n.bounty)}` : ""}): ${n.title}`,
      );
    }
  }
  lines.push("", "---", "*Drafted locally via Boresight Pre-Report Triage (100% offline).*");
  return lines.join("\n") + "\n";
}

export function buildRailMarkdown(opts: {
  selection: DeckSelection;
  reportDetail: ReportDetail | null;
  neighbors: SemanticNeighborNode[];
  cveDetail: CveDetail | null;
  cluster: SemanticCluster | null;
}): { filename: string; content: string } | null {
  const { selection, reportDetail, neighbors, cveDetail, cluster } = opts;
  if (!selection) return null;

  if (selection.kind === "lasso") {
    return {
      filename: `boresight-lasso-${selection.points.length}-items.md`,
      content: buildLassoMarkdown(selection.points),
    };
  }

  if (selection.kind === "report") {
    if (reportDetail) {
      let md = buildReportMarkdown(reportDetail);
      if (neighbors.length > 0) {
        md += "\n## Semantic Vector Neighbors\n\n";
        for (const n of neighbors.slice(0, 8)) {
          md += `- **#${n.id}** (${(n.similarity * 100).toFixed(0)}% cosine · ${n.program || "unknown"}): ${n.title}\n`;
        }
      }
      return { filename: `boresight-report-${selection.id}.md`, content: md };
    }
    return {
      filename: `boresight-report-${selection.id}.md`,
      content: `# Report #${selection.id}\n\n${selection.title || ""}\n`,
    };
  }

  if (selection.kind === "cve") {
    const lines: string[] = [`# ${selection.id}`];
    if (cveDetail?.title || cveDetail?.name || selection.point?.name) {
      lines.push("", `**${cveDetail?.title || cveDetail?.name || selection.point?.name}**`);
    }
    const meta: string[] = [];
    if (cveDetail?.cvss != null || selection.point?.cvss != null) {
      meta.push(`- **CVSS**: ${(cveDetail?.cvss ?? selection.point?.cvss)?.toFixed(1)}`);
    }
    const epss = cveDetail?.epss ?? selection.point?.epss;
    if (epss != null) meta.push(`- **EPSS**: ${(epss * 100).toFixed(2)}%`);
    if (cveDetail?.kev || selection.point?.kev) meta.push(`- **CISA KEV**: Exploited in the wild`);
    if (cveDetail?.vendor || cveDetail?.product || selection.point?.product) {
      meta.push(`- **Product**: ${cveDetail?.vendor || cveDetail?.product || selection.point?.product}`);
    }
    if (cveDetail?.cwe) meta.push(`- **CWE**: ${cveDetail.cwe}`);
    if (meta.length) lines.push("", ...meta);
    if (cveDetail?.description) lines.push("", "## Description", "", cveDetail.description);
    if (cveDetail?.remediation) lines.push("", "## Remediation", "", cveDetail.remediation);
    if (cveDetail?.template_path) {
      lines.push("", "## Local Nuclei Template", "", "```bash", `nuclei -t ${cveDetail.template_path} -u https://target.example`, "```");
    }
    return { filename: `boresight-${safeSlug(selection.id)}.md`, content: lines.join("\n") + "\n" };
  }

  if (selection.kind === "class") {
    const lines = [
      `# Vulnerability Class: ${selection.name || selection.id} (${selection.id})`,
      "",
    ];
    if (cluster) {
      lines.push(`- **Disclosed Reports**: ${num(cluster.count)}`);
      if (cluster.bounty) lines.push(`- **Disclosed Bounties**: ${money(cluster.bounty)}`);
      if (cluster.top_cwe) lines.push(`- **Primary CWE**: ${cluster.top_cwe}`);
      if (cluster.lateral_links.attack.length > 0) {
        lines.push("", "## MITRE ATT&CK");
        cluster.lateral_links.attack.forEach((l) => lines.push(`- ${l.title} (${l.source})`));
      }
      if (cluster.lateral_links.owasp.length > 0) {
        lines.push("", "## OWASP Defense & Testing");
        cluster.lateral_links.owasp.forEach((l) => lines.push(`- ${l.title} (${l.source})`));
      }
      if (cluster.lateral_links.sigma.length > 0) {
        lines.push("", "## SigmaHQ Detection Rules");
        cluster.lateral_links.sigma.forEach((l) => lines.push(`- ${l.title} (${l.source})`));
      }
    }
    return { filename: `boresight-class-${safeSlug(selection.id)}.md`, content: lines.join("\n") + "\n" };
  }

  if (selection.kind === "program") {
    const row = selection.row;
    const lines = [`# Program Dossier: ${selection.name}`, ""];
    if (row) {
      lines.push(`- **Disclosed Reports**: ${num(row.reports)} (${num(row.full_writeups)} full write-ups)`);
      if (row.total_bounty) lines.push(`- **Total Bounties**: ${money(row.total_bounty)}`);
      if (row.median_bounty) lines.push(`- **Median Bounty**: ${money(row.median_bounty)}`);
      if (row.max_bounty) lines.push(`- **Max Bounty**: ${money(row.max_bounty)}`);
      lines.push(`- **Valid Rate**: ${Math.round(row.valid_rate * 100)}%`);
      lines.push(`- **Primary Class**: ${row.top_class}`);
      if (row.subdomains) lines.push(`- **Indexed Chaos Subdomains**: ${num(row.subdomains)}`);
    }
    return { filename: `boresight-program-${safeSlug(selection.name)}.md`, content: lines.join("\n") + "\n" };
  }

  if (selection.kind === "weakness") {
    return {
      filename: `boresight-weakness-${safeSlug(selection.name)}.md`,
      content: `# Weakness: ${selection.name}\n\n- **Class**: ${selection.classId}\n${selection.count != null ? `- **Reports**: ${num(selection.count)}\n` : ""}${selection.bounty ? `- **Bounties**: ${money(selection.bounty)}\n` : ""}`,
    };
  }

  if (selection.kind === "chain_edge") {
    return {
      filename: `boresight-chain-${safeSlug(selection.source)}-${safeSlug(selection.target)}.md`,
      content: `# Attack Chain Co-Occurrence: ${selection.source} -> ${selection.target}\n\n- **Linked Reports**: ${num(selection.count)}\n`,
    };
  }

  if (selection.kind === "lateral") {
    return {
      filename: `boresight-reference-${safeSlug(selection.title)}.md`,
      content: `# ${selection.title}\n\n- **Source**: ${selection.source}\n${selection.topic ? `- **Topic**: ${selection.topic}\n` : ""}${selection.classId ? `- **Class**: ${selection.classId}\n` : ""}`,
    };
  }

  return null;
}
