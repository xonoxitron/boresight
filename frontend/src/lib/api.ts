// Defensive local REST & SSE API client for Boresight (100% same-origin, zero external calls)
import type {
  AgentSessionDetail,
  AgentSessionSummary,
  BypassesIndex,
  ChainsResponse,
  CustomDoc,
  CveDetail,
  CveMatrixPoint,
  CveMatrixResponse,
  EnrichResponse,
  EnrichedFinding,
  Graph,
  HuntResponse,
  IngestStatus,
  LateralLinkItem,
  PayloadPassage,
  PayloadTopicSummary,
  ProgramMatrixResponse,
  ProgramMatrixRow,
  ReceiptRecord,
  ReportDetail,
  ReportListItem,
  SemanticCluster,
  SemanticHit,
  SemanticMapPoint,
  SemanticMapResponse,
  SemanticNeighborNode,
  SemanticNeighborsResponse,
  SemanticSearchResponse,
  SimilarReportItem,
  SimilarResponse,
  SystemHealth,
  TechniqueSourceSummary,
  TriageResponse,
} from "./types";
import { DEFENCES } from "./taxonomy";

function normLogo(logo: string | null | undefined): string | null {
  if (!logo) return null;
  if (logo.startsWith("/") || logo.startsWith("data:")) return logo;
  return `/logos/${encodeURIComponent(logo)}`;
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const err = await res.json();
      if (err?.detail) msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
      else if (err?.error) msg = typeof err.error === "string" ? err.error : JSON.stringify(err.error);
    } catch {
      /* ignore non-JSON error body */
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

export const EMPTY_GRAPH: Graph = {
  stamp: 0,
  cveYears: [],
  cveRing: [],
  surfaces: [],
  total: 0,
  withBody: 0,
  programs: 0,
  weaknessCount: 0,
  totalBounty: 0,
  classes: [],
  links: [],
  topPrograms: [],
};

export async function getGraph(): Promise<Graph> {
  const raw = await fetchJson<Partial<Graph>>("/api/graph");
  const topPrograms = Array.isArray(raw.topPrograms)
    ? raw.topPrograms.map((p) => ({ ...p, logo: normLogo(p.logo) }))
    : [];
  return {
    ...EMPTY_GRAPH,
    ...raw,
    cveYears: Array.isArray(raw.cveYears) ? raw.cveYears : [],
    cveRing: Array.isArray(raw.cveRing) ? raw.cveRing : [],
    surfaces: Array.isArray(raw.surfaces) ? raw.surfaces : [],
    classes: Array.isArray(raw.classes) ? raw.classes : [],
    links: Array.isArray(raw.links) ? raw.links : [],
    topPrograms,
  };
}

export async function getChains(): Promise<ChainsResponse> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>("/api/chains");
    const class_links = Array.isArray(raw?.class_links)
      ? raw.class_links
      : Array.isArray(raw?.links)
        ? raw.links.map((x: unknown) =>
            Array.isArray(x)
              ? { source: String(x[0]), target: String(x[1]), count: Number(x[2]) || 0 }
              : x,
          )
        : [];
    const rawChains = Array.isArray(raw?.bypass_chains)
      ? raw.bypass_chains
      : Array.isArray(raw?.fix_chains)
        ? raw.fix_chains
        : [];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const fix_chains = rawChains.map((fc: any) => ({
      report_id: Number(fc.from_id ?? fc.report_id ?? 0),
      report_title: String(fc.from_title ?? fc.report_title ?? ""),
      report_program: fc.from_program ?? fc.report_program ?? null,
      report_class: fc.from_class ?? fc.report_class ?? undefined,
      report_severity: fc.from_severity ?? fc.report_severity ?? null,
      ref_id: Number(fc.to_id ?? fc.ref_id ?? 0),
      ref_title: fc.to_title ?? fc.ref_title ?? null,
      ref_class: fc.to_class ?? fc.ref_class ?? undefined,
      kind: "bypass" as const,
    }));
    const rawDups = Array.isArray(raw?.duplicate_clusters) ? raw.duplicate_clusters : [];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const duplicate_clusters = rawDups.map((dc: any) => ({
      original_id: Number(dc.original_id ?? 0),
      original_title: dc.original_title ?? null,
      program: dc.program ?? null,
      class_id: dc.vuln_class ?? dc.class_id ?? undefined,
      duplicates: Array.isArray(dc.duplicates) ? dc.duplicates : [],
    }));
    const sum = raw?.summary ?? {};
    return {
      class_links,
      fix_chains,
      duplicate_clusters,
      total_links: Number(sum.class_link_count ?? raw?.total_links ?? class_links.length),
      total_refs: Number(sum.bypass_ref_edges ?? raw?.total_refs ?? fix_chains.length),
      total_duplicates: Number(sum.duplicate_edges ?? raw?.total_duplicates ?? duplicate_clusters.length),
    };
  } catch {
    return {
      class_links: [],
      fix_chains: [],
      duplicate_clusters: [],
      total_links: 0,
      total_refs: 0,
      total_duplicates: 0,
    };
  }
}

export async function getReports(params: {
  q?: string;
  weakness?: string;
  cls?: string;
  program?: string;
  status?: string;
  min_severity?: string;
  min_bounty?: number;
  sort?: string;
  offset?: number;
  limit?: number;
}): Promise<{ total: number; rows: ReportListItem[] }> {
  const sp = new URLSearchParams();
  if (params.q) sp.set("q", params.q);
  if (params.weakness) sp.set("weakness", params.weakness);
  if (params.cls) sp.set("class", params.cls);
  if (params.program) sp.set("program", params.program);
  if (params.status) sp.set("status", params.status);
  if (params.min_severity) sp.set("min_severity", params.min_severity);
  if (params.min_bounty && params.min_bounty > 0) sp.set("min_bounty", String(params.min_bounty));
  if (params.sort) sp.set("sort", params.sort);
  if (params.offset) sp.set("offset", String(params.offset));
  if (params.limit) sp.set("limit", String(params.limit));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/reports?${sp.toString()}`);
  const rows: ReportListItem[] = Array.isArray(raw?.rows)
    ? raw.rows
    : Array.isArray(raw?.reports)
      ? raw.reports
      : [];
  return { total: Number(raw?.total ?? rows.length), rows };
}

export async function getReportDetail(id: number): Promise<ReportDetail> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/report/${id}`);
  const base = raw?.report && typeof raw.report === "object" ? { ...raw.report, ...raw } : raw;
  delete base.report;
  return {
    ...base,
    logo: normLogo(base.logo),
    class_id: base.vuln_class_id ?? base.class_id,
    class_name: base.vuln_class_name ?? base.class_name,
    defence_tags: Array.isArray(base.tags)
      ? base.tags
      : Array.isArray(base.defence_tags)
        ? base.defence_tags
        : [],
    refs: Array.isArray(base.bypasses_earlier)
      ? base.bypasses_earlier
      : Array.isArray(base.refs)
        ? base.refs
        : [],
    referenced_by: Array.isArray(base.later_bypassed_by)
      ? base.later_bypassed_by
      : Array.isArray(base.referenced_by)
        ? base.referenced_by
        : [],
    requests_seen: Array.isArray(base.requests_seen) ? base.requests_seen.map(String) : [],
  } as ReportDetail;
}

export async function getSimilarReports(id: number, limit = 8): Promise<SimilarResponse> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>(`/api/v1/similar/${id}?limit=${limit}`);
    const normList = (arr: unknown, rel: SimilarReportItem["relation"]): SimilarReportItem[] => {
      if (!Array.isArray(arr)) return [];
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      return arr.map((x: any) => ({
        id: Number(x.id ?? x.report_id),
        title: String(x.title ?? `Report #${x.id ?? x.report_id}`),
        program: x.program ?? x.program_name ?? null,
        weakness: x.weakness ?? null,
        severity: x.severity ?? null,
        bounty: x.bounty_usd ?? x.bounty ?? null,
        votes: x.votes ?? 0,
        substate: x.substate ?? x.status ?? null,
        similarity:
          typeof x.similarity === "number"
            ? x.similarity
            : typeof x.score === "number"
              ? x.score
              : undefined,
        relation: rel,
      }));
    };
    const bypassLinks = Array.isArray(raw?.bypass_links) ? raw.bypass_links : [];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const earlier = bypassLinks.filter((b: any) => b.relation === "bypasses_earlier");
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const later = bypassLinks.filter((b: any) => b.relation === "later_bypassed_by");
    return {
      report_id: id,
      similar: normList(raw?.neighbors ?? raw?.similar ?? raw?.results, "semantic"),
      duplicates: normList(raw?.duplicate_cluster ?? raw?.duplicates, "duplicate"),
      refs: normList(earlier.length ? earlier : raw?.refs, "bypass_ref"),
      referenced_by: normList(later.length ? later : raw?.referenced_by, "referenced_by"),
    };
  } catch {
    return { report_id: id, similar: [], duplicates: [], refs: [], referenced_by: [] };
  }
}

function mapScopeToKind(scope: string | undefined): SemanticHit["kind"] {
  if (scope === "sections" || scope === "section") return "section";
  if (scope === "techniques" || scope === "technique") return "technique";
  if (scope === "cves" || scope === "cve") return "cve";
  if (scope === "custom_docs" || scope === "custom_doc") return "custom_doc";
  return "report";
}

export async function semanticSearch(payload: {
  query: string;
  scope?: "all" | "reports" | "sections" | "techniques" | "cves" | "custom_docs";
  mode?: "hybrid" | "semantic" | "lexical";
  rrf_k?: number;
  alpha?: number;
  topic?: string;
  source?: string;
  program?: string;
  min_severity?: string;
  status?: string;
  limit?: number;
}): Promise<SemanticSearchResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/semantic_search", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      query: payload.query,
      scope: payload.scope ?? "all",
      mode: payload.mode ?? "hybrid",
      rrf_k: payload.rrf_k ?? 60,
      alpha: payload.alpha ?? 0.5,
      topic: payload.topic || undefined,
      source: payload.source || undefined,
      program: payload.program || undefined,
      min_severity: payload.min_severity || undefined,
      status: payload.status || undefined,
      limit: payload.limit ?? 20,
    }),
  });
  const list = Array.isArray(raw?.results)
    ? raw.results
    : Array.isArray(raw?.hits)
      ? raw.hits
      : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const results: SemanticHit[] = list.map((x: any) => ({
    kind: mapScopeToKind(x.scope ?? x.kind ?? x.type),
    id: x.id ?? x.report_id ?? x.cve_id ?? x.slug ?? 0,
    report_id: x.report_id,
    slug: x.slug,
    title: String(x.title ?? x.name ?? x.heading ?? x.path ?? x.id ?? ""),
    snippet: x.snippet ?? x.excerpt ?? x.text?.slice?.(0, 260),
    source: x.source ?? null,
    program: x.program ?? x.program_name ?? null,
    weakness: x.weakness ?? null,
    class_id: x.class_id ?? x.vuln_class ?? null,
    severity: x.severity ?? null,
    bounty: x.bounty_usd ?? x.bounty ?? null,
    votes: x.votes ?? 0,
    substate: x.status ?? x.substate ?? null,
    topic: x.topic,
    score: Number(x.rrf_score ?? x.score ?? x.semantic_score ?? 0),
    rrf_score: x.rrf_score,
    semantic_score: x.semantic_score ?? x.cosine,
    bm25_score: x.bm25_score ?? x.bm25,
  }));
  return {
    query: payload.query,
    mode: payload.mode ?? "hybrid",
    effective_mode: raw?.effective_mode ?? raw?.mode,
    scope: payload.scope ?? "all",
    total: Number(raw?.total ?? results.length),
    results,
    receipt: raw?.receipt ?? null,
  };
}

export async function getBypasses(): Promise<BypassesIndex> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/bypasses");
  if (Array.isArray(raw?.defences)) {
    const defences = raw.defences.filter((d: { count?: number }) => (d.count || 0) > 0);
    return {
      total: Number(
        raw.total_tags ??
          raw.total ??
          defences.reduce((t: number, d: { count?: number }) => t + (d.count || 0), 0),
      ),
      defences,
    };
  }
  const counts: Record<string, number> = raw?.counts ?? raw ?? {};
  const defences = DEFENCES.map((d) => ({ ...d, count: Number(counts[d.id] || 0) }))
    .filter((d) => d.count > 0)
    .sort((a, b) => b.count - a.count);
  return {
    total: defences.reduce((t, d) => t + d.count, 0),
    defences,
  };
}

export async function getBypassTag(
  tag: string,
  limit = 100,
): Promise<{
  id: string;
  name: string;
  about: string;
  count: number;
  rows: ReportListItem[];
}> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/bypasses/${encodeURIComponent(tag)}?limit=${limit}`);
  const meta = DEFENCES.find((d) => d.id === tag);
  const rows: ReportListItem[] = Array.isArray(raw?.reports)
    ? raw.reports
    : Array.isArray(raw?.rows)
      ? raw.rows
      : [];
  return {
    id: tag,
    name: raw?.name ?? meta?.name ?? tag,
    about: raw?.about ?? meta?.about ?? "",
    count: Number(raw?.count ?? raw?.total ?? rows.length),
    rows,
  };
}

function normTechniqueSources(raw: unknown): TechniqueSourceSummary[] {
  if (Array.isArray(raw)) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return raw
      .map((x: any) => ({
        source: String(x?.source ?? x?.name ?? ""),
        entries: Number(x?.entries ?? x?.count ?? x?.n ?? 0),
        topics: Number(x?.topics ?? 0),
      }))
      .filter((x) => x.source && x.entries > 0)
      .sort((a, b) => b.entries - a.entries);
  }
  if (raw && typeof raw === "object") {
    return Object.entries(raw as Record<string, unknown>)
      .map(([source, val]) => {
        if (val && typeof val === "object") {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const v = val as any;
          return {
            source,
            entries: Number(v.entries ?? v.count ?? v.n ?? 0),
            topics: Number(v.topics ?? 0),
          };
        }
        return { source, entries: Number(val ?? 0), topics: 0 };
      })
      .filter((x) => x.source && x.entries > 0)
      .sort((a, b) => b.entries - a.entries);
  }
  return [];
}

export async function getPayloads(source?: string): Promise<{
  total: number;
  topics: PayloadTopicSummary[];
  sources: TechniqueSourceSummary[];
}> {
  const qs = source ? `?source=${encodeURIComponent(source)}` : "";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/payloads${qs}`);
  const list = Array.isArray(raw?.topics) ? raw.topics : Array.isArray(raw) ? raw : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const topics: PayloadTopicSummary[] = list.map((x: any) => ({
    topic: String(x.topic ?? x.name ?? ""),
    count: Number(x.n ?? x.count ?? 0),
    class_id: x.class_id ?? null,
    source: x.source ?? null,
    sources: Array.isArray(x.sources)
      ? x.sources.map(String)
      : x.source
        ? [String(x.source)]
        : undefined,
  }));
  const sources = normTechniqueSources(raw?.sources);
  return {
    total: Number(raw?.total_passages ?? raw?.total ?? topics.reduce((t, x) => t + x.count, 0)),
    topics,
    sources,
  };
}

export async function getPayloadTopic(
  topic: string,
  source?: string,
): Promise<{
  topic: string;
  class_id: string | null;
  sources: string[];
  rows: PayloadPassage[];
}> {
  const qs = source ? `?source=${encodeURIComponent(source)}` : "";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/payloads/${encodeURIComponent(topic)}${qs}`);
  const rows: PayloadPassage[] = Array.isArray(raw?.passages)
    ? raw.passages
    : Array.isArray(raw?.rows)
      ? raw.rows
      : [];
  const srcSet = new Set<string>();
  for (const r of rows) {
    if (r.source) srcSet.add(r.source);
  }
  return {
    topic: raw?.topic ?? topic,
    class_id: raw?.class_id ?? rows[0]?.class_id ?? null,
    sources: Array.isArray(raw?.sources) ? raw.sources.map(String) : [...srcSet],
    rows,
  };
}

export async function getCvesOverview(): Promise<{
  stats: { registered: number; total: number; with_check: number; exploited: number; exploited_with_check: number };
  recent: CveDetail[];
  products: { product: string; count: number }[];
}> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/cves?kev=true&with_check=true&limit=40");
  const st = raw?.stats ?? {};
  const recent: CveDetail[] = Array.isArray(raw?.rows)
    ? raw.rows
    : Array.isArray(raw?.recent)
      ? raw.recent
      : [];
  const rawProducts = Array.isArray(raw?.top_products)
    ? raw.top_products
    : Array.isArray(raw?.products)
      ? raw.products
      : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const products = rawProducts.map((p: any) => ({
    product: String(p.product ?? p.name ?? ""),
    count: Number(p.n ?? p.count ?? 0),
  }));
  return {
    stats: {
      registered: Number(st.registered ?? st.cve_map ?? st.total ?? 0),
      total: Number(st.total ?? st.with_check ?? 0),
      with_check: Number(st.with_check ?? 0),
      exploited: Number(st.exploited ?? st.kev ?? 0),
      exploited_with_check: Number(st.exploited_with_check ?? 0),
    },
    recent,
    products,
  };
}

export async function getCveDetail(id: string): Promise<CveDetail> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/cve/${encodeURIComponent(id)}`);
  return { ...raw, is_stub: Boolean(raw?.stub ?? raw?.is_stub) } as CveDetail;
}

export async function findCvesQuick(q: string): Promise<{ id: string; title: string | null; cvss: number | null; product: string | null; kev: number }[]> {
  try {
    const raw = await fetchJson<unknown>(`/api/cve-find?q=${encodeURIComponent(q)}`);
    if (Array.isArray(raw)) return raw;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    if (Array.isArray((raw as any)?.rows)) return (raw as any).rows;
    return [];
  } catch {
    return [];
  }
}

export async function getCustomDocs(q = ""): Promise<CustomDoc[]> {
  const url = q ? `/api/v1/docs?q=${encodeURIComponent(q)}` : "/api/v1/docs";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(url);
  const list = Array.isArray(raw?.docs) ? raw.docs : Array.isArray(raw?.rows) ? raw.rows : Array.isArray(raw) ? raw : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return list.map((d: any) => {
    let tags: string[] = [];
    if (Array.isArray(d.tags)) tags = d.tags;
    else if (typeof d.tags === "string" && d.tags.trim()) {
      try {
        const parsed = JSON.parse(d.tags);
        tags = Array.isArray(parsed) ? parsed : d.tags.split(",").map((s: string) => s.trim()).filter(Boolean);
      } catch {
        tags = d.tags.split(",").map((s: string) => s.trim()).filter(Boolean);
      }
    }
    return {
      id: Number(d.id ?? 0),
      slug: String(d.slug ?? ""),
      title: String(d.title ?? d.slug ?? "Untitled"),
      program: d.program ?? null,
      vuln_class: d.vuln_class ?? null,
      severity: d.severity ?? null,
      tags,
      source_path: d.source_path ?? null,
      content: String(d.content ?? ""),
      content_sha256: d.content_sha256,
      created_at: d.created_at,
      updated_at: d.updated_at,
    };
  });
}

export async function createCustomDoc(doc: {
  slug: string;
  title: string;
  program?: string;
  vuln_class?: string;
  severity?: string;
  tags?: string[];
  content: string;
}): Promise<CustomDoc> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/docs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(doc),
  });
  return (raw?.doc ?? raw) as CustomDoc;
}

export async function deleteCustomDoc(slug: string): Promise<void> {
  await fetchJson(`/api/v1/docs/${encodeURIComponent(slug)}`, { method: "DELETE" });
}

export async function runTriage(payload: {
  title: string;
  description: string;
  program?: string;
  weakness?: string;
  severity_claim?: string;
}): Promise<TriageResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/triage", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      title: payload.title,
      description: payload.description,
      program: payload.program || undefined,
      weakness: payload.weakness || undefined,
      severity_claim: payload.severity_claim || undefined,
    }),
  });
  const normPct = (n: unknown): number => {
    const numVal = Number(n ?? 0);
    if (!Number.isFinite(numVal)) return 0;
    return numVal > 1 ? Math.min(1, numVal / 100) : Math.max(0, numVal);
  };
  const neighborsRaw = Array.isArray(raw?.nearest_neighbors) ? raw.nearest_neighbors : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const nearest_neighbors: SimilarReportItem[] = neighborsRaw.map((x: any) => ({
    id: Number(x.id ?? x.report_id ?? 0),
    title: String(x.title ?? ""),
    program: x.program ?? x.program_name ?? null,
    weakness: x.weakness ?? null,
    severity: x.severity ?? null,
    bounty: x.bounty_usd ?? x.bounty ?? null,
    votes: x.votes ?? 0,
    substate: x.status ?? x.substate ?? null,
    similarity: typeof x.semantic_score === "number" ? x.semantic_score : typeof x.similarity === "number" ? x.similarity : undefined,
  }));

  let program_profile: TriageResponse["program_profile"] = null;
  if (raw?.program_profile && typeof raw.program_profile === "object") {
    const pp = raw.program_profile;
    const tot = Number(pp.total_reports ?? pp.reports ?? 0);
    const closedMap: Record<string, number> = {};
    if (Array.isArray(pp.closed_as)) {
      for (const item of pp.closed_as) {
        if (item && typeof item === "object" && typeof item.status === "string") {
          const key = item.status.trim().toLowerCase();
          const cnt = Number(item.reports ?? item.count ?? 0);
          if (Number.isFinite(cnt)) closedMap[key] = (closedMap[key] || 0) + cnt;
        }
      }
    }
    const ocRaw = pp.outcomes ?? pp.statuses ?? {};
    if (ocRaw && typeof ocRaw === "object") {
      for (const [k, v] of Object.entries(ocRaw)) {
        const key = k.trim().toLowerCase();
        const cnt = Number(v);
        if (Number.isFinite(cnt) && closedMap[key] === undefined) closedMap[key] = cnt;
      }
    }
    const closedSum = Object.values(closedMap).reduce((t, n) => t + n, 0);
    const denom = tot > 0 ? tot : closedSum;
    const rate = (...keys: string[]) => {
      if (denom <= 0) return undefined;
      for (const k of keys) {
        if (closedMap[k] !== undefined) return closedMap[k] / denom;
      }
      return undefined;
    };
    program_profile = {
      program: String(pp.program ?? payload.program ?? ""),
      total_reports: tot || closedSum,
      valid_rate: pp.valid_rate ?? rate("valid", "resolved"),
      informative_rate: pp.informative_rate ?? rate("informative"),
      na_rate: pp.na_rate ?? rate("n/a", "na", "not-applicable"),
      duplicate_rate: pp.duplicate_rate ?? rate("duplicate"),
    };
  }

  return {
    duplicate_risk: normPct(raw.duplicate_risk),
    informative_risk: normPct(raw.informative_risk),
    predicted_class: String(raw.predicted_class ?? "UNKNOWN"),
    predicted_cwe: raw.predicted_cwe || null,
    predicted_severity: String(raw.predicted_severity ?? "medium"),
    estimated_bounty_usd: raw.estimated_bounty_usd ?? null,
    program_profile,
    nearest_neighbors,
    impact_strengthening_steps: Array.isArray(raw.impact_strengthening_steps)
      ? raw.impact_strengthening_steps
      : [],
    verdict_summary: raw.verdict_summary,
    finding_draft_md: typeof raw.finding_draft_md === "string" ? raw.finding_draft_md : null,
    receipt: raw.receipt ?? null,
    tok_per_sec: raw?.telemetry?.decode_tok_per_sec ?? raw?.tok_per_sec,
    latency_ms: raw?.telemetry?.latency_ms ?? raw?.latency_ms,
  };
}

export async function runHunt(payload: {
  target: string;
  stack?: string[];
  focus?: string;
  limit?: number;
}): Promise<HuntResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/hunt", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      target: payload.target,
      focus: payload.focus || undefined,
      technologies: payload.stack && payload.stack.length > 0 ? payload.stack : undefined,
      limit: payload.limit ?? 10,
    }),
  });
  const md =
    typeof raw?.dossier_md === "string"
      ? raw.dossier_md
      : typeof raw?.markdown === "string"
        ? raw.markdown
        : typeof raw?.report_md === "string"
          ? raw.report_md
          : `# Target Hunt Dossier: ${payload.target}\n\n\`\`\`json\n${JSON.stringify(raw, null, 2)}\n\`\`\`\n`;
  return {
    target: String(raw?.target ?? payload.target),
    program: raw?.matched_program ?? raw?.program ?? raw?.program_name ?? null,
    stack: Array.isArray(raw?.technologies)
      ? raw.technologies.map(String)
      : Array.isArray(raw?.stack)
        ? raw.stack.map(String)
        : payload.stack ?? [],
    summary: raw?.summary ?? undefined,
    program_profile: raw?.program_history ?? raw?.program_profile ?? null,
    subdomains: raw?.attack_surface ?? raw?.subdomains ?? undefined,
    cves: Array.isArray(raw?.stack_cves)
      ? raw.stack_cves
      : Array.isArray(raw?.cves)
        ? raw.cves
        : [],
    precedents: Array.isArray(raw?.playbooks)
      ? raw.playbooks
      : Array.isArray(raw?.precedents)
        ? raw.precedents
        : Array.isArray(raw?.reports)
          ? raw.reports
          : [],
    bypasses: Array.isArray(raw?.bypasses) ? raw.bypasses : [],
    techniques: Array.isArray(raw?.techniques) ? raw.techniques : [],
    markdown: md,
    receipt: raw?.receipt ?? null,
  };
}

export async function runEnrich(payload: {
  content: string;
  format?: string;
  filename?: string;
  limit?: number;
}): Promise<EnrichResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/enrich", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      content: payload.content,
      format: payload.format && payload.format !== "auto" ? payload.format : "auto",
      limit: payload.limit ?? 50,
    }),
  });

  const rawFindings = Array.isArray(raw?.findings)
    ? raw.findings
    : Array.isArray(raw?.enriched)
      ? raw.enriched
      : Array.isArray(raw?.results)
        ? raw.results
        : [];

  const normRefList = (arr: unknown): { id?: string; title: string; source?: string; topic?: string }[] => {
    if (!Array.isArray(arr)) return [];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return arr.map((x: any) => ({
      id: x?.id ? String(x.id) : undefined,
      title: String(x?.title ?? x?.name ?? x?.topic ?? x?.path ?? x ?? "Reference"),
      source: x?.source ? String(x.source) : undefined,
      topic: x?.topic ? String(x.topic) : undefined,
    }));
  };

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const findings: EnrichedFinding[] = rawFindings.map((f: any, idx: number) => {
    const kev = Boolean(f?.kev_active ?? f?.kev ?? f?.cisa_kev ?? f?.cve?.kev);
    let epss: number | null = null;
    if (typeof f?.max_epss_percent === "number") {
      epss = f.max_epss_percent / 100;
    } else if (typeof f?.epss === "number") {
      epss = f.epss > 1 ? f.epss / 100 : f.epss;
    } else if (typeof f?.cve?.epss === "number") {
      epss = f.cve.epss > 1 ? f.cve.epss / 100 : f.cve.epss;
    }
    const cvssRaw = f?.max_cvss ?? f?.cvss ?? f?.cvss_score ?? f?.cve?.cvss;
    const cvss = typeof cvssRaw === "number" ? cvssRaw : null;
    const sev = String(f?.effective_severity ?? f?.severity ?? f?.cve?.severity ?? "medium").toLowerCase();
    const rawPri = String(f?.priority ?? f?.tier ?? "").toUpperCase();
    const priCode = rawPri.startsWith("P0")
      ? "P0"
      : rawPri.startsWith("P1")
        ? "P1"
        : rawPri.startsWith("P2")
          ? "P2"
          : rawPri.startsWith("P3")
            ? "P3"
            : kev
              ? "P0"
              : sev === "critical" || sev === "high" || (epss != null && epss >= 0.5)
                ? "P1"
                : sev === "medium"
                  ? "P2"
                  : "P3";
    const precRaw = Array.isArray(f?.h1_precedents)
      ? f.h1_precedents
      : Array.isArray(f?.precedents)
        ? f.precedents
        : Array.isArray(f?.reports)
          ? f.reports
          : [];
    const lateral = f?.lateral ?? {};
    const cveIntelList = Array.isArray(f?.cve_intelligence) ? f.cve_intelligence : [];
    const primaryCveIntel = cveIntelList[0] ?? null;
    const cveId =
      f?.cve_id ??
      (Array.isArray(f?.cves) && f.cves.length > 0 ? String(f.cves[0]) : null) ??
      primaryCveIntel?.id ??
      f?.cve?.id ??
      null;
    const cweId =
      f?.cwe_id ??
      (Array.isArray(f?.cwes) && f.cwes.length > 0 ? String(f.cwes[0]) : null) ??
      f?.cwe ??
      primaryCveIntel?.cwe ??
      f?.cve?.cwe ??
      null;
    const nucleiCmds = Array.isArray(f?.nuclei_commands) ? f.nuclei_commands.map(String) : [];
    const template =
      f?.nuclei_template ??
      f?.template_path ??
      primaryCveIntel?.template_path ??
      f?.cve?.template_path ??
      null;
    const nucleiCmd =
      nucleiCmds[0] ??
      f?.nuclei_cmd ??
      (template ? `nuclei -t ${template} -u ${f?.target || "https://target.example"}` : null);
    const desc =
      f?.description ??
      f?.summary ??
      primaryCveIntel?.description ??
      primaryCveIntel?.name ??
      f?.cve?.description ??
      null;
    const rem =
      f?.remediation ??
      f?.fix ??
      primaryCveIntel?.remediation ??
      f?.cve?.remediation ??
      null;
    return {
      index: typeof f?.index === "number" ? f.index : idx,
      scanner: String(f?.source_format ?? f?.scanner ?? raw?.format_detected ?? raw?.format ?? "scanner"),
      priority: priCode,
      priority_score:
        typeof f?.priority_score === "number"
          ? f.priority_score
          : typeof f?.score === "number"
            ? f.score
            : undefined,
      title: String(f?.title ?? f?.name ?? f?.rule_id ?? cveId ?? `Finding #${idx + 1}`),
      target: f?.target ?? f?.host ?? f?.url ?? f?.asset ?? f?.component ?? null,
      severity: sev,
      cve_id: cveId,
      cwe_id: cweId,
      vuln_class: f?.vuln_class ?? f?.class_id ?? null,
      kev,
      epss,
      cvss,
      nuclei_template: template ? String(template) : null,
      nuclei_cmd: nucleiCmd ? String(nucleiCmd) : null,
      description: desc ? String(desc) : null,
      remediation: rem ? String(rem) : null,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      h1_precedents: precRaw.map((p: any) => ({
        id: Number(p?.id ?? p?.report_id ?? 0),
        title: String(p?.title ?? `Report #${p?.id ?? p?.report_id}`),
        program: p?.program ?? p?.program_name ?? null,
        severity: p?.severity ?? null,
        bounty:
          typeof p?.bounty === "number"
            ? p.bounty
            : typeof p?.bounty_usd === "number"
              ? p.bounty_usd
              : null,
        similarity:
          typeof p?.similarity === "number"
            ? p.similarity
            : typeof p?.semantic_score === "number"
              ? p.semantic_score
              : typeof p?.score === "number"
                ? p.score
                : undefined,
      })),
      attack_techniques: normRefList(f?.mitre_attack ?? f?.attack_techniques ?? lateral?.attack),
      owasp_refs: normRefList(f?.owasp_remediation ?? f?.owasp_refs ?? f?.owasp ?? lateral?.owasp),
      sigma_rules: normRefList(f?.sigmahq_detection ?? f?.sigma_rules ?? f?.sigma ?? lateral?.sigma),
      capec_refs: normRefList(f?.mitre_capec ?? f?.capec_refs ?? f?.capec ?? lateral?.capec),
    };
  });

  const sum = raw?.summary ?? raw?.counts ?? {};
  const counts = {
    p0_kev: Number(
      sum.p0_kev ?? sum.P0 ?? sum.p0 ?? findings.filter((f) => f.priority === "P0" || f.kev).length,
    ),
    p1_high: Number(
      sum.p1_high ?? sum.P1 ?? sum.p1 ?? findings.filter((f) => f.priority === "P1").length,
    ),
    p2_med: Number(
      sum.p2_med ?? sum.P2 ?? sum.p2 ?? findings.filter((f) => f.priority === "P2").length,
    ),
    p3_low: Number(
      sum.p3_info ?? sum.p3_low ?? sum.P3 ?? sum.p3 ?? findings.filter((f) => f.priority === "P3").length,
    ),
    nuclei_ready: Number(
      sum.nuclei_ready ??
        sum.with_nuclei ??
        findings.filter((f) => Boolean(f.nuclei_template || f.nuclei_cmd)).length,
    ),
  };

  const detectedFmt = String(
    raw?.format_detected ?? sum?.format_detected ?? raw?.format ?? payload.format ?? "auto",
  );

  const md =
    typeof raw?.markdown === "string"
      ? raw.markdown
      : typeof raw?.report_md === "string"
        ? raw.report_md
        : [
            `# Boresight Enriched Scanner Report (${detectedFmt})`,
            "",
            `- **P0 KEV**: ${counts.p0_kev}`,
            `- **P1 High**: ${counts.p1_high}`,
            `- **P2 Med**: ${counts.p2_med}`,
            `- **Nuclei Ready**: ${counts.nuclei_ready}`,
            "",
            ...findings.map(
              (f) =>
                `## [${f.priority}] ${f.title}${f.cve_id ? ` (${f.cve_id})` : ""}\n- Target: ${f.target || "n/a"}\n- Severity: ${f.severity || "unknown"}${f.kev ? " · CISA KEV" : ""}${f.epss != null ? ` · EPSS ${(f.epss * 100).toFixed(1)}%` : ""}\n`,
            ),
          ].join("\n");

  return {
    format: detectedFmt,
    total_input: Number(sum.total_findings ?? raw?.total_input ?? raw?.input_count ?? findings.length),
    total_enriched: Number(
      sum.total_findings ?? raw?.total_enriched ?? raw?.enriched_count ?? findings.length,
    ),
    counts,
    findings,
    markdown: md,
    sarif: raw?.sarif ?? null,
    receipt: raw?.receipt ?? null,
  };
}

export async function getAgentSessions(): Promise<AgentSessionSummary[]> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>("/api/v1/agent/sessions");
    return Array.isArray(raw?.sessions) ? raw.sessions : Array.isArray(raw) ? raw : [];
  } catch {
    return [];
  }
}

export async function getAgentSession(id: string): Promise<AgentSessionDetail> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/agent/sessions/${encodeURIComponent(id)}`);
  return {
    session: raw.session ?? raw,
    messages: Array.isArray(raw.messages) ? raw.messages : [],
    receipts: Array.isArray(raw.receipts) ? raw.receipts : [],
    chain_valid: Boolean(raw.chain_verification?.chain_valid ?? raw.chain_valid ?? true),
  };
}

export async function deleteAgentSession(id: string): Promise<void> {
  await fetchJson(`/api/v1/agent/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function getReceipts(limit = 50): Promise<{ receipts: ReceiptRecord[]; chain_valid?: boolean }> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>(`/api/v1/receipts?limit=${limit}`);
    const receipts = Array.isArray(raw?.receipts) ? raw.receipts : Array.isArray(raw?.rows) ? raw.rows : [];
    return { receipts, chain_valid: raw?.chain_valid };
  } catch {
    return { receipts: [] };
  }
}

export async function getSystemHealth(): Promise<SystemHealth> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/system/health");
  const a = raw?.asmie ?? {};
  const emb = raw?.embeddings ?? raw?.embedder ?? {};
  const sq = raw?.sqlite ?? raw?.database ?? {};
  const loadedScopes = emb?.loaded_scopes && typeof emb.loaded_scopes === "object"
    ? Object.values(emb.loaded_scopes) as { rows?: number }[]
    : [];
  const vecsInRam = loadedScopes.reduce((t, s) => t + Number(s?.rows ?? 0), 0);
  const ramBytes = Number(emb?.total_vector_ram_bytes ?? 0);

  return {
    ok: raw?.status === "ok" || Boolean(raw?.ok),
    offline_mode: Boolean(raw?.offline_mode ?? true),
    version: raw?.version ?? "0.3.0",
    uptime_sec: raw?.uptime_s ?? raw?.uptime_sec,
    asmie: {
      available: Boolean(a.available),
      version: a.cpu?.asmie_version ? `v${String(a.cpu.asmie_version).replace(/^v/, "")}` : "v0.4.0",
      isa: a.backend_name || a.cpu?.frontier_backend || a.cpu?.arch || "x86_64-avx2-fma",
      threads: a.threads,
      kv_dtype: a.kv_dtype,
      pool_size: a.ctx_pool_size,
      model_id: a.model?.id || a.model_id,
      model_loaded: Boolean(a.loaded),
      aspx_prefix_cached: Number(a.aspx_prefix_cache?.entries ?? 0) > 0,
      lora_id: a.lora?.attached ? a.lora?.path?.split("/").pop() || "attached" : null,
      lora_path: a.lora?.path ?? null,
    },
    embedder: {
      available: Boolean(emb.available),
      model_id: emb.model_id || emb.embedder_name,
      dim: emb.dim,
      dtype: "int8",
      matrix_loaded: loadedScopes.length > 0,
      vectors_in_ram: vecsInRam,
      ram_mb: ramBytes > 0 ? ramBytes / (1024 * 1024) : 0,
    },
    database: {
      path: sq.db_path || sq.path,
      size_mb: typeof sq.db_bytes === "number" ? sq.db_bytes / (1024 * 1024) : sq.size_mb,
      journal_mode: sq.journal_mode,
      fts_ok: Boolean(sq.ok ?? true),
      data_at: sq.data_at ?? null,
    },
  };
}

export async function getIngestStatus(): Promise<IngestStatus> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/ingest/status");
  const r = raw?.reports ?? {};
  const sec = raw?.sections ?? {};
  const cv = raw?.cves ?? {};
  const emb = raw?.embeddings ?? {};
  const embCounts = emb?.counts ?? emb ?? {};
  const primaryModel = Array.isArray(emb?.models) && emb.models.length > 0 ? emb.models[0] : null;

  return {
    reports: {
      total: Number(r.total ?? 0),
      with_body: Number(r.with_body ?? 0),
      with_summary: Number(r.with_summary ?? sec.from_summary ?? 0),
      pending_detail: Number(r.pending_detail ?? 0),
      not_found_404_410: Number(r.not_found_404_410 ?? 0),
      with_cvss: Number(r.with_cvss ?? 0),
      with_raw_json_gz: Number(r.with_raw_json_gz ?? 0),
    },
    sections: {
      total: Number(sec.total ?? 0),
      body: Number(sec.from_body ?? sec.body ?? 0),
      summary: Number(sec.from_summary ?? sec.summary ?? 0),
    },
    techniques: Number(typeof raw?.techniques === "object" ? raw.techniques.total : raw?.techniques ?? 0),
    techniques_by_source: normTechniqueSources(
      raw?.techniques_by_source ??
        (typeof raw?.techniques === "object" ? raw.techniques.by_source ?? raw.techniques.sources : null),
    ),
    cves: {
      total: Number(cv.total ?? 0),
      with_check: Number(cv.with_check ?? 0),
      kev: Number(cv.exploited ?? cv.kev ?? 0),
      cve_map: Number(cv.registered ?? cv.cve_map ?? 0),
    },
    programs: Number(typeof raw?.programs === "object" ? raw.programs.with_logos : raw?.programs ?? 0),
    surfaces: Number(typeof raw?.programs === "object" ? raw.programs.with_subdomains : raw?.surfaces ?? 0),
    custom_docs: Number(typeof raw?.custom_docs === "object" ? raw.custom_docs.total : raw?.custom_docs ?? 0),
    embeddings: {
      model_id: primaryModel?.model_id ?? emb.model_id ?? null,
      dim: primaryModel?.dim ?? emb.dim ?? null,
      dtype: primaryModel?.dtype ?? emb.dtype ?? null,
      reports: Number(embCounts.reports ?? 0),
      sections: Number(embCounts.sections ?? 0),
      techniques: Number(embCounts.techniques ?? 0),
      cves: Number(embCounts.cves ?? 0),
      custom_docs: Number(embCounts.custom_docs ?? 0),
    },
    trainset_builds: Array.isArray(raw?.trainset_builds) ? raw.trainset_builds : [],
    portable_packs: Array.isArray(raw?.portable_packs) ? raw.portable_packs : [],
    fetch_runs: Array.isArray(raw?.recent_fetch_runs)
      ? raw.recent_fetch_runs
      : Array.isArray(raw?.fetch_runs)
        ? raw.fetch_runs
        : [],
    data_at: raw?.data_at ?? null,
  };
}

// Generic SSE frame reader over fetch POST
export type SseEvent = { event: string; data: unknown };

export async function streamSsePost(
  url: string,
  body: Record<string, unknown>,
  onEvent: (ev: SseEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const res = await fetch(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "text/event-stream",
    },
    body: JSON.stringify({ ...body, stream: true }),
    signal,
  });

  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const err = await res.json();
      if (err?.detail) msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
    } catch {
      /* ignore */
    }
    throw new Error(msg);
  }

  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) {
    const json = await res.json();
    if (typeof json?.answer === "string") onEvent({ event: "token", data: { text: json.answer } });
    else if (typeof json?.content === "string") onEvent({ event: "token", data: { text: json.content } });
    onEvent({ event: "done", data: json });
    return;
  }

  const reader = res.body?.getReader();
  if (!reader) return;
  const decoder = new TextDecoder();
  let buf = "";
  let currentEvent = "message";
  let dataLines: string[] = [];

  const flush = () => {
    if (!dataLines.length) return;
    const rawStr = dataLines.join("\n").trim();
    dataLines = [];
    const ev = currentEvent;
    currentEvent = "message";
    if (!rawStr || rawStr === "[DONE]") return;
    let parsed: unknown = rawStr;
    try {
      parsed = JSON.parse(rawStr);
    } catch {
      /* keep raw string */
    }
    onEvent({ event: ev, data: parsed });
  };

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let nl: number;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).replace(/\r$/, "");
      buf = buf.slice(nl + 1);
      if (line === "") {
        flush();
      } else if (line.startsWith("event:")) {
        currentEvent = line.slice(6).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
  }
  flush();
}

/* --- Boresight v0.2.0 Precision Optical Command Deck APIs --- */

function normLateralList(arr: unknown, fallbackSource = ""): LateralLinkItem[] {
  if (!Array.isArray(arr)) return [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return arr.map((x: any) => ({
    id: x?.id ?? x?.slug ?? x?.path ?? undefined,
    title: String(x?.title ?? x?.name ?? x?.topic ?? x?.path ?? "Reference"),
    source: String(x?.source ?? fallbackSource ?? "Corpus"),
    topic: x?.topic ? String(x.topic) : undefined,
    path: x?.path ? String(x.path) : undefined,
    snippet: x?.snippet ?? x?.excerpt ?? x?.summary ?? undefined,
    score: typeof x?.score === "number" ? x.score : typeof x?.similarity === "number" ? x.similarity : undefined,
    class_id: x?.class_id ?? null,
    x: typeof x?.x === "number" ? x.x : null,
    y: typeof x?.y === "number" ? x.y : null,
  }));
}

export async function getSemanticMap(opts?: {
  includeLateral?: boolean;
  includeKev?: boolean;
}): Promise<SemanticMapResponse> {
  const sp = new URLSearchParams();
  sp.set("include_lateral", opts?.includeLateral === false ? "0" : "1");
  sp.set("include_kev", opts?.includeKev === false ? "0" : "1");
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/semantic-map?${sp.toString()}`);

  const rawClasses = Array.isArray(raw?.classes) ? raw.classes : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const classes: { id: string; name: string }[] = rawClasses.map((c: any) =>
    Array.isArray(c)
      ? { id: String(c[0] ?? "OTHER"), name: String(c[1] ?? c[0] ?? "Other") }
      : typeof c === "string"
        ? { id: c, name: c }
        : { id: String(c?.id ?? "OTHER"), name: String(c?.name ?? c?.id ?? "Other") },
  );

  const sources: string[] = Array.isArray(raw?.sources) ? raw.sources.map(String) : ["HackerOne"];
  const severities: string[] = Array.isArray(raw?.severities)
    ? raw.severities.map(String)
    : ["none", "low", "medium", "high", "critical"];

  const rawClusters = Array.isArray(raw?.clusters) ? raw.clusters : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const clusters: SemanticCluster[] = rawClusters.map((cl: any) => {
    const ll = cl?.lateral_links ?? cl?.lateral ?? {};
    return {
      id: String(cl?.id ?? "OTHER"),
      name: String(cl?.name ?? cl?.id ?? "Other"),
      count: Number(cl?.count ?? 0),
      bounty: Number(cl?.bounty ?? cl?.total_bounty ?? 0),
      x: Number(cl?.x ?? 0),
      y: Number(cl?.y ?? 0),
      top_cwe: cl?.top_cwe ?? null,
      lateral_links: {
        attack: normLateralList(ll?.attack ?? ll?.mitre_attack, "MITRE-ATTACK"),
        owasp: normLateralList(ll?.owasp ?? ll?.owasp_cheatsheets, "OWASP-CheatSheets"),
        sigma: normLateralList(ll?.sigma ?? ll?.sigmahq, "SigmaHQ"),
      },
    };
  });

  const clsIdList = classes.length ? classes.map((c) => c.id) : clusters.map((c) => c.id);
  const clsIdToIdx = new Map(clsIdList.map((id, i) => [id, i]));

  const rawPoints = Array.isArray(raw?.points) ? raw.points : [];
  const points: SemanticMapPoint[] = new Array(rawPoints.length);
  for (let i = 0; i < rawPoints.length; i++) {
    const pt = rawPoints[i];
    if (Array.isArray(pt)) {
      // [id, x, y, cls_idx, sev_idx, bounty, votes, kind, prog, title_short, src]
      const clsIdx = Number(pt[3] ?? 0);
      const kindNum = Number(pt[7] ?? 0);
      const kind = (kindNum === 1 ? 1 : kindNum === 2 ? 2 : 0) as 0 | 1 | 2;
      const srcVal = pt[10];
      const src =
        typeof srcVal === "number"
          ? sources[srcVal] ?? "HackerOne"
          : String(srcVal || (kind === 2 ? "CISA-KEV" : "HackerOne"));
      points[i] = {
        id: kind === 0 ? Number(pt[0]) : pt[0],
        x: Number(pt[1] ?? 0),
        y: Number(pt[2] ?? 0),
        clsIdx,
        clsId: clsIdList[clsIdx] ?? "OTHER",
        sevIdx: Math.max(0, Math.min(4, Number(pt[4] ?? 0))),
        bounty: Number(pt[5] ?? 0),
        votes: Number(pt[6] ?? 0),
        kind,
        prog: String(pt[8] ?? ""),
        title: String(pt[9] ?? ""),
        src,
        topic: kind === 1 ? String(pt[8] ?? "") : undefined,
      };
    } else {
      const clsId = String(pt?.cls_id ?? pt?.class_id ?? clsIdList[Number(pt?.cls_idx ?? 0)] ?? "OTHER");
      const clsIdx =
        typeof pt?.cls_idx === "number" ? pt.cls_idx : (clsIdToIdx.get(clsId) ?? Math.max(0, clsIdList.length - 1));
      const kindNum = Number(pt?.kind ?? 0);
      const kind = (kindNum === 1 ? 1 : kindNum === 2 ? 2 : 0) as 0 | 1 | 2;
      const srcVal = pt?.src ?? pt?.source;
      const src =
        typeof srcVal === "number"
          ? sources[srcVal] ?? "HackerOne"
          : String(srcVal || (kind === 2 ? "CISA-KEV" : "HackerOne"));
      points[i] = {
        id: kind === 0 ? Number(pt?.id ?? 0) : (pt?.id ?? i),
        x: Number(pt?.x ?? 0),
        y: Number(pt?.y ?? 0),
        clsIdx,
        clsId,
        sevIdx: Math.max(0, Math.min(4, Number(pt?.sev_idx ?? pt?.sev ?? 0))),
        bounty: Number(pt?.bounty ?? 0),
        votes: Number(pt?.votes ?? 0),
        kind,
        prog: String(pt?.prog ?? pt?.program ?? pt?.topic ?? ""),
        title: String(pt?.title_short ?? pt?.title ?? ""),
        src,
        topic: pt?.topic ? String(pt.topic) : kind === 1 ? String(pt?.prog ?? "") : undefined,
      };
    }
  }

  const m = raw?.meta ?? {};
  const ve = Array.isArray(m.variance_explained) ? m.variance_explained : [0, 0];
  return {
    meta: {
      total_reports: Number(m.total_reports ?? points.filter((p) => p.kind === 0).length),
      total_lateral: Number(m.total_lateral ?? points.filter((p) => p.kind === 1).length),
      total_kev: Number(m.total_kev ?? points.filter((p) => p.kind === 2).length),
      projection: String(m.projection ?? "pca-2d-int8"),
      dim_in: Number(m.dim_in ?? 384),
      variance_explained: [Number(ve[0] ?? 0), Number(ve[1] ?? 0)],
      computed_ms: Number(m.computed_ms ?? 0),
    },
    classes,
    sources,
    severities,
    clusters,
    points,
  };
}

export async function getSemanticNeighbors(reportId: number, limit = 10): Promise<SemanticNeighborsResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/semantic-neighbors/${reportId}?limit=${limit}`);
  const rawN = Array.isArray(raw?.neighbors)
    ? raw.neighbors
    : Array.isArray(raw?.reports)
      ? raw.reports
      : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const neighbors: SemanticNeighborNode[] = rawN.map((n: any) => ({
    id: Number(n.id ?? n.report_id ?? 0),
    title: String(n.title ?? `Report #${n.id ?? n.report_id}`),
    program: n.program ?? n.program_name ?? null,
    class_id: n.class_id ?? n.vuln_class ?? null,
    weakness: n.weakness ?? null,
    severity: n.severity ?? null,
    bounty: typeof n.bounty === "number" ? n.bounty : typeof n.bounty_usd === "number" ? n.bounty_usd : null,
    votes: Number(n.votes ?? 0),
    similarity: Number(n.similarity ?? n.score ?? n.cosine ?? 0),
    x: typeof n.x === "number" ? n.x : null,
    y: typeof n.y === "number" ? n.y : null,
  }));

  const rawLat = Array.isArray(raw?.lateral)
    ? raw.lateral
    : Array.isArray(raw?.lateral_matches)
      ? raw.lateral_matches
      : Array.isArray(raw?.techniques)
        ? raw.techniques
        : [];
  const lateral = normLateralList(rawLat);

  const cObj = raw?.center ?? raw?.report ?? raw?.source;
  const center =
    cObj && typeof cObj.x === "number" && typeof cObj.y === "number"
      ? { x: cObj.x, y: cObj.y }
      : typeof raw?.x === "number" && typeof raw?.y === "number"
        ? { x: raw.x, y: raw.y }
        : null;

  return {
    report_id: Number(raw?.report_id ?? reportId),
    center,
    neighbors,
    lateral,
  };
}

export async function getProgramMatrix(limit = 120): Promise<ProgramMatrixResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/program-matrix?limit=${limit}`);
  const list = Array.isArray(raw?.programs)
    ? raw.programs
    : Array.isArray(raw?.rows)
      ? raw.rows
      : Array.isArray(raw)
        ? raw
        : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const programs: ProgramMatrixRow[] = list.map((p: any) => {
    const sc = Array.isArray(p.sev_counts) ? p.sev_counts : [0, 0, 0, 0, 0];
    const vr = Number(p.valid_rate ?? 0);
    return {
      name: String(p.name ?? p.program_name ?? p.handle ?? "Unknown"),
      handle: String(p.handle ?? p.program ?? p.name ?? ""),
      reports: Number(p.reports ?? p.count ?? 0),
      full_writeups: Number(p.full_writeups ?? p.with_body ?? 0),
      total_bounty: Number(p.total_bounty ?? p.bounty ?? 0),
      median_bounty: Number(p.median_bounty ?? 0),
      max_bounty: Number(p.max_bounty ?? 0),
      valid_rate: vr > 1 ? Math.min(1, vr / 100) : Math.max(0, vr),
      top_class: String(p.top_class ?? "OTHER"),
      classes: Array.isArray(p.classes)
        ? p.classes.map((c: unknown) => (Array.isArray(c) ? [String(c[0]), Number(c[1] ?? 0)] as [string, number] : ["OTHER", 0] as [string, number]))
        : undefined,
      sev_counts: [
        Number(sc[0] ?? 0),
        Number(sc[1] ?? 0),
        Number(sc[2] ?? 0),
        Number(sc[3] ?? 0),
        Number(sc[4] ?? 0),
      ],
      subdomains: Number(p.subdomains ?? 0),
      logo_file: normLogo(p.logo_file ?? p.logo),
    };
  });
  return {
    total: Number(raw?.total_programs ?? raw?.total ?? programs.length),
    programs,
  };
}

export async function getCveMatrix(limit = 10000): Promise<CveMatrixResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/cve-matrix?limit=${limit}`);
  const list = Array.isArray(raw?.points)
    ? raw.points
    : Array.isArray(raw?.rows)
      ? raw.rows
      : Array.isArray(raw)
        ? raw
        : [];
  const points: CveMatrixPoint[] = new Array(list.length);
  let kevCount = 0;
  let checkCount = 0;
  for (let i = 0; i < list.length; i++) {
    const r = list[i];
    if (Array.isArray(r)) {
      // [id, year, epss, cvss, kev, has_check, sev_idx, product, name_short]
      const kev = Boolean(r[4]);
      const has_check = Boolean(r[5]);
      if (kev) kevCount++;
      if (has_check) checkCount++;
      points[i] = {
        id: String(r[0] ?? ""),
        year: Number(r[1] ?? 2024),
        epss: Math.max(0, Math.min(1, Number(r[2] ?? 0))),
        cvss: r[3] != null ? Number(r[3]) : null,
        kev,
        has_check,
        sev_idx: Math.max(0, Math.min(4, Number(r[6] ?? 0))),
        product: String(r[7] ?? ""),
        name: String(r[8] ?? r[0] ?? ""),
      };
    } else {
      const kev = Boolean(r?.kev);
      const has_check = Boolean(r?.has_check ?? r?.template);
      if (kev) kevCount++;
      if (has_check) checkCount++;
      points[i] = {
        id: String(r?.id ?? ""),
        year: Number(r?.year ?? 2024),
        epss: Math.max(0, Math.min(1, Number(r?.epss ?? 0))),
        cvss: r?.cvss != null ? Number(r.cvss) : null,
        kev,
        has_check,
        sev_idx: Math.max(0, Math.min(4, Number(r?.sev_idx ?? 0))),
        product: String(r?.product ?? ""),
        name: String(r?.name_short ?? r?.name ?? r?.title ?? r?.id ?? ""),
      };
    }
  }
  return {
    total: Number(raw?.total ?? points.length),
    kev_count: Number(raw?.kev_count ?? kevCount),
    check_count: Number(raw?.with_check_count ?? raw?.check_count ?? checkCount),
    points,
  };
}
