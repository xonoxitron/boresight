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
  EnrichDiffItem,
  EnrichDiffResponse,
  EnrichResponse,
  EnrichedFinding,
  EngagementArtifact,
  EngagementDetail,
  EngagementSummary,
  FindingBypassItem,
  Graph,
  GraphSurface,
  HuntResponse,
  IngestStatus,
  LateralLinkItem,
  OsvAdvisoryItem,
  PayloadPassage,
  PayloadTopicSummary,
  ProgramDetailResponse,
  ProgramMatrixResponse,
  ProgramMatrixRow,
  ReceiptRecord,
  ReceiptRotateResponse,
  ReceiptVerifyResponse,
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
  SystemDoctorCheck,
  SystemDoctorResponse,
  SystemHealth,
  SystemModelEntry,
  SystemModelsResponse,
  TechniqueSourceSummary,
  TriageResponse,
  TriageTemplate,
  VerifyPackResponse,
} from "./types";
import { DEFENCES } from "./taxonomy";

/* --- In-Memory Local API Token Store (BORESIGHT_API_TOKEN) --- */

const SESSION_TOKEN_KEY = "boresight.apiToken";
let memoryApiToken: string | null = null;

type AuthListener = (reason: string) => void;
const authListeners = new Set<AuthListener>();

function readInitialSessionToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const t = window.sessionStorage.getItem(SESSION_TOKEN_KEY);
    return t && t.trim() ? t.trim() : null;
  } catch {
    return null;
  }
}

export function hasSessionPersistedToken(): boolean {
  return Boolean(readInitialSessionToken());
}

export function getApiToken(): string | null {
  if (memoryApiToken) return memoryApiToken;
  const sess = readInitialSessionToken();
  if (sess) memoryApiToken = sess;
  return memoryApiToken;
}

export function setApiToken(token: string, opts?: { persistSession?: boolean }) {
  const cleaned = token.trim();
  memoryApiToken = cleaned || null;
  if (typeof window !== "undefined") {
    try {
      if (opts?.persistSession && cleaned) {
        window.sessionStorage.setItem(SESSION_TOKEN_KEY, cleaned);
      } else {
        window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
      }
    } catch {
      /* ignore sessionStorage restrictions */
    }
  }
}

export function clearApiToken() {
  memoryApiToken = null;
  if (typeof window !== "undefined") {
    try {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    } catch {
      /* ignore */
    }
  }
}

export function onAuthRequired(fn: AuthListener): () => void {
  authListeners.add(fn);
  return () => {
    authListeners.delete(fn);
  };
}

function notifyAuthRequired(reason: string) {
  for (const fn of authListeners) {
    try {
      fn(reason);
    } catch {
      /* ignore listener errors */
    }
  }
}

export function getAuthHeaders(base?: HeadersInit): Headers {
  const headers = new Headers(base);
  const tok = getApiToken();
  if (tok && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${tok}`);
  }
  return headers;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

function isAuthChallenge(status: number, msg: string): boolean {
  if (status === 401) return true;
  if (status === 403) {
    const low = msg.toLowerCase();
    // Do NOT trigger token modal on --readonly database 403 errors
    if (low.includes("read-only") || low.includes("readonly")) return false;
    if (
      low.includes("token") ||
      low.includes("unauthorized") ||
      low.includes("bearer") ||
      low.includes("scope") ||
      low.includes("forbidden")
    ) {
      return true;
    }
  }
  return false;
}

/** Same-origin fetch wrapper that attaches the local API token and detects 401/403 auth challenges. */
export async function authFetch(url: string, init?: RequestInit): Promise<Response> {
  const headers = getAuthHeaders(init?.headers);
  const res = await fetch(url, { ...init, headers });
  if (res.status === 401 || res.status === 403) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const cloned = res.clone();
      const err = await cloned.json();
      if (err?.detail) msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
      else if (err?.error) {
        msg =
          typeof err.error === "string"
            ? err.error
            : typeof err.error?.message === "string"
              ? err.error.message
              : JSON.stringify(err.error);
      }
    } catch {
      /* ignore non-JSON body */
    }
    if (isAuthChallenge(res.status, msg)) {
      notifyAuthRequired(
        msg || "Authentication required. Enter a valid local BORESIGHT_API_TOKEN with sufficient scope.",
      );
    }
  }
  return res;
}

/** Pre-validate a candidate Bearer token against GET /api/v1/system/health before unlocking or mutating token state. */
export async function validateApiToken(
  candidate: string,
  signal?: AbortSignal,
): Promise<{ ok: true } | { ok: false; status: number; message: string }> {
  const cleaned = candidate.trim();
  if (!cleaned) {
    return { ok: false, status: 400, message: "Enter the local BORESIGHT_API_TOKEN value." };
  }
  try {
    const res = await fetch("/api/v1/system/health", {
      method: "GET",
      headers: { Authorization: `Bearer ${cleaned}` },
      signal,
    });
    if (res.ok) {
      return { ok: true };
    }
    let msg = `${res.status} ${res.statusText}`;
    try {
      const err = await res.json();
      if (err?.detail) msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
      else if (err?.error) {
        msg = typeof err.error === "string" ? err.error : JSON.stringify(err.error);
      }
    } catch {
      /* ignore non-JSON body */
    }
    if (res.status === 401) {
      return { ok: false, status: 401, message: msg || "Invalid or expired bearer token (401)." };
    }
    if (res.status === 403) {
      return { ok: false, status: 403, message: msg || "Token lacks required scope (403)." };
    }
    return { ok: false, status: res.status, message: msg };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      message: err instanceof Error ? err.message : "Could not reach local Boresight server.",
    };
  }
}

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = getAuthHeaders(init?.headers);
  const res = await fetch(url, { ...init, headers });
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const err = await res.json();
      if (err?.detail) msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
      else if (err?.error) {
        msg =
          typeof err.error === "string"
            ? err.error
            : typeof err.error?.message === "string"
              ? err.error.message
              : JSON.stringify(err.error);
      }
    } catch {
      /* ignore non-JSON error body */
    }
    if (isAuthChallenge(res.status, msg)) {
      notifyAuthRequired(msg);
    }
    throw new ApiError(msg, res.status);
  }
  return (await res.json()) as T;
}

/* --- Shared Client Cache keyed by data_at with bounded LRU eviction --- */

type CacheEntry<T> = {
  value: T;
  stamp: string;
  ts: number;
};

let activeDataStamp = "init";
const clientCache = new Map<string, CacheEntry<unknown>>();
const CACHE_MAX_ENTRIES = 64;
const CACHE_DEFAULT_TTL_MS = 5 * 60 * 1000;

export function setClientCacheVersion(dataAt: string | null | undefined) {
  const next = dataAt ? String(dataAt) : "init";
  if (next !== activeDataStamp) {
    activeDataStamp = next;
    clientCache.clear();
  }
}

export function invalidateClientCache(prefix?: string) {
  if (!prefix) {
    clientCache.clear();
    return;
  }
  for (const key of [...clientCache.keys()]) {
    if (key.startsWith(prefix)) clientCache.delete(key);
  }
}

function cacheGet<T>(key: string, ttlMs = CACHE_DEFAULT_TTL_MS): T | null {
  const hit = clientCache.get(key);
  if (!hit) return null;
  if (hit.stamp !== activeDataStamp || Date.now() - hit.ts > ttlMs) {
    clientCache.delete(key);
    return null;
  }
  // Refresh LRU order
  clientCache.delete(key);
  clientCache.set(key, hit);
  return hit.value as T;
}

function cacheSet<T>(key: string, value: T) {
  if (clientCache.has(key)) clientCache.delete(key);
  clientCache.set(key, { value, stamp: activeDataStamp, ts: Date.now() });
  while (clientCache.size > CACHE_MAX_ENTRIES) {
    const oldest = clientCache.keys().next().value;
    if (oldest !== undefined) clientCache.delete(oldest);
    else break;
  }
}

function normLogo(logo: string | null | undefined): string | null {
  if (!logo) return null;
  if (logo.startsWith("/") || logo.startsWith("data:")) return logo;
  return `/logos/${encodeURIComponent(logo)}`;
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

export async function getGraph(signal?: AbortSignal): Promise<Graph> {
  const cached = cacheGet<Graph>("graph");
  if (cached) return cached;
  const raw = await fetchJson<Partial<Graph>>("/api/graph", { signal });
  const topPrograms = Array.isArray(raw.topPrograms)
    ? raw.topPrograms.map((p) => ({ ...p, logo: normLogo(p.logo) }))
    : [];
  const out: Graph = {
    ...EMPTY_GRAPH,
    ...raw,
    cveYears: Array.isArray(raw.cveYears) ? raw.cveYears : [],
    cveRing: Array.isArray(raw.cveRing) ? raw.cveRing : [],
    surfaces: Array.isArray(raw.surfaces) ? raw.surfaces : [],
    classes: Array.isArray(raw.classes) ? raw.classes : [],
    links: Array.isArray(raw.links) ? raw.links : [],
    topPrograms,
  };
  cacheSet("graph", out);
  return out;
}

export async function getProgramDetail(
  handleOrName: string,
  signal?: AbortSignal,
): Promise<ProgramDetailResponse | null> {
  const key = `program:${handleOrName.toLowerCase()}`;
  const cached = cacheGet<ProgramDetailResponse>(key);
  if (cached) return cached;

  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>(`/api/program/${encodeURIComponent(handleOrName)}`, { signal });
    let surface: GraphSurface | null = null;
    if (raw?.surface && typeof raw.surface === "object") {
      const sf = raw.surface;
      const branchesRaw = Array.isArray(sf.branches) ? sf.branches : [];
      const branches: [string, string, number][] = branchesRaw.map((b: unknown) =>
        Array.isArray(b)
          ? [String(b[0] ?? ""), String(b[1] ?? ""), Number(b[2] ?? 0)]
          : // eslint-disable-next-line @typescript-eslint/no-explicit-any
            [String((b as any)?.name ?? ""), String((b as any)?.suffix ?? (b as any)?.domain ?? ""), Number((b as any)?.count ?? 0)],
      );
      surface = {
        program: String(sf.program ?? raw.name ?? handleOrName),
        total: Number(sf.total ?? raw.subdomains ?? 0),
        branches,
      };
    }
    const vr = Number(raw?.valid_rate ?? 0);
    const out: ProgramDetailResponse = {
      name: String(raw?.name ?? handleOrName),
      handle: String(raw?.handle ?? handleOrName),
      count: Number(raw?.count ?? raw?.reports ?? 0),
      bounty: Number(raw?.bounty ?? raw?.total_bounty ?? 0),
      median_bounty: typeof raw?.median_bounty === "number" ? raw.median_bounty : undefined,
      max_bounty: typeof raw?.max_bounty === "number" ? raw.max_bounty : undefined,
      valid_rate: vr > 1 ? Math.min(1, vr / 100) : Math.max(0, vr),
      logo: normLogo(raw?.logo ?? raw?.logo_file),
      classes: Array.isArray(raw?.classes)
        ? raw.classes.map((c: unknown) =>
            Array.isArray(c) ? [String(c[0]), Number(c[1] ?? 0)] as [string, number] : ["OTHER", 0] as [string, number],
          )
        : [],
      surface,
    };
    cacheSet(key, out);
    return out;
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
    // Fallback to cached graph lookup matching both handle and name
    const g = await getGraph(signal);
    const needle = handleOrName.trim().toLowerCase();
    const match = g.topPrograms.find(
      (p) =>
        p.name.toLowerCase() === needle ||
        (p.handle && p.handle.toLowerCase() === needle) ||
        p.name.toLowerCase().replace(/\s+/g, "") === needle.replace(/[-_\s]+/g, ""),
    );
    if (!match) return null;
    const sf =
      g.surfaces.find(
        (x) =>
          x.program.toLowerCase() === match.name.toLowerCase() ||
          x.program.toLowerCase() === needle,
      ) ?? null;
    return {
      name: match.name,
      handle: match.handle || handleOrName,
      count: match.count,
      bounty: match.bounty,
      logo: match.logo,
      classes: match.classes,
      surface: sf,
    };
  }
}

export async function getChains(signal?: AbortSignal): Promise<ChainsResponse> {
  const cached = cacheGet<ChainsResponse>("chains");
  if (cached) return cached;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/chains", { signal });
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
  const out: ChainsResponse = {
    class_links,
    fix_chains,
    duplicate_clusters,
    total_links: Number(sum.class_link_count ?? raw?.total_links ?? class_links.length),
    total_refs: Number(sum.bypass_ref_edges ?? raw?.total_refs ?? fix_chains.length),
    total_duplicates: Number(sum.duplicate_edges ?? raw?.total_duplicates ?? duplicate_clusters.length),
  };
  cacheSet("chains", out);
  return out;
}

export async function getReports(
  params: {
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
  },
  signal?: AbortSignal,
): Promise<{ total: number; rows: ReportListItem[] }> {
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
  const raw = await fetchJson<any>(`/api/reports?${sp.toString()}`, { signal });
  const rows: ReportListItem[] = Array.isArray(raw?.rows)
    ? raw.rows
    : Array.isArray(raw?.reports)
      ? raw.reports
      : [];
  return { total: Number(raw?.total ?? rows.length), rows };
}

export async function getReportDetail(id: number, signal?: AbortSignal): Promise<ReportDetail> {
  const cacheKey = `report:${id}`;
  const cached = cacheGet<ReportDetail>(cacheKey);
  if (cached) return cached;

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/report/${id}`, { signal });
  const base = raw?.report && typeof raw.report === "object" ? { ...raw.report, ...raw } : raw;
  delete base.report;
  const out = {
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
  cacheSet(cacheKey, out);
  return out;
}

export async function getSimilarReports(
  id: number,
  limit = 8,
  signal?: AbortSignal,
): Promise<SimilarResponse> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>(`/api/v1/similar/${id}?limit=${limit}`, { signal });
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
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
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

export async function semanticSearch(
  payload: {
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
  },
  signal?: AbortSignal,
): Promise<SemanticSearchResponse> {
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
    signal,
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

export async function getBypasses(signal?: AbortSignal): Promise<BypassesIndex> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/bypasses", { signal });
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
  signal?: AbortSignal,
): Promise<{
  id: string;
  name: string;
  about: string;
  count: number;
  rows: ReportListItem[];
}> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/bypasses/${encodeURIComponent(tag)}?limit=${limit}`, { signal });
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

export async function getPayloads(
  source?: string,
  signal?: AbortSignal,
): Promise<{
  total: number;
  topics: PayloadTopicSummary[];
  sources: TechniqueSourceSummary[];
}> {
  const qs = source ? `?source=${encodeURIComponent(source)}` : "";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/payloads${qs}`, { signal });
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
  signal?: AbortSignal,
): Promise<{
  topic: string;
  class_id: string | null;
  sources: string[];
  rows: PayloadPassage[];
}> {
  const qs = source ? `?source=${encodeURIComponent(source)}` : "";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/payloads/${encodeURIComponent(topic)}${qs}`, { signal });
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

export async function getCvesList(
  params?: {
    q?: string;
    product?: string;
    kev?: boolean;
    with_check?: boolean;
    severity?: string;
    offset?: number;
    limit?: number;
  },
  signal?: AbortSignal,
): Promise<{
  stats: { registered: number; total: number; with_check: number; exploited: number; exploited_with_check: number };
  total: number;
  rows: CveDetail[];
  products: { product: string; count: number }[];
}> {
  const sp = new URLSearchParams();
  if (params?.q) sp.set("q", params.q);
  if (params?.product) sp.set("product", params.product);
  if (params?.kev) sp.set("kev", "true");
  if (params?.with_check) sp.set("with_check", "true");
  if (params?.severity) sp.set("severity", params.severity);
  if (params?.offset) sp.set("offset", String(params.offset));
  sp.set("limit", String(params?.limit ?? 40));

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/cves?${sp.toString()}`, { signal });
  const st = raw?.stats ?? {};
  const rows: CveDetail[] = Array.isArray(raw?.rows)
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
    total: Number(raw?.total ?? rows.length),
    rows,
    products,
  };
}

export async function getCvesOverview(signal?: AbortSignal): Promise<{
  stats: { registered: number; total: number; with_check: number; exploited: number; exploited_with_check: number };
  recent: CveDetail[];
  products: { product: string; count: number }[];
}> {
  const res = await getCvesList({ kev: true, with_check: true, limit: 40 }, signal);
  return { stats: res.stats, recent: res.rows, products: res.products };
}

export async function getCveDetail(id: string, signal?: AbortSignal): Promise<CveDetail> {
  const cacheKey = `cve:${id.toUpperCase()}`;
  const cached = cacheGet<CveDetail>(cacheKey);
  if (cached) return cached;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/cve/${encodeURIComponent(id)}`, { signal });
  const out = { ...raw, is_stub: Boolean(raw?.stub ?? raw?.is_stub) } as CveDetail;
  cacheSet(cacheKey, out);
  return out;
}

export async function findCvesQuick(
  q: string,
  signal?: AbortSignal,
): Promise<{ id: string; title: string | null; cvss: number | null; product: string | null; kev: number }[]> {
  try {
    const raw = await fetchJson<unknown>(`/api/cve-find?q=${encodeURIComponent(q)}`, { signal });
    if (Array.isArray(raw)) return raw;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    if (Array.isArray((raw as any)?.rows)) return (raw as any).rows;
    return [];
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
    return [];
  }
}

export async function getCustomDocs(q = "", signal?: AbortSignal): Promise<CustomDoc[]> {
  const url = q ? `/api/v1/docs?q=${encodeURIComponent(q)}` : "/api/v1/docs";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(url, { signal });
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

export async function runTriage(
  payload: {
    title: string;
    description: string;
    program?: string;
    weakness?: string;
    severity_claim?: string;
    cvss_vector?: string;
    cvss_score?: number;
    template?: TriageTemplate;
  },
  signal?: AbortSignal,
): Promise<TriageResponse> {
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
      cvss_vector: payload.cvss_vector || undefined,
      cvss_score: typeof payload.cvss_score === "number" ? payload.cvss_score : undefined,
      template: payload.template || "h1",
    }),
    signal,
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
    mode: typeof raw?.mode === "string" ? raw.mode : undefined,
    template: typeof raw?.template === "string" ? raw.template : payload.template || "h1",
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
    cvss_vector: typeof raw?.cvss_vector === "string" ? raw.cvss_vector : payload.cvss_vector ?? null,
    cvss_score:
      typeof raw?.cvss_score === "number"
        ? raw.cvss_score
        : typeof payload.cvss_score === "number"
          ? payload.cvss_score
          : null,
    receipt: raw.receipt ?? null,
    tok_per_sec: raw?.telemetry?.decode_tok_per_sec ?? raw?.tok_per_sec,
    latency_ms: raw?.telemetry?.latency_ms ?? raw?.latency_ms,
  };
}

export async function runHunt(
  payload: {
    target: string;
    stack?: string[];
    focus?: string;
    limit?: number;
  },
  signal?: AbortSignal,
): Promise<HuntResponse> {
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
    signal,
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

/** Format structured policy violation objects cleanly as `[priority] title: reason` (never `[object Object]`). */
export function formatPolicyViolation(v: unknown): string {
  if (v === null || v === undefined) return "";
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  if (typeof v === "object") {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const obj = v as Record<string, any>;
    const pri = obj.priority
      ? `[${String(obj.priority)}] `
      : obj.severity
        ? `[${String(obj.severity).toUpperCase()}] `
        : "";
    const title = String(obj.title || obj.rule_id || obj.target || "Policy violation").trim();
    const reason = obj.reason ? `: ${String(obj.reason)}` : "";
    const targetSuffix =
      obj.target && !title.includes(String(obj.target)) ? ` (${String(obj.target)})` : "";
    return `${pri}${title}${targetSuffix}${reason}`.trim();
  }
  return String(v);
}

/** Format structured doctor check `detail` dicts into concise `k=v` summaries (never `[object Object]`). */
export function formatDoctorDetail(detail: unknown): string {
  if (detail === null || detail === undefined) return "";
  if (typeof detail === "string") return detail;
  if (typeof detail === "number" || typeof detail === "boolean") return String(detail);
  if (Array.isArray(detail)) {
    return detail.map((x) => formatDoctorDetail(x)).filter(Boolean).join(", ");
  }
  if (typeof detail === "object") {
    const parts: string[] = [];
    for (const [k, v] of Object.entries(detail as Record<string, unknown>)) {
      if (v === null || v === undefined || v === "") continue;
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        parts.push(`${k}=${String(v)}`);
      } else if (Array.isArray(v)) {
        parts.push(
          `${k}=[${v
            .map((x) => (typeof x === "object" && x !== null ? JSON.stringify(x) : String(x)))
            .join(",")}]`,
        );
      } else if (typeof v === "object") {
        const sub = Object.entries(v as Record<string, unknown>)
          .filter(([, sv]) => sv !== null && sv !== undefined && sv !== "")
          .slice(0, 6)
          .map(([sk, sv]) =>
            typeof sv === "object" && sv !== null ? `${sk}=${JSON.stringify(sv)}` : `${sk}=${String(sv)}`,
          )
          .join(", ");
        if (sub) parts.push(`${k}={${sub}}`);
      }
    }
    return parts.join(" · ");
  }
  return String(detail);
}

// Shared normalizer for enriched findings (reused by runEnrich and runEnrichDiff)
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function normalizeEnrichedFinding(f: any, idx: number, defaultScanner = "scanner"): EnrichedFinding {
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

  const normOsvList = (arr: unknown): OsvAdvisoryItem[] => {
    if (!Array.isArray(arr)) return [];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return arr.map((x: any, k: number) => {
      const toStrList = (val: unknown): string[] => {
        if (Array.isArray(val)) {
          return val.map((v) => (typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)));
        }
        if (typeof val === "string" && val.trim()) {
          try {
            const p = JSON.parse(val);
            if (Array.isArray(p)) {
              return p.map((v) => (typeof v === "object" && v !== null ? JSON.stringify(v) : String(v)));
            }
          } catch {
            return [val.trim()];
          }
        }
        return [];
      };
      return {
        id: String(x?.id ?? x?.advisory_id ?? `OSV-${k + 1}`),
        ecosystem: x?.ecosystem ? String(x.ecosystem) : null,
        package: x?.package ? String(x.package) : null,
        aliases: toStrList(x?.aliases ?? x?.aliases_json),
        summary: x?.summary ? String(x.summary) : null,
        severity: x?.severity ? String(x.severity) : null,
        cvss: typeof x?.cvss === "number" ? x.cvss : null,
        affected_ranges: toStrList(x?.affected_ranges),
        fixed_versions: toStrList(x?.fixed_versions),
      };
    });
  };

  const normBypassList = (arr: unknown): FindingBypassItem[] => {
    if (!Array.isArray(arr)) return [];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return arr
      .map((b: any) => ({
        id: Number(b?.id ?? b?.report_id ?? 0),
        title: String(b?.title ?? `Report #${b?.id ?? b?.report_id ?? 0}`),
        program: b?.program ?? b?.program_name ?? null,
        got_past: Array.isArray(b?.got_past) ? b.got_past.map(String) : [],
      }))
      .filter((b) => b.id > 0);
  };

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
  const medBounty =
    typeof f?.empirical_median_bounty_usd === "number"
      ? f.empirical_median_bounty_usd
      : typeof f?.median_bounty_usd === "number"
        ? f.median_bounty_usd
        : null;

  return {
    index: typeof f?.index === "number" ? f.index : idx,
    fingerprint: typeof f?.fingerprint === "string" ? f.fingerprint : undefined,
    scanner: String(f?.source_format ?? f?.scanner ?? defaultScanner),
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
    empirical_median_bounty_usd: medBounty,
    nuclei_template: template ? String(template) : null,
    nuclei_cmd: nucleiCmd ? String(nucleiCmd) : null,
    description: desc ? String(desc) : null,
    remediation: rem ? String(rem) : null,
    osv_advisories: normOsvList(f?.osv_advisories),
    bypasses: normBypassList(f?.bypasses),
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
}

export async function runEnrich(
  payload: {
    content: string;
    format?: string;
    filename?: string;
    limit?: number;
    fail_on?: string;
    epss_threshold_pct?: number;
  },
  signal?: AbortSignal,
): Promise<EnrichResponse> {
  const clampedLimit = Math.max(1, Math.min(10, Math.round(payload.limit ?? 3)));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/enrich", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      content: payload.content,
      format: payload.format && payload.format !== "auto" ? payload.format : "auto",
      limit: clampedLimit,
      fail_on: payload.fail_on || "none",
      epss_threshold_pct: payload.epss_threshold_pct ?? 50,
    }),
    signal,
  });

  const rawFindings = Array.isArray(raw?.findings)
    ? raw.findings
    : Array.isArray(raw?.enriched)
      ? raw.enriched
      : Array.isArray(raw?.results)
        ? raw.results
        : [];

  const detectedFmt = String(
    raw?.format_detected ?? raw?.summary?.format_detected ?? raw?.format ?? payload.format ?? "auto",
  );
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const findings: EnrichedFinding[] = rawFindings.map((f: any, idx: number) =>
    normalizeEnrichedFinding(f, idx, detectedFmt),
  );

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

  const rawInputFindings = Number(
    sum.raw_input_findings ?? raw?.raw_input_findings ?? sum.total_findings ?? findings.length,
  );
  const truncated = Boolean(sum.truncated ?? raw?.truncated ?? rawInputFindings > findings.length);
  const rawViolations = Array.isArray(raw?.policy_violations)
    ? raw.policy_violations
    : Array.isArray(sum?.policy_violations)
      ? sum.policy_violations
      : [];
  const policyViolations: string[] = rawViolations.map(formatPolicyViolation).filter(Boolean);
  const policyPassed =
    typeof raw?.policy_passed === "boolean"
      ? raw.policy_passed
      : typeof sum?.policy_passed === "boolean"
        ? sum.policy_passed
        : policyViolations.length === 0;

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
    raw_input_findings: rawInputFindings,
    truncated,
    total_enriched: Number(
      sum.total_findings ?? raw?.total_enriched ?? raw?.enriched_count ?? findings.length,
    ),
    fail_on: String(raw?.fail_on ?? sum?.fail_on ?? payload.fail_on ?? "none"),
    epss_threshold_pct: Number(raw?.epss_threshold_pct ?? sum?.epss_threshold_pct ?? payload.epss_threshold_pct ?? 50),
    policy_passed: policyPassed,
    policy_violations: policyViolations,
    counts,
    findings,
    markdown: md,
    sarif: raw?.sarif ?? null,
    receipt: raw?.receipt ?? null,
  };
}

export async function runEnrichDiff(
  payload: {
    baseline: string;
    current: string;
    format?: string;
    fail_on?: string;
    fail_on_new?: boolean;
    epss_threshold_pct?: number;
    limit?: number;
  },
  signal?: AbortSignal,
): Promise<EnrichDiffResponse> {
  const clampedLimit = Math.max(1, Math.min(10, Math.round(payload.limit ?? 3)));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/enrich/diff", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      baseline: payload.baseline,
      current: payload.current,
      format: payload.format && payload.format !== "auto" ? payload.format : "auto",
      fail_on: payload.fail_on || "none",
      fail_on_new: Boolean(payload.fail_on_new),
      epss_threshold_pct: payload.epss_threshold_pct ?? 50,
      limit: clampedLimit,
    }),
    signal,
  });

  const items: EnrichDiffItem[] = [];
  const pushBucket = (arr: unknown, status: EnrichDiffItem["status"]) => {
    if (!Array.isArray(arr)) return;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    arr.forEach((entry: any, idx: number) => {
      const fRaw = entry?.finding ?? entry;
      const finding = normalizeEnrichedFinding(fRaw, idx, "diff");
      const prevPriority = entry?.previous_priority ?? entry?.prev_priority ?? null;
      const prevSeverity = entry?.previous_severity ?? entry?.prev_severity ?? null;
      const prevKev =
        typeof entry?.previous_kev_active === "boolean"
          ? entry.previous_kev_active
          : typeof entry?.prev_kev_active === "boolean"
            ? entry.prev_kev_active
            : null;
      const epssDelta =
        typeof entry?.epss_delta === "number"
          ? entry.epss_delta
          : typeof entry?.epss_delta_pct === "number"
            ? entry.epss_delta_pct / 100
            : null;

      let reason: string | null = entry?.reason
        ? String(entry.reason)
        : entry?.escalation_reason
          ? String(entry.escalation_reason)
          : null;
      if (!reason && status === "ESCALATED") {
        const parts: string[] = [];
        if (prevPriority) parts.push(`${String(prevPriority)} -> ${finding.priority}`);
        if (
          prevSeverity &&
          finding.severity &&
          String(prevSeverity).toLowerCase() !== finding.severity.toLowerCase()
        ) {
          parts.push(`sev ${String(prevSeverity)} -> ${finding.severity}`);
        }
        if (prevKev === false && finding.kev) {
          parts.push("added to CISA KEV");
        }
        if (epssDelta != null && epssDelta !== 0) {
          parts.push(`EPSS ${epssDelta >= 0 ? "+" : ""}${(epssDelta * 100).toFixed(1)}%`);
        }
        if (parts.length > 0) reason = parts.join(" · ");
      }

      items.push({
        status,
        fingerprint: String(entry?.fingerprint ?? finding.fingerprint ?? `${status}-${idx}`),
        finding,
        reason,
        epss_delta: epssDelta,
        prev_priority: prevPriority ? String(prevPriority) : null,
        previous_priority: prevPriority ? String(prevPriority) : null,
        previous_severity: prevSeverity ? String(prevSeverity) : null,
        previous_kev_active: prevKev,
      });
    });
  };

  pushBucket(raw?.new, "NEW");
  pushBucket(raw?.escalated, "ESCALATED");
  pushBucket(raw?.persisting, "PERSISTING");
  pushBucket(raw?.fixed, "FIXED");

  const sum = raw?.summary ?? {};
  const rawDiffViolations = Array.isArray(raw?.policy_violations)
    ? raw.policy_violations
    : Array.isArray(sum?.policy_violations)
      ? sum.policy_violations
      : Array.isArray(raw?.current_summary?.policy_violations)
        ? raw.current_summary.policy_violations
        : [];
  const policyViolations: string[] = rawDiffViolations.map(formatPolicyViolation).filter(Boolean);

  return {
    policy_passed: Boolean(sum?.policy_passed ?? raw?.policy_passed ?? true),
    policy_violations: policyViolations,
    counts: {
      new: Number(sum?.new_count ?? (Array.isArray(raw?.new) ? raw.new.length : 0)),
      escalated: Number(sum?.escalated_count ?? (Array.isArray(raw?.escalated) ? raw.escalated.length : 0)),
      fixed: Number(sum?.fixed_count ?? (Array.isArray(raw?.fixed) ? raw.fixed.length : 0)),
      persisting: Number(sum?.persisting_count ?? (Array.isArray(raw?.persisting) ? raw.persisting.length : 0)),
    },
    items,
    markdown: typeof raw?.markdown === "string" ? raw.markdown : "",
    receipt: raw?.receipt ?? null,
  };
}

export async function getAgentSessions(signal?: AbortSignal): Promise<AgentSessionSummary[]> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>("/api/v1/agent/sessions", { signal });
    return Array.isArray(raw?.sessions) ? raw.sessions : Array.isArray(raw) ? raw : [];
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
    return [];
  }
}

export async function getAgentSession(id: string, signal?: AbortSignal): Promise<AgentSessionDetail> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/agent/sessions/${encodeURIComponent(id)}`, { signal });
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

export async function getReceipts(
  limit = 50,
  signal?: AbortSignal,
): Promise<{ receipts: ReceiptRecord[]; chain_valid?: boolean }> {
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const raw = await fetchJson<any>(`/api/v1/receipts?limit=${limit}`, { signal });
    const receipts = Array.isArray(raw?.receipts) ? raw.receipts : Array.isArray(raw?.rows) ? raw.rows : [];
    return { receipts, chain_valid: raw?.chain_valid };
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
    return { receipts: [] };
  }
}

export async function verifyReceiptsChain(
  sessionId?: string,
  signal?: AbortSignal,
): Promise<ReceiptVerifyResponse> {
  const qs = sessionId ? `?session_id=${encodeURIComponent(sessionId)}` : "";
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/receipts/verify${qs}`, { signal });
  const brokenRaw = Array.isArray(raw?.broken_ids)
    ? raw.broken_ids
    : Array.isArray(raw?.broken)
      ? raw.broken
      : [];
  return {
    ok: Boolean(raw?.ok ?? raw?.chain_valid ?? brokenRaw.length === 0),
    checked: Number(raw?.checked ?? raw?.count ?? 0),
    broken_ids: brokenRaw.map(String),
    key_ids: Array.isArray(raw?.key_ids) ? raw.key_ids.map(String) : undefined,
  };
}

export async function rotateReceiptKey(): Promise<ReceiptRotateResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/receipts/rotate", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
  });
  return {
    rotated: Boolean(raw?.rotated ?? raw?.ok ?? true),
    key_id: raw?.key_id ?? raw?.active_key_id ?? null,
    prev_key_id: raw?.prev_key_id ?? raw?.previous_key_id ?? null,
    detail: raw?.detail ?? raw?.message ?? null,
  };
}

export async function getSystemHealth(signal?: AbortSignal): Promise<SystemHealth> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/system/health", { signal });
  const a = raw?.asmie ?? {};
  const emb = raw?.embeddings ?? raw?.embedder ?? {};
  const sq = raw?.sqlite ?? {};
  const dbObj = raw?.database ?? {};
  const loadedScopes = emb?.loaded_scopes && typeof emb.loaded_scopes === "object"
    ? Object.values(emb.loaded_scopes) as { rows?: number }[]
    : [];
  const vecsInRam = loadedScopes.reduce((t, s) => t + Number(s?.rows ?? 0), 0);
  const ramBytes = Number(emb?.total_vector_ram_bytes ?? 0);
  const dataAt = dbObj?.data_at ?? sq?.data_at ?? raw?.data_at ?? null;
  if (dataAt) setClientCacheVersion(String(dataAt));

  const sandboxLayers: string[] = Array.isArray(a?.sandbox_layers)
    ? a.sandbox_layers.map(String)
    : Array.isArray(raw?.sandbox_layers)
      ? raw.sandbox_layers.map(String)
      : [];

  const rc = a.radix_cache && typeof a.radix_cache === "object" ? a.radix_cache : null;
  const st = a.spec_tree && typeof a.spec_tree === "object" ? a.spec_tree : null;
  const sx = a.sampler_ext && typeof a.sampler_ext === "object" ? a.sampler_ext : null;

  return {
    ok: raw?.status === "ok" || Boolean(raw?.ok),
    offline_mode: Boolean(raw?.offline_mode ?? true),
    version: raw?.version ?? "0.7.0",
    uptime_sec: raw?.uptime_s ?? raw?.uptime_sec,
    asmie: {
      available: Boolean(a.available),
      version: a.cpu?.asmie_version ? `v${String(a.cpu.asmie_version).replace(/^v/, "")}` : "v0.5.0",
      isa: a.accel_backend || a.backend_name || a.cpu?.frontier_backend || a.cpu?.arch || "x86_64-avx2-fma",
      accel_backend: a.accel_backend || a.backend_name || a.cpu?.frontier_backend || undefined,
      v5_accel_ready: Boolean(a.v5_accel_ready),
      threads: a.threads,
      kv_dtype: a.kv_dtype,
      pool_size: a.ctx_pool_size,
      model_id: a.model?.id || a.model_id,
      model_loaded: Boolean(a.loaded),
      aspx_prefix_cached:
        Number(rc?.entries ?? 0) > 0 || Number(a.aspx_prefix_cache?.entries ?? 0) > 0,
      repack_weights: Boolean(a.repack_weights),
      flash_attn_v2: Boolean(a.flash_attn_v2),
      adaptive_kv:
        typeof a.adaptive_kv === "object" && a.adaptive_kv !== null
          ? Boolean(a.adaptive_kv.enabled)
          : Boolean(a.adaptive_kv),
      tokenizer_backend: a.tokenizer_backend ? String(a.tokenizer_backend) : undefined,
      grammar_backend: a.grammar_backend ? String(a.grammar_backend) : undefined,
      radix_cache: rc
        ? {
            enabled: Boolean(rc.enabled ?? rc.backend === "asmie_radix_cache_v5"),
            entries: Number(rc.entries ?? 0),
            bytes_used: Number(rc.used_bytes ?? rc.bytes_used ?? 0),
            max_bytes: Number(rc.max_bytes ?? 0),
            hits: Number(rc.hits ?? 0),
            misses: Number(rc.misses ?? 0),
            hit_rate: Number(rc.hit_rate ?? 0),
            prefix_hit_tokens: Number(rc.tokens_saved ?? rc.prefix_hit_tokens ?? 0),
            insert_skips: Number(rc.insert_skips ?? 0),
          }
        : undefined,
      spec_tree: st
        ? {
            enabled: Boolean(st.enabled),
            mode: st.mode ? String(st.mode) : undefined,
            draft_len: typeof st.draft_len === "number" ? st.draft_len : undefined,
            tree_width: typeof st.tree_width === "number" ? st.tree_width : undefined,
            runs: Number(st.runs ?? 0),
            drafted: Number(st.drafted ?? 0),
            accepted: Number(st.accepted ?? 0),
            accept_rate: Number(st.acceptance_rate ?? st.accept_rate ?? 0),
          }
        : undefined,
      sampler_ext: sx
        ? {
            supported: Array.isArray(sx.supported) ? sx.supported.length > 0 : Boolean(sx.supported),
            default_dry_multiplier:
              typeof sx.dry_multiplier_default === "number"
                ? sx.dry_multiplier_default
                : typeof sx.default_dry_multiplier === "number"
                  ? sx.default_dry_multiplier
                  : undefined,
          }
        : undefined,
      lora_id: a.lora?.attached ? a.lora?.path?.split("/").pop() || "attached" : null,
      lora_path: a.lora?.path ?? null,
      sandbox_layers: sandboxLayers,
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
      path: dbObj.path || sq.db_path || sq.path,
      size_mb:
        typeof dbObj.size_mb === "number"
          ? dbObj.size_mb
          : typeof sq.db_bytes === "number"
            ? sq.db_bytes / (1024 * 1024)
            : sq.size_mb,
      journal_mode: dbObj.journal_mode || sq.journal_mode,
      fts_ok: Boolean(dbObj.ok ?? sq.ok ?? true),
      readonly: Boolean(sq.readonly ?? dbObj.readonly ?? false),
      reports_total: typeof dbObj.reports_total === "number" ? dbObj.reports_total : undefined,
      custom_docs_count:
        typeof raw?.custom_docs_count === "number"
          ? raw.custom_docs_count
          : typeof dbObj.custom_docs_count === "number"
            ? dbObj.custom_docs_count
            : undefined,
      data_at: dataAt,
    },
  };
}

export async function getSystemDoctor(
  opts?: { fast?: boolean; embedderOnly?: boolean },
  signal?: AbortSignal,
): Promise<SystemDoctorResponse> {
  const sp = new URLSearchParams();
  if (opts?.fast !== false) sp.set("fast", "true");
  if (opts?.embedderOnly) sp.set("embedder_only", "true");
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/system/doctor?${sp.toString()}`, { signal });
  const rawChecks = Array.isArray(raw?.checks) ? raw.checks : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const checks: SystemDoctorCheck[] = rawChecks.map((c: any) => {
    const rawDetail = c?.detail ?? c?.message;
    return {
      name: String(c?.check ?? c?.name ?? "check"),
      ok: Boolean(c?.ok),
      detail: formatDoctorDetail(rawDetail),
      rawDetail: typeof rawDetail === "object" && rawDetail !== null ? rawDetail : undefined,
      severity: c?.ok ? "ok" : c?.critical === false ? "warn" : "error",
    };
  });
  return {
    ok: Boolean(raw?.ok ?? checks.every((c) => c.ok)),
    checks,
    summary: raw?.profile ? `Profile: ${raw.profile} (${raw.version || "0.7.0"})` : undefined,
    raw,
  };
}

export async function verifyPortablePack(signal?: AbortSignal): Promise<VerifyPackResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/system/verify-pack", { signal });
  const errors = Array.isArray(raw?.errors) ? raw.errors.map(String) : [];
  if (raw?.present === false && errors.length === 0) {
    errors.push(String(raw?.detail || "No portable pack directory found under data/portable/latest."));
  }
  return {
    ok: Boolean(raw?.passed ?? raw?.ok ?? (raw?.present !== false && errors.length === 0)),
    pack_dir: raw?.pack_dir ? String(raw.pack_dir) : undefined,
    files_checked: typeof raw?.files_checked === "number" ? raw.files_checked : undefined,
    errors,
    warnings: Array.isArray(raw?.warnings) ? raw.warnings.map(String) : undefined,
    summary: raw?.detail ? String(raw.detail) : undefined,
    raw,
  };
}

export async function getSystemModels(
  opts?: { verify?: boolean; fast?: boolean },
  signal?: AbortSignal,
): Promise<SystemModelsResponse> {
  const sp = new URLSearchParams({
    profile: "all",
    verify: opts?.verify ? "true" : "false",
    fast: opts?.fast !== false ? "true" : "false",
  });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/system/models?${sp.toString()}`, { signal });
  const rawArtifacts = Array.isArray(raw?.artifacts)
    ? raw.artifacts
    : Array.isArray(raw?.models)
      ? raw.models
      : [];
  const rawVer = raw?.verification && typeof raw.verification === "object" ? raw.verification : null;
  const verById = new Map<string, { ok?: boolean; detail?: string }>();
  if (rawVer && Array.isArray(rawVer.results)) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    for (const r of rawVer.results as any[]) {
      const k = String(r?.id ?? r?.name ?? r?.filename ?? "");
      if (k) {
        verById.set(k, {
          ok: Boolean(r?.ok ?? r?.sha256_match),
          detail: r?.detail ? String(r.detail) : undefined,
        });
      }
    }
  }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const models: SystemModelEntry[] = rawArtifacts.map((a: any) => {
    const bytes = Number(a?.bytes ?? a?.actual_bytes ?? a?.expected_bytes ?? 0);
    const id = String(a?.id ?? a?.name ?? a?.filename ?? "artifact");
    const vMatch = verById.get(id);
    const shaMatch =
      typeof a?.sha256_match === "boolean"
        ? a.sha256_match
        : typeof vMatch?.ok === "boolean"
          ? vMatch.ok
          : null;
    return {
      id,
      kind: String(a?.kind ?? a?.role ?? a?.group ?? "model"),
      path: a?.path ? String(a.path) : undefined,
      exists: Boolean(a?.present ?? a?.exists),
      active: Boolean(a?.active),
      size_mb: bytes > 0 ? bytes / (1024 * 1024) : null,
      sha256_prefix: a?.sha256 ? String(a.sha256).slice(0, 12) : null,
      verified: opts?.verify ? shaMatch !== null : null,
      sha256_match: shaMatch,
      verification_detail: vMatch?.detail ?? (a?.verification_detail ? String(a.verification_detail) : null),
    };
  });
  const verification = rawVer
    ? {
        ok: Boolean(rawVer.ok ?? rawVer.passed ?? Number(rawVer.failed ?? 0) === 0),
        checked: Number(
          rawVer.checked ??
            rawVer.total ??
            (Array.isArray(rawVer.results) ? rawVer.results.length : models.filter((m) => m.exists).length),
        ),
        failed: Number(rawVer.failed ?? 0),
        summary: rawVer.summary ? String(rawVer.summary) : undefined,
      }
    : null;
  return {
    models,
    active_llm: raw?.active_llm ?? null,
    active_embedder: raw?.active_embedder ?? null,
    active_lora: raw?.active_lora ?? null,
    sandbox_layers: Array.isArray(raw?.sandbox_layers) ? raw.sandbox_layers.map(String) : undefined,
    verification,
  };
}

/* --- Engagement Workspaces (`/api/v1/engagements`) --- */

export async function listEngagements(signal?: AbortSignal): Promise<EngagementSummary[]> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/engagements?limit=100", { signal });
  const list = Array.isArray(raw?.engagements) ? raw.engagements : Array.isArray(raw) ? raw : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return list.map((e: any) => ({
    slug: String(e?.slug ?? ""),
    name: String(e?.name ?? e?.title ?? e?.slug ?? "Engagement"),
    program: e?.program ?? e?.target ?? null,
    scope: Array.isArray(e?.scope) ? e.scope.join(", ") : e?.scope ? String(e.scope) : null,
    status: String(e?.status ?? "active"),
    notes: e?.notes ?? null,
    artifact_count: typeof e?.artifact_count === "number" ? e.artifact_count : undefined,
    created_at: e?.created_at,
    updated_at: e?.updated_at,
  }));
}

export async function createEngagement(payload: {
  slug: string;
  name: string;
  program?: string;
  scope?: string[];
  notes?: string;
}): Promise<EngagementSummary> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/engagements", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      slug: payload.slug,
      name: payload.name,
      title: payload.name,
      program: payload.program || undefined,
      target: payload.program || undefined,
      scope: payload.scope && payload.scope.length > 0 ? payload.scope : undefined,
      notes: payload.notes || undefined,
    }),
  });
  const e = raw?.engagement ?? raw;
  return {
    slug: String(e?.slug ?? payload.slug),
    name: String(e?.name ?? e?.title ?? payload.name),
    program: e?.program ?? e?.target ?? payload.program ?? null,
    scope: Array.isArray(e?.scope) ? e.scope.join(", ") : e?.scope ? String(e.scope) : null,
    status: String(e?.status ?? "active"),
    notes: e?.notes ?? null,
    artifact_count: Number(e?.artifact_count ?? 0),
    created_at: e?.created_at,
    updated_at: e?.updated_at,
  };
}

export async function getEngagement(slug: string, signal?: AbortSignal): Promise<EngagementDetail> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/engagements/${encodeURIComponent(slug)}`, { signal });
  const e = raw?.engagement ?? raw;
  const rawArts = Array.isArray(raw?.artifacts) ? raw.artifacts : [];
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const artifacts: EngagementArtifact[] = rawArts.map((a: any) => ({
    id: a?.id ?? Math.random(),
    engagement_slug: a?.engagement_slug ?? slug,
    kind: String(a?.kind ?? "custom"),
    title: String(a?.title ?? "Artifact"),
    ref_id: a?.ref_id ? String(a.ref_id) : null,
    content_md: typeof a?.content_md === "string" ? a.content_md : null,
    payload_json: a?.payload ?? a?.payload_json ?? null,
    receipt_id: a?.receipt_id
      ? String(a.receipt_id)
      : a?.payload?.receipt?.receipt_id
        ? String(a.payload.receipt.receipt_id)
        : null,
    created_at: a?.created_at,
  }));
  return {
    engagement: {
      slug: String(e?.slug ?? slug),
      name: String(e?.name ?? e?.title ?? slug),
      program: e?.program ?? e?.target ?? null,
      scope: Array.isArray(e?.scope) ? e.scope.join(", ") : e?.scope ? String(e.scope) : null,
      status: String(e?.status ?? "active"),
      notes: e?.notes ?? null,
      artifact_count: artifacts.length,
      created_at: e?.created_at,
      updated_at: e?.updated_at,
    },
    artifacts,
  };
}

export async function addEngagementArtifact(
  slug: string,
  artifact: {
    kind: string;
    title: string;
    ref_id?: string;
    receipt_id?: string;
    content_md?: string;
    payload?: unknown;
  },
): Promise<EngagementArtifact> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/engagements/${encodeURIComponent(slug)}/artifacts`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(artifact),
  });
  const a = raw?.artifact ?? raw;
  return {
    id: a?.id ?? Date.now(),
    engagement_slug: slug,
    kind: String(a?.kind ?? artifact.kind),
    title: String(a?.title ?? artifact.title),
    ref_id: a?.ref_id ?? artifact.ref_id ?? null,
    receipt_id: a?.receipt_id ?? artifact.receipt_id ?? null,
    content_md: typeof a?.content_md === "string" ? a.content_md : artifact.content_md ?? null,
    payload_json: a?.payload ?? a?.payload_json ?? artifact.payload ?? null,
    created_at: a?.created_at,
  };
}

export async function updateEngagement(
  slug: string,
  patch: {
    name?: string;
    program?: string;
    target?: string;
    scope?: string[];
    status?: string;
    notes?: string;
  },
): Promise<EngagementSummary> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/v1/engagements/${encodeURIComponent(slug)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  const e = raw?.engagement ?? raw;
  return {
    slug: String(e?.slug ?? slug),
    name: String(e?.name ?? e?.title ?? patch.name ?? slug),
    program: e?.program ?? e?.target ?? null,
    scope: Array.isArray(e?.scope) ? e.scope.join(", ") : e?.scope ? String(e.scope) : null,
    status: String(e?.status ?? patch.status ?? "active"),
    notes: e?.notes ?? null,
    artifact_count: typeof e?.artifact_count === "number" ? e.artifact_count : undefined,
    created_at: e?.created_at,
    updated_at: e?.updated_at,
  };
}

export async function deleteEngagement(slug: string): Promise<void> {
  await fetchJson(`/api/v1/engagements/${encodeURIComponent(slug)}`, { method: "DELETE" });
}

export async function deleteEngagementArtifact(slug: string, artifactId: number | string): Promise<void> {
  await fetchJson(
    `/api/v1/engagements/${encodeURIComponent(slug)}/artifacts/${encodeURIComponent(String(artifactId))}`,
    { method: "DELETE" },
  );
}

export async function downloadEngagementBundle(
  slug: string,
  signal?: AbortSignal,
): Promise<{ blob: Blob; filename: string }> {
  const url = `/api/v1/engagements/${encodeURIComponent(slug)}/bundle`;
  let res = await authFetch(url, { method: "POST", signal });
  if (res.status === 405) {
    res = await authFetch(url, { method: "GET", signal });
  }
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const err = await res.json();
      if (err?.detail) msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
    } catch {
      /* ignore */
    }
    throw new ApiError(msg, res.status);
  }
  const cd = res.headers.get("content-disposition") || "";
  const m = cd.match(/filename="?([^";]+)"?/i);
  const filename = m?.[1] || `boresight-engagement-${slug}-bundle.zip`;
  return { blob: await res.blob(), filename };
}

export type CitationPreview = {
  kind: "report" | "cve" | "cwe" | "attack";
  id: string;
  title: string;
  badge?: string;
  meta: string;
  excerpt?: string;
  href: string;
  starburstHref?: string;
};

/** Cached citation preview lookup for hover/focus cards in Writeup (`#report`, `CVE-*`, `CWE-*`, `T####`). */
export async function getCitationPreview(
  kind: CitationPreview["kind"],
  id: string,
  signal?: AbortSignal,
): Promise<CitationPreview | null> {
  const normId = id.trim().toUpperCase();
  const cacheKey = `cite:${kind}:${normId}`;
  const cached = cacheGet<CitationPreview>(cacheKey);
  if (cached) return cached;

  try {
    if (kind === "report") {
      const numId = Number(normId);
      if (!Number.isFinite(numId) || numId <= 0) return null;
      const rep = await getReportDetail(numId, signal);
      const prog = rep.program_name || rep.program || "HackerOne";
      const meta = [
        prog,
        rep.severity && rep.severity !== "none" ? rep.severity.toUpperCase() : null,
        rep.bounty ? `$${Math.round(rep.bounty).toLocaleString("en-US")}` : null,
        rep.cwe_id || rep.weakness || null,
      ]
        .filter(Boolean)
        .join(" · ");
      const out: CitationPreview = {
        kind: "report",
        id: `#${numId}`,
        title: rep.title || `Report #${numId}`,
        badge: rep.class_id || rep.severity?.toUpperCase() || "REPORT",
        meta,
        excerpt: (rep.summary || rep.body || "").replace(/\s+/g, " ").trim().slice(0, 180),
        href: `/report/${numId}`,
        starburstHref: `/?lens=semantic&report=${numId}`,
      };
      cacheSet(cacheKey, out);
      return out;
    }

    if (kind === "cve") {
      const cve = await getCveDetail(normId, signal);
      const meta = [
        cve.severity ? cve.severity.toUpperCase() : null,
        cve.cvss != null ? `CVSS ${cve.cvss.toFixed(1)}` : null,
        cve.epss != null ? `EPSS ${(cve.epss * 100).toFixed(1)}%` : null,
        cve.kev ? "CISA KEV" : null,
        cve.product ? cve.product.replace(/_/g, " ") : null,
      ]
        .filter(Boolean)
        .join(" · ");
      const out: CitationPreview = {
        kind: "cve",
        id: normId,
        title: cve.name || cve.title || normId,
        badge: cve.kev ? "CISA KEV" : cve.severity?.toUpperCase() || "CVE",
        meta,
        excerpt: (cve.description || "").replace(/\s+/g, " ").trim().slice(0, 180),
        href: `/cve/${encodeURIComponent(normId)}`,
        starburstHref: `/?lens=cves&cve=${encodeURIComponent(normId)}`,
      };
      cacheSet(cacheKey, out);
      return out;
    }

    const source = kind === "cwe" ? "MITRE-CWE" : "MITRE-ATTACK";
    const res = await semanticSearch(
      { query: normId, scope: "techniques", source, mode: "hybrid", limit: 3 },
      signal,
    );
    const hit = res.results[0];
    if (!hit) return null;
    const out: CitationPreview = {
      kind,
      id: normId,
      title: hit.title || normId,
      badge: hit.source || source,
      meta: [hit.topic, hit.class_id].filter(Boolean).join(" · ") || source,
      excerpt: (hit.snippet || "").replace(/\s+/g, " ").trim().slice(0, 180),
      href: hit.topic
        ? `/payloads/${encodeURIComponent(hit.topic)}?source=${encodeURIComponent(hit.source || source)}`
        : `/payloads?source=${encodeURIComponent(source)}`,
    };
    cacheSet(cacheKey, out);
    return out;
  } catch (err) {
    if ((err as Error)?.name === "AbortError") throw err;
    return null;
  }
}

export async function getIngestStatus(signal?: AbortSignal): Promise<IngestStatus> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>("/api/v1/ingest/status", { signal });
  const r = raw?.reports ?? {};
  const sec = raw?.sections ?? {};
  const cv = raw?.cves ?? {};
  const emb = raw?.embeddings ?? {};
  const embCounts = emb?.counts ?? emb ?? {};
  const primaryModel = Array.isArray(emb?.models) && emb.models.length > 0 ? emb.models[0] : null;
  if (raw?.data_at) setClientCacheVersion(String(raw.data_at));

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

// Generic SSE frame reader over fetch POST with auth header propagation
export type SseEvent = { event: string; data: unknown };

export async function streamSsePost(
  url: string,
  body: Record<string, unknown>,
  onEvent: (ev: SseEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const headers = getAuthHeaders({
    "Content-Type": "application/json",
    Accept: "text/event-stream",
  });
  const res = await fetch(url, {
    method: "POST",
    headers,
    body: JSON.stringify({ ...body, stream: true }),
    signal,
  });

  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const err = await res.json();
      if (err?.detail) msg = typeof err.detail === "string" ? err.detail : JSON.stringify(err.detail);
      else if (err?.error) msg = typeof err.error === "string" ? err.error : JSON.stringify(err.error);
    } catch {
      /* ignore */
    }
    if (isAuthChallenge(res.status, msg)) {
      notifyAuthRequired(msg);
    }
    throw new ApiError(msg, res.status);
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

/* --- Boresight Precision Optical Command Deck APIs --- */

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

export async function getSemanticMap(
  opts?: {
    includeLateral?: boolean;
    includeKev?: boolean;
  },
  signal?: AbortSignal,
): Promise<SemanticMapResponse> {
  const incLat = opts?.includeLateral === false ? "0" : "1";
  const incKev = opts?.includeKev === false ? "0" : "1";
  const cacheKey = `semantic-map:${incLat}:${incKev}`;
  const cached = cacheGet<SemanticMapResponse>(cacheKey);
  if (cached) return cached;

  const sp = new URLSearchParams();
  sp.set("include_lateral", incLat);
  sp.set("include_kev", incKev);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/semantic-map?${sp.toString()}`, { signal });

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
  const out: SemanticMapResponse = {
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
  cacheSet(cacheKey, out);
  return out;
}

export async function getSemanticNeighbors(
  reportId: number,
  limit = 10,
  signal?: AbortSignal,
): Promise<SemanticNeighborsResponse> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/semantic-neighbors/${reportId}?limit=${limit}`, { signal });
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

export async function getProgramMatrix(
  limit = 120,
  signal?: AbortSignal,
): Promise<ProgramMatrixResponse> {
  const cacheKey = `program-matrix:${limit}`;
  const cached = cacheGet<ProgramMatrixResponse>(cacheKey);
  if (cached) return cached;

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/program-matrix?limit=${limit}`, { signal });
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
        ? p.classes.map((c: unknown) =>
            Array.isArray(c) ? [String(c[0]), Number(c[1] ?? 0)] as [string, number] : ["OTHER", 0] as [string, number],
          )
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
  const out: ProgramMatrixResponse = {
    total: Number(raw?.total_programs ?? raw?.total ?? programs.length),
    programs,
  };
  cacheSet(cacheKey, out);
  return out;
}

export async function getCveMatrix(
  limit = 10000,
  signal?: AbortSignal,
): Promise<CveMatrixResponse> {
  const cacheKey = `cve-matrix:${limit}`;
  const cached = cacheGet<CveMatrixResponse>(cacheKey);
  if (cached) return cached;

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const raw = await fetchJson<any>(`/api/cve-matrix?limit=${limit}`, { signal });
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
  const out: CveMatrixResponse = {
    total: Number(raw?.total ?? points.length),
    kev_count: Number(raw?.kev_count ?? kevCount),
    check_count: Number(raw?.with_check_count ?? raw?.check_count ?? checkCount),
    points,
  };
  cacheSet(cacheKey, out);
  return out;
}
