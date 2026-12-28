// Canonical Boresight Frontend Data Types

export type Leaf = [
  id: number | string,
  title: string,
  sev: number,
  bounty: number,
  votes: number,
  program: string,
];

export type GraphWeakness = {
  name: string;
  count: number;
  bounty: number;
  sev: string;
};

export type GraphClass = {
  id: string;
  name: string;
  count: number;
  bounty: number;
  weaknesses: GraphWeakness[];
};

export type GraphProgram = {
  name: string;
  handle?: string;
  count: number;
  bounty: number;
  logo: string | null;
  classes: [string, number][];
  byClass: [cls: string, sev: string][];
};

export type GraphYear = {
  year: number;
  months: number[][];
};

export type GraphSurface = {
  program: string;
  total: number;
  branches: [name: string, domain: string, count: number][];
};

export type Graph = {
  stamp: number;
  cveYears: GraphYear[];
  cveRing: { id: string; name: string }[];
  surfaces: GraphSurface[];
  total: number;
  withBody: number;
  programs: number;
  weaknessCount: number;
  totalBounty: number;
  classes: GraphClass[];
  links: [string, string, number][];
  topPrograms: GraphProgram[];
};

export type ProgramDetailResponse = {
  name: string;
  handle: string;
  count: number;
  bounty: number;
  median_bounty?: number;
  max_bounty?: number;
  valid_rate?: number;
  logo: string | null;
  classes: [string, number][];
  surface: GraphSurface | null;
};

export type ReportListItem = {
  id: number;
  title: string;
  program: string | null;
  program_name?: string | null;
  severity: string | null;
  weakness: string | null;
  weakness_guess?: string | null;
  bounty: number | null;
  votes: number;
  substate: string | null;
  disclosed_at?: string | null;
  cvss_score?: number | null;
  cwe_id?: string | null;
};

export type ReportDetail = {
  id: number;
  title: string;
  program: string | null;
  program_name: string | null;
  severity: string | null;
  weakness: string | null;
  weakness_guess: string | null;
  cve_ids: string[] | string | null;
  bounty: number | null;
  bounty_amount?: number | null;
  has_bounty?: number | boolean;
  votes: number;
  reporter: string | null;
  substate: string | null;
  asset_type: string | null;
  asset: string | null;
  disclosed_at: string | null;
  submitted_at: string | null;
  summary: string | null;
  body: string | null;
  detail_at?: string | null;
  cvss_score?: number | null;
  cvss_vector?: string | null;
  cwe_id?: string | null;
  h1_weakness_id?: number | null;
  original_report_id?: number | null;
  visibility?: string | null;
  logo?: string | null;
  class_id?: string;
  class_name?: string;
  defence_tags?: string[];
  refs?: { id: number; title?: string; program?: string | null; severity?: string | null; bounty?: number | null }[];
  referenced_by?: { id: number; title?: string; program?: string | null; severity?: string | null; bounty?: number | null }[];
  requests_seen?: string[];
  related?: ReportListItem[];
};

export type AttackChainClassEdge = {
  source: string;
  target: string;
  count: number;
  lift?: number;
  sample_reports?: { id: number; title: string; program?: string | null }[];
};

export type FixRegressionEdge = {
  report_id: number;
  report_title: string;
  report_program?: string | null;
  report_class?: string;
  report_severity?: string | null;
  ref_id: number;
  ref_title?: string | null;
  ref_class?: string;
  kind?: "bypass" | "duplicate" | "ref";
};

export type ChainsResponse = {
  class_links: AttackChainClassEdge[];
  fix_chains: FixRegressionEdge[];
  duplicate_clusters: {
    original_id: number;
    original_title?: string | null;
    program?: string | null;
    class_id?: string;
    duplicates: { id: number; title: string; severity?: string | null }[];
  }[];
  total_links: number;
  total_refs: number;
  total_duplicates: number;
};

export type SemanticHit = {
  kind: "report" | "section" | "technique" | "cve" | "custom_doc";
  id: number | string;
  report_id?: number;
  slug?: string;
  title: string;
  snippet?: string;
  source?: string | null;
  program?: string | null;
  weakness?: string | null;
  class_id?: string | null;
  severity?: string | null;
  bounty?: number | null;
  votes?: number;
  substate?: string | null;
  topic?: string;
  score: number;
  rrf_score?: number;
  semantic_score?: number;
  bm25_score?: number;
};

export type ReceiptRecord = {
  receipt_id: string;
  session_id?: string | null;
  caller?: string;
  tool_name: string;
  args?: Record<string, unknown>;
  args_json?: string;
  args_sha256?: string;
  result_sha256?: string;
  result_summary?: string | null;
  prev_receipt_hmac?: string | null;
  receipt_hmac: string;
  hmac_alg?: string;
  duration_ms?: number;
  is_error?: number | boolean;
  created_at?: string;
};

export type SemanticSearchResponse = {
  query: string;
  mode: "hybrid" | "semantic" | "lexical";
  effective_mode?: string;
  scope: string;
  total: number;
  results: SemanticHit[];
  receipt?: ReceiptRecord | null;
};

export type SimilarReportItem = {
  id: number;
  title: string;
  program?: string | null;
  weakness?: string | null;
  severity?: string | null;
  bounty?: number | null;
  votes?: number;
  substate?: string | null;
  similarity?: number;
  relation?: "semantic" | "duplicate" | "bypass_ref" | "referenced_by";
};

export type SimilarResponse = {
  report_id: number;
  similar: SimilarReportItem[];
  duplicates: SimilarReportItem[];
  refs: SimilarReportItem[];
  referenced_by: SimilarReportItem[];
};

export type CustomDoc = {
  id: number;
  slug: string;
  title: string;
  program: string | null;
  vuln_class: string | null;
  severity: string | null;
  tags: string[];
  source_path?: string | null;
  content: string;
  content_sha256?: string;
  created_at?: string;
  updated_at?: string;
};

export type TriageTemplate = "h1" | "bugcrowd" | "intigriti" | "jira" | "ghsa";

export type TriageResponse = {
  mode?: "llm" | "deterministic" | string;
  template?: TriageTemplate | string;
  duplicate_risk: number;
  informative_risk: number;
  predicted_class: string;
  predicted_cwe?: string | null;
  predicted_severity: string;
  estimated_bounty_usd?: { min?: number; median?: number; p75?: number; max?: number } | number | null;
  program_profile?: {
    program: string;
    total_reports: number;
    valid_rate?: number;
    informative_rate?: number;
    na_rate?: number;
    duplicate_rate?: number;
    median_bounty?: number;
  } | null;
  nearest_neighbors: SimilarReportItem[];
  impact_strengthening_steps: string[];
  rationale?: string;
  verdict_summary?: string;
  finding_draft_md?: string | null;
  cvss_vector?: string | null;
  cvss_score?: number | null;
  receipt?: ReceiptRecord | null;
  tok_per_sec?: number;
  latency_ms?: number;
};

export type HuntResponse = {
  target: string;
  program?: string | null;
  stack?: string[];
  summary?: Record<string, unknown>;
  program_profile?: Record<string, unknown> | null;
  subdomains?: { total?: number; sample?: string[]; roots?: { domain: string; count: number }[] } | string[];
  cves?: {
    id: string;
    title?: string | null;
    severity?: string | null;
    cvss?: number | null;
    epss?: number | null;
    kev?: boolean;
    template_path?: string | null;
    nuclei_cmd?: string | null;
  }[];
  precedents?: {
    id: number;
    title: string;
    program?: string | null;
    severity?: string | null;
    bounty?: number | null;
    weakness?: string | null;
  }[];
  bypasses?: { tag: string; name?: string; count: number }[];
  techniques?: { source: string; topic?: string; title?: string; snippet?: string }[];
  markdown: string;
  receipt?: ReceiptRecord | null;
};

export type OsvAdvisoryItem = {
  id: string;
  ecosystem?: string | null;
  package?: string | null;
  aliases?: string[];
  summary?: string | null;
  severity?: string | null;
  cvss?: number | null;
  affected_ranges?: string[];
  fixed_versions?: string[];
};

export type FindingBypassItem = {
  id: number;
  title: string;
  program?: string | null;
  got_past?: string[];
};

export type EnrichedFinding = {
  index?: number;
  fingerprint?: string;
  scanner?: string;
  priority: "P0" | "P1" | "P2" | "P3" | string;
  priority_score?: number;
  title: string;
  target?: string | null;
  severity?: string | null;
  cve_id?: string | null;
  cwe_id?: string | null;
  vuln_class?: string | null;
  kev?: boolean;
  epss?: number | null;
  cvss?: number | null;
  empirical_median_bounty_usd?: number | null;
  nuclei_template?: string | null;
  nuclei_cmd?: string | null;
  description?: string | null;
  remediation?: string | null;
  osv_advisories?: OsvAdvisoryItem[];
  bypasses?: FindingBypassItem[];
  h1_precedents: {
    id: number;
    title: string;
    program?: string | null;
    severity?: string | null;
    bounty?: number | null;
    similarity?: number;
  }[];
  attack_techniques: { id?: string; title: string; source?: string; topic?: string }[];
  owasp_refs: { title: string; source?: string; topic?: string }[];
  sigma_rules: { title: string; source?: string; topic?: string }[];
  capec_refs?: { title: string; source?: string; topic?: string }[];
};

export type EnrichResponse = {
  format: string;
  total_input: number;
  raw_input_findings: number;
  truncated: boolean;
  total_enriched: number;
  fail_on?: string;
  epss_threshold_pct?: number;
  policy_passed: boolean;
  policy_violations: string[];
  counts: {
    p0_kev: number;
    p1_high: number;
    p2_med: number;
    p3_low: number;
    nuclei_ready: number;
  };
  findings: EnrichedFinding[];
  markdown: string;
  sarif?: Record<string, unknown> | null;
  receipt?: ReceiptRecord | null;
};

export type EnrichDiffBucket = "NEW" | "ESCALATED" | "FIXED" | "PERSISTING";

export type EnrichDiffItem = {
  status: EnrichDiffBucket;
  fingerprint: string;
  finding: EnrichedFinding;
  reason?: string | null;
  epss_delta?: number | null;
  prev_priority?: string | null;
  previous_priority?: string | null;
  previous_severity?: string | null;
  previous_kev_active?: boolean | null;
};

export type EnrichDiffResponse = {
  policy_passed: boolean;
  policy_violations: string[];
  counts: {
    new: number;
    escalated: number;
    fixed: number;
    persisting: number;
  };
  items: EnrichDiffItem[];
  markdown: string;
  receipt?: ReceiptRecord | null;
};

export type AgentToolStep = {
  id: string;
  tool: string;
  arguments: Record<string, unknown>;
  rationale?: string;
  status: "running" | "done" | "error";
  result_summary?: string;
  result_preview?: unknown;
  duration_ms?: number;
  receipt?: ReceiptRecord | null;
};

export type AgentSessionSummary = {
  id: string;
  title: string | null;
  mode: string;
  program: string | null;
  model_id: string | null;
  lora_id: string | null;
  status: string;
  total_tokens_in: number;
  total_tokens_out: number;
  created_at: string;
  updated_at: string;
};

export type AgentMessageRecord = {
  id?: number;
  turn_index?: number;
  role: "user" | "assistant" | "tool" | "system";
  content: string;
  tool_name?: string | null;
  tool_call_id?: string | null;
  citations?: { type: string; id: string | number }[];
  tokens?: number;
  latency_ms?: number | null;
  tok_per_sec?: number | null;
  prefix_cache_tokens?: number | null;
  spec_accept_rate?: number | null;
  created_at?: string;
  steps?: AgentToolStep[];
};

export type AgentSessionDetail = {
  session: AgentSessionSummary;
  messages: AgentMessageRecord[];
  receipts: ReceiptRecord[];
  chain_valid: boolean;
};

export type SystemHealth = {
  ok: boolean;
  offline_mode: boolean;
  version?: string;
  uptime_sec?: number;
  asmie?: {
    available: boolean;
    version?: string;
    isa?: string;
    accel_backend?: string;
    v5_accel_ready?: boolean;
    threads?: number;
    kv_dtype?: string;
    pool_size?: number;
    model_id?: string;
    model_loaded?: boolean;
    aspx_prefix_cached?: boolean;
    repack_weights?: boolean;
    flash_attn_v2?: boolean;
    adaptive_kv?: boolean;
    tokenizer_backend?: string;
    grammar_backend?: string;
    radix_cache?: {
      enabled: boolean;
      entries: number;
      bytes_used: number;
      max_bytes: number;
      hits: number;
      misses: number;
      hit_rate: number;
      prefix_hit_tokens: number;
      insert_skips?: number;
    };
    spec_tree?: {
      enabled: boolean;
      mode?: string;
      draft_len?: number;
      tree_width?: number;
      runs: number;
      drafted: number;
      accepted: number;
      accept_rate: number;
    };
    sampler_ext?: {
      supported: boolean;
      default_dry_multiplier?: number;
    };
    lora_id?: string | null;
    lora_path?: string | null;
    sandbox_layers?: string[];
  };
  embedder?: {
    available: boolean;
    model_id?: string;
    dim?: number;
    dtype?: string;
    matrix_loaded?: boolean;
    vectors_in_ram?: number;
    ram_mb?: number;
  };
  database?: {
    path?: string;
    size_mb?: number;
    journal_mode?: string;
    fts_ok?: boolean;
    readonly?: boolean;
    reports_total?: number;
    custom_docs_count?: number;
    data_at?: string | null;
  };
};

export type SystemDoctorCheck = {
  name: string;
  ok: boolean;
  detail: string;
  rawDetail?: unknown;
  severity?: "ok" | "warn" | "error";
};

export type SystemDoctorResponse = {
  ok: boolean;
  checks: SystemDoctorCheck[];
  summary?: string;
  raw?: Record<string, unknown>;
};

export type VerifyPackResponse = {
  ok: boolean;
  pack_dir?: string;
  files_checked?: number;
  errors: string[];
  warnings?: string[];
  summary?: string;
  raw?: Record<string, unknown>;
};

export type SystemModelEntry = {
  id: string;
  kind: string;
  path?: string;
  exists: boolean;
  active?: boolean;
  size_mb?: number | null;
  sha256_prefix?: string | null;
  verified?: boolean | null;
  sha256_match?: boolean | null;
  verification_detail?: string | null;
};

export type SystemModelsResponse = {
  models: SystemModelEntry[];
  active_llm?: string | null;
  active_embedder?: string | null;
  active_lora?: string | null;
  sandbox_layers?: string[];
  verification?: {
    ok: boolean;
    checked: number;
    failed: number;
    summary?: string;
  } | null;
};

export type ReceiptVerifyResponse = {
  ok: boolean;
  checked: number;
  broken_ids: string[];
  key_ids?: string[];
};

export type ReceiptRotateResponse = {
  rotated: boolean;
  key_id?: string | null;
  prev_key_id?: string | null;
  detail?: string | null;
};

export type EngagementSummary = {
  slug: string;
  name: string;
  program?: string | null;
  scope?: string | null;
  status?: string;
  notes?: string | null;
  artifact_count?: number;
  created_at?: string;
  updated_at?: string;
};

export type EngagementArtifact = {
  id: number | string;
  engagement_slug?: string;
  kind: string;
  title: string;
  ref_id?: string | null;
  content_md?: string | null;
  payload_json?: unknown;
  receipt_id?: string | null;
  created_at?: string;
};

export type EngagementDetail = {
  engagement: EngagementSummary;
  artifacts: EngagementArtifact[];
};

export type IngestStatus = {
  reports: {
    total: number;
    with_body: number;
    with_summary: number;
    pending_detail: number;
    not_found_404_410: number;
    with_cvss: number;
    with_raw_json_gz: number;
  };
  sections: {
    total: number;
    body: number;
    summary: number;
  };
  techniques: number;
  techniques_by_source: TechniqueSourceSummary[];
  cves: {
    total: number;
    with_check: number;
    kev: number;
    cve_map: number;
  };
  programs: number;
  surfaces: number;
  custom_docs: number;
  embeddings: {
    model_id?: string | null;
    dim?: number | null;
    dtype?: string | null;
    reports: number;
    sections: number;
    techniques: number;
    cves: number;
    custom_docs: number;
  };
  trainset_builds: {
    build_id: string;
    output_dir: string;
    seed: number;
    counts: Record<string, unknown>;
    manifest_sha256: string;
    created_at: string;
  }[];
  portable_packs: {
    pack_id: string;
    format_version: string;
    output_dir: string;
    db_sha256: string;
    manifest_sha256: string;
    stats: Record<string, unknown>;
    created_at: string;
  }[];
  fetch_runs: {
    id: number;
    source: string;
    status: string;
    started_at: string;
    finished_at: string | null;
    items_attempted: number;
    items_succeeded: number;
    items_not_found: number;
    items_failed: number;
    gap_ms: number | null;
    error_summary: string | null;
  }[];
  data_at?: string | null;
};

export type CveDetail = {
  id: string;
  name?: string | null;
  title?: string | null;
  severity?: string | null;
  description?: string | null;
  impact?: string | null;
  remediation?: string | null;
  vendor?: string | null;
  product?: string | null;
  cpe?: string | null;
  cvss?: number | null;
  cwe?: string | null;
  tags?: string | null;
  verified?: number | boolean;
  protocol?: string | null;
  refs?: string[] | string | null;
  template_path?: string | null;
  template?: string | null;
  check_summary?: string | null;
  kev?: number | boolean;
  kev_added?: string | null;
  kev_ransomware?: number | boolean;
  kev_action?: string | null;
  epss?: number | null;
  epss_pct?: number | null;
  fixed?: string | null;
  published?: string | null;
  is_stub?: boolean;
};

export type BypassesIndex = {
  total: number;
  defences: { id: string; name: string; about: string; count: number }[];
};

export type TechniqueSourceSummary = {
  source: string;
  entries: number;
  topics: number;
};

export type PayloadTopicSummary = {
  topic: string;
  count: number;
  class_id?: string | null;
  source?: string | null;
  sources?: string[];
};

export type PayloadPassage = {
  id: number;
  source: string;
  topic: string;
  class_id: string | null;
  path: string;
  text: string;
  url: string;
};

/* --- Boresight Precision Optical Command Deck Types --- */

export type DeckLens = "semantic" | "polar" | "chains" | "programs" | "cves";

export type LateralLinkItem = {
  id?: number | string;
  title: string;
  source: string;
  topic?: string;
  path?: string;
  snippet?: string;
  score?: number;
  class_id?: string | null;
  x?: number | null;
  y?: number | null;
};

export type SemanticCluster = {
  id: string;
  name: string;
  count: number;
  bounty: number;
  x: number;
  y: number;
  top_cwe?: string | null;
  lateral_links: {
    attack: LateralLinkItem[];
    owasp: LateralLinkItem[];
    sigma: LateralLinkItem[];
  };
};

export type SemanticMapPoint = {
  id: number | string;
  x: number;
  y: number;
  clsIdx: number;
  clsId: string;
  sevIdx: number;
  bounty: number;
  votes: number;
  kind: 0 | 1 | 2; // 0 = H1 report, 1 = lateral technique, 2 = CISA KEV CVE
  prog: string;
  title: string;
  src: string;
  topic?: string;
};

export type SemanticMapResponse = {
  meta: {
    total_reports: number;
    total_lateral: number;
    total_kev: number;
    projection: string;
    dim_in: number;
    variance_explained: [number, number];
    computed_ms: number;
  };
  classes: { id: string; name: string }[];
  sources: string[];
  severities: string[];
  clusters: SemanticCluster[];
  points: SemanticMapPoint[];
};

export type SemanticNeighborNode = {
  id: number;
  title: string;
  program: string | null;
  class_id: string | null;
  weakness: string | null;
  severity: string | null;
  bounty: number | null;
  votes: number;
  similarity: number;
  x: number | null;
  y: number | null;
};

export type SemanticNeighborsResponse = {
  report_id: number;
  center: { x: number; y: number } | null;
  neighbors: SemanticNeighborNode[];
  lateral: LateralLinkItem[];
};

export type ProgramMatrixRow = {
  name: string;
  handle: string;
  reports: number;
  full_writeups: number;
  total_bounty: number;
  median_bounty: number;
  max_bounty: number;
  valid_rate: number;
  top_class: string;
  classes?: [string, number][];
  sev_counts: [number, number, number, number, number];
  subdomains: number;
  logo_file: string | null;
};

export type ProgramMatrixResponse = {
  total: number;
  programs: ProgramMatrixRow[];
};

export type CveMatrixPoint = {
  id: string;
  year: number;
  epss: number;
  cvss: number | null;
  kev: boolean;
  has_check: boolean;
  sev_idx: number;
  product: string;
  name: string;
};

export type CveMatrixResponse = {
  total: number;
  kev_count: number;
  check_count: number;
  points: CveMatrixPoint[];
};

export type DeckSelection =
  | { kind: "report"; id: number; title?: string; program?: string | null; classId?: string | null; x?: number; y?: number }
  | { kind: "class"; id: string; name?: string }
  | { kind: "weakness"; classId: string; name: string; count?: number; bounty?: number }
  | { kind: "chain_edge"; source: string; target: string; count: number }
  | { kind: "program"; name: string; row?: ProgramMatrixRow }
  | { kind: "cve"; id: string; point?: CveMatrixPoint }
  | { kind: "lateral"; id: number | string; title: string; source: string; topic?: string; classId?: string | null }
  | { kind: "lasso"; points: SemanticMapPoint[] }
  | null;
