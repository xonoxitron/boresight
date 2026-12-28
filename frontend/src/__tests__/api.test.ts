import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  authFetch,
  clearApiToken,
  formatDoctorDetail,
  formatPolicyViolation,
  getGraph,
  getSystemDoctor,
  getSystemHealth,
  invalidateClientCache,
  onAuthRequired,
  runEnrich,
  runEnrichDiff,
  runTriage,
  setApiToken,
  streamSsePost,
} from "@/lib/api";

function mockJsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("api.ts auth token propagation, cache invalidation & response normalizers", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    clearApiToken();
    invalidateClientCache();
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearApiToken();
  });

  it("attaches Authorization: Bearer token on REST and SSE calls", async () => {
    setApiToken("local-secret-123");
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        status: "ok",
        offline_mode: true,
        version: "0.3.0",
        sqlite: { readonly: true, ok: true, data_at: "2026-04-01T00:00:00Z" },
        asmie: { available: false, sandbox_layers: ["no_new_privs", "rlimit_nofile"] },
        embeddings: { available: true, dim: 384, loaded_scopes: { reports: { rows: 100 } } },
        custom_docs_count: 4,
      }),
    );

    const health = await getSystemHealth();
    expect(health.database?.readonly).toBe(true);
    expect(health.database?.custom_docs_count).toBe(4);
    expect(health.asmie?.sandbox_layers).toEqual(["no_new_privs", "rlimit_nofile"]);
    const firstHeaders = new Headers(fetchMock.mock.calls[0]?.[1]?.headers);
    expect(firstHeaders.get("Authorization")).toBe("Bearer local-secret-123");

    // Verify SSE post also sends Bearer header
    fetchMock.mockResolvedValueOnce(mockJsonResponse({ answer: "offline ok" }, 200));
    const events: string[] = [];
    await streamSsePost("/api/v1/ask", { question: "test" }, (ev) => events.push(ev.event));
    const sseHeaders = new Headers(fetchMock.mock.calls[1]?.[1]?.headers);
    expect(sseHeaders.get("Authorization")).toBe("Bearer local-secret-123");
    expect(events).toContain("token");
    expect(events).toContain("done");
  });

  it("triggers onAuthRequired on 401 but ignores --readonly 403 errors", async () => {
    const authSpy = vi.fn();
    const unsub = onAuthRequired(authSpy);

    fetchMock.mockResolvedValueOnce(mockJsonResponse({ detail: "Invalid bearer token" }, 401));
    await expect(getSystemHealth()).rejects.toThrow("Invalid bearer token");
    expect(authSpy).toHaveBeenCalledTimes(1);

    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({ detail: "Database opened in read-only mode" }, 403),
    );
    await expect(getSystemHealth()).rejects.toThrow("read-only");
    expect(authSpy).toHaveBeenCalledTimes(1);

    unsub();
  });

  it("invalidates client graph cache automatically when data_at stamp changes", async () => {
    fetchMock
      .mockResolvedValueOnce(mockJsonResponse({ total: 10, classes: [], links: [], topPrograms: [] }))
      .mockResolvedValueOnce(mockJsonResponse({ status: "ok", sqlite: { data_at: "2026-04-02T00:00:00Z" } }))
      .mockResolvedValueOnce(mockJsonResponse({ total: 11, classes: [], links: [], topPrograms: [] }));

    const g1 = await getGraph();
    expect(g1.total).toBe(10);
    // Cached hit (no new fetch call)
    const g1Cached = await getGraph();
    expect(g1Cached.total).toBe(10);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Health advances data_at -> clears cache
    await getSystemHealth();
    const g2 = await getGraph();
    expect(g2.total).toBe(11);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("defaults runEnrich limit to 3, clamps >10, and normalizes truncation & policy fields", async () => {
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        summary: {
          total_findings: 250,
          raw_input_findings: 312,
          truncated: true,
          kev_hits: 2,
          policy_passed: false,
          fail_on: "kev",
        },
        policy_violations: ["2 CISA KEV findings exceeded policy"],
        findings: [
          {
            title: "Log4Shell",
            severity: "critical",
            kev_active: true,
            max_epss_percent: 97.4,
            max_cvss: 10.0,
            empirical_median_bounty_usd: 12000,
            cves: ["CVE-2021-44228"],
          },
        ],
      }),
    );

    const res = await runEnrich({ content: "{}", fail_on: "kev", epss_threshold_pct: 50 });
    const reqBody = JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body));
    expect(reqBody.limit).toBe(3);
    expect(reqBody.fail_on).toBe("kev");
    expect(res.truncated).toBe(true);
    expect(res.raw_input_findings).toBe(312);
    expect(res.policy_passed).toBe(false);
    expect(res.findings[0].empirical_median_bounty_usd).toBe(12000);
    expect(res.findings[0].priority).toBe("P0");
  });

  it("normalizes deterministic triage mode, template, and program closed_as rates", async () => {
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        mode: "deterministic",
        template: "jira",
        duplicate_risk: 25,
        informative_risk: 10,
        predicted_class: "SSRF",
        predicted_cwe: "CWE-918",
        predicted_severity: "high",
        program_profile: {
          program: "Shopify",
          total_reports: 100,
          closed_as: [
            { status: "resolved", reports: 80 },
            { status: "duplicate", reports: 12 },
            { status: "informative", reports: 8 },
          ],
        },
        nearest_neighbors: [],
        impact_strengthening_steps: ["Prove metadata reachability"],
      }),
    );

    const out = await runTriage({
      title: "SSRF in webhook",
      description: "Internal fetch",
      program: "Shopify",
      template: "jira",
    });
    const reqBody = JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body));
    expect(reqBody.template).toBe("jira");
    expect(out.mode).toBe("deterministic");
    expect(out.duplicate_risk).toBeCloseTo(0.25, 4);
    expect(out.program_profile?.valid_rate).toBeCloseTo(0.8, 4);
    expect(out.program_profile?.duplicate_rate).toBeCloseTo(0.12, 4);
  });

  it("formats structured doctor details and enrich/diff policy violations without [object Object]", async () => {
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        ok: true,
        profile: "full",
        version: "0.7.0",
        checks: [
          {
            check: "asmie_runtime",
            ok: true,
            critical: true,
            detail: { lib_path: "libasmie.so.0.5.0", version: "0.5.0", threads: 6, kv_dtype: "i8", cpu: { arch: "x86_64", avx2: true } },
          },
          {
            check: "sqlite_fts5",
            ok: true,
            critical: true,
            detail: { quick_check: "ok", fts_tables: 6, reports: 15316 },
          },
        ],
      }),
    );

    const doc = await getSystemDoctor({ fast: true });
    expect(doc.checks).toHaveLength(2);
    for (const c of doc.checks) {
      expect(c.detail).not.toContain("[object Object]");
      expect(c.detail.length).toBeGreaterThan(5);
      expect(c.rawDetail).toBeTruthy();
    }
    expect(doc.checks[0].detail).toContain("threads=6");
    expect(doc.checks[0].detail).toContain("kv_dtype=i8");
    expect(doc.checks[1].detail).toContain("reports=15316");
    expect(formatDoctorDetail({ nested: { a: 1, b: "ok" } })).not.toContain("[object Object]");

    // Enrich with structured policy_violations dicts + osv_advisories + bypasses
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        summary: {
          total_findings: 1,
          raw_input_findings: 1,
          truncated: false,
          policy_passed: false,
          fail_on: "kev",
        },
        policy_violations: [
          {
            rule_id: "CVE-2024-3400",
            title: "PAN-OS Command Injection",
            priority: "P0-KEV",
            severity: "critical",
            target: "https://vpn.edge.example",
            reason: "CISA KEV active or EPSS above threshold",
          },
        ],
        findings: [
          {
            title: "PAN-OS Command Injection",
            severity: "critical",
            kev_active: true,
            cves: ["CVE-2024-3400"],
            osv_advisories: [
              {
                id: "GHSA-xxxx-yyyy-zzzz",
                ecosystem: "PyPI",
                package: "requests",
                aliases: ["CVE-2024-3400"],
                summary: "Credential leak on redirect",
                severity: "high",
                cvss: 7.5,
                fixed_versions: ["2.32.0"],
              },
            ],
            bypasses: [
              {
                id: 889911,
                title: "Bypassed WAF filter via double URL encoding",
                program: "Acme",
                got_past: ["waf", "url-filter"],
              },
            ],
          },
        ],
      }),
    );

    const enr = await runEnrich({ content: "{}", fail_on: "kev" });
    expect(enr.policy_violations).toHaveLength(1);
    expect(enr.policy_violations[0]).not.toContain("[object Object]");
    expect(enr.policy_violations[0]).toContain("[P0-KEV]");
    expect(enr.policy_violations[0]).toContain("PAN-OS Command Injection");
    expect(enr.policy_violations[0]).toContain("CISA KEV active");
    expect(enr.findings[0].osv_advisories?.[0].id).toBe("GHSA-xxxx-yyyy-zzzz");
    expect(enr.findings[0].osv_advisories?.[0].fixed_versions).toEqual(["2.32.0"]);
    expect(enr.findings[0].bypasses?.[0].id).toBe(889911);
    expect(enr.findings[0].bypasses?.[0].got_past).toEqual(["waf", "url-filter"]);
    expect(formatPolicyViolation({ priority: "P1", title: "SSRF", reason: "severity=high" })).toBe(
      "[P1] SSRF: severity=high",
    );
  });

  it("normalizes runEnrichDiff escalation deltas (previous_priority/severity/kev) and policy_violations", async () => {
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        summary: {
          new_count: 0,
          escalated_count: 1,
          fixed_count: 0,
          persisting_count: 0,
          policy_passed: false,
        },
        policy_violations: [
          {
            priority: "P0-KEV",
            title: "Apache Traversal",
            reason: "CISA KEV active",
          },
        ],
        new: [],
        escalated: [
          {
            fingerprint: "fp_1234",
            title: "Apache Traversal",
            priority: "P0-KEV",
            effective_severity: "critical",
            kev_active: true,
            previous_priority: "P2-MED",
            previous_severity: "medium",
            previous_kev_active: false,
            epss_delta: 0.42,
          },
        ],
        persisting: [],
        fixed: [],
        markdown: "# Diff",
      }),
    );

    const diff = await runEnrichDiff({
      baseline: "{}",
      current: "{}",
      fail_on: "kev",
      fail_on_new: false,
    });
    expect(diff.policy_passed).toBe(false);
    expect(diff.policy_violations[0]).not.toContain("[object Object]");
    expect(diff.policy_violations[0]).toContain("[P0-KEV] Apache Traversal: CISA KEV active");
    expect(diff.items).toHaveLength(1);
    const esc = diff.items[0];
    expect(esc.previous_priority).toBe("P2-MED");
    expect(esc.previous_severity).toBe("medium");
    expect(esc.previous_kev_active).toBe(false);
    expect(esc.reason).toContain("P2-MED -> P0");
    expect(esc.reason).toContain("sev medium -> critical");
    expect(esc.reason).toContain("added to CISA KEV");
  });

  it("forwards cvss_vector and cvss_score in runTriage and detects 403 scope challenges in authFetch", async () => {
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        mode: "deterministic",
        template: "h1",
        duplicate_risk: 10,
        informative_risk: 5,
        predicted_class: "SSRF",
        predicted_severity: "critical",
        nearest_neighbors: [],
        impact_strengthening_steps: [],
      }),
    );

    await runTriage({
      title: "SSRF",
      description: "Repro",
      cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
      cvss_score: 10.0,
      template: "h1",
    });
    const sent = JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body));
    expect(sent.cvss_vector).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H");
    expect(sent.cvss_score).toBe(10.0);

    const authSpy = vi.fn();
    const unsub = onAuthRequired(authSpy);
    fetchMock.mockResolvedValueOnce(mockJsonResponse({ detail: "Token lacks required scope: admin" }, 403));
    await authFetch("/api/subdomains?program=Shopify");
    expect(authSpy).toHaveBeenCalledTimes(1);

    // Read-only 403 must NOT trigger auth modal
    fetchMock.mockResolvedValueOnce(mockJsonResponse({ detail: "Database is read-only" }, 403));
    await authFetch("/api/subdomains?program=Shopify");
    expect(authSpy).toHaveBeenCalledTimes(1);
    unsub();
  });

  it("normalizes ASMIE v0.5.0 Acceleration Matrix fields in getSystemHealth", async () => {
    fetchMock.mockResolvedValueOnce(
      mockJsonResponse({
        status: "ok",
        offline_mode: true,
        version: "0.7.0",
        asmie: {
          available: true,
          loaded: true,
          accel_backend: "x86_64-avx2-fma",
          v5_accel_ready: true,
          repack_weights: true,
          flash_attn_v2: true,
          adaptive_kv: true,
          tokenizer_backend: "asmie-tok-index",
          grammar_backend: "asmie-grammar-cache",
          threads: 8,
          kv_dtype: "i8",
          cpu: { asmie_version: "0.5.0" },
          radix_cache: {
            enabled: true,
            entries: 12,
            bytes_used: 4194304,
            max_bytes: 268435456,
            hits: 9,
            misses: 3,
            hit_rate: 0.75,
            prefix_hit_tokens: 1800,
          },
          spec_tree: {
            enabled: true,
            mode: "auto",
            draft_len: 5,
            tree_width: 16,
            runs: 4,
            drafted: 40,
            accepted: 28,
            accept_rate: 0.7,
          },
          sampler_ext: { supported: true, default_dry_multiplier: 0.8 },
        },
      }),
    );

    const h = await getSystemHealth();
    expect(h.version).toBe("0.7.0");
    expect(h.asmie?.version).toBe("v0.5.0");
    expect(h.asmie?.v5_accel_ready).toBe(true);
    expect(h.asmie?.repack_weights).toBe(true);
    expect(h.asmie?.flash_attn_v2).toBe(true);
    expect(h.asmie?.adaptive_kv).toBe(true);
    expect(h.asmie?.tokenizer_backend).toBe("asmie-tok-index");
    expect(h.asmie?.grammar_backend).toBe("asmie-grammar-cache");
    expect(h.asmie?.radix_cache?.hit_rate).toBeCloseTo(0.75, 4);
    expect(h.asmie?.spec_tree?.accept_rate).toBeCloseTo(0.7, 4);
    expect(h.asmie?.sampler_ext?.supported).toBe(true);
  });
});
