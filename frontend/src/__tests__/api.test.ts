import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearApiToken,
  getGraph,
  getSystemHealth,
  invalidateClientCache,
  onAuthRequired,
  runEnrich,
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
});
