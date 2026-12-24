import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useEffect, useRef, useState } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { useFocusTrap } from "@/lib/useFocusTrap";
import { SystemProvider, useSystemHealth } from "@/lib/SystemContext";
import { ThemeProvider } from "@/lib/ThemeContext";
import { clearApiToken, getGraph, invalidateClientCache } from "@/lib/api";
import { groupSavedSessionMessages } from "@/pages/AnalystPage";
import { buildDeckSearchParams } from "@/pages/AtlasPage";
import EnrichPage from "@/pages/EnrichPage";
import { allocatePolarArcs } from "@/components/deck/OpticalPolarLens";
import { computeCveYearBounds } from "@/components/deck/CveRiskLens";
import type { AgentMessageRecord, CveMatrixPoint, ReceiptRecord } from "@/lib/types";

function ModalWithInlineOnEscape({ onClose }: { onClose: () => void }) {
  const boxRef = useRef<HTMLDivElement>(null);
  useFocusTrap(boxRef, true, onClose);
  return (
    <div role="dialog" aria-modal="true" ref={boxRef} tabIndex={-1}>
      <button type="button" onClick={onClose}>
        Close
      </button>
      <input data-autofocus="" aria-label="Modal search input" />
    </div>
  );
}

function FocusRestoreHarness() {
  const [open, setOpen] = useState(false);
  const [ticks, setTicks] = useState(0);
  return (
    <div>
      <input
        aria-label="Search reports"
        onKeyDown={(e) => {
          if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
            e.preventDefault();
            setOpen(true);
          }
        }}
      />
      <button type="button" onClick={() => setTicks((t) => t + 1)}>
        Bump ({ticks})
      </button>
      {open && <ModalWithInlineOnEscape onClose={() => setOpen(false)} />}
    </div>
  );
}

/** Simulates an active route with unsaved draft text that retries errored queries non-destructively on authVersion bump. */
function NonDestructiveRouteMock() {
  const { authVersion } = useSystemHealth();
  const [status, setStatus] = useState("loading");
  const [draft, setDraft] = useState("unsaved-finding-poc");

  useEffect(() => {
    getGraph()
      .then((g) => setStatus(`ready:${g.total}`))
      .catch(() => setStatus("error:401"));
  }, [authVersion]);

  return (
    <div>
      <div data-testid="route-state">{`${status}|v${authVersion}`}</div>
      <textarea
        aria-label="Unsaved operator draft"
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
      />
    </div>
  );
}

function NonDestructiveAppHarness() {
  return (
    <Routes>
      <Route path="/" element={<NonDestructiveRouteMock />} />
    </Routes>
  );
}

describe("Pass 2 UX & Playwright QA regression tests", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    clearApiToken();
    invalidateClientCache();
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearApiToken();
  });

  it("restores trigger focus on Escape even after parent re-renders with inline onClose", () => {
    render(<FocusRestoreHarness />);
    const trigger = screen.getByLabelText("Search reports");
    trigger.focus();
    expect(document.activeElement).toBe(trigger);

    fireEvent.keyDown(trigger, { key: "k", ctrlKey: true });
    const modalInput = screen.getByLabelText("Modal search input");
    expect(document.activeElement).toBe(modalInput);

    fireEvent.click(screen.getByRole("button", { name: /Bump/ }));
    modalInput.focus();
    fireEvent.keyDown(document, { key: "Escape" });

    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trigger);
  });

  it("pre-validates bad token inline in TokenModal and unlocks non-destructively without wiping unsaved form drafts", async () => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const auth = new Headers(init?.headers).get("Authorization");
      if (auth !== "Bearer test-secret-token") {
        return new Response(JSON.stringify({ detail: "Invalid bearer token" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/v1/system/health")) {
        return new Response(JSON.stringify({ status: "ok", version: "0.5.0" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({ total: 42, classes: [], links: [], topPrograms: [] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    render(
      <SystemProvider>
        <MemoryRouter initialEntries={["/"]}>
          <NonDestructiveAppHarness />
        </MemoryRouter>
      </SystemProvider>,
    );

    const tokenInput = await screen.findByLabelText("Bearer Token");
    await waitFor(() => {
      expect(screen.getByTestId("route-state")).toHaveTextContent("error:401|v0");
    });

    // Mutate unsaved operator draft before unlocking
    const draftBox = screen.getByLabelText("Unsaved operator draft") as HTMLTextAreaElement;
    fireEvent.change(draftBox, { target: { value: "unsaved-ssrf-repro-steps" } });

    // 1) Wrong token fails pre-validation inline, modal stays open, authVersion does NOT bump
    fireEvent.change(tokenInput, { target: { value: "wrong-typo-token" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock Local Session" }));

    await waitFor(() => {
      expect(screen.getAllByRole("alert").some((el) => el.textContent?.includes("Invalid bearer token"))).toBe(true);
    });
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByTestId("route-state")).toHaveTextContent("error:401|v0");

    // 2) Correct token validates 200 OK, unlocks, retries query, AND preserves unsaved draft!
    fireEvent.change(tokenInput, { target: { value: "test-secret-token" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock Local Session" }));

    await waitFor(() => {
      expect(screen.getByTestId("route-state")).toHaveTextContent("ready:42|v1");
    });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect((screen.getByLabelText("Unsaved operator draft") as HTMLTextAreaElement).value).toBe(
      "unsaved-ssrf-repro-steps",
    );
  });

  it("groups saved ReAct user -> tool* -> assistant turns with hydrated receipt.args and zero phantom bubbles", () => {
    const rawMsgs: AgentMessageRecord[] = [
      { id: 1, role: "system", content: "sys" },
      { id: 2, role: "user", content: "Find SSRF bypasses on Shopify" },
      { id: 3, role: "tool", tool_name: "boresight_find_bypasses", tool_call_id: "call_1", content: "Found 5 bypasses" },
      { id: 4, role: "tool", tool_name: "boresight_search_reports", tool_call_id: "call_2", content: "Matched #341876" },
      { id: 5, role: "assistant", content: "Here are the top bypasses including #341876." },
    ];
    const receipts: ReceiptRecord[] = [
      {
        receipt_id: "rcpt_1",
        tool_name: "boresight_find_bypasses",
        args: { topic: "SSRF", limit: 5 },
        receipt_hmac: "aaaa1111bbbb2222",
        duration_ms: 12,
      },
      {
        receipt_id: "rcpt_2",
        tool_name: "boresight_search_reports",
        args_json: JSON.stringify({ query: "Shopify SSRF" }),
        receipt_hmac: "cccc3333dddd4444",
        duration_ms: 19,
      },
    ];

    const grouped = groupSavedSessionMessages(rawMsgs, receipts);
    expect(grouped).toHaveLength(2);
    expect(grouped[0].role).toBe("user");
    expect(grouped[1].role).toBe("assistant");
    expect(grouped[1].content).toContain("#341876");
    expect(grouped[1].steps).toHaveLength(2);
    expect(grouped[1].steps?.[0].arguments).toEqual({ topic: "SSRF", limit: 5 });
    expect(grouped[1].steps?.[1].arguments).toEqual({ query: "Shopify SSRF" });
    expect(grouped[1].steps?.[0].receipt?.receipt_id).toBe("rcpt_1");

    // Aborted turn with orphan trailing tool calls still flushes gracefully at end
    const aborted = groupSavedSessionMessages(
      [
        { id: 10, role: "user", content: "Run check" },
        { id: 11, role: "tool", tool_name: "boresight_get_cve", content: "CVE-2024-3400" },
      ],
      [
        {
          receipt_id: "rcpt_orphan",
          tool_name: "boresight_get_cve",
          args: { cve_id: "CVE-2024-3400" },
          receipt_hmac: "eeee5555",
        },
      ],
    );
    expect(aborted).toHaveLength(2);
    expect(aborted[1].role).toBe("assistant");
    expect(aborted[1].steps?.[0].arguments).toEqual({ cve_id: "CVE-2024-3400" });
  });

  it("renormalizes floor-clamped OpticalPolarLens arcs to exact 2*PI with zero overflow", () => {
    // 1 huge class + 17 tiny classes that all hit the 0.032 floor
    const skewed = [10000, ...Array(17).fill(1)];
    const pad = 0.022;
    const spans = allocatePolarArcs(skewed, Math.PI * 2, 0.032, pad);
    expect(spans).toHaveLength(18);
    for (const sp of spans) {
      expect(sp).toBeGreaterThanOrEqual(0.032 - 1e-9);
    }
    const totalAngle = spans.reduce((a, b) => a + b, 0) + pad * skewed.length;
    expect(totalAngle).toBeCloseTo(Math.PI * 2, 8);
  });

  it("derives CveRiskLens maxYear dynamically beyond 2026 so future CVEs are never crushed", () => {
    const pts: CveMatrixPoint[] = [
      { id: "CVE-2021-41773", year: 2021, epss: 0.94, cvss: 9.8, kev: true, has_check: true, sev_idx: 4, product: "apache", name: "Apache" },
      { id: "CVE-2029-12345", year: 2029, epss: 0.52, cvss: 8.8, kev: false, has_check: true, sev_idx: 3, product: "future", name: "Future" },
      { id: "CVE-2031-99999", year: 2031, epss: 0.81, cvss: 9.1, kev: true, has_check: false, sev_idx: 4, product: "future2", name: "Future 2" },
    ];
    const yr = computeCveYearBounds(pts);
    expect(yr.maxYear).toBe(2031);
    expect(yr.bounds.xMax).toBeCloseTo(2031.8, 5);
    expect(yr.minYear).toBe(1999);
  });

  it("renders OSV advisories, bypasses, and structured policy violations on EnrichPage with zero [object Object]", async () => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/api/v1/system/health")) {
        return new Response(JSON.stringify({ status: "ok", offline_mode: true, version: "0.5.0" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/v1/enrich")) {
        return new Response(
          JSON.stringify({
            format_detected: "sbom",
            summary: {
              total_findings: 1,
              raw_input_findings: 1,
              truncated: false,
              p0_kev: 1,
              policy_passed: false,
              fail_on: "kev",
            },
            policy_violations: [
              {
                priority: "P0-KEV",
                title: "PAN-OS RCE",
                target: "vpn.edge.example",
                reason: "CISA KEV active",
              },
            ],
            findings: [
              {
                index: 0,
                title: "PAN-OS RCE",
                target: "vpn.edge.example",
                severity: "critical",
                kev_active: true,
                cves: ["CVE-2024-3400"],
                osv_advisories: [
                  {
                    id: "GHSA-9999-test",
                    ecosystem: "npm",
                    package: "lodash",
                    summary: "Prototype pollution",
                    fixed_versions: ["4.17.21"],
                  },
                ],
                bypasses: [
                  {
                    id: 777123,
                    title: "WAF Bypass via chunked transfer",
                    program: "EdgeCorp",
                    got_past: ["waf"],
                  },
                ],
              },
            ],
            markdown: "# Enrich Report",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } });
    });

    render(
      <ThemeProvider>
        <SystemProvider>
          <MemoryRouter initialEntries={["/enrich"]}>
            <EnrichPage />
          </MemoryRouter>
        </SystemProvider>
      </ThemeProvider>,
    );

    fireEvent.change(screen.getByLabelText("CI Policy Gate threshold"), { target: { value: "kev" } });
    fireEvent.click(screen.getByRole("button", { name: "Load Sample Multi-Scanner Payload" }));

    await waitFor(() => {
      expect(screen.getByText(/GHSA-9999-test/)).toBeInTheDocument();
      expect(screen.getByText(/WAF Bypass via chunked transfer/)).toBeInTheDocument();
    });
    expect(document.body.textContent).not.toContain("[object Object]");
    expect(screen.getByText(/\[P0-KEV\] PAN-OS RCE/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Filtered (1)" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "All (1)" })).toBeInTheDocument();
  });

  it("serializes all Command Deck toggles and splits ?filterClass= from ?class= selection", () => {
    const qs = buildDeckSearchParams({
      lens: "semantic",
      selection: { kind: "class", id: "SSRF", name: "SSRF" },
      polarFocusClass: null,
      semClassFilter: "XSS",
      semProgramFilter: null,
      semColorMode: "class",
      semMinSev: 0,
      semPaidOnly: false,
      semShowDensity: false,
      semShowLateral: false,
      semShowKev: false,
      semShowLabels: false,
      polarMetric: "reports",
      polarColor: "class",
      chainsCooc: true,
      chainsBypass: true,
      chainsMinWeight: 0,
      progMetric: "reports",
      progColor: "severity",
      progQuery: "",
      cveKevOnly: false,
      cveNucleiOnly: false,
      cveHighEpss: false,
      cveQuery: "",
      tableView: true,
    });
    expect(qs.get("class")).toBe("SSRF");
    expect(qs.get("filterClass")).toBe("XSS");
    expect(qs.get("lateralLayer")).toBe("0");
    expect(qs.get("kevLayer")).toBe("0");
    expect(qs.get("labels")).toBe("0");
    expect(qs.get("table")).toBe("1");

    const chainsQs = buildDeckSearchParams({
      lens: "chains",
      selection: null,
      polarFocusClass: null,
      semClassFilter: null,
      semProgramFilter: null,
      semColorMode: "class",
      semMinSev: 0,
      semPaidOnly: false,
      semShowDensity: false,
      semShowLateral: true,
      semShowKev: true,
      semShowLabels: true,
      polarMetric: "reports",
      polarColor: "class",
      chainsCooc: false,
      chainsBypass: false,
      chainsMinWeight: 25,
      progMetric: "reports",
      progColor: "severity",
      progQuery: "",
      cveKevOnly: false,
      cveNucleiOnly: false,
      cveHighEpss: false,
      cveQuery: "",
      tableView: false,
    });
    expect(chainsQs.get("cooc")).toBe("0");
    expect(chainsQs.get("bypass")).toBe("0");
    expect(chainsQs.get("minW")).toBe("25");
  });
});
