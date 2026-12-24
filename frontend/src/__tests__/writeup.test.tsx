import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Writeup, { preprocessWriteup } from "@/components/Writeup";
import { invalidateClientCache } from "@/lib/api";

describe("Writeup XSS sanitization, offline image neutralization & citations", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    invalidateClientCache();
  });

  it("strips raw HTML scripts, blocks javascript: links, and neutralizes external images", () => {
    const hostile = [
      "<script>window.__pwned = 1;</script>",
      '<img src="https://evil.invalid/leak.png" onerror="alert(1)" />',
      "![tracking pixel](https://evil.invalid/pixel.gif)",
      "[Click XSS](javascript:alert(1))",
      "[Safe Ref](https://example.org/advisory)",
    ].join("\n\n");

    const { container } = render(
      <MemoryRouter>
        <Writeup>{hostile}</Writeup>
      </MemoryRouter>,
    );

    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector('a[href^="javascript:"]')).toBeNull();

    const imgLink = screen.getByRole("link", { name: "[external image: tracking pixel]" });
    expect(imgLink).toHaveAttribute("href", "https://evil.invalid/pixel.gif");
    expect(imgLink).toHaveAttribute("rel", "noopener noreferrer nofollow");

    const safeLink = screen.getByRole("link", { name: "Safe Ref" });
    expect(safeLink).toHaveAttribute("href", "https://example.org/advisory");
  });

  it("linkifies report, CVE, CWE, and ATT&CK citations outside code fences while skipping ISO timestamps", () => {
    const md = [
      "See #341876, CVE-2024-3400, CWE-918, T1190, and T1059.001 logged at 2026-04-01T1200Z.",
      "",
      "```bash",
      "#341876 CVE-2024-3400 CWE-918 T1190",
      "curl -s http://127.0.0.1/",
      "```",
    ].join("\n");

    const pre = preprocessWriteup(md, true);
    expect(pre).toContain("[#341876](/report/341876)");
    expect(pre).toContain("[CVE-2024-3400](/cve/CVE-2024-3400)");
    expect(pre).toContain("[CWE-918](/browse?q=CWE-918)");
    expect(pre).toContain("[T1190](/payloads?source=MITRE-ATTACK&q=T1190)");
    expect(pre).toContain("[T1059.001](/payloads?source=MITRE-ATTACK&q=T1059.001)");
    // ISO timestamp must NOT be misparsed as an ATT&CK technique
    expect(pre).toContain("2026-04-01T1200Z");
    expect(pre).not.toContain("[T1200]");
    // Inside fenced block remains untouched
    expect(pre).toContain("```bash\n#341876 CVE-2024-3400 CWE-918 T1190\n");

    render(
      <MemoryRouter>
        <Writeup linkifyCitations>{md}</Writeup>
      </MemoryRouter>,
    );

    expect(screen.getByRole("link", { name: "#341876" })).toHaveAttribute("href", "/report/341876");
    expect(screen.getByRole("link", { name: "CVE-2024-3400" })).toHaveAttribute("href", "/cve/CVE-2024-3400");
    expect(screen.getByRole("link", { name: "CWE-918" })).toHaveAttribute("href", "/browse?q=CWE-918");
    expect(screen.getByRole("link", { name: "T1190" })).toHaveAttribute(
      "href",
      "/payloads?source=MITRE-ATTACK&q=T1190",
    );
    expect(screen.getByRole("link", { name: "T1059.001" })).toHaveAttribute(
      "href",
      "/payloads?source=MITRE-ATTACK&q=T1059.001",
    );
    expect(screen.getByRole("button", { name: "Copy code block" })).toBeInTheDocument();
  });

  it("opens keyboard-accessible citation preview popover on focus backed by clientCache", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          id: 341876,
          title: "SSRF to AWS IMDS Credential Exposure",
          program_name: "Shopify",
          severity: "critical",
          bounty: 25000,
          cwe_id: "CWE-918",
          summary: "Redirect chain bypassed internal IPv4 check.",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    vi.stubGlobal("fetch", fetchMock);

    render(
      <MemoryRouter>
        <Writeup linkifyCitations>Check precedent #341876 for details.</Writeup>
      </MemoryRouter>,
    );

    const link = screen.getByRole("link", { name: "#341876" });
    fireEvent.focus(link);

    const tooltip = await screen.findByRole("tooltip");
    await waitFor(() => {
      expect(tooltip).toHaveTextContent("SSRF to AWS IMDS Credential Exposure");
      expect(tooltip).toHaveTextContent("Shopify");
    });

    fireEvent.keyDown(link, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();
  });

  it("renders accessible aria-labels on GFM task list checkboxes", () => {
    render(
      <MemoryRouter>
        <Writeup>{"- [x] Verified IMDSv2 enforced\n- [ ] Rotate temporary credentials"}</Writeup>
      </MemoryRouter>,
    );

    const boxes = screen.getAllByRole("checkbox");
    expect(boxes).toHaveLength(2);
    expect(boxes[0]).toHaveAttribute("aria-label", "Completed checklist item");
    expect(boxes[0]).toBeChecked();
    expect(boxes[1]).toHaveAttribute("aria-label", "Checklist item");
    expect(boxes[1]).not.toBeChecked();
  });
});
