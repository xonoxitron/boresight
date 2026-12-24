import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Writeup, { preprocessWriteup } from "@/components/Writeup";

describe("Writeup XSS sanitization, offline image neutralization & citations", () => {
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

  it("linkifies report & CVE citations outside code fences while keeping copyable code blocks", () => {
    const md = [
      "See #341876 and CVE-2024-3400 for details.",
      "",
      "```bash",
      "#341876 CVE-2024-3400",
      "curl -s http://127.0.0.1/",
      "```",
    ].join("\n");

    const pre = preprocessWriteup(md, true);
    expect(pre).toContain("[#341876](/report/341876)");
    expect(pre).toContain("[CVE-2024-3400](/cve/CVE-2024-3400)");
    // Inside fenced block remains untouched
    expect(pre).toContain("```bash\n#341876 CVE-2024-3400\n");

    render(
      <MemoryRouter>
        <Writeup linkifyCitations>{md}</Writeup>
      </MemoryRouter>,
    );

    expect(screen.getByRole("link", { name: "#341876" })).toHaveAttribute("href", "/report/341876");
    expect(screen.getByRole("link", { name: "CVE-2024-3400" })).toHaveAttribute("href", "/cve/CVE-2024-3400");
    expect(screen.getByRole("button", { name: "Copy code block" })).toBeInTheDocument();
  });
});
