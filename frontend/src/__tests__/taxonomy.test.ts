import { describe, expect, it } from "vitest";
import { classOf, defenceById, sevIndex, statusLabel } from "@/lib/taxonomy";
import { computeCvss31, formatCvss31Vector, severityFromCvss } from "@/lib/cvss";

describe("taxonomy classification & defense metadata", () => {
  it("maps HackerOne weaknesses to canonical 18 classes", () => {
    expect(classOf("Server-Side Request Forgery (SSRF)").id).toBe("SSRF");
    expect(classOf("Cross-site Scripting (XSS) - Stored").id).toBe("XSS");
    expect(classOf("SQL Injection").id).toBe("SQLI");
    expect(classOf("Insecure Direct Object Reference (IDOR)").id).toBe("IDOR");
    expect(classOf("OS Command Injection").id).toBe("RCE");
    expect(classOf("Path Traversal").id).toBe("TRAV");
    expect(classOf("Heap Buffer Overflow").id).toBe("MEM");
    expect(classOf("Custom Unmapped Finding").id).toBe("OTHER");
    expect(classOf(null).id).toBe("OTHER");
  });

  it("normalizes severity indexes, status labels, and defense lookups", () => {
    expect(sevIndex("none")).toBe(0);
    expect(sevIndex("low")).toBe(1);
    expect(sevIndex("medium")).toBe(2);
    expect(sevIndex("HIGH")).toBe(3);
    expect(sevIndex("critical")).toBe(4);
    expect(sevIndex("unknown")).toBe(0);

    expect(statusLabel("resolved")).toBe("Valid");
    expect(statusLabel("not-applicable")).toBe("N/A");
    expect(statusLabel("duplicate")).toBe("Duplicate");
    expect(statusLabel(null)).toBeNull();

    expect(defenceById("ssrf")?.name).toBe("SSRF protections");
    expect(defenceById("waf")?.name).toBe("WAF");
    expect(defenceById("nonexistent")).toBeUndefined();
  });
});

describe("offline FIRST CVSS 3.1 calculator", () => {
  it("matches official FIRST CVSS 3.1 test vectors", () => {
    const rce = computeCvss31({
      AV: "N",
      AC: "L",
      PR: "N",
      UI: "N",
      S: "U",
      C: "H",
      I: "H",
      A: "H",
    });
    expect(rce.score).toBe(9.8);
    expect(rce.severity).toBe("critical");
    expect(rce.vector).toBe("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");

    const xss = computeCvss31({
      AV: "N",
      AC: "L",
      PR: "N",
      UI: "R",
      S: "C",
      C: "L",
      I: "L",
      A: "N",
    });
    expect(xss.score).toBe(6.1);
    expect(xss.severity).toBe("medium");

    const zero = computeCvss31({
      AV: "N",
      AC: "L",
      PR: "N",
      UI: "N",
      S: "U",
      C: "N",
      I: "N",
      A: "N",
    });
    expect(zero.score).toBe(0);
    expect(zero.severity).toBe("none");

    expect(severityFromCvss(8.8)).toBe("high");
    expect(severityFromCvss(3.1)).toBe("low");
    expect(
      formatCvss31Vector({
        AV: "L",
        AC: "H",
        PR: "L",
        UI: "N",
        S: "C",
        C: "H",
        I: "N",
        A: "N",
      }),
    ).toBe("CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:C/C:H/I:N/A:N");
  });
});
