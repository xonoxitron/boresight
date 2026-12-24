/**
 * 100% Offline CVSS v3.1 Base Score & Vector String Calculator.
 * Implements the official FIRST CVSS v3.1 Base Metric equations with zero external dependencies.
 */

export type Cvss31Vector = {
  AV: "N" | "A" | "L" | "P";
  AC: "L" | "H";
  PR: "N" | "L" | "H";
  UI: "N" | "R";
  S: "U" | "C";
  C: "N" | "L" | "H";
  I: "N" | "L" | "H";
  A: "N" | "L" | "H";
};

export const DEFAULT_CVSS31: Cvss31Vector = {
  AV: "N",
  AC: "L",
  PR: "N",
  UI: "N",
  S: "U",
  C: "H",
  I: "L",
  A: "N",
};

export const CVSS31_METRICS: {
  key: keyof Cvss31Vector;
  label: string;
  options: { value: string; label: string }[];
}[] = [
  {
    key: "AV",
    label: "Attack Vector (AV)",
    options: [
      { value: "N", label: "Network" },
      { value: "A", label: "Adjacent" },
      { value: "L", label: "Local" },
      { value: "P", label: "Physical" },
    ],
  },
  {
    key: "AC",
    label: "Attack Complexity (AC)",
    options: [
      { value: "L", label: "Low" },
      { value: "H", label: "High" },
    ],
  },
  {
    key: "PR",
    label: "Privileges Required (PR)",
    options: [
      { value: "N", label: "None" },
      { value: "L", label: "Low" },
      { value: "H", label: "High" },
    ],
  },
  {
    key: "UI",
    label: "User Interaction (UI)",
    options: [
      { value: "N", label: "None" },
      { value: "R", label: "Required" },
    ],
  },
  {
    key: "S",
    label: "Scope (S)",
    options: [
      { value: "U", label: "Unchanged" },
      { value: "C", label: "Changed" },
    ],
  },
  {
    key: "C",
    label: "Confidentiality (C)",
    options: [
      { value: "N", label: "None" },
      { value: "L", label: "Low" },
      { value: "H", label: "High" },
    ],
  },
  {
    key: "I",
    label: "Integrity (I)",
    options: [
      { value: "N", label: "None" },
      { value: "L", label: "Low" },
      { value: "H", label: "High" },
    ],
  },
  {
    key: "A",
    label: "Availability (A)",
    options: [
      { value: "N", label: "None" },
      { value: "L", label: "Low" },
      { value: "H", label: "High" },
    ],
  },
];

const AV_W: Record<Cvss31Vector["AV"], number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_W: Record<Cvss31Vector["AC"], number> = { L: 0.77, H: 0.44 };
const PR_U: Record<Cvss31Vector["PR"], number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_C: Record<Cvss31Vector["PR"], number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI_W: Record<Cvss31Vector["UI"], number> = { N: 0.85, R: 0.62 };
const CIA_W: Record<"N" | "L" | "H", number> = { N: 0.0, L: 0.22, H: 0.56 };

function roundUp1(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function severityFromCvss(score: number): "none" | "low" | "medium" | "high" | "critical" {
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "medium";
  if (score > 0) return "low";
  return "none";
}

export function formatCvss31Vector(v: Cvss31Vector): string {
  return `CVSS:3.1/AV:${v.AV}/AC:${v.AC}/PR:${v.PR}/UI:${v.UI}/S:${v.S}/C:${v.C}/I:${v.I}/A:${v.A}`;
}

export function computeCvss31(v: Cvss31Vector): {
  score: number;
  severity: "none" | "low" | "medium" | "high" | "critical";
  vector: string;
} {
  const iss = 1 - (1 - CIA_W[v.C]) * (1 - CIA_W[v.I]) * (1 - CIA_W[v.A]);
  const impact =
    v.S === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const prWeight = v.S === "U" ? PR_U[v.PR] : PR_C[v.PR];
  const exploitability = 8.22 * AV_W[v.AV] * AC_W[v.AC] * prWeight * UI_W[v.UI];

  let score = 0;
  if (impact > 0) {
    score =
      v.S === "U"
        ? roundUp1(Math.min(impact + exploitability, 10))
        : roundUp1(Math.min(1.08 * (impact + exploitability), 10));
  }

  return {
    score,
    severity: severityFromCvss(score),
    vector: formatCvss31Vector(v),
  };
}
