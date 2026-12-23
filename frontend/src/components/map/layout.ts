// Geometry of the Boresight 4-Lens Radial-Dial Atlas.
// Everything here is computed in world units once per data load; renderer.ts rotates, scales, pans, and blooms it.
import type { ChainsResponse, Graph, Leaf } from "@/lib/types";

export const GOLD = 2.39996323;
export const TAU = Math.PI * 2;
export const R1 = 285;
export const R0 = 400;
export const PITCH = 3.6;
export const DOT0 = R0 + 10;
const CLASS_GAP = 5;
const WEAK_GAP = 0.5;

export type Geo = {
  R1: number;
  R0: number;
  DOT0: number;
  PITCH: number;
  grow?: number;
  classGap?: number;
  compact?: boolean;
};

export const GEO_V: Geo = { R1, R0, DOT0, PITCH };
const GEO_Y: Geo = { R1: 1000, R0: 1100, DOT0: 1110, PITCH: 1.3, grow: 0.55, classGap: 64 };
const GEO_P: Geo = { R1: 700, R0: 800, DOT0: 810, PITCH: 3.6, grow: 0.55 };
const GEO_X: Geo = { R1: 310, R0: 415, DOT0: 425, PITCH: 3.6, grow: 0.72, classGap: 7, compact: true };

const YEAR_R = 40;
const LETTER_R = 34;
export const CVE_DOTS = 1500;
export const SURFACE_DOTS = 1500;
const DOMAIN_PK = 0.42;
const FLAT_OVER = 3000;

const MONTHS = [
  "No date",
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
];
const MON = ["n/d", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const BANDS = [
  "Exploited in the wild (CISA KEV)",
  "Ready Nuclei check, not yet KEV",
  "Likely to be exploited (EPSS >= 10%)",
  "Possible (EPSS 1–10%)",
  "Unlikely (EPSS < 1%)",
];

export type Lens = "classes" | "programs" | "cves" | "chains";

export type CNode = {
  k: "cls";
  id: string;
  name: string;
  count: number;
  bounty: number;
  tag: string;
  // v: vulnerability dial, c: CVE month dial, y: CVE year index, p: Programs A-Z index, s: Program letter dial, x: Attack-Chains dial
  dial: "v" | "c" | "y" | "p" | "s" | "x";
  short?: string;
  hot?: number;
  chainFixCount?: number;
  prog?: PNode;
  group?: CNode;
  sub?: Dial;
  a: number;
  span: number;
  r: number;
  tip: number;
  weaks: WNode[];
  shared: Map<CNode, number>;
  bz: number;
};

export type WNode = {
  k: "weak";
  name: string;
  count: number;
  bounty: number;
  tag: string;
  cls: CNode;
  band: number;
  flat: boolean;
  a: number;
  cols: number;
  rows: number;
  tip: number;
  branch: number[];
  blen: number;
  discR: number;
  discAt: number;
  bloom: number;
  pk: number;
  plain: boolean;
  unit?: string;
  runs?: [tone: number, dots: number][];
  cid?: string;
  partnerId?: string;
  isFixChain?: boolean;
  hub?: CNode;
  n: number;
  sev: string;
  leaves: LNode[];
  loaded: boolean;
  loading: boolean;
};

export type LNode = { k: "leaf"; d: Leaf; i: number; w: WNode };

export type PNode = {
  k: "prog";
  name: string;
  logo: string | null;
  count: number;
  bounty: number;
  tag: string;
  all: [string, number][];
  hub?: CNode;
  strip?: WNode;
  orbit: number;
  oa: number;
  os: number;
  surface: number;
};

export type RNode = { k: "ring"; id: string; name: string };
export type XNode = {
  k: "x";
  id: string;
  name: string;
  year: number;
  month: number;
  check: boolean;
  likely: number;
  hub: CNode;
  x: number;
  y: number;
};
export type Node = CNode | WNode | LNode | PNode | RNode | XNode;
export type Link = { a: CNode; b: CNode; n: number; p: number[]; len: number; isFix?: boolean };

export type Focus = {
  group: CNode | null;
  cls: CNode | null;
  weak: WNode | null;
  leaf: LNode | null;
  prog: PNode | null;
};
export const NONE: Focus = { group: null, cls: null, weak: null, leaf: null, prog: null };

export type Dial = {
  classes: CNode[];
  weaks: WNode[];
  links: Link[];
  rb: number;
  gap: number;
  geo: Geo;
  kind: CNode["dial"];
};

export type Model = {
  classes: CNode[];
  weaks: WNode[];
  links: Link[];
  progs: PNode[];
  rb: number;
  cve: Dial;
  ring: RNode[];
  cveTotal: number;
  cveHot: number;
  core: XNode[];
  bunches: Map<CNode, { at: number; r: number }>;
  programs: Dial;
  orbits: { r: number; n: number }[];
  chains: Dial;
  chainTotalEdges: number;
  chainFixCount: number;
  gap: number;
};

const pol = (r: number, a: number): [number, number] => [Math.cos(a) * r, Math.sin(a) * r];

export const angDiff = (a: number, b: number): number => {
  let d = (a - b) % TAU;
  if (d > Math.PI) d -= TAU;
  if (d < -Math.PI) d += TAU;
  return d;
};

// Phyllotaxis sunflower disc coordinates (GOLD = 2.39996323 rad)
export const DISC = { x: new Float32Array(0), y: new Float32Array(0) };
export function ensureDisc(n: number) {
  if (DISC.x.length >= n) return;
  const size = Math.max(n, 256);
  const x = new Float32Array(size);
  const y = new Float32Array(size);
  for (let j = 0; j < size; j++) {
    const rr = 9 + 4.6 * Math.sqrt(j + 0.5);
    x[j] = Math.cos(j * GOLD) * rr;
    y[j] = Math.sin(j * GOLD) * rr;
  }
  DISC.x = x;
  DISC.y = y;
}
export const discRadius = (n: number) => 14 + 4.6 * Math.sqrt(Math.max(1, n));

export const quadAt = (p: number[], t: number): [number, number] => {
  const u = 1 - t;
  return [
    u * u * p[0] + 2 * u * t * p[2] + t * t * p[4],
    u * u * p[1] + 2 * u * t * p[3] + t * t * p[5],
  ];
};

export const cubicAt = (p: number[], t: number): [number, number] => {
  const u = 1 - t;
  const a = u * u * u;
  const b = 3 * u * u * t;
  const c = 3 * u * t * t;
  const d = t * t * t;
  return [
    a * p[0] + b * p[2] + c * p[4] + d * p[6],
    a * p[1] + b * p[3] + c * p[5] + d * p[7],
  ];
};

const lengthOf = (at: (t: number) => [number, number]) => {
  let len = 0;
  let prev = at(0);
  for (let i = 1; i <= 14; i++) {
    const q = at(i / 14);
    len += Math.hypot(q[0] - prev[0], q[1] - prev[1]);
    prev = q;
  }
  return len;
};

type Strip = {
  name: string;
  count: number;
  bounty: number;
  sev: string;
  band?: number;
  pk?: number;
  plain?: boolean;
  unit?: string;
  cid?: string;
  partnerId?: string;
  isFixChain?: boolean;
  gap?: number;
  runs?: [number, number][];
};

type Group = {
  id: string;
  name: string;
  count: number;
  bounty: number;
  weaknesses: Strip[];
};

function placeDial(
  order: Group[],
  geo: Geo,
  dial: CNode["dial"],
  nodeRadius: (count: number) => number,
  leaf: boolean,
) {
  const { R0, R1, DOT0, PITCH } = geo;
  const MID = (R1 + R0) / 2;
  const grow = geo.grow ?? 0.8;
  const GAP = geo.classGap ?? CLASS_GAP;
  const all = order.flatMap((c) => c.weaknesses);
  const total = Math.floor((TAU * R0) / PITCH);
  const room = Math.max(
    all.length || 1,
    total -
      order.length * GAP -
      all.length * WEAK_GAP -
      all.reduce((t, w) => t + (w.gap || 0), 0),
  );

  const most = (w: Strip) =>
    geo.compact
      ? Math.max(1, Math.min(Math.max(1, w.sev.length), Math.ceil(1.5 * Math.sqrt(Math.max(1, w.sev.length) * (w.pk ?? 1) ** 2))))
      : Infinity;
  const widths = (k: number) =>
    all.map((w) =>
      Math.min(
        most(w),
        Math.max(1, Math.round(k * Math.pow(Math.max(1, w.sev.length) * (w.pk ?? 1) ** 2, grow))),
      ),
    );
  let lo = 0;
  let hi = 4;
  for (let i = 0; i < 40; i++) {
    const mid = (lo + hi) / 2;
    if (widths(mid).reduce((t, v) => t + v, 0) > room) hi = mid;
    else lo = mid;
  }
  const chosen = widths(lo);
  const colsOf = new Map(all.map((w, i) => [w, chosen[i]]));
  const used =
    [...colsOf.values()].reduce((t, v) => t + v, 0) +
    all.length * WEAK_GAP +
    all.reduce((t, w) => t + (w.gap || 0), 0);
  const classGap = order.length ? Math.max(2, (total - used) / order.length) : 0;
  const unit = PITCH / R0;

  const classes: CNode[] = [];
  const weaks: WNode[] = [];
  let cursor = 0;

  order.forEach((c, ci) => {
    const node: CNode = {
      k: "cls",
      id: c.id,
      name: c.name,
      count: c.count,
      bounty: c.bounty,
      tag:
        dial === "y"
          ? "Year"
          : dial === "c"
            ? "Month"
            : dial === "p"
              ? "Letter"
              : dial === "s"
                ? "Program"
                : dial === "x"
                  ? "CH-" + String(ci + 1).padStart(2, "0")
                  : "C-" + String(ci + 1).padStart(2, "0"),
      dial,
      a: 0,
      span: 0,
      r: nodeRadius(c.count),
      tip: DOT0,
      weaks: [],
      shared: new Map(),
      bz: 0,
    };

    let arranged = c.weaknesses;
    if (leaf) {
      arranged = [];
      [...c.weaknesses]
        .sort((a, b) => b.count - a.count)
        .forEach((w, i) => (i % 2 ? arranged.unshift(w) : arranged.push(w)));
    }
    const start = cursor;
    arranged.forEach((w) => {
      const width = colsOf.get(w) ?? 1;
      const pk = w.pk ?? 1;
      const cols = Math.max(1, Math.round(width / pk));
      const n = w.sev.length;
      const rows = Math.max(1, Math.ceil(Math.max(1, n) / cols));
      const flat = n > FLAT_OVER;
      cursor += w.gap || 0;
      const wn: WNode = {
        k: "weak",
        name: w.name,
        count: w.count,
        bounty: w.bounty,
        tag: "",
        cls: node,
        band: w.band ?? 0,
        flat,
        pk,
        plain: w.plain ?? (dial === "c" || dial === "y"),
        unit: w.unit,
        cid: w.cid,
        partnerId: w.partnerId,
        isFixChain: w.isFixChain,
        runs: w.runs,
        a: (cursor + width / 2) * unit,
        cols,
        rows,
        tip: DOT0 + (rows - 0.5) * PITCH * pk,
        branch: [],
        blen: 0,
        discR: flat ? 0 : discRadius(n),
        discAt: 0,
        bloom: 0,
        n,
        sev: w.sev,
        leaves: [],
        loaded: false,
        loading: false,
      };
      wn.discAt = DOT0 + wn.discR + 4;
      cursor += width + WEAK_GAP;
      node.weaks.push(wn);
      weaks.push(wn);
    });
    if (arranged.length === 0) {
      cursor += 2;
    }
    node.a = ((start + Math.max(start + 1, cursor - WEAK_GAP)) / 2) * unit;
    node.span = Math.max(0.05, (cursor - WEAK_GAP - start) * unit);
    node.tip = Math.max(DOT0, ...node.weaks.map((w) => w.tip));
    if (dial === "c") node.weaks.forEach((w) => (w.tag = `Band ${w.band + 1}`));
    else if (dial === "v") {
      [...node.weaks]
        .sort((a, b) => b.count - a.count)
        .forEach((w, i) => (w.tag = `W-${ci + 1}.${i + 1}`));
    } else if (dial === "x") {
      node.weaks.forEach((w) => (w.tag = w.isFixChain ? "BYPASS" : w.partnerId || "CHAIN"));
    }
    cursor += classGap;
    classes.push(node);
  });

  ensureDisc(Math.max(1, ...weaks.filter((w) => !w.flat).map((w) => w.n)));

  const lead = leaf ? [...classes].sort((a, b) => b.count - a.count)[0] : classes[0];
  const turn = lead
    ? -Math.PI / 2 - (leaf ? lead.a : lead.a - lead.span / 2 - (classGap * unit) / 2)
    : 0;
  for (const c of classes) c.a += turn;
  for (const w of weaks) {
    w.a += turn;
    const c = w.cls;
    w.branch = [
      ...pol(R1 + c.r + 3, c.a),
      ...pol(MID + 12, c.a),
      ...pol(MID - 6, w.a),
      ...pol(R0 + 2, w.a),
    ];
    w.blen = lengthOf((t) => cubicAt(w.branch, t));
  }
  return { classes, weaks, gap: (classGap * unit) / 2 };
}

export function build(graph: Graph, chainsData?: ChainsResponse | null): Model {
  // 1. Order vulnerability classes by co-occurrence adjacency
  const weight = new Map<string, number>();
  for (const [a, b, n] of graph.links) {
    weight.set(a + "|" + b, n);
    weight.set(b + "|" + a, n);
  }
  const pool = graph.classes.filter((c) => c.id !== "OTHER").sort((a, b) => b.count - a.count);
  const order = pool.length ? pool.splice(0, 1) : [];
  while (pool.length) {
    const head = order[0];
    const tail = order[order.length - 1];
    let best = 0;
    let score = -1;
    let atHead = false;
    pool.forEach((c, i) => {
      const t = weight.get(tail.id + "|" + c.id) || 0;
      const h = weight.get(head.id + "|" + c.id) || 0;
      if (t > score) {
        score = t;
        best = i;
        atHead = false;
      }
      if (h > score) {
        score = h;
        best = i;
        atHead = true;
      }
    });
    const [c] = pool.splice(best, 1);
    if (atHead) order.unshift(c);
    else order.push(c);
  }
  const other = graph.classes.find((c) => c.id === "OTHER");
  if (other) order.push(other);

  const { classes, weaks, gap } = placeDial(
    order,
    GEO_V,
    "v",
    (n) => 8 + Math.sqrt(Math.max(1, n)) * 0.24,
    true,
  );

  const by = Object.fromEntries(classes.map((c) => [c.id, c]));
  const links: Link[] = [];
  for (const [ia, ib, n] of graph.links) {
    const a = by[ia];
    const b = by[ib];
    if (!a || !b) continue;
    const pa = pol(R1 - a.r - 3, a.a);
    const pb = pol(R1 - b.r - 3, b.a);
    const pull = 0.3 + 0.62 * (Math.abs(angDiff(a.a, b.a)) / Math.PI);
    const p = [
      ...pa,
      ((pa[0] + pb[0]) / 2) * (1 - pull),
      ((pa[1] + pb[1]) / 2) * (1 - pull),
      ...pb,
    ];
    links.push({ a, b, n, p, len: lengthOf((t) => quadAt(p, t)) });
    a.shared.set(b, n);
    b.shared.set(a, n);
  }

  const progs: PNode[] = graph.topPrograms.map((p, i) => ({
    k: "prog",
    name: p.name,
    logo: p.logo,
    count: p.count,
    bounty: p.bounty,
    tag: "P-" + String(i + 1).padStart(3, "0"),
    all: p.classes,
    orbit: 0,
    oa: 0,
    os: 0,
    surface: 0,
  }));
  const byName = new Map(progs.map((p) => [p.name, p]));
  const rb = Math.max(R0 + 60, ...classes.map((c) => c.tip)) + 20;
  for (const c of classes) c.bz = rb;

  // 2. CVE Index + 12-Month Clock Dials
  const sum = (v: number[]) => v.reduce((t, x) => t + x, 0);
  const years = [...graph.cveYears].sort((a, b) => a.year - b.year);
  const monthsOf = (y: Graph["cveYears"][number]) =>
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0].filter((m) => y.months[m] && sum(y.months[m]) > 0);
  const yd = placeDial(
    years.map((y) => ({
      id: String(y.year),
      name: String(y.year),
      count: sum(y.months.map(sum)),
      bounty: 0,
      weaknesses: monthsOf(y).map((m) => {
        const runs = y.months[m]
          .map((n, band) => [4 - band, n] as [number, number])
          .filter((r) => r[1] > 0);
        return {
          name: `${MONTHS[m]} ${y.year}`,
          count: sum(y.months[m]),
          bounty: 0,
          band: m,
          runs,
          sev: runs.map(([tone, n]) => String(tone).repeat(Math.min(n, 4000))).join(""),
        };
      }),
    })),
    GEO_Y,
    "y",
    () => YEAR_R,
    false,
  );
  const cve: Dial = {
    classes: yd.classes,
    weaks: yd.weaks,
    links: [],
    rb: Math.max(GEO_Y.R0 + 60, ...yd.classes.map((c) => c.tip)) + 22,
    gap: yd.gap,
    geo: GEO_Y,
    kind: "y",
  };
  for (const w of cve.weaks) w.tag = MON[w.band];

  years.forEach((y, yi) => {
    const yearHub = cve.classes[yi];
    yearHub.bz = cve.rb;
    yearHub.short = String(y.year).slice(2);
    yearHub.hot = sum(y.months.map((m) => m[0] || 0));
    const groups: Group[] = monthsOf(y).map((m) => {
      const strips: Strip[] = [4, 3, 2, 1, 0]
        .filter((band) => y.months[m][band] > 0)
        .map((band) => ({
          name: BANDS[band],
          count: y.months[m][band],
          bounty: 0,
          band,
          plain: true,
          pk: band <= 1 ? 1 : DOMAIN_PK,
          sev: String(4 - band).repeat(Math.min(y.months[m][band], CVE_DOTS)),
        }));
      const firstBig = strips.findIndex((x) => (x.band ?? 9) <= 1);
      if (firstBig > 0) strips[firstBig] = { ...strips[firstBig], gap: 7 };
      return {
        id: `${y.year}-${String(m).padStart(2, "0")}`,
        name: m ? MONTHS[m] : "No date",
        count: sum(y.months[m]),
        bounty: 0,
        weaknesses: strips,
      };
    });
    const strips = groups.flatMap((x) => x.weaknesses);
    const wgt = strips.reduce((t, w) => t + Math.pow(Math.max(1, w.sev.length) * (w.pk ?? 1) ** 2, 0.8), 0);
    const GAP = 13;
    const cols =
      groups.length * GAP +
      strips.length * WEAK_GAP +
      strips.reduce((t, w) => t + (w.gap || 0), 0) +
      Math.max(strips.length * 1.6, wgt * 0.3);
    const r0 = Math.min(980, Math.max(320, (cols * PITCH) / TAU));
    const geo: Geo = { R1: r0 - 118, R0: r0, DOT0: r0 + 10, PITCH, classGap: GAP, compact: true };
    const md = placeDial(groups, geo, "c", () => 24, false);
    const sub: Dial = {
      classes: md.classes,
      weaks: md.weaks,
      links: [],
      rb: Math.max(geo.R0 + 60, ...md.classes.map((c) => c.tip)) + 22,
      gap: md.gap,
      geo,
      kind: "c",
    };
    sub.classes.forEach((hub) => {
      const m = Number(hub.id.slice(5));
      hub.bz = sub.rb;
      hub.group = yearHub;
      hub.short = MON[m];
      hub.hot = y.months[m]?.[0] || 0;
      const strip = yearHub.weaks.find((w) => w.band === m);
      if (strip) strip.hub = hub;
    });
    yearHub.sub = sub;
  });
  const ring: RNode[] = graph.cveRing.map((c) => ({ k: "ring", id: c.id, name: c.name }));

  // 3. Programs A-Z Index + Letter Dials + Chaos Subdomain Strips
  const surfOf = new Map(graph.surfaces.map((x) => [x.program, x]));
  const className = new Map(graph.classes.map((c) => [c.id, c.name]));
  const letterOf = (name: string) => {
    const ch = name.trim().charAt(0).toUpperCase();
    return ch >= "A" && ch <= "Z" ? ch : "#";
  };
  const byLetter = new Map<string, Graph["topPrograms"]>();
  for (const p of [...graph.topPrograms].sort((a, b) =>
    a.name.localeCompare(b.name, "en", { sensitivity: "base" }),
  )) {
    const l = letterOf(p.name);
    byLetter.set(l, [...(byLetter.get(l) || []), p]);
  }
  const lettersInOrder = [...byLetter.keys()].sort((a, b) =>
    a === "#" ? 1 : b === "#" ? -1 : a.localeCompare(b),
  );
  const sevOf = (p: Graph["topPrograms"][number]) =>
    p.byClass
      .map((x) => x[1])
      .join("")
      .split("")
      .sort()
      .reverse()
      .join("");
  const pd = placeDial(
    lettersInOrder.map((l) => {
      const list = byLetter.get(l)!;
      return {
        id: l,
        name: l,
        count: list.reduce((t, p) => t + p.count, 0),
        bounty: list.reduce((t, p) => t + p.bounty, 0),
        weaknesses: list.map((p) => ({
          name: p.name,
          count: p.count,
          bounty: p.bounty,
          sev: sevOf(p),
        })),
      };
    }),
    GEO_P,
    "p",
    () => LETTER_R,
    false,
  );
  const programs: Dial = {
    classes: pd.classes,
    weaks: pd.weaks,
    links: [],
    rb: Math.max(GEO_P.R0 + 60, ...pd.classes.map((c) => c.tip)) + 22,
    gap: pd.gap,
    geo: GEO_P,
    kind: "p",
  };
  for (const c of programs.classes) c.bz = programs.rb;
  for (const w of programs.weaks) {
    const p = byName.get(w.name);
    if (p) {
      w.tag = p.tag;
      p.strip = w;
    }
  }

  const peaked = <T extends { count: number }>(list: T[]) => {
    const out: T[] = [];
    [...list]
      .sort((a, b) => b.count - a.count)
      .forEach((w, i) => (i % 2 ? out.unshift(w) : out.push(w)));
    return out;
  };
  for (const letter of programs.classes) {
    const groups: Group[] = (byLetter.get(letter.id) || []).map((p) => {
      const found: Strip[] = peaked(
        p.byClass.map(([cid, sev]) => ({
          name: className.get(cid) ?? cid,
          count: sev.length,
          bounty: 0,
          sev,
          cid,
        })),
      );
      const where: Strip[] = peaked(
        (surfOf.get(p.name)?.branches || []).map(([, domain, n]) => ({
          name: domain,
          count: n,
          bounty: 0,
          sev: "2".repeat(Math.min(n, SURFACE_DOTS)),
          pk: DOMAIN_PK,
          plain: true,
          unit: "subdomain",
        })),
      );
      const both =
        where.length && found.length
          ? [...where, { ...found[0], gap: 9 }, ...found.slice(1)]
          : [...where, ...found];
      return { id: p.name, name: p.name, count: p.count, bounty: p.bounty, weaknesses: both };
    });
    const strips = groups.flatMap((x) => x.weaknesses);
    const wgt = strips.reduce((t, w) => t + Math.pow(Math.max(1, w.sev.length) * (w.pk ?? 1) ** 2, 0.8), 0);
    const HUB_GAP = 13;
    const cols =
      groups.length * HUB_GAP +
      strips.length * WEAK_GAP +
      strips.reduce((t, w) => t + (w.gap || 0), 0) +
      Math.max(strips.length * 1.6, wgt * 0.3);
    const r0 = Math.min(980, Math.max(300, (cols * PITCH) / TAU));
    const geo: Geo = { R1: r0 - 118, R0: r0, DOT0: r0 + 10, PITCH, classGap: HUB_GAP, compact: true };
    const ld = placeDial(groups, geo, "s", (n) => 17 + Math.min(9, Math.sqrt(Math.max(1, n)) * 0.45), false);
    const sub: Dial = {
      classes: ld.classes,
      weaks: ld.weaks,
      links: [],
      rb: Math.max(geo.R0 + 60, ...ld.classes.map((c) => c.tip)) + 22,
      gap: ld.gap,
      geo,
      kind: "s",
    };
    for (const hub of sub.classes) {
      const p = byName.get(hub.id);
      if (!p) continue;
      hub.bz = sub.rb;
      hub.prog = p;
      hub.group = letter;
      hub.tag = p.tag;
      p.hub = hub;
      p.surface = surfOf.get(p.name)?.total || 0;
      if (p.strip) p.strip.hub = hub;
      hub.weaks.filter((w) => w.cid).forEach((w) => (w.tag = w.cid!));
      hub.weaks
        .filter((w) => !w.cid)
        .sort((a, b) => b.count - a.count)
        .forEach((w, i) => (w.tag = `Domain ${i + 1}`));
    }
    letter.sub = sub;
  }

  // Logo orbits inside the Programs index
  const orbits: Model["orbits"] = [];
  let edge = GEO_P.R1 - LETTER_R - 14;
  let at = 0;
  for (const [min, size, air] of [
    [100, 44, 10],
    [20, 27, 8],
    [5, 19, 7],
    [0, 14.5, 6],
  ]) {
    const end = progs.findIndex((p, i) => i >= at && p.count < min);
    const members = progs.slice(at, end < 0 ? progs.length : end);
    at += members.length;
    if (!members.length) continue;
    const rings: { r: number; cap: number }[] = [];
    for (let need = members.length; need > 0 && edge - size > 40; ) {
      const r = edge - size;
      const cap = Math.floor((TAU * r) / (2 * size + air));
      if (cap <= 0) break;
      rings.push({ r, cap });
      need -= cap;
      edge = r - size - air;
    }
    const room = rings.reduce((t, x) => t + x.cap, 0) || 1;
    let given = 0;
    rings.forEach((ringOf, j) => {
      const n =
        j === rings.length - 1
          ? members.length - given
          : Math.min(ringOf.cap, Math.round((members.length * ringOf.cap) / room));
      members.slice(given, given + n).forEach((p, m) => {
        p.orbit = orbits.length;
        p.os = size;
        p.oa = -Math.PI / 2 + ((m + (orbits.length % 2) / 2) / Math.max(1, n)) * TAU;
      });
      given += n;
      orbits.push({ r: ringOf.r, n });
    });
    edge -= 3;
  }

  // 4. Boresight Upgrade: Attack-Chains Lens (co-occurrence + fix-regression / bypass chains)
  const chainEdges: { source: string; target: string; count: number }[] =
    chainsData?.class_links?.length
      ? chainsData.class_links
      : graph.links.map(([source, target, count]) => ({ source, target, count }));
  const fixChains = chainsData?.fix_chains ?? [];
  const fixByClass = new Map<string, number>();
  for (const fc of fixChains) {
    if (fc.report_class) fixByClass.set(fc.report_class, (fixByClass.get(fc.report_class) || 0) + 1);
  }

  const chainGroups: Group[] = order
    .filter((c) => c.id !== "OTHER")
    .map((c) => {
      const partners = chainEdges
        .filter((e) => e.source === c.id || e.target === c.id)
        .map((e) => ({
          partner: e.source === c.id ? e.target : e.source,
          count: e.count,
        }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 7);
      const fixCount = fixByClass.get(c.id) || 0;
      const strips: Strip[] = partners.map((p) => ({
        name: `${c.id} + ${p.partner} (${className.get(p.partner) ?? p.partner})`,
        count: p.count,
        bounty: 0,
        partnerId: p.partner,
        unit: "chained report",
        sev: "3".repeat(Math.min(Math.max(1, p.count), 120)),
      }));
      if (fixCount > 0) {
        strips.unshift({
          name: `${c.name} fix-regression bypasses`,
          count: fixCount,
          bounty: 0,
          isFixChain: true,
          unit: "fix bypass",
          sev: "4".repeat(Math.min(fixCount, 120)),
        });
      }
      const totalInvolved = partners.reduce((t, p) => t + p.count, 0) + fixCount;
      return {
        id: c.id,
        name: c.name,
        count: totalInvolved || c.count,
        bounty: c.bounty,
        weaknesses: strips,
      };
    });

  const xd = placeDial(
    chainGroups,
    GEO_X,
    "x",
    (n) => 11 + Math.min(18, Math.sqrt(Math.max(1, n)) * 0.42),
    true,
  );
  const byChain = Object.fromEntries(xd.classes.map((c) => [c.id, c]));
  const chainLinks: Link[] = [];
  for (const e of chainEdges) {
    const a = byChain[e.source];
    const b = byChain[e.target];
    if (!a || !b || a === b) continue;
    const pa = pol(GEO_X.R1 - a.r - 3, a.a);
    const pb = pol(GEO_X.R1 - b.r - 3, b.a);
    const pull = 0.34 + 0.58 * (Math.abs(angDiff(a.a, b.a)) / Math.PI);
    const p = [
      ...pa,
      ((pa[0] + pb[0]) / 2) * (1 - pull),
      ((pa[1] + pb[1]) / 2) * (1 - pull),
      ...pb,
    ];
    chainLinks.push({ a, b, n: e.count, p, len: lengthOf((t) => quadAt(p, t)) });
    a.shared.set(b, (a.shared.get(b) || 0) + e.count);
    b.shared.set(a, (b.shared.get(a) || 0) + e.count);
  }
  for (const c of xd.classes) {
    c.chainFixCount = fixByClass.get(c.id) || 0;
  }
  const chainRb = Math.max(GEO_X.R0 + 55, ...xd.classes.map((c) => c.tip)) + 20;
  for (const c of xd.classes) c.bz = chainRb;

  const chains: Dial = {
    classes: xd.classes,
    weaks: xd.weaks,
    links: chainLinks,
    rb: chainRb,
    gap: xd.gap,
    geo: GEO_X,
    kind: "x",
  };

  const cveTotal = sum(cve.classes.map((c) => c.count));
  const cveHot = sum(cve.classes.map((c) => c.hot || 0));

  return {
    classes,
    weaks,
    links,
    progs,
    rb,
    gap,
    cve,
    ring,
    cveTotal,
    cveHot,
    core: [],
    bunches: new Map(),
    programs,
    orbits,
    chains,
    chainTotalEdges: chainLinks.length,
    chainFixCount: fixChains.length,
  };
}

export function placeCore(
  model: Model,
  rows: [string, string, number, number, number, number][],
) {
  const G = model.cve.geo;
  const out: XNode[] = [];
  model.bunches.clear();
  for (const hub of model.cve.classes) {
    const mine = rows.filter((r) => String(r[2]) === hub.id);
    if (!mine.length) continue;
    ensureDisc(mine.length);
    const reach = 9 + 4.6 * Math.sqrt(mine.length);
    let scale = 2.7;
    let at = 0;
    for (let i = 0; i < 24; i++) {
      at = G.R1 - YEAR_R - 22 - reach * scale;
      if (2 * reach * scale <= (hub.span + model.cve.gap * 2) * at * 0.96 || scale <= 1.1) break;
      scale *= 0.93;
    }
    model.bunches.set(hub, { at, r: reach * scale });
    const cx = Math.cos(hub.a) * at;
    const cy = Math.sin(hub.a) * at;
    const ca = Math.cos(hub.a);
    const sa = Math.sin(hub.a);
    mine.forEach((r, j) => {
      const dx = DISC.x[j] * scale;
      const dy = DISC.y[j] * scale;
      out.push({
        k: "x",
        id: r[0],
        name: r[1],
        year: r[2],
        month: r[3],
        check: !!r[4],
        likely: r[5],
        hub,
        x: cx + dx * ca - dy * sa,
        y: cy + dx * sa + dy * ca,
      });
    });
  }
  model.core = out;
}
